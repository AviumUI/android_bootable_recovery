/*
 * Copyright (C) 2026 The AviumUI Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "recovery_super/super_manager.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/parseint.h>
#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/unique_fd.h>
#include <fs_mgr.h>
#include <fs_mgr_dm_linear.h>
#include <libdm/dm.h>
#include <liblp/builder.h>
#include <liblp/liblp.h>
#include <liblp/metadata_format.h>
#include <sparse/sparse.h>
#include <volume_manager/VolumeManager.h>

#include "recovery_decrypt/userdata_decrypt.h"
#include "recovery_ui/device.h"
#include "recovery_ui/ui.h"

namespace android {
namespace recovery_super {

namespace {

namespace fs = std::filesystem;

using android::base::Basename;
using android::base::EndsWithIgnoreCase;
using android::base::GetBoolProperty;
using android::base::GetProperty;
using android::base::ParseUint;
using android::base::StartsWith;
using android::base::StringPrintf;
using android::base::Trim;
using android::base::unique_fd;
using android::dm::DeviceMapper;
using android::dm::DmDeviceState;
using android::fs_mgr::CreateLogicalPartition;
using android::fs_mgr::CreateLogicalPartitionParams;
using android::fs_mgr::DestroyLogicalPartition;
using android::fs_mgr::GetBlockDevicePartitionName;
using android::fs_mgr::GetPartitionGroupName;
using android::fs_mgr::GetPartitionName;
using android::fs_mgr::GetPartitionSize;
using android::fs_mgr::kDefaultGroup;
using android::fs_mgr::LpMetadata;
using android::fs_mgr::MetadataBuilder;
using android::fs_mgr::Partition;
using android::fs_mgr::PartitionGroup;
using android::fs_mgr::ReadMetadata;
using android::fs_mgr::SlotNumberForSlotSuffix;
using android::fs_mgr::UpdatePartitionTable;
using android::volmgr::VolumeInfo;
using android::volmgr::VolumeManager;

constexpr size_t kChunkSize = 4ULL * 1024 * 1024;             // 4 MiB I/O chunks
constexpr uint64_t kProgressUpdateStep = 8ULL * 1024 * 1024;  // 8 MiB UI progress throttle
constexpr uint32_t kSparseHeaderMagic = 0xED26FF3AU;
constexpr uint64_t kFat32MaxFileSize = 0xFFFFFFFFULL;  // 4 GiB - 1
constexpr uint64_t kMinAlignBytes = 4096ULL;
constexpr uint64_t kOneMiB = 1024ULL * 1024ULL;
constexpr uint64_t kOneGiB = 1024ULL * 1024ULL * 1024ULL;
constexpr const char* kBackupSubdir = "AviumBackup";
constexpr const char* kE2fsckBin = "/system/bin/e2fsck";
constexpr const char* kResize2fsBin = "/system/bin/resize2fs";

using SparseFilePtr = std::unique_ptr<struct sparse_file, decltype(&sparse_file_destroy)>;

struct ScopedDmPartition {
  std::string name;
  bool active = false;

  explicit ScopedDmPartition(std::string dev_name) : name(std::move(dev_name)), active(true) {}
  ~ScopedDmPartition() { Release(); }

  void Release() {
    if (!active || name.empty()) return;
    active = false;
    DestroyLogicalPartition(name);
    DeviceMapper::Instance().DeleteDeviceIfExists(name);
  }

  ScopedDmPartition(const ScopedDmPartition&) = delete;
  ScopedDmPartition& operator=(const ScopedDmPartition&) = delete;
};

struct ProgressResetGuard {
  RecoveryUI* ui;
  explicit ProgressResetGuard(RecoveryUI* u) : ui(u) {}
  ~ProgressResetGuard() {
    if (ui != nullptr) {
      ui->SetProgressType(RecoveryUI::EMPTY);
    }
  }
};

std::string FormatBytes(uint64_t bytes) {
  if (bytes >= kOneGiB) {
    return StringPrintf("%.2f GiB (%.0f MiB)",
                        static_cast<double>(bytes) / static_cast<double>(kOneGiB),
                        static_cast<double>(bytes) / static_cast<double>(kOneMiB));
  }
  if (bytes >= kOneMiB) {
    return StringPrintf("%.1f MiB", static_cast<double>(bytes) / static_cast<double>(kOneMiB));
  }
  if (bytes >= 1024ULL) {
    return StringPrintf("%.1f KiB", static_cast<double>(bytes) / 1024.0);
  }
  return StringPrintf("%llu B", static_cast<unsigned long long>(bytes));
}

std::string FormatShortMB(uint64_t bytes) {
  return StringPrintf("%.1f MB", static_cast<double>(bytes) / static_cast<double>(kOneMiB));
}

std::string MakeTimestamp() {
  time_t now = time(nullptr);
  struct tm tm_buf {};
  if (localtime_r(&now, &tm_buf) == nullptr) {
    return "00000000_000000";
  }
  char out[32] = {};
  strftime(out, sizeof(out), "%Y%m%d_%H%M%S", &tm_buf);
  return std::string(out);
}

uint64_t AlignUp(uint64_t value, uint64_t align) {
  if (align == 0) return value;
  uint64_t rem = value % align;
  return rem == 0 ? value : (value + (align - rem));
}

uint64_t AlignDown(uint64_t value, uint64_t align) {
  if (align == 0) return value;
  return (value / align) * align;
}

uint32_t GetDefaultMetadataSlot() {
  std::string suffix = GetProperty("ro.boot.slot_suffix", "");
  if (suffix.empty()) {
    return 0;
  }
  return SlotNumberForSlotSuffix(suffix);
}

std::string SlotLabel(uint32_t slot) {
  if (slot == 0) return "A";
  if (slot == 1) return "B";
  return std::to_string(slot);
}

bool IsBlockDeviceAccessible(const std::string& path) {
  struct stat st {};
  if (stat(path.c_str(), &st) != 0) return false;
  return S_ISBLK(st.st_mode);
}

std::string ResolveSuperDevicePath(uint32_t slot) {
  std::vector<std::string> candidates;
  std::string super_name = fs_mgr_get_super_partition_name(static_cast<int>(slot));
  if (!super_name.empty()) {
    if (StartsWith(super_name, "/")) {
      candidates.push_back(super_name);
    } else {
      candidates.push_back("/dev/block/by-name/" + super_name);
      candidates.push_back("/dev/block/bootdevice/by-name/" + super_name);
    }
  }
  candidates.push_back("/dev/block/by-name/super");
  candidates.push_back("/dev/block/bootdevice/by-name/super");

  for (const auto& path : candidates) {
    if (IsBlockDeviceAccessible(path)) {
      return path;
    }
  }
  return "";
}

std::string ResolveBlockDeviceByName(const std::string& part_name,
                                     const std::string& default_super_path) {
  if (part_name.empty()) return default_super_path;
  if (StartsWith(part_name, "/")) {
    if (IsBlockDeviceAccessible(part_name)) return part_name;
  }
  std::string p1 = "/dev/block/by-name/" + part_name;
  if (IsBlockDeviceAccessible(p1)) return p1;
  std::string p2 = "/dev/block/bootdevice/by-name/" + part_name;
  if (IsBlockDeviceAccessible(p2)) return p2;
  return default_super_path;
}

bool GetBlockDeviceSize(const std::string& path, uint64_t* out_size) {
  if (out_size == nullptr) return false;
  unique_fd fd(TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_CLOEXEC)));
  if (fd < 0) return false;
  uint64_t sz = 0;
  if (ioctl(fd.get(), BLKGETSIZE64, &sz) != 0) {
    return false;
  }
  *out_size = sz;
  return true;
}

bool IsMenuCancelled(size_t chosen) {
  return chosen == static_cast<size_t>(Device::kGoBack) ||
         chosen == static_cast<size_t>(Device::kGoHome) ||
         chosen == static_cast<size_t>(RecoveryUI::KeyError::INTERRUPTED) ||
         chosen == static_cast<size_t>(RecoveryUI::KeyError::TIMED_OUT);
}

size_t ShowMenu(Device* device, RecoveryUI* ui, const std::vector<std::string>& headers,
                const std::vector<std::string>& items, size_t initial_selection = 0,
                bool menu_only = true, bool refreshable = false) {
  return ui->ShowMenu(
      headers, items, initial_selection, menu_only,
      std::bind(&Device::HandleMenuKey, device, std::placeholders::_1, std::placeholders::_2),
      refreshable);
}

bool ConfirmYesNo(Device* device, RecoveryUI* ui, const std::vector<std::string>& headers) {
  std::vector<std::string> items{ " No", " Yes" };
  size_t chosen = ShowMenu(device, ui, headers, items, 0, true, false);
  return chosen == 1;
}

bool EnsureUserdataDecrypted(Device* device, RecoveryUI* ui) {
  if (android::recovery_decrypt::IsUserdataDecrypted()) {
    return true;
  }
  (void)device;
  auto prompt_fn = [ui](const std::string& title, const std::string& prompt,
                        std::string* out_pw) -> bool {
    return ui->ShowPasswordInput(title, prompt, out_pw);
  };
  auto log_fn = [ui](const std::string& msg) { ui->Print("%s\n", msg.c_str()); };

  auto res = android::recovery_decrypt::DecryptAndMountUserdata(prompt_fn, log_fn);
  using android::recovery_decrypt::DecryptStatus;
  switch (res.status) {
    case DecryptStatus::kOk:
    case DecryptStatus::kAlreadyDecrypted:
    case DecryptStatus::kUnencrypted:
      ui->Print("%s\n", res.message.c_str());
      return true;
    case DecryptStatus::kCancelled:
      ui->Print("Decryption cancelled.\n");
      return false;
    default:
      ui->Print("Failed to decrypt /data: %s\n", res.message.c_str());
      return false;
  }
}

bool PickStorageRoot(Device* device, RecoveryUI* ui, const std::string& title,
                     std::string* out_root) {
  if (out_root == nullptr) return false;
  VolumeManager* volmgr = VolumeManager::Instance();

  for (;;) {
    volmgr->rescanUsbVolumes();

    std::vector<VolumeInfo> candidates;
    std::set<std::string> seen_ids;

    std::vector<VolumeInfo> usb_vols;
    volmgr->getUsbVolumeInfo(usb_vols);
    for (const auto& v : usb_vols) {
      if (seen_ids.insert(v.mId).second) {
        candidates.push_back(v);
      }
    }

    std::vector<VolumeInfo> all_vols;
    volmgr->getVolumeInfo(all_vols);
    for (const auto& v : all_vols) {
      if (!v.mMountable || v.mId == "emulated") continue;
      if (seen_ids.insert(v.mId).second) {
        candidates.push_back(v);
      }
    }

    std::vector<std::string> items;
    for (const auto& v : candidates) {
      std::string label = v.mLabel.empty() ? v.mId : v.mLabel;
      if (!v.mFsType.empty()) {
        label += " [" + v.mFsType + "]";
      }
      if (v.mMounted) {
        label += " (mounted)";
      }
      items.push_back(std::move(label));
    }

    size_t sdcard_idx = items.size();
    items.push_back(android::recovery_decrypt::IsUserdataDecrypted()
                        ? "/sdcard (Internal storage, decrypted)"
                        : "/sdcard (Internal storage - decrypt /data)");

    size_t refresh_idx = items.size();
    items.push_back("Rescan USB OTG storage");

    std::vector<std::string> headers{ title, "Choose USB OTG or /sdcard:" };
    size_t chosen = ShowMenu(device, ui, headers, items, 0, false, true);
    if (chosen == static_cast<size_t>(Device::kRefresh) || chosen == refresh_idx) {
      continue;
    }
    if (IsMenuCancelled(chosen) || chosen >= items.size()) {
      return false;
    }

    if (chosen == sdcard_idx) {
      if (!EnsureUserdataDecrypted(device, ui)) {
        return false;
      }
      if (access("/data/media/0", R_OK | W_OK | X_OK) == 0) {
        *out_root = "/data/media/0";
      } else if (access("/sdcard", R_OK | W_OK | X_OK) == 0) {
        *out_root = "/sdcard";
      } else {
        ui->Print("Internal storage (/data/media/0) is not accessible.\n");
        return false;
      }
      return true;
    }

    VolumeInfo selected = candidates[chosen];
    if (!selected.mMounted) {
      ui->Print("Mounting %s...\n",
                selected.mLabel.empty() ? selected.mId.c_str() : selected.mLabel.c_str());
      if (!volmgr->volumeMount(selected.mId)) {
        ui->Print("Failed to mount %s.\n", selected.mId.c_str());
        continue;
      }
      // Refresh volume info to pick up updated mPath after mount.
      std::vector<VolumeInfo> refreshed;
      volmgr->getUsbVolumeInfo(refreshed);
      bool found = false;
      for (const auto& rv : refreshed) {
        if (rv.mId == selected.mId) {
          selected = rv;
          found = true;
          break;
        }
      }
      if (!found) {
        refreshed.clear();
        volmgr->getVolumeInfo(refreshed);
        for (const auto& rv : refreshed) {
          if (rv.mId == selected.mId) {
            selected = rv;
            break;
          }
        }
      }
    }

    if (selected.mPath.empty() || access(selected.mPath.c_str(), R_OK | X_OK) != 0) {
      ui->Print("Selected volume path '%s' is not accessible.\n", selected.mPath.c_str());
      return false;
    }
    *out_root = selected.mPath;
    return true;
  }
}

std::string BrowseImgFile(const std::string& start_dir, Device* device, RecoveryUI* ui,
                          const std::string& title) {
  if (access(start_dir.c_str(), R_OK | X_OK) != 0) {
    ui->Print("Cannot open directory: %s\n", start_dir.c_str());
    return "";
  }

  std::vector<std::string> dir_names;
  std::vector<std::pair<std::string, uint64_t>> img_files;

  std::error_code ec;
  for (const auto& entry : fs::directory_iterator(start_dir, ec)) {
    std::string name = entry.path().filename().string();
    if (name == "." || name == "..") continue;

    std::error_code type_ec;
    if (entry.is_directory(type_ec) && !type_ec) {
      dir_names.push_back(name);
    } else if (entry.is_regular_file(type_ec) && !type_ec) {
      if (EndsWithIgnoreCase(name, ".img")) {
        std::error_code sz_ec;
        uint64_t fsz = entry.file_size(sz_ec);
        if (sz_ec) fsz = 0;
        img_files.emplace_back(name, fsz);
      }
    }
  }

  std::sort(dir_names.begin(), dir_names.end());
  std::sort(img_files.begin(), img_files.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });

  // Place AviumBackup/ first among directories for quick access.
  auto backup_it = std::find(dir_names.begin(), dir_names.end(), kBackupSubdir);
  if (backup_it != dir_names.end() && backup_it != dir_names.begin()) {
    std::rotate(dir_names.begin(), backup_it, backup_it + 1);
  }

  std::vector<std::string> labels{ "../" };
  std::vector<std::string> targets{ "" };
  std::vector<bool> is_dir{ true };

  for (const auto& d : dir_names) {
    labels.push_back(d + "/");
    targets.push_back((fs::path(start_dir) / d).string());
    is_dir.push_back(true);
  }
  for (const auto& f : img_files) {
    labels.push_back(StringPrintf("%s (%s)", f.first.c_str(), FormatShortMB(f.second).c_str()));
    targets.push_back((fs::path(start_dir) / f.first).string());
    is_dir.push_back(false);
  }

  std::vector<std::string> headers{ title, start_dir };
  size_t chosen = 0;
  for (;;) {
    chosen = ShowMenu(device, ui, headers, labels, chosen, true, false);
    if (chosen == static_cast<size_t>(Device::kGoHome)) {
      return "@";
    }
    if (IsMenuCancelled(chosen) || chosen == 0 || chosen >= labels.size()) {
      return "";
    }

    if (is_dir[chosen]) {
      std::string sub = BrowseImgFile(targets[chosen], device, ui, title);
      if (sub == "@") return "@";
      if (!sub.empty()) return sub;
    } else {
      return targets[chosen];
    }
  }
}

bool PreadFully(int fd, void* buf, size_t count, uint64_t offset) {
  uint8_t* ptr = static_cast<uint8_t*>(buf);
  size_t done = 0;
  while (done < count) {
    ssize_t n = TEMP_FAILURE_RETRY(
        pread(fd, ptr + done, count - done, static_cast<off_t>(offset + done)));
    if (n <= 0) {
      return false;
    }
    done += static_cast<size_t>(n);
  }
  return true;
}

bool PwriteFully(int fd, const void* buf, size_t count, uint64_t offset) {
  const uint8_t* ptr = static_cast<const uint8_t*>(buf);
  size_t done = 0;
  while (done < count) {
    ssize_t n = TEMP_FAILURE_RETRY(
        pwrite(fd, ptr + done, count - done, static_cast<off_t>(offset + done)));
    if (n <= 0) {
      return false;
    }
    done += static_cast<size_t>(n);
  }
  return true;
}

bool WriteFully(int fd, const void* buf, size_t count) {
  const uint8_t* ptr = static_cast<const uint8_t*>(buf);
  size_t done = 0;
  while (done < count) {
    ssize_t n = TEMP_FAILURE_RETRY(write(fd, ptr + done, count - done));
    if (n <= 0) {
      return false;
    }
    done += static_cast<size_t>(n);
  }
  return true;
}

bool CheckStorageSpaceAndLimits(const std::string& dir, uint64_t required_bytes, RecoveryUI* ui) {
  struct statfs sfs {};
  if (statfs(dir.c_str(), &sfs) == 0) {
    if (static_cast<uint64_t>(sfs.f_type) == static_cast<uint64_t>(MSDOS_SUPER_MAGIC) &&
        required_bytes > kFat32MaxFileSize) {
      ui->Print("Error: Target filesystem is FAT32 (max 4 GiB per file), but image needs %s.\n",
                FormatBytes(required_bytes).c_str());
      ui->Print("Use an exFAT/ext4 USB drive or /sdcard instead.\n");
      return false;
    }
  }

  struct statvfs stv {};
  if (statvfs(dir.c_str(), &stv) != 0) {
    ui->Print("Failed to query free space on %s: %s\n", dir.c_str(), strerror(errno));
    return false;
  }
  uint64_t avail = static_cast<uint64_t>(stv.f_bavail) * static_cast<uint64_t>(stv.f_frsize);
  if (avail < required_bytes) {
    ui->Print("Insufficient free space on %s.\n", dir.c_str());
    ui->Print("  Required:  %s\n", FormatBytes(required_bytes).c_str());
    ui->Print("  Available: %s\n", FormatBytes(avail).c_str());
    return false;
  }
  return true;
}

bool EnsureBackupDir(const std::string& storage_root, std::string* out_backup_dir, RecoveryUI* ui) {
  std::string dir = (fs::path(storage_root) / kBackupSubdir).string();
  if (mkdir(dir.c_str(), 0775) != 0 && errno != EEXIST) {
    ui->Print("Failed to create %s: %s\n", dir.c_str(), strerror(errno));
    return false;
  }
  *out_backup_dir = std::move(dir);
  return true;
}

bool IsProtectedMountPoint(const std::string& mp) {
  if (mp == "/" || mp == "/data" || mp == "/sdcard" || mp == "/metadata" || mp == "/tmp" ||
      mp == "/proc" || mp == "/sys" || mp == "/dev" || mp == "/cache" || mp == "/persist") {
    return true;
  }
  if (StartsWith(mp, "/data/") || StartsWith(mp, "/sdcard/") || StartsWith(mp, "/storage/") ||
      StartsWith(mp, "/mnt/media_rw/") || StartsWith(mp, "/sideload")) {
    return true;
  }
  return false;
}

bool IsStandardLogicalMountPoint(const std::string& mp) {
  static const char* const kMountPoints[] = {
    "/mnt/system", "/system_root", "/system", "/vendor", "/product",
    "/system_ext", "/odm",         "/mi_ext", "/my_product",
  };
  for (const char* m : kMountPoints) {
    if (mp == m) return true;
  }
  return false;
}

void UnmountMatchingMounts(const std::set<dev_t>& target_rdevs,
                           const std::set<std::string>& target_names,
                           bool include_standard_logical_mps, RecoveryUI* ui) {
  std::ifstream mounts("/proc/mounts");
  if (!mounts.is_open()) return;

  std::vector<std::string> to_unmount;
  std::string line;
  while (std::getline(mounts, line)) {
    std::istringstream iss(line);
    std::string src, mp;
    if (!(iss >> src >> mp)) continue;
    if (IsProtectedMountPoint(mp)) continue;

    bool match = false;
    if (include_standard_logical_mps && IsStandardLogicalMountPoint(mp)) {
      match = true;
    }

    if (!match && !target_names.empty()) {
      for (const auto& name : target_names) {
        if (src == "/dev/block/mapper/" + name) {
          match = true;
          break;
        }
        if ((name == "system" || StartsWith(name, "system_")) && mp == "/mnt/system") {
          match = true;
          break;
        }
      }
    }

    if (!match && !target_rdevs.empty() && StartsWith(src, "/dev/")) {
      struct stat st {};
      if (stat(src.c_str(), &st) == 0 && S_ISBLK(st.st_mode) && target_rdevs.count(st.st_rdev)) {
        match = true;
      }
    }

    if (match) {
      to_unmount.push_back(mp);
    }
  }

  // Unmount in reverse order so nested mounts release cleanly first.
  for (auto it = to_unmount.rbegin(); it != to_unmount.rend(); ++it) {
    if (umount2(it->c_str(), 0) == 0 || umount(it->c_str()) == 0) {
      LOG(INFO) << "Unmounted " << *it;
    } else if (errno != EINVAL && errno != ENOENT) {
      ui->Print("Warning: failed to unmount %s: %s\n", it->c_str(), strerror(errno));
    }
  }
}

bool TeardownLogicalPartition(const std::string& part_name, RecoveryUI* ui) {
  DeviceMapper& dm = DeviceMapper::Instance();
  std::set<dev_t> rdevs;
  std::set<std::string> names{ part_name };

  if (dm.GetState(part_name) != DmDeviceState::INVALID) {
    std::string dm_path;
    if (dm.GetDmDevicePathByName(part_name, &dm_path)) {
      struct stat st {};
      if (stat(dm_path.c_str(), &st) == 0 && S_ISBLK(st.st_mode)) {
        rdevs.insert(st.st_rdev);
      }
    }
  }

  UnmountMatchingMounts(rdevs, names, false, ui);

  if (dm.GetState(part_name) != DmDeviceState::INVALID) {
    DestroyLogicalPartition(part_name);
    if (!dm.DeleteDeviceIfExists(part_name)) {
      ui->Print("Error: failed to remove active dm device '%s'.\n", part_name.c_str());
      return false;
    }
  }
  return true;
}

bool TeardownAllSuperLogicalPartitions(const std::string& super_path, RecoveryUI* ui) {
  DeviceMapper& dm = DeviceMapper::Instance();
  std::set<std::string> dm_names;
  std::set<dev_t> target_rdevs;

  // Gather logical partition names declared in any metadata slot on super.
  for (uint32_t s = 0; s < 2; ++s) {
    auto meta = ReadMetadata(super_path, s);
    if (!meta) continue;
    for (const auto& p : meta->partitions) {
      std::string name = GetPartitionName(p);
      if (!name.empty()) {
        dm_names.insert(name);
        dm_names.insert(name + "-cow");
        dm_names.insert(name + "-base");
      }
    }
  }

  // Also discover any active DM device whose parent block device is super (never userdata!).
  struct stat super_st {};
  bool has_super_st = (stat(super_path.c_str(), &super_st) == 0 && S_ISBLK(super_st.st_mode));
  auto active_dms = dm.FindDmPartitions();
  for (const auto& [name, dev_path] : active_dms) {
    if (name == "userdata" || StartsWith(name, "userdata_") ||
        name.find("default-key") != std::string::npos) {
      continue;
    }
    bool belongs_to_super = dm_names.count(name) > 0;
    if (!belongs_to_super && has_super_st) {
      auto parent = dm.GetParentBlockDeviceByPath(dev_path);
      if (parent.has_value()) {
        struct stat parent_st {};
        if (stat(parent->c_str(), &parent_st) == 0 && S_ISBLK(parent_st.st_mode) &&
            parent_st.st_rdev == super_st.st_rdev) {
          belongs_to_super = true;
        }
      }
    }
    if (belongs_to_super) {
      dm_names.insert(name);
      struct stat st {};
      if (stat(dev_path.c_str(), &st) == 0 && S_ISBLK(st.st_mode)) {
        target_rdevs.insert(st.st_rdev);
      }
    }
  }

  UnmountMatchingMounts(target_rdevs, dm_names, true, ui);

  // Two-pass teardown in case stacked DM devices depend on base devices.
  for (int pass = 0; pass < 2; ++pass) {
    for (const auto& name : dm_names) {
      if (dm.GetState(name) != DmDeviceState::INVALID) {
        dm.DeleteDeviceIfExists(name);
      }
    }
  }

  for (const auto& name : dm_names) {
    if (dm.GetState(name) != DmDeviceState::INVALID) {
      ui->Print("Error: logical dm device '%s' is still busy/active.\n", name.c_str());
      return false;
    }
  }
  return true;
}

bool InspectImageFile(const std::string& img_path, bool* out_is_sparse, uint64_t* out_file_size,
                      uint64_t* out_uncompressed_size, bool* out_has_super_geometry,
                      std::string* out_err) {
  unique_fd fd(TEMP_FAILURE_RETRY(open(img_path.c_str(), O_RDONLY | O_CLOEXEC)));
  if (fd < 0) {
    *out_err = StringPrintf("Cannot open %s: %s", img_path.c_str(), strerror(errno));
    return false;
  }

  struct stat st {};
  if (fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
    *out_err = "Image file is empty or unreadable.";
    return false;
  }
  *out_file_size = static_cast<uint64_t>(st.st_size);
  *out_has_super_geometry = false;

  uint32_t magic = 0;
  if (*out_file_size >= sizeof(magic) && PreadFully(fd.get(), &magic, sizeof(magic), 0) &&
      magic == kSparseHeaderMagic) {
    *out_is_sparse = true;
    if (lseek(fd.get(), 0, SEEK_SET) < 0) {
      *out_err = "Failed to seek sparse image.";
      return false;
    }
    SparseFilePtr s(sparse_file_import(fd.get(), true /* verbose */, false /* crc */),
                    &sparse_file_destroy);
    if (!s) {
      *out_err = "Invalid or corrupted Android sparse image.";
      return false;
    }
    int64_t expanded = sparse_file_len(s.get(), false /* sparse */, false /* crc */);
    if (expanded <= 0) {
      *out_err = "Failed to determine uncompressed size of sparse image.";
      return false;
    }
    *out_uncompressed_size = static_cast<uint64_t>(expanded);
    *out_has_super_geometry = true;
    return true;
  }

  *out_is_sparse = false;
  *out_uncompressed_size = *out_file_size;

  // Check LP_METADATA_GEOMETRY_MAGIC at offset 4096 for raw super images.
  if (*out_file_size >= LP_PARTITION_RESERVED_BYTES + sizeof(uint32_t)) {
    uint32_t geom_magic = 0;
    if (PreadFully(fd.get(), &geom_magic, sizeof(geom_magic), LP_PARTITION_RESERVED_BYTES) &&
        geom_magic == LP_METADATA_GEOMETRY_MAGIC) {
      *out_has_super_geometry = true;
    }
  }
  return true;
}

struct SparseWriteCtx {
  int out_fd = -1;
  uint64_t offset = 0;
  uint64_t total_len = 0;
  uint64_t last_progress_offset = 0;
  RecoveryUI* ui = nullptr;
};

int SparseWriteCallback(void* priv, const void* data, size_t len) {
  auto* ctx = static_cast<SparseWriteCtx*>(priv);
  if (data != nullptr && len > 0) {
    if (!PwriteFully(ctx->out_fd, data, len, ctx->offset)) {
      return errno ? -errno : -EIO;
    }
  }
  ctx->offset += len;
  if (ctx->ui != nullptr && ctx->total_len > 0 &&
      (ctx->offset - ctx->last_progress_offset >= kProgressUpdateStep ||
       ctx->offset >= ctx->total_len)) {
    ctx->last_progress_offset = ctx->offset;
    float frac = static_cast<float>(ctx->offset) / static_cast<float>(ctx->total_len);
    ctx->ui->SetProgress(std::clamp(frac, 0.0f, 1.0f));
  }
  return 0;
}

bool WriteImageToBlockDevice(const std::string& img_path, bool is_sparse,
                             uint64_t uncompressed_size, const std::string& blk_path,
                             RecoveryUI* ui) {
  if (!fs_mgr_set_blk_ro(blk_path, false)) {
    LOG(WARNING) << "fs_mgr_set_blk_ro(false) failed on " << blk_path << "; continuing";
  }

  unique_fd in_fd(TEMP_FAILURE_RETRY(open(img_path.c_str(), O_RDONLY | O_CLOEXEC)));
  if (in_fd < 0) {
    ui->Print("Failed to open source image %s: %s\n", img_path.c_str(), strerror(errno));
    return false;
  }

  unique_fd out_fd(TEMP_FAILURE_RETRY(open(blk_path.c_str(), O_RDWR | O_CLOEXEC)));
  if (out_fd < 0) {
    ui->Print("Failed to open target block device %s: %s\n", blk_path.c_str(), strerror(errno));
    return false;
  }

  ProgressResetGuard progress_guard(ui);
  ui->SetProgressType(RecoveryUI::DETERMINATE);
  ui->ShowProgress(1.0f, 0);
  ui->SetProgress(0.0f);

  if (is_sparse) {
    SparseFilePtr s(sparse_file_import(in_fd.get(), true /* verbose */, false /* crc */),
                    &sparse_file_destroy);
    if (!s) {
      ui->Print("Failed to import sparse image.\n");
      return false;
    }
    SparseWriteCtx ctx;
    ctx.out_fd = out_fd.get();
    ctx.offset = 0;
    ctx.total_len = uncompressed_size;
    ctx.ui = ui;

    int rc = sparse_file_callback(s.get(), false /* sparse */, false /* crc */,
                                  SparseWriteCallback, &ctx);
    if (rc < 0) {
      ui->Print("Failed writing sparse image (rc=%d).\n", rc);
      return false;
    }
  } else {
    std::vector<uint8_t> buf(kChunkSize);
    uint64_t written = 0;
    uint64_t last_progress = 0;
    while (written < uncompressed_size) {
      size_t to_copy =
          static_cast<size_t>(std::min<uint64_t>(buf.size(), uncompressed_size - written));
      if (!PreadFully(in_fd.get(), buf.data(), to_copy, written)) {
        ui->Print("Read error at offset %llu: %s\n", static_cast<unsigned long long>(written),
                  strerror(errno));
        return false;
      }
      if (!PwriteFully(out_fd.get(), buf.data(), to_copy, written)) {
        ui->Print("Write error at offset %llu: %s\n", static_cast<unsigned long long>(written),
                  strerror(errno));
        return false;
      }
      written += to_copy;
      if (written - last_progress >= kProgressUpdateStep || written >= uncompressed_size) {
        last_progress = written;
        ui->SetProgress(static_cast<float>(written) / static_cast<float>(uncompressed_size));
      }
    }
  }

  ui->SetProgress(1.0f);
  if (fsync(out_fd.get()) != 0) {
    ui->Print("Warning: fsync failed on %s: %s\n", blk_path.c_str(), strerror(errno));
  }
  return true;
}

bool IsExt4BlockDevice(const std::string& blk_path) {
  if (fs_mgr_is_ext4(blk_path)) {
    return true;
  }
  unique_fd fd(TEMP_FAILURE_RETRY(open(blk_path.c_str(), O_RDONLY | O_CLOEXEC)));
  if (fd < 0) return false;
  uint16_t magic = 0;
  // ext4 superblock starts at offset 1024; s_magic (0xEF53) is at offset +56.
  if (!PreadFully(fd.get(), &magic, sizeof(magic), 1024 + 56)) {
    return false;
  }
  return magic == 0xEF53U;
}

int RunSubprocess(const std::vector<std::string>& args) {
  if (args.empty()) return -1;
  pid_t pid = fork();
  if (pid < 0) {
    PLOG(ERROR) << "fork failed for " << args[0];
    return -1;
  }
  if (pid == 0) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& a : args) {
      argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    execv(argv[0], argv.data());
    _exit(127);
  }
  int status = 0;
  if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) < 0) {
    return -1;
  }
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  return -1;
}

bool PickLogicalPartition(Device* device, RecoveryUI* ui, const std::string& super_path,
                          uint32_t slot, const std::string& title, std::string* out_part_name) {
  auto meta = ReadMetadata(super_path, slot);
  if (!meta) {
    ui->Print("Failed to read super metadata (Slot %s).\n", SlotLabel(slot).c_str());
    return false;
  }
  if (meta->partitions.empty()) {
    ui->Print("No logical partitions found in super (Slot %s).\n", SlotLabel(slot).c_str());
    return false;
  }

  std::vector<std::string> names;
  std::vector<std::string> items;
  for (const auto& p : meta->partitions) {
    std::string pname = GetPartitionName(p);
    std::string gname = (p.group_index < meta->groups.size())
                            ? GetPartitionGroupName(meta->groups[p.group_index])
                            : "unknown";
    uint64_t psize = GetPartitionSize(*meta, p);
    names.push_back(pname);
    items.push_back(StringPrintf("%s (%s, %s)", pname.c_str(), FormatShortMB(psize).c_str(),
                                 gname.c_str()));
  }

  std::vector<std::string> headers{
    title,
    StringPrintf("Slot %s (%zu partitions)", SlotLabel(slot).c_str(), names.size()),
  };
  size_t chosen = ShowMenu(device, ui, headers, items, 0, true, false);
  if (IsMenuCancelled(chosen) || chosen >= names.size()) {
    return false;
  }
  *out_part_name = names[chosen];
  return true;
}

bool ResizeLogicalPartitionMetadata(const std::string& super_path, uint32_t slot,
                                    const std::string& part_name, uint64_t new_size,
                                    RecoveryUI* ui, std::unique_ptr<LpMetadata>* out_metadata) {
  auto builder = MetadataBuilder::New(super_path, slot);
  if (!builder) {
    ui->Print("Failed to open MetadataBuilder for %s (Slot %s).\n", super_path.c_str(),
              SlotLabel(slot).c_str());
    return false;
  }

  Partition* part = builder->FindPartition(part_name);
  if (part == nullptr) {
    ui->Print("Partition '%s' not found in super metadata.\n", part_name.c_str());
    return false;
  }

  uint64_t old_size = part->size();
  if (new_size > old_size) {
    PartitionGroup* group = builder->FindGroup(part->group_name());
    if (group != nullptr && group->maximum_size() != 0 && part->group_name() != kDefaultGroup) {
      uint64_t group_used = 0;
      for (const Partition* gp : builder->ListPartitionsInGroup(group->name())) {
        group_used += gp->size();
      }
      uint64_t needed_group_size = group_used - old_size + new_size;
      if (needed_group_size > group->maximum_size()) {
        uint64_t allocatable = builder->AllocatableSpace();
        uint64_t total_after = builder->UsedSpace() - old_size + new_size;
        if (total_after > allocatable || needed_group_size > allocatable) {
          ui->Print("Insufficient free space in super to grow group '%s' to %s.\n",
                    group->name().c_str(), FormatBytes(needed_group_size).c_str());
          return false;
        }
        ui->Print("Expanding group '%s' max size: %s -> %s\n", group->name().c_str(),
                  FormatShortMB(group->maximum_size()).c_str(),
                  FormatShortMB(needed_group_size).c_str());
        if (!builder->ChangeGroupSize(group->name(), needed_group_size)) {
          ui->Print("Failed to expand group '%s' maximum size.\n", group->name().c_str());
          return false;
        }
      }
    }
  }

  if (!builder->ResizePartition(part, new_size)) {
    ui->Print("MetadataBuilder::ResizePartition('%s', %s) failed.\n", part_name.c_str(),
              FormatBytes(new_size).c_str());
    return false;
  }

  auto exported = builder->Export();
  if (!exported) {
    ui->Print("Failed to export updated super metadata.\n");
    return false;
  }

  if (!UpdatePartitionTable(super_path, *exported, slot)) {
    ui->Print("Failed to write updated super partition table to disk.\n");
    return false;
  }

  if (out_metadata != nullptr) {
    *out_metadata = std::move(exported);
  }
  return true;
}

// -----------------------------------------------------------------------------
// A. Inspect super & logical partitions
// -----------------------------------------------------------------------------
void ViewSuperInfo(Device* device, RecoveryUI* ui, const std::string& super_path, uint32_t slot) {
  auto meta = ReadMetadata(super_path, slot);
  if (!meta) {
    ui->Print("Failed to read super metadata from %s (Slot %s).\n", super_path.c_str(),
              SlotLabel(slot).c_str());
    return;
  }

  uint64_t super_dev_size = 0;
  GetBlockDeviceSize(super_path, &super_dev_size);

  uint64_t allocatable = 0;
  uint64_t used = 0;
  auto builder = MetadataBuilder::New(*meta);
  if (builder) {
    allocatable = builder->AllocatableSpace();
    used = builder->UsedSpace();
  }
  uint64_t free_space = (allocatable > used) ? (allocatable - used) : 0;

  std::vector<std::string> lines;
  lines.push_back("Back");
  lines.push_back(StringPrintf("Device: %s", super_path.c_str()));
  lines.push_back(StringPrintf("Total size: %s", FormatBytes(super_dev_size).c_str()));
  lines.push_back(StringPrintf("Allocatable: %s | Used: %s", FormatShortMB(allocatable).c_str(),
                               FormatShortMB(used).c_str()));
  lines.push_back(StringPrintf("Free space: %s | Slots: %u | Blk: %u B",
                               FormatShortMB(free_space).c_str(),
                               meta->geometry.metadata_slot_count,
                               meta->geometry.logical_block_size));

  lines.push_back("--- Partition Groups ---");
  for (size_t gi = 0; gi < meta->groups.size(); ++gi) {
    const auto& g = meta->groups[gi];
    std::string gname = GetPartitionGroupName(g);
    uint64_t gused = 0;
    for (const auto& p : meta->partitions) {
      if (p.group_index == gi) {
        gused += GetPartitionSize(*meta, p);
      }
    }
    std::string max_str = (g.maximum_size == 0) ? "unlimited" : FormatShortMB(g.maximum_size);
    lines.push_back(StringPrintf("  %s: %s / %s", gname.c_str(), FormatShortMB(gused).c_str(),
                                 max_str.c_str()));
  }

  lines.push_back(StringPrintf("--- Logical Partitions (%zu) ---", meta->partitions.size()));
  for (const auto& p : meta->partitions) {
    std::string pname = GetPartitionName(p);
    std::string gname = (p.group_index < meta->groups.size())
                            ? GetPartitionGroupName(meta->groups[p.group_index])
                            : "?";
    uint64_t psize = GetPartitionSize(*meta, p);
    bool ro = (p.attributes & LP_PARTITION_ATTR_READONLY) != 0;
    lines.push_back(StringPrintf("  %s: %s [%s, %u ext, %s]", pname.c_str(),
                                 FormatShortMB(psize).c_str(), gname.c_str(), p.num_extents,
                                 ro ? "RO" : "RW"));
  }

  ui->Print("\n=== Super Info (Slot %s) ===\n", SlotLabel(slot).c_str());
  for (size_t i = 1; i < lines.size(); ++i) {
    ui->Print("%s\n", lines[i].c_str());
  }

  std::vector<std::string> headers{
    StringPrintf("Super Partition Info (Slot %s)", SlotLabel(slot).c_str()),
    "Select 'Back' or press Back to return.",
  };
  for (;;) {
    size_t chosen = ShowMenu(device, ui, headers, lines, 0, true, false);
    if (IsMenuCancelled(chosen) || chosen == 0) {
      break;
    }
  }
}

// -----------------------------------------------------------------------------
// B1. Backup whole super partition
// -----------------------------------------------------------------------------
void BackupWholeSuper(Device* device, RecoveryUI* ui, const std::string& super_path) {
  uint64_t super_size = 0;
  if (!GetBlockDeviceSize(super_path, &super_size) || super_size == 0) {
    ui->Print("Failed to query size of %s.\n", super_path.c_str());
    return;
  }

  std::string storage_root;
  if (!PickStorageRoot(device, ui, "Backup super partition", &storage_root)) {
    return;
  }

  std::string backup_dir;
  if (!EnsureBackupDir(storage_root, &backup_dir, ui)) {
    return;
  }
  if (!CheckStorageSpaceAndLimits(backup_dir, super_size, ui)) {
    return;
  }

  std::string out_path = (fs::path(backup_dir) / ("super_" + MakeTimestamp() + ".img")).string();

  std::vector<std::string> confirm_headers{
    "Backup whole SUPER partition?",
    "Source: " + super_path,
    "Size: " + FormatBytes(super_size),
    "Dest: " + out_path,
  };
  if (!ConfirmYesNo(device, ui, confirm_headers)) {
    ui->Print("Backup cancelled.\n");
    return;
  }

  unique_fd in_fd(TEMP_FAILURE_RETRY(open(super_path.c_str(), O_RDONLY | O_CLOEXEC)));
  if (in_fd < 0) {
    ui->Print("Failed to open %s: %s\n", super_path.c_str(), strerror(errno));
    return;
  }

  unique_fd out_fd(
      TEMP_FAILURE_RETRY(open(out_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0664)));
  if (out_fd < 0) {
    ui->Print("Failed to create %s: %s\n", out_path.c_str(), strerror(errno));
    return;
  }

  ui->Print("Backing up super (%s) -> %s ...\n", FormatBytes(super_size).c_str(), out_path.c_str());

  ProgressResetGuard progress_guard(ui);
  ui->SetProgressType(RecoveryUI::DETERMINATE);
  ui->ShowProgress(1.0f, 0);
  ui->SetProgress(0.0f);

  std::vector<uint8_t> buf(kChunkSize);
  uint64_t copied = 0;
  uint64_t last_progress = 0;
  bool ok = true;

  while (copied < super_size) {
    size_t to_copy = static_cast<size_t>(std::min<uint64_t>(buf.size(), super_size - copied));
    if (!PreadFully(in_fd.get(), buf.data(), to_copy, copied)) {
      ui->Print("Read error on super at %llu: %s\n", static_cast<unsigned long long>(copied),
                strerror(errno));
      ok = false;
      break;
    }
    if (!WriteFully(out_fd.get(), buf.data(), to_copy)) {
      ui->Print("Write error on %s at %llu: %s\n", out_path.c_str(),
                static_cast<unsigned long long>(copied), strerror(errno));
      ok = false;
      break;
    }
    copied += to_copy;
    if (copied - last_progress >= kProgressUpdateStep || copied >= super_size) {
      last_progress = copied;
      ui->SetProgress(static_cast<float>(copied) / static_cast<float>(super_size));
    }
  }

  if (ok && fsync(out_fd.get()) != 0) {
    ui->Print("fsync failed on %s: %s\n", out_path.c_str(), strerror(errno));
    ok = false;
  }
  out_fd.reset();

  if (!ok) {
    unlink(out_path.c_str());
    ui->Print("Backup failed; incomplete file removed.\n");
    return;
  }

  ui->Print("Super backup complete: %s (%s)\n", out_path.c_str(), FormatBytes(copied).c_str());
}

// -----------------------------------------------------------------------------
// B2. Backup single logical partition directly from LpMetadata extents
// -----------------------------------------------------------------------------
void BackupLogicalPartition(Device* device, RecoveryUI* ui, const std::string& super_path,
                            uint32_t slot) {
  std::string part_name;
  if (!PickLogicalPartition(device, ui, super_path, slot, "Backup logical partition", &part_name)) {
    return;
  }

  auto meta = ReadMetadata(super_path, slot);
  if (!meta) {
    ui->Print("Failed to read super metadata.\n");
    return;
  }
  const LpMetadataPartition* part = android::fs_mgr::FindPartition(*meta, part_name);
  if (part == nullptr) {
    ui->Print("Partition '%s' not found.\n", part_name.c_str());
    return;
  }

  uint64_t part_size = GetPartitionSize(*meta, *part);
  if (part_size == 0) {
    ui->Print("Partition '%s' has size 0 bytes; nothing to back up.\n", part_name.c_str());
    return;
  }

  std::string storage_root;
  if (!PickStorageRoot(device, ui, "Backup " + part_name, &storage_root)) {
    return;
  }

  std::string backup_dir;
  if (!EnsureBackupDir(storage_root, &backup_dir, ui)) {
    return;
  }
  if (!CheckStorageSpaceAndLimits(backup_dir, part_size, ui)) {
    return;
  }

  std::string out_path =
      (fs::path(backup_dir) / (part_name + "_" + MakeTimestamp() + ".img")).string();

  std::vector<std::string> confirm_headers{
    "Backup logical partition?",
    StringPrintf("Partition: %s (Slot %s)", part_name.c_str(), SlotLabel(slot).c_str()),
    "Size: " + FormatBytes(part_size),
    "Dest: " + out_path,
  };
  if (!ConfirmYesNo(device, ui, confirm_headers)) {
    ui->Print("Backup cancelled.\n");
    return;
  }

  // Open underlying block device(s) referenced by metadata->block_devices.
  std::map<uint32_t, unique_fd> blk_fds;
  auto get_blk_fd = [&](uint32_t source_idx) -> int {
    auto it = blk_fds.find(source_idx);
    if (it != blk_fds.end()) return it->second.get();

    std::string bdev_path = super_path;
    if (source_idx < meta->block_devices.size()) {
      std::string bname = GetBlockDevicePartitionName(meta->block_devices[source_idx]);
      bdev_path = ResolveBlockDeviceByName(bname, super_path);
    }
    unique_fd fd(TEMP_FAILURE_RETRY(open(bdev_path.c_str(), O_RDONLY | O_CLOEXEC)));
    if (fd < 0) {
      ui->Print("Failed to open %s: %s\n", bdev_path.c_str(), strerror(errno));
      return -1;
    }
    int raw = fd.get();
    blk_fds.emplace(source_idx, std::move(fd));
    return raw;
  };

  unique_fd out_fd(
      TEMP_FAILURE_RETRY(open(out_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0664)));
  if (out_fd < 0) {
    ui->Print("Failed to create %s: %s\n", out_path.c_str(), strerror(errno));
    return;
  }

  ui->Print("Backing up %s (%s) -> %s ...\n", part_name.c_str(), FormatBytes(part_size).c_str(),
            out_path.c_str());

  ProgressResetGuard progress_guard(ui);
  ui->SetProgressType(RecoveryUI::DETERMINATE);
  ui->ShowProgress(1.0f, 0);
  ui->SetProgress(0.0f);

  std::vector<uint8_t> buf(kChunkSize);
  std::vector<uint8_t> zero_buf;
  uint64_t total_written = 0;
  uint64_t last_progress = 0;
  bool ok = true;

  for (uint32_t i = 0; i < part->num_extents && ok; ++i) {
    uint32_t ext_idx = part->first_extent_index + i;
    if (ext_idx >= meta->extents.size()) {
      ui->Print("Corrupt extent index %u for partition '%s'.\n", ext_idx, part_name.c_str());
      ok = false;
      break;
    }
    const LpMetadataExtent& ext = meta->extents[ext_idx];
    uint64_t ext_bytes = ext.num_sectors * LP_SECTOR_SIZE;

    if (ext.target_type == LP_TARGET_TYPE_LINEAR) {
      int src_fd = get_blk_fd(ext.target_source);
      if (src_fd < 0) {
        ok = false;
        break;
      }
      uint64_t src_off = ext.target_data * LP_SECTOR_SIZE;
      uint64_t remaining = ext_bytes;
      while (remaining > 0) {
        size_t to_copy = static_cast<size_t>(std::min<uint64_t>(buf.size(), remaining));
        if (!PreadFully(src_fd, buf.data(), to_copy, src_off)) {
          ui->Print("Read error at super offset %llu: %s\n",
                    static_cast<unsigned long long>(src_off), strerror(errno));
          ok = false;
          break;
        }
        if (!WriteFully(out_fd.get(), buf.data(), to_copy)) {
          ui->Print("Write error at %llu: %s\n", static_cast<unsigned long long>(total_written),
                    strerror(errno));
          ok = false;
          break;
        }
        src_off += to_copy;
        remaining -= to_copy;
        total_written += to_copy;
        if (total_written - last_progress >= kProgressUpdateStep || total_written >= part_size) {
          last_progress = total_written;
          ui->SetProgress(static_cast<float>(total_written) / static_cast<float>(part_size));
        }
      }
    } else if (ext.target_type == LP_TARGET_TYPE_ZERO) {
      if (zero_buf.empty()) {
        zero_buf.assign(kChunkSize, 0);
      }
      uint64_t remaining = ext_bytes;
      while (remaining > 0) {
        size_t to_write = static_cast<size_t>(std::min<uint64_t>(zero_buf.size(), remaining));
        if (!WriteFully(out_fd.get(), zero_buf.data(), to_write)) {
          ui->Print("Write error (zero extent) at %llu: %s\n",
                    static_cast<unsigned long long>(total_written), strerror(errno));
          ok = false;
          break;
        }
        remaining -= to_write;
        total_written += to_write;
        if (total_written - last_progress >= kProgressUpdateStep || total_written >= part_size) {
          last_progress = total_written;
          ui->SetProgress(static_cast<float>(total_written) / static_cast<float>(part_size));
        }
      }
    } else {
      ui->Print("Unsupported extent type %u in partition '%s'.\n", ext.target_type,
                part_name.c_str());
      ok = false;
      break;
    }
  }

  if (ok && fsync(out_fd.get()) != 0) {
    ui->Print("fsync failed on %s: %s\n", out_path.c_str(), strerror(errno));
    ok = false;
  }
  out_fd.reset();

  if (!ok) {
    unlink(out_path.c_str());
    ui->Print("Backup failed; incomplete file removed.\n");
    return;
  }

  ui->Print("Backup complete: %s (%s)\n", out_path.c_str(), FormatBytes(total_written).c_str());
}

// -----------------------------------------------------------------------------
// C1. Flash whole super.img (sparse or raw)
// -----------------------------------------------------------------------------
void FlashWholeSuper(Device* device, RecoveryUI* ui, const std::string& super_path, uint32_t slot) {
  uint64_t super_dev_size = 0;
  if (!GetBlockDeviceSize(super_path, &super_dev_size) || super_dev_size == 0) {
    ui->Print("Failed to query super device size (%s).\n", super_path.c_str());
    return;
  }

  std::string storage_root;
  if (!PickStorageRoot(device, ui, "Flash super.img - select storage", &storage_root)) {
    return;
  }

  std::string img_path = BrowseImgFile(storage_root, device, ui, "Choose super .img to flash");
  if (img_path.empty() || img_path == "@") {
    return;
  }

  bool is_sparse = false;
  uint64_t file_size = 0;
  uint64_t uncompressed_size = 0;
  bool has_super_geometry = false;
  std::string err;
  if (!InspectImageFile(img_path, &is_sparse, &file_size, &uncompressed_size, &has_super_geometry,
                        &err)) {
    ui->Print("Error inspecting image: %s\n", err.c_str());
    return;
  }

  if (uncompressed_size > super_dev_size) {
    ui->Print("Error: Image uncompressed size (%s) exceeds super partition size (%s).\n",
              FormatBytes(uncompressed_size).c_str(), FormatBytes(super_dev_size).c_str());
    return;
  }

  std::vector<std::string> confirm_headers{
    "Flash whole SUPER partition?",
    "Target: " + super_path,
    "File: " + Basename(img_path),
    StringPrintf("Format: %s | Size: %s", is_sparse ? "Android Sparse" : "Raw",
                 FormatBytes(uncompressed_size).c_str()),
    "WARNING: Overwrites ALL logical partitions!",
  };
  if (!is_sparse && !has_super_geometry) {
    confirm_headers.push_back("CAUTION: No super geometry magic found at +4096!");
  }

  if (!ConfirmYesNo(device, ui, confirm_headers)) {
    ui->Print("Flash cancelled.\n");
    return;
  }

  ui->Print("Unmounting and tearing down active logical partitions...\n");
  if (!TeardownAllSuperLogicalPartitions(super_path, ui)) {
    ui->Print("Aborting flash: active logical devices could not be released.\n");
    return;
  }

  ui->Print("Flashing %s (%s, %s) -> %s ...\n", Basename(img_path).c_str(),
            is_sparse ? "sparse" : "raw", FormatBytes(uncompressed_size).c_str(),
            super_path.c_str());

  if (!WriteImageToBlockDevice(img_path, is_sparse, uncompressed_size, super_path, ui)) {
    ui->Print("Failed to flash super partition!\n");
    return;
  }

  auto check_meta = ReadMetadata(super_path, slot);
  if (check_meta) {
    ui->Print("Flash complete! Verified %zu logical partition(s) in Slot %s.\n",
              check_meta->partitions.size(), SlotLabel(slot).c_str());
  } else {
    ui->Print("Flash complete (note: metadata verification on Slot %s returned empty).\n",
              SlotLabel(slot).c_str());
  }
}

// -----------------------------------------------------------------------------
// C2. Flash logical partition .img (auto-resize + sparse/raw via temporary DM)
// -----------------------------------------------------------------------------
void FlashLogicalPartition(Device* device, RecoveryUI* ui, const std::string& super_path,
                           uint32_t slot) {
  std::string part_name;
  if (!PickLogicalPartition(device, ui, super_path, slot, "Flash logical partition", &part_name)) {
    return;
  }

  auto meta = ReadMetadata(super_path, slot);
  if (!meta) {
    ui->Print("Failed to read super metadata.\n");
    return;
  }
  const LpMetadataPartition* part = android::fs_mgr::FindPartition(*meta, part_name);
  if (part == nullptr) {
    ui->Print("Partition '%s' not found.\n", part_name.c_str());
    return;
  }
  uint64_t cur_size = GetPartitionSize(*meta, *part);
  uint64_t align = std::max<uint64_t>(kMinAlignBytes, meta->geometry.logical_block_size);

  std::string storage_root;
  if (!PickStorageRoot(device, ui, "Flash " + part_name + " - select storage", &storage_root)) {
    return;
  }

  std::string img_path = BrowseImgFile(storage_root, device, ui, "Choose .img for " + part_name);
  if (img_path.empty() || img_path == "@") {
    return;
  }

  bool is_sparse = false;
  uint64_t file_size = 0;
  uint64_t uncompressed_size = 0;
  bool unused_geom = false;
  std::string err;
  if (!InspectImageFile(img_path, &is_sparse, &file_size, &uncompressed_size, &unused_geom, &err)) {
    ui->Print("Error inspecting image: %s\n", err.c_str());
    return;
  }

  uint64_t new_size = AlignUp(uncompressed_size, align);

  std::vector<std::string> confirm_headers{
    StringPrintf("Flash logical partition '%s' (Slot %s)?", part_name.c_str(),
                 SlotLabel(slot).c_str()),
    "File: " + Basename(img_path),
    StringPrintf("Format: %s | Image: %s", is_sparse ? "Android Sparse" : "Raw",
                 FormatBytes(uncompressed_size).c_str()),
  };
  if (new_size != cur_size) {
    confirm_headers.push_back(StringPrintf("Auto-resize: %s -> %s", FormatShortMB(cur_size).c_str(),
                                           FormatShortMB(new_size).c_str()));
  } else {
    confirm_headers.push_back("Partition size unchanged: " + FormatShortMB(cur_size));
  }

  if (!ConfirmYesNo(device, ui, confirm_headers)) {
    ui->Print("Flash cancelled.\n");
    return;
  }

  if (!TeardownLogicalPartition(part_name, ui)) {
    ui->Print("Aborting flash: partition '%s' is busy.\n", part_name.c_str());
    return;
  }

  std::unique_ptr<LpMetadata> active_meta = std::move(meta);
  if (new_size != cur_size) {
    ui->Print("Resizing '%s' in super metadata: %s -> %s ...\n", part_name.c_str(),
              FormatBytes(cur_size).c_str(), FormatBytes(new_size).c_str());
    std::unique_ptr<LpMetadata> updated_meta;
    if (!ResizeLogicalPartitionMetadata(super_path, slot, part_name, new_size, ui, &updated_meta)) {
      ui->Print("Aborting flash: failed to resize logical partition metadata.\n");
      return;
    }
    active_meta = std::move(updated_meta);
  }

  CreateLogicalPartitionParams params;
  params.block_device = super_path;
  params.metadata = active_meta.get();
  params.partition_name = part_name;
  params.force_writable = true;
  params.timeout_ms = std::chrono::milliseconds(5000);

  std::string dm_path;
  if (!CreateLogicalPartition(params, &dm_path)) {
    ui->Print("Failed to map logical partition '%s' via device-mapper.\n", part_name.c_str());
    return;
  }
  ScopedDmPartition dm_guard(part_name);

  uint64_t mapped_size = 0;
  if (!GetBlockDeviceSize(dm_path, &mapped_size) || mapped_size < uncompressed_size) {
    ui->Print("Mapped device %s size (%s) is smaller than image (%s).\n", dm_path.c_str(),
              FormatBytes(mapped_size).c_str(), FormatBytes(uncompressed_size).c_str());
    return;
  }

  ui->Print("Flashing %s -> %s (%s) ...\n", Basename(img_path).c_str(), part_name.c_str(),
            FormatBytes(uncompressed_size).c_str());

  if (!WriteImageToBlockDevice(img_path, is_sparse, uncompressed_size, dm_path, ui)) {
    ui->Print("Failed to write image to '%s'.\n", part_name.c_str());
    return;
  }

  dm_guard.Release();
  ui->Print("Successfully flashed '%s' (%s).\n", part_name.c_str(),
            FormatBytes(uncompressed_size).c_str());
}

// -----------------------------------------------------------------------------
// D. Resize logical partition (+ optional ext4 filesystem shrink/grow)
// -----------------------------------------------------------------------------
void ResizeLogicalPartitionFlow(Device* device, RecoveryUI* ui, const std::string& super_path,
                                uint32_t slot) {
  std::string part_name;
  if (!PickLogicalPartition(device, ui, super_path, slot, "Resize logical partition", &part_name)) {
    return;
  }

  auto builder = MetadataBuilder::New(super_path, slot);
  if (!builder) {
    ui->Print("Failed to load super metadata builder.\n");
    return;
  }
  Partition* part = builder->FindPartition(part_name);
  if (part == nullptr) {
    ui->Print("Partition '%s' not found.\n", part_name.c_str());
    return;
  }

  uint64_t align = std::max<uint64_t>(kMinAlignBytes, builder->logical_block_size());
  uint64_t cur_size = part->size();
  uint64_t allocatable = builder->AllocatableSpace();
  uint64_t used = builder->UsedSpace();
  uint64_t super_free = (allocatable > used) ? (allocatable - used) : 0;

  PartitionGroup* group = builder->FindGroup(part->group_name());
  uint64_t group_used = 0;
  uint64_t group_max = (group != nullptr) ? group->maximum_size() : 0;
  if (group != nullptr) {
    for (const Partition* gp : builder->ListPartitionsInGroup(group->name())) {
      group_used += gp->size();
    }
  }
  uint64_t group_free = super_free;
  if (group_max != 0) {
    uint64_t cap_rem = (group_max > group_used) ? (group_max - group_used) : 0;
    group_free = std::min(super_free, cap_rem);
  }

  std::vector<std::string> headers{
    StringPrintf("Resize %s (Slot %s)", part_name.c_str(), SlotLabel(slot).c_str()),
    StringPrintf("Current: %s | Group: %s", FormatShortMB(cur_size).c_str(),
                 part->group_name().c_str()),
    StringPrintf("Group free: %s | Super free: %s", FormatShortMB(group_free).c_str(),
                 FormatShortMB(super_free).c_str()),
  };

  struct ResizeOption {
    std::string label;
    uint64_t target_size;
    bool is_custom;
  };
  std::vector<ResizeOption> options;
  options.push_back({ "+64 MB", cur_size + 64ULL * kOneMiB, false });
  options.push_back({ "+128 MB", cur_size + 128ULL * kOneMiB, false });
  options.push_back({ "+256 MB", cur_size + 256ULL * kOneMiB, false });
  options.push_back({ "+512 MB", cur_size + 512ULL * kOneMiB, false });
  if (cur_size > 64ULL * kOneMiB) {
    options.push_back({ "-64 MB", cur_size - 64ULL * kOneMiB, false });
  }
  if (cur_size > 128ULL * kOneMiB) {
    options.push_back({ "-128 MB", cur_size - 128ULL * kOneMiB, false });
  }
  if (group_free >= align) {
    uint64_t max_in_group = AlignDown(cur_size + group_free, align);
    options.push_back(
        { StringPrintf("Max available in group (%s)", FormatShortMB(max_in_group).c_str()),
          max_in_group, false });
  }
  if (super_free > group_free && super_free >= align) {
    uint64_t max_in_super = AlignDown(cur_size + super_free, align);
    options.push_back(
        { StringPrintf("Max available in super (%s)", FormatShortMB(max_in_super).c_str()),
          max_in_super, false });
  }
  options.push_back({ "Custom size (MB)", 0, true });

  std::vector<std::string> items;
  items.reserve(options.size());
  for (const auto& opt : options) {
    items.push_back(opt.label);
  }

  size_t chosen = ShowMenu(device, ui, headers, items, 0, true, false);
  if (IsMenuCancelled(chosen) || chosen >= options.size()) {
    return;
  }

  uint64_t new_size = options[chosen].target_size;
  if (options[chosen].is_custom) {
    std::string input;
    if (!ui->ShowPasswordInput("Custom partition size (MB)",
                               StringPrintf("Current: %.0f MB. Enter new MB (tap SHOW to view):",
                                            static_cast<double>(cur_size) / kOneMiB),
                               &input)) {
      ui->Print("Custom size input cancelled.\n");
      return;
    }
    input = Trim(input);
    uint64_t target_mb = 0;
    if (input.empty() || !ParseUint(input, &target_mb, static_cast<uint64_t>(1024ULL * 1024ULL)) ||
        target_mb == 0) {
      ui->Print("Invalid size '%s'. Please enter a positive integer in MB.\n", input.c_str());
      return;
    }
    new_size = target_mb * kOneMiB;
  }

  new_size = AlignUp(new_size, align);
  if (new_size == 0) {
    ui->Print("Error: Target size must be > 0.\n");
    return;
  }
  if (new_size == cur_size) {
    ui->Print("Target size matches current size (%s); nothing to do.\n",
              FormatBytes(cur_size).c_str());
    return;
  }
  if (new_size > cur_size && (new_size - cur_size) > super_free) {
    ui->Print("Insufficient free space in super (need +%s, free %s).\n",
              FormatBytes(new_size - cur_size).c_str(), FormatBytes(super_free).c_str());
    return;
  }

  bool will_expand_group = false;
  if (new_size > cur_size && group != nullptr && group_max != 0 &&
      part->group_name() != kDefaultGroup) {
    uint64_t needed_group = group_used - cur_size + new_size;
    if (needed_group > group_max) {
      will_expand_group = true;
    }
  }

  std::vector<std::string> confirm_headers{
    StringPrintf("Resize '%s' (Slot %s)?", part_name.c_str(), SlotLabel(slot).c_str()),
    StringPrintf("%s -> %s", FormatBytes(cur_size).c_str(), FormatBytes(new_size).c_str()),
  };
  if (new_size < cur_size) {
    confirm_headers.push_back("Shrinking ext4 runs e2fsck + resize2fs first.");
  } else if (will_expand_group) {
    confirm_headers.push_back("Group '" + part->group_name() + "' max size will also expand.");
  }

  if (!ConfirmYesNo(device, ui, confirm_headers)) {
    ui->Print("Resize cancelled.\n");
    return;
  }

  // Release builder before touching device-mapper or writing partition table.
  builder.reset();

  if (!TeardownLogicalPartition(part_name, ui)) {
    ui->Print("Aborting resize: partition '%s' is currently busy.\n", part_name.c_str());
    return;
  }

  bool has_ext4_tools = (access(kE2fsckBin, X_OK) == 0 && access(kResize2fsBin, X_OK) == 0);
  bool is_ext4 = false;

  // Map current partition temporarily to detect ext4 and (if shrinking) run resize2fs first!
  {
    auto cur_meta = ReadMetadata(super_path, slot);
    if (!cur_meta) {
      ui->Print("Failed to re-read super metadata.\n");
      return;
    }
    CreateLogicalPartitionParams params;
    params.block_device = super_path;
    params.metadata = cur_meta.get();
    params.partition_name = part_name;
    params.force_writable = true;
    params.timeout_ms = std::chrono::milliseconds(5000);

    std::string dm_path;
    if (CreateLogicalPartition(params, &dm_path)) {
      ScopedDmPartition dm_guard(part_name);
      is_ext4 = IsExt4BlockDevice(dm_path);

      if (new_size < cur_size && is_ext4) {
        if (!has_ext4_tools) {
          ui->Print("Aborting shrink: ext4 filesystem detected but e2fsck/resize2fs missing.\n");
          return;
        }
        fs_mgr_set_blk_ro(dm_path, false);

        ui->Print("Running e2fsck -f -y on %s before shrinking...\n", part_name.c_str());
        int fsck_rc = RunSubprocess({ kE2fsckBin, "-f", "-y", dm_path });
        if (fsck_rc < 0 || (fsck_rc != 0 && fsck_rc != 1 && fsck_rc != 2)) {
          ui->Print("e2fsck failed (rc=%d). Aborting shrink; metadata untouched.\n", fsck_rc);
          return;
        }

        std::string size_arg =
            StringPrintf("%lluK", static_cast<unsigned long long>(new_size / 1024));
        ui->Print("Shrinking ext4 filesystem on %s to %s...\n", part_name.c_str(),
                  size_arg.c_str());
        int resize_rc = RunSubprocess({ kResize2fsBin, dm_path, size_arg });
        if (resize_rc != 0) {
          ui->Print("resize2fs failed (rc=%d). Filesystem may be shared_blocks or too full.\n",
                    resize_rc);
          ui->Print("Aborting shrink safely; super metadata was NOT modified.\n");
          return;
        }
        sync();
      } else if (!is_ext4) {
        ui->Print("Note: '%s' is not ext4; only logical partition table size will change.\n",
                  part_name.c_str());
      }
    } else if (new_size < cur_size) {
      ui->Print("Failed to map '%s' for pre-shrink filesystem check. Aborting.\n",
                part_name.c_str());
      return;
    }
  }

  ui->Print("Updating super partition table: %s (%s -> %s)...\n", part_name.c_str(),
            FormatShortMB(cur_size).c_str(), FormatShortMB(new_size).c_str());

  std::unique_ptr<LpMetadata> updated_meta;
  if (!ResizeLogicalPartitionMetadata(super_path, slot, part_name, new_size, ui, &updated_meta)) {
    ui->Print("Failed to resize logical partition '%s'.\n", part_name.c_str());
    return;
  }

  // If growing an ext4 partition, expand the filesystem so the new space is immediately usable.
  if (new_size > cur_size && is_ext4 && has_ext4_tools) {
    CreateLogicalPartitionParams params;
    params.block_device = super_path;
    params.metadata = updated_meta.get();
    params.partition_name = part_name;
    params.force_writable = true;
    params.timeout_ms = std::chrono::milliseconds(5000);

    std::string dm_path;
    if (CreateLogicalPartition(params, &dm_path)) {
      ScopedDmPartition dm_guard(part_name);
      fs_mgr_set_blk_ro(dm_path, false);

      ui->Print("Running e2fsck -f -p on expanded %s...\n", part_name.c_str());
      int fsck_rc = RunSubprocess({ kE2fsckBin, "-f", "-p", dm_path });
      if (fsck_rc < 0 || (fsck_rc != 0 && fsck_rc != 1 && fsck_rc != 2)) {
        ui->Print("Note: e2fsck returned %d; skipping resize2fs (partition table was updated).\n",
                  fsck_rc);
      } else {
        ui->Print("Expanding ext4 filesystem on %s...\n", part_name.c_str());
        int resize_rc = RunSubprocess({ kResize2fsBin, dm_path });
        if (resize_rc != 0) {
          ui->Print("Note: resize2fs returned %d (image may use shared_blocks).\n", resize_rc);
        } else {
          ui->Print("ext4 filesystem expanded to %s.\n", FormatBytes(new_size).c_str());
        }
      }
      sync();
    }
  }

  ui->Print("Resize complete: '%s' is now %s.\n", part_name.c_str(), FormatBytes(new_size).c_str());
}

}  // namespace

void RunSuperPartitionMenu(Device* device, RecoveryUI* ui) {
  if (device == nullptr || ui == nullptr) return;

  uint32_t current_slot = GetDefaultMetadataSlot();
  std::string super_path = ResolveSuperDevicePath(current_slot);
  if (super_path.empty()) {
    ui->Print("Error: Dynamic super partition not found on this device.\n");
    return;
  }

  bool has_multi_slots = GetBoolProperty("ro.build.ab_update", false);
  uint32_t slot_count = has_multi_slots ? 2 : 1;
  if (auto initial_meta = ReadMetadata(super_path, current_slot)) {
    slot_count = std::max<uint32_t>(1, initial_meta->geometry.metadata_slot_count);
    if (slot_count > 1) {
      has_multi_slots = true;
    }
  }

  size_t selection = 0;
  for (;;) {
    std::vector<std::string> headers{
      has_multi_slots
          ? StringPrintf("Super & Logical Partitions [Slot %s]", SlotLabel(current_slot).c_str())
          : "Super & Logical Partitions",
      super_path,
    };

    std::vector<std::string> items{
      "View super & logical partitions",
      "Backup super partition",
      "Backup logical partition",
      "Flash super.img",
      "Flash logical partition (.img)",
      "Resize logical partition",
    };
    size_t switch_slot_idx = items.size();
    if (has_multi_slots) {
      items.push_back(StringPrintf("Switch target slot (current: Slot %s)",
                                   SlotLabel(current_slot).c_str()));
    }

    selection = ShowMenu(device, ui, headers, items, selection, true, false);
    if (IsMenuCancelled(selection) || selection >= items.size()) {
      break;
    }

    switch (selection) {
      case 0:
        ViewSuperInfo(device, ui, super_path, current_slot);
        break;
      case 1:
        BackupWholeSuper(device, ui, super_path);
        break;
      case 2:
        BackupLogicalPartition(device, ui, super_path, current_slot);
        break;
      case 3:
        FlashWholeSuper(device, ui, super_path, current_slot);
        break;
      case 4:
        FlashLogicalPartition(device, ui, super_path, current_slot);
        break;
      case 5:
        ResizeLogicalPartitionFlow(device, ui, super_path, current_slot);
        break;
      default:
        if (has_multi_slots && selection == switch_slot_idx) {
          std::vector<std::string> slot_items;
          for (uint32_t s = 0; s < slot_count; ++s) {
            slot_items.push_back("Slot " + SlotLabel(s));
          }
          size_t picked = ShowMenu(device, ui, { "Select target metadata slot" }, slot_items,
                                   current_slot < slot_count ? current_slot : 0, true, false);
          if (!IsMenuCancelled(picked) && picked < slot_count) {
            current_slot = static_cast<uint32_t>(picked);
            std::string updated_path = ResolveSuperDevicePath(current_slot);
            if (!updated_path.empty()) {
              super_path = std::move(updated_path);
            }
            ui->Print("Switched super target slot to Slot %s.\n", SlotLabel(current_slot).c_str());
          }
        }
        break;
    }
  }
}

}  // namespace recovery_super
}  // namespace android
