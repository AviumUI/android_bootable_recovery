/*
 * Copyright (C) 2015 The Android Open Source Project
 * Copyright (C) 2019 The LineageOS Project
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

#include "Utils.h"
#include <volume_manager/VolumeManager.h>
#include "Process.h"
#include "sehandle.h"

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/unique_fd.h>

#include <cutils/fs.h>
#include <private/android_filesystem_config.h>

#include <blkid/blkid.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <initializer_list>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

#ifndef UMOUNT_NOFOLLOW
#define UMOUNT_NOFOLLOW 0x00000008 /* Don't follow symlink on umount */
#endif

using android::base::ReadFileToString;
using android::base::StringPrintf;
using android::base::unique_fd;

using namespace std::chrono_literals;

namespace android {
namespace volmgr {

char* sBlkidContext = nullptr;
char* sBlkidUntrustedContext = nullptr;
char* sFsckContext = nullptr;
char* sFsckUntrustedContext = nullptr;

static const char* kProcFilesystems = "/proc/filesystems";

namespace {

uint16_t ReadLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t ReadLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

bool HasExecutable(const std::initializer_list<const char*>& candidates) {
    for (const char* path : candidates) {
        if (access(path, X_OK) == 0) {
            return true;
        }
    }
    return false;
}

std::string NormalizeFsType(const std::string& raw) {
    std::string t = android::base::Trim(raw);
    for (char& c : t) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (t == "msdos" || t == "fat" || t == "fat12" || t == "fat16" || t == "fat32") {
        return "vfat";
    }
    if (t == "ntfs3" || t == "ntfs-3g") {
        return "ntfs";
    }
    return t;
}

bool LooksLikeFatBootSector(const uint8_t* buf, size_t len) {
    if (len < 512) return false;
    if (buf[0x1FE] != 0x55 || buf[0x1FF] != 0xAA) return false;
    if (memcmp(buf + 0x36, "FAT12", 5) == 0 || memcmp(buf + 0x36, "FAT16", 5) == 0 ||
        memcmp(buf + 0x36, "FAT  ", 5) == 0 || memcmp(buf + 0x52, "FAT32", 5) == 0) {
        return true;
    }
    if (buf[0] != 0xEB && buf[0] != 0xE9) return false;
    uint16_t bytesPerSec = ReadLe16(buf + 0x0B);
    uint8_t secPerClus = buf[0x0D];
    uint16_t reservedSec = ReadLe16(buf + 0x0E);
    uint8_t numFats = buf[0x10];
    uint8_t media = buf[0x15];
    bool validSec =
        (bytesPerSec == 512 || bytesPerSec == 1024 || bytesPerSec == 2048 || bytesPerSec == 4096);
    bool validClus = (secPerClus != 0 && (secPerClus & (secPerClus - 1)) == 0);
    bool validMedia = (media == 0xF0 || media >= 0xF8);
    if (validSec && validClus && reservedSec >= 1 && (numFats == 1 || numFats == 2) && validMedia) {
        return true;
    }
    return false;
}

}  // namespace

status_t CreateDeviceNode(const std::string& path, dev_t dev) {
    const char* cpath = path.c_str();
    status_t res = 0;

    char* secontext = nullptr;
    if (sehandle) {
        if (!selabel_lookup(sehandle, &secontext, cpath, S_IFBLK)) {
            setfscreatecon(secontext);
        }
    }

    mode_t mode = 0660 | S_IFBLK;
    if (mknod(cpath, mode, dev) < 0) {
        if (errno != EEXIST) {
            PLOG(ERROR) << "Failed to create device node for " << major(dev) << ":" << minor(dev)
                        << " at " << path;
            res = -errno;
        }
    }

    if (secontext) {
        setfscreatecon(nullptr);
        freecon(secontext);
    }

    return res;
}

status_t DestroyDeviceNode(const std::string& path) {
    const char* cpath = path.c_str();
    if (TEMP_FAILURE_RETRY(unlink(cpath))) {
        return -errno;
    } else {
        return OK;
    }
}

status_t PrepareDir(const std::string& path, mode_t mode, uid_t uid, gid_t gid) {
    const char* cpath = path.c_str();

    char* secontext = nullptr;
    if (sehandle) {
        if (!selabel_lookup(sehandle, &secontext, cpath, S_IFDIR)) {
            setfscreatecon(secontext);
        }
    }

    int res = fs_prepare_dir(cpath, mode, uid, gid);

    if (secontext) {
        setfscreatecon(nullptr);
        freecon(secontext);
    }

    if (res == 0) {
        return OK;
    } else {
        return -errno;
    }
}

status_t ForceUnmount(const std::string& path, bool detach) {
    const char* cpath = path.c_str();
    if (!umount2(cpath, UMOUNT_NOFOLLOW) || errno == EINVAL || errno == ENOENT) {
        return OK;
    }
    if (detach) {
        if (!umount2(cpath, MNT_DETACH | UMOUNT_NOFOLLOW) || errno == EINVAL || errno == ENOENT) {
            return OK;
        }
    }

    sleep(1);
    Process::killProcessesWithOpenFiles(cpath, SIGINT);
    sleep(1);
    if (!umount2(cpath, UMOUNT_NOFOLLOW) || errno == EINVAL || errno == ENOENT) {
        return OK;
    }

    Process::killProcessesWithOpenFiles(cpath, SIGTERM);
    sleep(1);
    if (!umount2(cpath, UMOUNT_NOFOLLOW) || errno == EINVAL || errno == ENOENT) {
        return OK;
    }

    Process::killProcessesWithOpenFiles(cpath, SIGKILL);
    sleep(1);
    if (!umount2(cpath, UMOUNT_NOFOLLOW) || errno == EINVAL || errno == ENOENT) {
        return OK;
    }

    if (!umount2(cpath, MNT_DETACH | UMOUNT_NOFOLLOW) || errno == EINVAL || errno == ENOENT) {
        LOG(WARNING) << "Detached busy mount " << path << " with MNT_DETACH";
        return OK;
    }

    return -errno;
}

status_t KillProcessesUsingPath(const std::string& path) {
    const char* cpath = path.c_str();
    if (Process::killProcessesWithOpenFiles(cpath, SIGINT) == 0) {
        return OK;
    }
    sleep(1);

    if (Process::killProcessesWithOpenFiles(cpath, SIGTERM) == 0) {
        return OK;
    }
    sleep(1);

    if (Process::killProcessesWithOpenFiles(cpath, SIGKILL) == 0) {
        return OK;
    }
    sleep(1);

    if (Process::killProcessesWithOpenFiles(cpath, SIGKILL) == 0) {
        return OK;
    }
    PLOG(ERROR) << "Failed to kill processes using " << path;
    return -EBUSY;
}

status_t BindMount(const std::string& source, const std::string& target) {
    if (::mount(source.c_str(), target.c_str(), "", MS_BIND, NULL)) {
        PLOG(WARNING) << "Failed to bind mount " << source << " to " << target;
        return -errno;
    }
    return OK;
}

std::string DetectFsTypeFromSuperblock(const std::string& path) {
    unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd.ok()) return {};

    constexpr size_t kProbeSize = 68 * 1024;
    std::vector<uint8_t> buf(kProbeSize, 0);
    size_t done = 0;
    while (done < kProbeSize) {
        ssize_t n = pread(fd.get(), buf.data() + done, kProbeSize - done, static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        done += static_cast<size_t>(n);
    }

    if (done < 512) return {};

    // 1. SquashFS at offset 0x00 ("hsqs" LE or "sqsh" BE)
    if (done >= 4) {
        uint32_t magic0 = ReadLe32(buf.data());
        if (magic0 == 0x73717368u || magic0 == 0x68737173u) {
            return "squashfs";
        }
    }

    // 2. EROFS & F2FS at offset 0x400 (and F2FS backup superblock at 0x1400)
    if (done >= 0x404) {
        uint32_t magic400 = ReadLe32(buf.data() + 0x400);
        if (magic400 == 0xE0F5E1E2u) return "erofs";
        if (magic400 == 0xF2F52010u) return "f2fs";
    }
    if (done >= 0x1404) {
        if (ReadLe32(buf.data() + 0x1400) == 0xF2F52010u) return "f2fs";
    }

    // 3. ext2 / ext3 / ext4 at offset 0x438 (0xEF53)
    if (done >= 0x468 && ReadLe16(buf.data() + 0x438) == 0xEF53u) {
        uint32_t featureCompat = ReadLe32(buf.data() + 0x45C);
        uint32_t featureIncompat = ReadLe32(buf.data() + 0x460);
        uint32_t featureRoCompat = ReadLe32(buf.data() + 0x464);
        constexpr uint32_t kCompatHasJournal = 0x0004u;
        constexpr uint32_t kIncompatExt4Mask = 0x0040u | 0x0080u | 0x0200u;
        constexpr uint32_t kRoCompatExt4Mask = 0x0008u | 0x0020u | 0x0040u;
        if ((featureIncompat & kIncompatExt4Mask) || (featureRoCompat & kRoCompatExt4Mask)) {
            return "ext4";
        }
        if (featureCompat & kCompatHasJournal) {
            return "ext3";
        }
        return "ext2";
    }

    // 4. Btrfs at offset 0x10040 ("_BHRfS_M")
    if (done >= 0x10048 && memcmp(buf.data() + 0x10040, "_BHRfS_M", 8) == 0) {
        return "btrfs";
    }

    // 5. exFAT & NTFS at offset 0x03
    if (memcmp(buf.data() + 0x03, "EXFAT   ", 8) == 0) {
        return "exfat";
    }
    if (memcmp(buf.data() + 0x03, "NTFS    ", 8) == 0) {
        return "ntfs";
    }

    // 6. ISO9660 / UDF at 0x8001 (sector 16)
    if (done >= 0x8006) {
        if (memcmp(buf.data() + 0x8001, "CD001", 5) == 0 ||
            (done >= 0x8806 && memcmp(buf.data() + 0x8801, "CD001", 5) == 0) ||
            (done >= 0x9006 && memcmp(buf.data() + 0x9001, "CD001", 5) == 0)) {
            return "iso9660";
        }
        if (memcmp(buf.data() + 0x8001, "BEA01", 5) == 0 ||
            memcmp(buf.data() + 0x8001, "NSR02", 5) == 0 ||
            memcmp(buf.data() + 0x8001, "NSR03", 5) == 0) {
            return "udf";
        }
    }

    // 7. VFAT (FAT12/16/32)
    if (LooksLikeFatBootSector(buf.data(), done)) {
        return "vfat";
    }

    return {};
}

static status_t readMetadata(const std::string& path, std::string& fsType, std::string& fsUuid,
                             std::string& fsLabel) {
    fsType.clear();
    fsUuid.clear();
    fsLabel.clear();

    if (char* val = blkid_get_tag_value(nullptr, "TYPE", path.c_str())) {
        fsType = NormalizeFsType(val);
        free(val);
    }
    if (char* val = blkid_get_tag_value(nullptr, "UUID", path.c_str())) {
        fsUuid = val;
        free(val);
    }
    if (char* val = blkid_get_tag_value(nullptr, "LABEL", path.c_str())) {
        fsLabel = val;
        free(val);
    }

    if (fsType.empty() || fsType == "fuseblk") {
        std::string probed = DetectFsTypeFromSuperblock(path);
        if (!probed.empty()) {
            fsType = std::move(probed);
        }
    }

    return fsType.empty() ? -ENODATA : OK;
}

status_t ReadMetadata(const std::string& path, std::string& fsType, std::string& fsUuid,
                      std::string& fsLabel) {
    return readMetadata(path, fsType, fsUuid, fsLabel);
}

status_t ReadMetadataUntrusted(const std::string& path, std::string& fsType, std::string& fsUuid,
                               std::string& fsLabel) {
    return readMetadata(path, fsType, fsUuid, fsLabel);
}

status_t ForkExecvp(const std::vector<std::string>& args) {
    return ForkExecvp(args, nullptr);
}

status_t ForkExecvp(const std::vector<std::string>& args, char* context) {
    if (args.empty()) return -EINVAL;

    size_t argc = args.size();
    std::vector<char*> argv(argc + 1, nullptr);
    for (size_t i = 0; i < argc; i++) {
        argv[i] = const_cast<char*>(args[i].c_str());
        if (i == 0) {
            LOG(VERBOSE) << args[i];
        } else {
            LOG(VERBOSE) << "    " << args[i];
        }
    }

    if (context && setexeccon(context)) {
        LOG(ERROR) << "Failed to setexeccon";
        return -errno;
    }

    pid_t pid = fork();
    int fork_errno = errno;
    if (pid == 0) {
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        close(STDERR_FILENO);

        if (execvp(argv[0], argv.data())) {
            PLOG(ERROR) << "Failed to exec " << argv[0];
        }

        _exit(127);
    }

    if (context && setexeccon(nullptr)) {
        LOG(ERROR) << "Failed to clear setexeccon";
    }

    if (pid == -1) {
        PLOG(ERROR) << "Failed to fork for " << argv[0];
        return -fork_errno;
    }

    int status = 0;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) == -1) {
        PLOG(ERROR) << "waitpid failed for " << argv[0];
        return -errno;
    }

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -ECHILD;
}

bool IsKernelFilesystemSupported(const std::string& fsType) {
    if (fsType.empty()) return false;
    std::string supported;
    if (!ReadFileToString(kProcFilesystems, &supported)) {
        PLOG(ERROR) << "Failed to read supported filesystems";
        return false;
    }

    std::istringstream iss(supported);
    std::string line;
    while (std::getline(iss, line)) {
        auto tab = line.rfind('\t');
        std::string name = (tab == std::string::npos) ? line : line.substr(tab + 1);
        name = android::base::Trim(name);
        if (name == fsType) {
            return true;
        }
    }
    return false;
}

bool IsFilesystemSupported(const std::string& fsType) {
    std::string normalized = NormalizeFsType(fsType);
    if (normalized.empty()) return false;

    if (IsKernelFilesystemSupported(normalized)) {
        return true;
    }

    if (normalized == "ext2" || normalized == "ext3") {
        return IsKernelFilesystemSupported("ext4");
    }

    if (normalized == "ntfs") {
        if (IsKernelFilesystemSupported("ntfs3") || IsKernelFilesystemSupported("ntfs")) {
            return true;
        }
        return IsKernelFilesystemSupported("fuse") &&
               HasExecutable({"/system/bin/mount.ntfs", "/sbin/mount.ntfs", "/system/bin/ntfs-3g",
                              "/sbin/ntfs-3g"});
    }

    if (normalized == "exfat") {
        return IsKernelFilesystemSupported("fuse") &&
               HasExecutable({"/system/bin/mount.exfat", "/sbin/mount.exfat",
                              "/system/bin/mount.exfat-fuse", "/sbin/mount.exfat-fuse"});
    }

    return false;
}

status_t WipeBlockDevice(const std::string& path) {
    status_t res = -1;
    const char* c_path = path.c_str();
    unsigned long nr_sec = 0;
    unsigned long long range[2];

    int fd = TEMP_FAILURE_RETRY(open(c_path, O_RDWR | O_CLOEXEC));
    if (fd == -1) {
        PLOG(ERROR) << "Failed to open " << path;
        goto done;
    }

    if ((ioctl(fd, BLKGETSIZE, &nr_sec)) == -1) {
        PLOG(ERROR) << "Failed to determine size of " << path;
        goto done;
    }

    range[0] = 0;
    range[1] = (unsigned long long)nr_sec * 512;

    LOG(INFO) << "About to discard " << range[1] << " on " << path;
    if (ioctl(fd, BLKDISCARD, &range) == 0) {
        LOG(INFO) << "Discard success on " << path;
        res = 0;
    } else {
        PLOG(ERROR) << "Discard failure on " << path;
    }

done:
    close(fd);
    return res;
}

dev_t GetDevice(const std::string& path) {
    struct stat sb;
    if (stat(path.c_str(), &sb)) {
        PLOG(WARNING) << "Failed to stat " << path;
        return 0;
    } else {
        return sb.st_dev;
    }
}

bool IsRunningInEmulator() {
    return android::base::GetBoolProperty("ro.kernel.qemu", false);
}

}  // namespace volmgr
}  // namespace android
