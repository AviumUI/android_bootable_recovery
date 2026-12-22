/*
 * Copyright (C) 2008 The Android Open Source Project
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

#include <blkid/blkid.h>
#include <dirent.h>
#include <fcntl.h>
#include <fs_mgr.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

#define LOG_TAG "VolumeManager"

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/strings.h>
#include <cutils/properties.h>

#include <sysutils/NetlinkEvent.h>

#include <volume_manager/VolumeManager.h>
#include <fstab/fstab.h>
#include "Disk.h"
#include "DiskPartition.h"
#include "EmulatedVolume.h"
#include "VolumeBase.h"
#include "NetlinkManager.h"

#include "sehandle.h"

struct selabel_handle* sehandle;

using android::base::ReadFileToString;
using android::base::StartsWith;
using android::base::Trim;
using android::fs_mgr::Fstab;
using android::fs_mgr::FstabEntry;

static const unsigned int kMajorBlockCdrom = 11;
static const unsigned int kMajorBlockMmc = 179;
static const unsigned int kMajorBlockExperimentalMin = 240;
static const unsigned int kMajorBlockExperimentalMax = 254;

namespace android {
namespace volmgr {

namespace {

std::string ReadTrimmedSysfs(const std::string& path) {
    std::string content;
    if (!ReadFileToString(path, &content)) return {};
    return Trim(content);
}

std::string ResolveRealPath(const std::string& path) {
    char resolved[PATH_MAX];
    if (realpath(path.c_str(), resolved) != nullptr) {
        return std::string(resolved);
    }
    return {};
}

bool ShouldSkipBlockName(const std::string& name) {
    if (name.empty() || name[0] == '.') return true;
    static const char* const kSkipPrefixes[] = {
        "loop", "dm-", "ram", "zram", "nbd", "mtd", "fd",
    };
    for (const char* prefix : kSkipPrefixes) {
        if (StartsWith(name, prefix)) return true;
    }
    if (name.find("boot") != std::string::npos && StartsWith(name, "mmcblk")) return true;
    if (name.find("rpmb") != std::string::npos) return true;
    return false;
}

bool IsUsbSysfsPath(const std::string& realPath) {
    if (realPath.empty()) return false;
    return realPath.find("/usb") != std::string::npos;
}

bool ParseSysfsDev(const std::string& devStr, dev_t* outDev) {
    unsigned int maj = 0, min = 0;
    if (sscanf(devStr.c_str(), "%u:%u", &maj, &min) != 2) {
        return false;
    }
    *outDev = makedev(maj, min);
    return true;
}

uint64_t ReadSysfsSectors(const std::string& blockName) {
    std::string sizeStr = ReadTrimmedSysfs("/sys/class/block/" + blockName + "/size");
    if (sizeStr.empty()) return 0;
    char* end = nullptr;
    unsigned long long sectors = strtoull(sizeStr.c_str(), &end, 10);
    if (!end || *end != '\0') return 0;
    return static_cast<uint64_t>(sectors);
}

}  // namespace

static void do_coldboot(DIR* d, int lvl) {
    struct dirent* de;
    int dfd, fd;

    dfd = dirfd(d);

    fd = openat(dfd, "uevent", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        write(fd, "add\n", 4);
        close(fd);
    }

    while ((de = readdir(d))) {
        DIR* d2;

        if (de->d_name[0] == '.') continue;

        if (de->d_type != DT_DIR && lvl > 0) continue;

        fd = openat(dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) continue;

        d2 = fdopendir(fd);
        if (d2 == 0)
            close(fd);
        else {
            do_coldboot(d2, lvl + 1);
            closedir(d2);
        }
    }
}

static void coldboot(const char* path) {
    DIR* d = opendir(path);
    if (d) {
        do_coldboot(d, 0);
        closedir(d);
    }
}

static int process_config(VolumeManager* vm, FstabEntry* data_recp) {
    Fstab fstab;
    if (!ReadDefaultFstab(&fstab)) {
        PLOG(ERROR) << "Failed to open default fstab";
        return -1;
    }

    for (size_t i = 0; i < fstab.size(); i++) {
        if (fstab[i].fs_mgr_flags.vold_managed) {
            std::string sysPattern(fstab[i].blk_device);
            std::string fstype = fstab[i].fs_type;
            std::string mntopts = fstab[i].fs_options;
            std::string nickname = fstab[i].label;
            int partnum = fstab[i].partnum;
            int flags = 0;

            if (fstab[i].is_encryptable()) {
                flags |= android::volmgr::Disk::Flags::kAdoptable;
            }
            if (fstab[i].fs_mgr_flags.no_emulated_sd ||
                property_get_bool("vold.debug.default_primary", false)) {
                flags |= android::volmgr::Disk::Flags::kDefaultPrimary;
            }
            if (fstab[i].fs_mgr_flags.nonremovable) {
                flags |= android::volmgr::Disk::Flags::kNonRemovable;
            }

            vm->addDiskSource(new VolumeManager::DiskSource(sysPattern, nickname, partnum, flags,
                                                            fstype, mntopts));
        } else {
            if (data_recp->fs_type.empty() && fstab[i].mount_point == "/data") {
                *data_recp = fstab[i];
            }
        }
    }
    return 0;
}

VolumeInfo::VolumeInfo(const VolumeBase* vol)
    : mId(vol->getId()),
      mLabel(vol->getPartLabel()),
      mPath(vol->getPath()),
      mFsType(vol->getFsType()),
      mMountable(vol->isMountable()),
      mMounted(vol->getState() == VolumeBase::State::kMounted) {
}

VolumeManager* VolumeManager::sInstance = nullptr;

VolumeManager* VolumeManager::Instance(void) {
    if (!sInstance) {
        sInstance = new VolumeManager();
    }
    return sInstance;
}

VolumeManager::VolumeManager(void)
    : mWatcher(nullptr), mNetlinkManager(NetlinkManager::Instance()), mInternalEmulated(nullptr) {
}

VolumeManager::~VolumeManager(void) {
    stop();
}

bool VolumeManager::start(VolumeWatcher* watcher) {
    setenv("BLKID_FILE", "/tmp/vold_blkid.tab", 1);

    sehandle = selinux_android_file_context_handle();
    if (sehandle) {
        selinux_android_set_sehandle(sehandle);
    }

    mkdir("/dev/block/volmgr", 0755);

    mWatcher = watcher;

    FstabEntry data_rec;
    if (process_config(this, &data_rec) != 0) {
        LOG(ERROR) << "Error reading configuration... continuing anyway";
    }

    // Keep mInternalEmulated registered without mounting or probing /data on startup.
    if (!data_rec.fs_type.empty()) {
        mInternalEmulated = new EmulatedVolume(&data_rec, "media/0");
        mInternalEmulated->create();
    }

    if (!mNetlinkManager->start()) {
        LOG(ERROR) << "Unable to start NetlinkManager";
        return false;
    }

    coldboot("/sys/block");

    {
        std::lock_guard<std::mutex> lock(mLock);
        scanUsbBlockDevicesLocked();
    }

    unmountAll();

    LOG(INFO) << "VolumeManager initialized";
    return true;
}

void VolumeManager::stop(void) {
    std::lock_guard<std::mutex> lock(mLock);
    for (auto& disk : mDisks) {
        disk->destroy();
        delete disk;
    }
    mDisks.clear();
    for (auto& source : mDiskSources) {
        delete source;
    }
    mDiskSources.clear();

    mNetlinkManager->stop();
    mWatcher = nullptr;
}

bool VolumeManager::reset(void) {
    return false;
}

bool VolumeManager::unmountAll(void) {
    std::lock_guard<std::mutex> lock(mLock);

    if (mInternalEmulated) {
        mInternalEmulated->unmount();
    }

    for (auto& disk : mDisks) {
        disk->unmountAll();
    }

    return true;
}

int VolumeManager::scanUsbBlockDevicesLocked() {
    for (auto it = mDisks.begin(); it != mDisks.end();) {
        Disk* disk = *it;
        if ((disk->getFlags() & Disk::Flags::kUsb) && access(disk->getSysPath().c_str(), F_OK) != 0) {
            LOG(INFO) << "Removing detached USB disk " << disk->getId();
            disk->destroy();
            delete disk;
            it = mDisks.erase(it);
        } else {
            ++it;
        }
    }

    DIR* dir = opendir("/sys/class/block");
    if (!dir) {
        PLOG(WARNING) << "Failed to open /sys/class/block";
        return 0;
    }

    std::vector<std::string> names;
    while (auto* entry = readdir(dir)) {
        std::string name(entry->d_name);
        if (ShouldSkipBlockName(name)) continue;
        names.push_back(std::move(name));
    }
    closedir(dir);
    std::sort(names.begin(), names.end());

    int added = 0;
    for (const auto& name : names) {
        std::string sysBlock = "/sys/class/block/" + name;
        if (access((sysBlock + "/partition").c_str(), F_OK) == 0) {
            continue;
        }

        std::string realBlockPath = ResolveRealPath(sysBlock);
        std::string realDevPath = ResolveRealPath(sysBlock + "/device");
        if (!IsUsbSysfsPath(realBlockPath) && !IsUsbSysfsPath(realDevPath)) {
            continue;
        }

        if (ReadSysfsSectors(name) == 0) {
            continue;
        }

        dev_t device = 0;
        if (!ParseSysfsDev(ReadTrimmedSysfs(sysBlock + "/dev"), &device)) {
            continue;
        }

        std::string eventPath = realBlockPath;
        if (StartsWith(eventPath, "/sys")) {
            eventPath = eventPath.substr(4);
        } else if (eventPath.empty()) {
            eventPath = "/class/block/" + name;
        }

        Disk* existing = nullptr;
        for (Disk* disk : mDisks) {
            if (disk->getDevice() == device) {
                existing = disk;
                break;
            }
        }

        if (existing) {
            std::list<std::string> vols;
            existing->listVolumes(VolumeBase::Type::kPublic, vols);
            if (vols.empty()) {
                existing->readMetadata();
                existing->readPartitions();
            }
            continue;
        }

        LOG(INFO) << "Discovered USB block disk " << name << " (" << major(device) << ":"
                  << minor(device) << ") at " << eventPath;
        Disk* disk = new Disk(eventPath, device, "USB Storage", Disk::Flags::kUsb);
        disk->create();
        mDisks.push_back(disk);
        added++;
    }

    return added;
}

void VolumeManager::rescanUsbVolumes(void) {
    std::lock_guard<std::mutex> lock(mLock);
    scanUsbBlockDevicesLocked();
}

void VolumeManager::getVolumeInfo(std::vector<VolumeInfo>& info) {
    std::lock_guard<std::mutex> lock(mLock);

    info.clear();
    if (mInternalEmulated) {
        info.push_back(VolumeInfo(mInternalEmulated));
    }
    for (const auto& disk : mDisks) {
        disk->getVolumeInfo(info);
    }
}

bool VolumeManager::hasUsbVolumes() {
    std::lock_guard<std::mutex> lock(mLock);
    for (const auto& disk : mDisks) {
        if (disk->getFlags() & Disk::Flags::kUsb) {
            return true;
        }
    }
    return false;
}

void VolumeManager::getUsbVolumeInfo(std::vector<VolumeInfo>& info) {
    std::lock_guard<std::mutex> lock(mLock);
    info.clear();
    for (const auto& disk : mDisks) {
        if (!(disk->getFlags() & Disk::Flags::kUsb)) {
            continue;
        }
        disk->getVolumeInfo(info);
    }
}

VolumeBase* VolumeManager::findVolume(const std::string& id) {
    if (mInternalEmulated && mInternalEmulated->getId() == id) {
        return mInternalEmulated;
    }
    for (const auto& disk : mDisks) {
        auto vol = disk->findVolume(id);
        if (vol != nullptr) {
            return vol.get();
        }
    }
    return nullptr;
}

bool VolumeManager::volumeMount(const std::string& id) {
    std::lock_guard<std::mutex> lock(mLock);
    auto vol = findVolume(id);
    if (!vol) {
        return false;
    }
    if (vol->getState() == VolumeBase::State::kMounted) {
        return true;
    }
    status_t res = vol->mount();
    return (res == OK);
}

int VolumeManager::mountUsbVolumes(void) {
    std::lock_guard<std::mutex> lock(mLock);
    scanUsbBlockDevicesLocked();

    int mounted = 0;
    for (const auto& disk : mDisks) {
        if (!(disk->getFlags() & Disk::Flags::kUsb)) {
            continue;
        }

        std::list<std::string> volume_ids;
        disk->listVolumes(VolumeBase::Type::kPublic, volume_ids);
        for (const auto& id : volume_ids) {
            auto vol = disk->findVolume(id);
            if (!vol) {
                continue;
            }
            if (vol->getState() == VolumeBase::State::kMounted) {
                mounted++;
                continue;
            }
            if (vol->mount() == OK) {
                mounted++;
            }
        }
    }

    return mounted;
}

int VolumeManager::unmountUsbVolumes(void) {
    std::lock_guard<std::mutex> lock(mLock);
    int unmounted = 0;

    for (const auto& disk : mDisks) {
        if (!(disk->getFlags() & Disk::Flags::kUsb)) {
            continue;
        }

        std::list<std::string> volume_ids;
        disk->listVolumes(VolumeBase::Type::kPublic, volume_ids);
        for (const auto& id : volume_ids) {
            auto vol = disk->findVolume(id);
            if (!vol || vol->getState() != VolumeBase::State::kMounted) {
                continue;
            }
            if (vol->unmount() == OK) {
                unmounted++;
            }
        }
    }

    return unmounted;
}

bool VolumeManager::volumeUnmount(const std::string& id, bool detach /* = false */) {
    std::lock_guard<std::mutex> lock(mLock);
    auto vol = findVolume(id);
    if (!vol) {
        return false;
    }
    status_t res = vol->unmount(detach);
    return (res == OK);
}

void VolumeManager::addDiskSource(DiskSource* source) {
    std::lock_guard<std::mutex> lock(mLock);

    mDiskSources.push_back(source);
}

void VolumeManager::handleBlockEvent(NetlinkEvent* evt) {
    std::lock_guard<std::mutex> lock(mLock);

    const char* param;
    param = evt->findParam("DEVTYPE");
    std::string devType(param ? param : "");
    if (devType != "disk") {
        return;
    }
    param = evt->findParam("DEVPATH");
    std::string eventPath(param ? param : "");

    const char* majorParam = evt->findParam("MAJOR");
    const char* minorParam = evt->findParam("MINOR");
    if (!majorParam || !minorParam) {
        return;
    }
    int major = atoi(majorParam);
    int minor = atoi(minorParam);
    dev_t device = makedev(major, minor);

    switch (evt->getAction()) {
        case NetlinkEvent::Action::kAdd: {
            for (const auto& existing : mDisks) {
                if (existing->getDevice() == device) {
                    return;
                }
            }

            bool matched = false;
            for (const auto& source : mDiskSources) {
                if (source->matches(eventPath)) {
                    int flags = source->getFlags();
                    if (major == kMajorBlockMmc || (eventPath.find("ufs") != std::string::npos) ||
                        (IsRunningInEmulator() && major >= (int)kMajorBlockExperimentalMin &&
                         major <= (int)kMajorBlockExperimentalMax)) {
                        flags |= Disk::Flags::kSd;
                    } else if (major == kMajorBlockCdrom) {
                        flags |= Disk::Flags::kCdrom;
                    } else {
                        flags |= Disk::Flags::kUsb;
                    }

                    Disk* disk = (source->getPartNum() == -1)
                                     ? new Disk(eventPath, device, source->getNickname(), flags)
                                     : new DiskPartition(eventPath, device, source->getNickname(),
                                                         flags, source->getPartNum(),
                                                         source->getFsType(), source->getMntOpts());
                    disk->create();
                    mDisks.push_back(disk);
                    matched = true;
                    break;
                }
            }

            if (!matched && IsUsbSysfsPath(eventPath)) {
                auto slash = eventPath.rfind('/');
                std::string blockName =
                    (slash == std::string::npos) ? eventPath : eventPath.substr(slash + 1);
                if (!ShouldSkipBlockName(blockName)) {
                    LOG(INFO) << "Auto-attaching USB disk from netlink: " << eventPath;
                    Disk* disk = new Disk(eventPath, device, "USB Storage", Disk::Flags::kUsb);
                    disk->create();
                    mDisks.push_back(disk);
                }
            }
            break;
        }
        case NetlinkEvent::Action::kChange: {
            LOG(DEBUG) << "Disk at " << major << ":" << minor << " changed";
            for (const auto& disk : mDisks) {
                if (disk->getDevice() == device) {
                    disk->readMetadata();
                    disk->readPartitions();
                }
            }
            break;
        }
        case NetlinkEvent::Action::kRemove: {
            auto i = mDisks.begin();
            while (i != mDisks.end()) {
                if ((*i)->getDevice() == device) {
                    Disk* disk = *i;
                    disk->destroy();
                    delete disk;
                    i = mDisks.erase(i);
                } else {
                    ++i;
                }
            }
            break;
        }
        default: {
            LOG(WARNING) << "Unexpected block event action " << (int)evt->getAction();
            break;
        }
    }
}

void VolumeManager::notifyEvent(int code) {
    std::vector<std::string> argv;
    notifyEvent(code, argv);
}

void VolumeManager::notifyEvent(int code, const std::string& arg) {
    std::vector<std::string> argv;
    argv.push_back(arg);
    notifyEvent(code, argv);
}

void VolumeManager::notifyEvent(int code, const std::vector<std::string>& argv) {
    if (mWatcher) {
        mWatcher->handleEvent(code, argv);
    }
}

}  // namespace volmgr
}  // namespace android
