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

#include "Disk.h"
#include "PublicVolume.h"
#include <volume_manager/ResponseCode.h>
#include <volume_manager/VolumeManager.h>
#include "Utils.h"
#include "VolumeBase.h"

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>

#include <sgdisk.h>

#include <algorithm>
#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <set>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

using android::base::ReadFileToString;
using android::base::StringPrintf;
using android::base::Trim;

namespace android {
namespace volmgr {

static const char* kSysfsLoopMaxMinors = "/sys/module/loop/parameters/max_part";
static const char* kSysfsMmcMaxMinorsDeprecated = "/sys/module/mmcblk/parameters/perdev_minors";
static const char* kSysfsMmcMaxMinors = "/sys/module/mmc_block/parameters/perdev_minors";

static const unsigned int kMajorBlockLoop = 7;
static const unsigned int kMajorBlockScsiA = 8;
static const unsigned int kMajorBlockScsiB = 65;
static const unsigned int kMajorBlockScsiC = 66;
static const unsigned int kMajorBlockScsiD = 67;
static const unsigned int kMajorBlockScsiE = 68;
static const unsigned int kMajorBlockScsiF = 69;
static const unsigned int kMajorBlockScsiG = 70;
static const unsigned int kMajorBlockScsiH = 71;
static const unsigned int kMajorBlockScsiI = 128;
static const unsigned int kMajorBlockScsiJ = 129;
static const unsigned int kMajorBlockScsiK = 130;
static const unsigned int kMajorBlockScsiL = 131;
static const unsigned int kMajorBlockScsiM = 132;
static const unsigned int kMajorBlockScsiN = 133;
static const unsigned int kMajorBlockScsiO = 134;
static const unsigned int kMajorBlockScsiP = 135;
static const unsigned int kMajorBlockMmc = 179;
static const unsigned int kMajorBlockExperimentalMin = 240;
static const unsigned int kMajorBlockExperimentalMax = 254;
static const unsigned int kMajorBlockCdrom = 11;

static const char* kGptBasicData = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
static const char* kGptLinuxFilesystem = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
static const char* kGptEfiSystem = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";

enum class Table {
    kUnknown,
    kMbr,
    kGpt,
};

static bool isVirtioBlkDevice(unsigned int major) {
    return IsRunningInEmulator() && major >= kMajorBlockExperimentalMin &&
           major <= kMajorBlockExperimentalMax;
}

static bool ParseDevString(const std::string& devStr, dev_t* outDev) {
    unsigned int maj = 0, min = 0;
    if (sscanf(devStr.c_str(), "%u:%u", &maj, &min) != 2) {
        return false;
    }
    *outDev = makedev(maj, min);
    return true;
}

static std::vector<dev_t> DiscoverSysfsPartitions(const std::string& sysPath) {
    std::vector<dev_t> parts;
    DIR* dir = opendir(sysPath.c_str());
    if (!dir) return parts;

    std::vector<std::string> names;
    while (auto* entry = readdir(dir)) {
        std::string name(entry->d_name);
        if (name == "." || name == "..") continue;
        names.push_back(std::move(name));
    }
    closedir(dir);
    std::sort(names.begin(), names.end());

    for (const auto& name : names) {
        std::string partDir = sysPath + "/" + name;
        if (access((partDir + "/partition").c_str(), F_OK) != 0) {
            continue;
        }
        std::string devStr;
        if (!ReadFileToString(partDir + "/dev", &devStr)) {
            continue;
        }
        dev_t partDev = 0;
        if (ParseDevString(Trim(devStr), &partDev)) {
            parts.push_back(partDev);
        }
    }
    return parts;
}

Disk::Disk(const std::string& eventPath, dev_t device, const std::string& nickname, int flags)
    : mDevice(device),
      mSize(-1),
      mNickname(nickname),
      mFlags(flags),
      mCreated(false),
      mSkipChange(false) {
    mId = StringPrintf("disk:%u_%u", major(device), minor(device));
    mEventPath = eventPath;
    if (!eventPath.empty() && eventPath[0] == '/') {
        mSysPath = "/sys" + eventPath;
    } else {
        mSysPath = StringPrintf("/sys/%s", eventPath.c_str());
    }
    mDevPath = StringPrintf("/dev/block/volmgr/%s", mId.c_str());
    CreateDeviceNode(mDevPath, mDevice);
}

Disk::~Disk() {
    CHECK(!mCreated);
    DestroyDeviceNode(mDevPath);
}

void Disk::getVolumeInfo(std::vector<VolumeInfo>& info) {
    for (auto& vol : mVolumes) {
        info.push_back(VolumeInfo(vol.get()));
    }
}

std::shared_ptr<VolumeBase> Disk::findVolume(const std::string& id) {
    for (auto& vol : mVolumes) {
        if (vol->getId() == id) {
            return vol;
        }
    }
    return nullptr;
}

void Disk::listVolumes(VolumeBase::Type type, std::list<std::string>& list) {
    for (const auto& vol : mVolumes) {
        if (vol->getType() == type) {
            list.push_back(vol->getId());
        }
    }
}

status_t Disk::create() {
    CHECK(!mCreated);
    mCreated = true;
    VolumeManager::Instance()->notifyEvent(ResponseCode::DiskCreated, StringPrintf("%d", mFlags));
    readMetadata();
    readPartitions();
    return OK;
}

status_t Disk::destroy() {
    CHECK(mCreated);
    destroyAllVolumes();
    mCreated = false;
    VolumeManager::Instance()->notifyEvent(ResponseCode::DiskDestroyed);
    return OK;
}

void Disk::createPublicVolume(dev_t device, const std::string& fstype /* = "" */,
                              const std::string& mntopts /* = "" */) {
    std::string label = !mLabel.empty() ? mLabel : mNickname;
    auto vol = std::shared_ptr<VolumeBase>(new PublicVolume(device, label, fstype, mntopts));

    mVolumes.push_back(vol);
    vol->setDiskId(getId());
    vol->create();
}

void Disk::destroyAllVolumes() {
    for (const auto& vol : mVolumes) {
        vol->destroy();
    }
    mVolumes.clear();
}

status_t Disk::readMetadata() {
    if (mSkipChange) {
        return OK;
    }

    mSize = -1;
    mLabel.clear();

    int fd = open(mDevPath.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd != -1) {
        if (ioctl(fd, BLKGETSIZE64, &mSize)) {
            mSize = -1;
        }
        close(fd);
    }

    unsigned int majorId = major(mDevice);
    switch (majorId) {
        case kMajorBlockLoop: {
            mLabel = "Virtual";
            break;
        }
        case kMajorBlockCdrom:
            LOG(DEBUG) << "Found a CDROM: " << mSysPath;
            FALLTHROUGH_INTENDED;
        case kMajorBlockScsiA:
        case kMajorBlockScsiB:
        case kMajorBlockScsiC:
        case kMajorBlockScsiD:
        case kMajorBlockScsiE:
        case kMajorBlockScsiF:
        case kMajorBlockScsiG:
        case kMajorBlockScsiH:
        case kMajorBlockScsiI:
        case kMajorBlockScsiJ:
        case kMajorBlockScsiK:
        case kMajorBlockScsiL:
        case kMajorBlockScsiM:
        case kMajorBlockScsiN:
        case kMajorBlockScsiO:
        case kMajorBlockScsiP: {
            std::string vendor, model;
            ReadFileToString(mSysPath + "/device/vendor", &vendor);
            ReadFileToString(mSysPath + "/device/model", &model);
            vendor = Trim(vendor);
            model = Trim(model);
            if (!vendor.empty() && !model.empty()) {
                mLabel = vendor + " " + model;
            } else if (!model.empty()) {
                mLabel = model;
            } else if (!vendor.empty()) {
                mLabel = vendor;
            } else {
                mLabel = mNickname;
            }
            break;
        }
        case kMajorBlockMmc: {
            std::string path(mSysPath + "/device/manfid");
            std::string tmp;
            if (ReadFileToString(path, &tmp)) {
                uint64_t manfid = strtoll(tmp.c_str(), nullptr, 16);
                switch (manfid) {
                    case 0x000003:
                        mLabel = "SanDisk";
                        break;
                    case 0x00001b:
                        mLabel = "Samsung";
                        break;
                    case 0x000028:
                        mLabel = "Lexar";
                        break;
                    case 0x000074:
                        mLabel = "Transcend";
                        break;
                }
            }
            if (mLabel.empty()) mLabel = mNickname;
            break;
        }
        default: {
            if (isVirtioBlkDevice(majorId)) {
                mLabel = "Virtual";
                break;
            }
            std::string model;
            if (ReadFileToString(mSysPath + "/device/model", &model) && !Trim(model).empty()) {
                mLabel = Trim(model);
            } else {
                mLabel = mNickname;
            }
            break;
        }
    }

    VolumeManager::Instance()->notifyEvent(ResponseCode::DiskSizeChanged,
                                           StringPrintf("%" PRIu64, mSize));
    VolumeManager::Instance()->notifyEvent(ResponseCode::DiskLabelChanged, mLabel);
    VolumeManager::Instance()->notifyEvent(ResponseCode::DiskSysPathChanged, mSysPath);
    return OK;
}

status_t Disk::readPartitions() {
    sgdisk_partition_table ptbl;
    std::vector<sgdisk_partition> partitions;
    Table table = Table::kUnknown;
    bool foundParts = false;

    int8_t maxMinors = getMaxMinors();
    if (maxMinors < 0) {
        maxMinors = 0;
    }

    if (mSkipChange) {
        mSkipChange = false;
        LOG(INFO) << "Skip first change";
        return OK;
    }

    destroyAllVolumes();

    std::vector<dev_t> sysfsParts = DiscoverSysfsPartitions(mSysPath);
    std::set<dev_t> createdPartDevs;

    int res = sgdisk_read(mDevPath.c_str(), ptbl, partitions);
    if (res == 0) {
        switch (ptbl.type) {
            case MBR:
                table = Table::kMbr;
                break;
            case GPT:
                table = Table::kGpt;
                break;
            default:
                table = Table::kUnknown;
                break;
        }

        for (const auto& part : partitions) {
            if (part.num <= 0 || (maxMinors > 0 && part.num > maxMinors)) {
                LOG(WARNING) << mId << " ignoring partition " << part.num
                             << " beyond max supported devices";
                continue;
            }
            if (maxMinors == 0) continue;

            dev_t partDevice = makedev(major(mDevice), minor(mDevice) + part.num);
            bool include = false;
            if (table == Table::kMbr) {
                long typeId = strtol(part.type.c_str(), nullptr, 16);
                switch (typeId) {
                    case 0x05:
                    case 0x0f:
                    case 0x85:
                    case 0x82:
                        include = false;
                        break;
                    case 0x01:
                    case 0x04:
                    case 0x06:
                    case 0x07:
                    case 0x0b:
                    case 0x0c:
                    case 0x0e:
                    case 0x83:
                    case 0xef:
                        include = true;
                        break;
                    default:
                        include = (typeId != 0);
                        break;
                }
            } else if (table == Table::kGpt) {
                if (!strcasecmp(part.guid.c_str(), kGptBasicData) ||
                    !strcasecmp(part.guid.c_str(), kGptLinuxFilesystem) ||
                    !strcasecmp(part.guid.c_str(), kGptEfiSystem)) {
                    include = true;
                }
            }

            if (include && createdPartDevs.insert(partDevice).second) {
                foundParts = true;
                createPublicVolume(partDevice);
            }
        }
    } else {
        LOG(WARNING) << "sgdisk failed to scan " << mDevPath << "; checking sysfs & whole disk";
    }

    for (dev_t partDev : sysfsParts) {
        if (createdPartDevs.insert(partDev).second) {
            foundParts = true;
            createPublicVolume(partDev);
        }
    }

    if (!foundParts || mVolumes.empty()) {
        std::string fsType;
        std::string unused;
        if (ReadMetadataUntrusted(mDevPath, fsType, unused, unused) == OK && !fsType.empty()) {
            LOG(INFO) << mId << " detected whole-disk filesystem: " << fsType;
            createPublicVolume(mDevice, fsType);
        } else {
            LOG(WARNING) << mId << " failed to identify whole-disk filesystem";
        }
    }

    VolumeManager::Instance()->notifyEvent(ResponseCode::DiskScanned);
    return OK;
}

status_t Disk::unmountAll() {
    for (const auto& vol : mVolumes) {
        vol->unmount();
    }
    return OK;
}

int Disk::getMaxMinors() {
    unsigned int majorId = major(mDevice);
    switch (majorId) {
        case kMajorBlockLoop: {
            std::string tmp;
            if (!ReadFileToString(kSysfsLoopMaxMinors, &tmp)) {
                LOG(ERROR) << "Failed to read max minors";
                return -errno;
            }
            return atoi(tmp.c_str());
        }
        case kMajorBlockScsiA:
        case kMajorBlockScsiB:
        case kMajorBlockScsiC:
        case kMajorBlockScsiD:
        case kMajorBlockScsiE:
        case kMajorBlockScsiF:
        case kMajorBlockScsiG:
        case kMajorBlockScsiH:
        case kMajorBlockScsiI:
        case kMajorBlockScsiJ:
        case kMajorBlockScsiK:
        case kMajorBlockScsiL:
        case kMajorBlockScsiM:
        case kMajorBlockScsiN:
        case kMajorBlockScsiO:
        case kMajorBlockScsiP: {
            return 15;
        }
        case kMajorBlockCdrom: {
            return 0;
        }
        case kMajorBlockMmc: {
            std::string tmp;
            if (!ReadFileToString(kSysfsMmcMaxMinors, &tmp) &&
                !ReadFileToString(kSysfsMmcMaxMinorsDeprecated, &tmp)) {
                LOG(ERROR) << "Failed to read max minors";
                return -errno;
            }
            return atoi(tmp.c_str());
        }
        default: {
            if (isVirtioBlkDevice(majorId)) {
                return 15;
            }
            return 0;
        }
    }
}

}  // namespace volmgr
}  // namespace android
