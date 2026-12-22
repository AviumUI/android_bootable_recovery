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

#include "Exfat.h"
#include "Utils.h"

#define LOG_TAG "Vold"

#include <android-base/logging.h>
#include <android-base/stringprintf.h>

#include <sys/mount.h>
#include <unistd.h>

#include <string>
#include <vector>

using android::base::StringPrintf;

namespace android {
namespace volmgr {
namespace exfat {

static std::string FindExfatFuseHelper() {
    static const char* const kCandidates[] = {
        "/system/bin/mount.exfat",
        "/sbin/mount.exfat",
        "/system/bin/mount.exfat-fuse",
        "/sbin/mount.exfat-fuse",
    };
    for (const char* path : kCandidates) {
        if (access(path, X_OK) == 0) {
            return path;
        }
    }
    return {};
}

status_t Mount(const std::string& source, const std::string& target, int ownerUid, int ownerGid,
               int permMask) {
    unsigned long mountFlags = MS_NODEV | MS_NOSUID | MS_DIRSYNC | MS_NOATIME | MS_NOEXEC;
    auto mountData =
        StringPrintf("uid=%d,gid=%d,fmask=%o,dmask=%o", ownerUid, ownerGid, permMask, permMask);

    // 1. Try in-kernel exfat driver first (RW then RO).
    if (IsKernelFilesystemSupported("exfat")) {
        if (mount(source.c_str(), target.c_str(), "exfat", mountFlags, mountData.c_str()) == 0) {
            return OK;
        }
        PLOG(WARNING) << "exfat RW mount failed for " << source << "; attempting read-only";
        if (mount(source.c_str(), target.c_str(), "exfat", mountFlags | MS_RDONLY,
                  mountData.c_str()) == 0) {
            return OK;
        }
        PLOG(WARNING) << "exfat kernel mount failed for " << source;
    }

    // 2. Fallback to FUSE mount.exfat if available.
    std::string helper = FindExfatFuseHelper();
    if (!helper.empty() && IsKernelFilesystemSupported("fuse")) {
        auto tryFuse = [&](bool readOnly) -> bool {
            std::string opts =
                StringPrintf("uid=%d,gid=%d,fmask=%o,dmask=%o,nodev,nosuid,noexec", ownerUid,
                             ownerGid, permMask, permMask);
            if (readOnly) opts += ",ro";
            std::vector<std::string> cmd = {helper, "-o", opts, source, target};
            return ForkExecvp(cmd) == 0;
        };
        if (tryFuse(false)) {
            return OK;
        }
        LOG(WARNING) << "FUSE mount.exfat RW failed for " << source << "; attempting read-only";
        if (tryFuse(true)) {
            return OK;
        }
    }

    LOG(ERROR) << "Failed to mount exFAT volume " << source;
    return -EIO;
}

}  // namespace exfat
}  // namespace volmgr
}  // namespace android
