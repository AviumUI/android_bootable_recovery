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

#include "Ntfs.h"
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
namespace ntfs {

static std::string FindNtfsFuseHelper() {
    static const char* const kCandidates[] = {
        "/system/bin/mount.ntfs",
        "/sbin/mount.ntfs",
        "/system/bin/ntfs-3g",
        "/sbin/ntfs-3g",
    };
    for (const char* path : kCandidates) {
        if (access(path, X_OK) == 0) {
            return path;
        }
    }
    return {};
}

status_t Mount(const std::string& source, const std::string& target, bool ro, bool remount,
               bool executable, int ownerUid, int ownerGid, int permMask) {
    unsigned long mountFlags = MS_NODEV | MS_NOSUID | MS_DIRSYNC | MS_NOATIME;
    if (!executable) mountFlags |= MS_NOEXEC;
    if (ro) mountFlags |= MS_RDONLY;
    if (remount) mountFlags |= MS_REMOUNT;

    // 1. Prefer in-kernel ntfs3 driver when available.
    if (IsKernelFilesystemSupported("ntfs3")) {
        std::string ntfs3Data = StringPrintf("iocharset=utf8,uid=%d,gid=%d,fmask=%o,dmask=%o",
                                             ownerUid, ownerGid, permMask, permMask);
        if (mount(source.c_str(), target.c_str(), "ntfs3", mountFlags, ntfs3Data.c_str()) == 0) {
            return OK;
        }
        PLOG(WARNING) << "ntfs3 RW mount failed for " << source << "; attempting read-only";
        if (mount(source.c_str(), target.c_str(), "ntfs3", mountFlags | MS_RDONLY,
                  ntfs3Data.c_str()) == 0) {
            return OK;
        }
        // Retry minimal options in case iocharset=utf8 is not built into kernel.
        std::string minimalData =
            StringPrintf("uid=%d,gid=%d,fmask=%o,dmask=%o", ownerUid, ownerGid, permMask, permMask);
        if (mount(source.c_str(), target.c_str(), "ntfs3", mountFlags | MS_RDONLY,
                  minimalData.c_str()) == 0) {
            return OK;
        }
        PLOG(WARNING) << "ntfs3 mount failed for " << source;
    }

    // 2. Fallback to legacy in-kernel read-only ntfs driver if present.
    if (IsKernelFilesystemSupported("ntfs")) {
        std::string ntfsData =
            StringPrintf("nls=utf8,uid=%d,gid=%d,umask=%o", ownerUid, ownerGid, permMask);
        if (mount(source.c_str(), target.c_str(), "ntfs", mountFlags | MS_RDONLY,
                  ntfsData.c_str()) == 0) {
            return OK;
        }
        if (mount(source.c_str(), target.c_str(), "ntfs", mountFlags | MS_RDONLY, nullptr) == 0) {
            return OK;
        }
        PLOG(WARNING) << "kernel ntfs mount failed for " << source;
    }

    // 3. Fallback to FUSE mount.ntfs / ntfs-3g helper.
    std::string helper = FindNtfsFuseHelper();
    if (!helper.empty() && IsKernelFilesystemSupported("fuse")) {
        auto tryFuse = [&](bool readOnly) -> bool {
            std::string mountData =
                StringPrintf("utf8,uid=%d,gid=%d,fmask=%o,dmask=%o,nodev,nosuid", ownerUid,
                             ownerGid, permMask, permMask);
            if (!executable) mountData += ",noexec";
            if (readOnly) mountData += ",ro";
            if (remount) mountData += ",remount";

            std::vector<std::string> cmd = {helper, "-o", mountData, source, target};
            return ForkExecvp(cmd) == 0;
        };

        if (!ro && tryFuse(false)) {
            return OK;
        }
        LOG(WARNING) << "FUSE mount.ntfs RW failed for " << source << "; attempting read-only";
        if (tryFuse(true)) {
            return OK;
        }
    }

    LOG(ERROR) << "Failed to mount NTFS volume " << source;
    return -EIO;
}

}  // namespace ntfs
}  // namespace volmgr
}  // namespace android
