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

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

#define LOG_TAG "Vold"

#include <android-base/logging.h>
#include <android-base/stringprintf.h>

#include "Utils.h"
#include "Vfat.h"

using android::base::StringPrintf;

namespace android {
namespace volmgr {
namespace vfat {

status_t Mount(const std::string& source, const std::string& target, bool ro, bool remount,
               bool executable, int ownerUid, int ownerGid, int permMask, bool createLost) {
    const char* c_source = source.c_str();
    const char* c_target = target.c_str();

    unsigned long flags = MS_NODEV | MS_NOSUID | MS_DIRSYNC | MS_NOATIME;
    flags |= (executable ? 0 : MS_NOEXEC);
    flags |= (ro ? MS_RDONLY : 0);
    flags |= (remount ? MS_REMOUNT : 0);

    std::string mountData =
        StringPrintf("utf8,uid=%d,gid=%d,fmask=%o,dmask=%o,shortname=mixed", ownerUid, ownerGid,
                     permMask, permMask);

    int rc = mount(c_source, c_target, "vfat", flags, mountData.c_str());
    bool mountedRo = (flags & MS_RDONLY) != 0;

    if (rc != 0 && !mountedRo) {
        PLOG(WARNING) << "vfat RW mount failed for " << source << "; retrying read-only";
        flags |= MS_RDONLY;
        mountedRo = true;
        rc = mount(c_source, c_target, "vfat", flags, mountData.c_str());
    }
    if (rc != 0) {
        // Fallback without utf8 option if kernel NLS UTF-8 table is absent.
        std::string fallbackData =
            StringPrintf("uid=%d,gid=%d,fmask=%o,dmask=%o,shortname=mixed", ownerUid, ownerGid,
                         permMask, permMask);
        rc = mount(c_source, c_target, "vfat", flags, fallbackData.c_str());
    }

    if (rc == 0 && createLost && !mountedRo) {
        std::string lostPath = target + "/LOST.DIR";
        if (access(lostPath.c_str(), F_OK) != 0) {
            if (mkdir(lostPath.c_str(), 0755) != 0 && errno != EEXIST) {
                PLOG(WARNING) << "Unable to create " << lostPath;
            }
        }
    }

    return rc;
}

}  // namespace vfat
}  // namespace volmgr
}  // namespace android
