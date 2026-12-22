/*
 * Copyright (C) 2012 The Android Open Source Project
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
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

#define LOG_TAG "Vold"
#include <android-base/logging.h>
#include <private/android_filesystem_config.h>

#include "Ext4.h"
#include "Utils.h"

namespace android {
namespace volmgr {
namespace ext4 {

status_t Mount(const std::string& source, const std::string& target, bool ro, bool remount,
               bool executable, const std::string& opts /* = "" */, bool trusted, bool portable) {
    std::string data(opts);
    if (portable) {
        if (!data.empty()) {
            data += ",";
        }
        data += "context=u:object_r:sdcard_posix:s0";
    }

    const char* c_source = source.c_str();
    const char* c_target = target.c_str();

    unsigned long flags = MS_NOATIME | MS_NODEV | MS_NOSUID;
    if (!trusted) {
        flags |= MS_DIRSYNC;
    }
    flags |= (executable ? 0 : MS_NOEXEC);
    flags |= (ro ? MS_RDONLY : 0);
    flags |= (remount ? MS_REMOUNT : 0);

    int rc = mount(c_source, c_target, "ext4", flags, data.empty() ? nullptr : data.c_str());
    if (rc != 0 && portable) {
        // Retry without SELinux context override if kernel/policy rejects it.
        rc = mount(c_source, c_target, "ext4", flags, opts.empty() ? nullptr : opts.c_str());
    }
    if (portable && rc == 0 && !(flags & MS_RDONLY)) {
        chown(c_target, AID_MEDIA_RW, AID_MEDIA_RW);
        chmod(c_target, 0775);
    }

    if (rc != 0 && !(flags & MS_RDONLY)) {
        PLOG(WARNING) << "ext4 RW mount failed for " << source << "; retrying read-only";
        unsigned long roFlags = flags | MS_RDONLY;
        std::string roOpts = opts.empty() ? "noload" : (opts + ",noload");
        rc = mount(c_source, c_target, "ext4", roFlags, roOpts.c_str());
        if (rc != 0) {
            rc = mount(c_source, c_target, "ext4", roFlags, nullptr);
        }
    }

    return rc;
}

}  // namespace ext4
}  // namespace volmgr
}  // namespace android
