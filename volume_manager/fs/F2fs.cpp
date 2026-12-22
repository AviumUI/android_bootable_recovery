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

#include "F2fs.h"
#include "Utils.h"

#define LOG_TAG "Vold"

#include <android-base/logging.h>
#include <private/android_filesystem_config.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

namespace android {
namespace volmgr {
namespace f2fs {

status_t Mount(const std::string& source, const std::string& target,
               const std::string& opts /* = "" */, bool trusted, bool portable) {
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

    int res = mount(c_source, c_target, "f2fs", flags, data.empty() ? nullptr : data.c_str());
    if (res != 0 && portable) {
        res = mount(c_source, c_target, "f2fs", flags, opts.empty() ? nullptr : opts.c_str());
    }
    if (portable && res == 0) {
        chown(c_target, AID_MEDIA_RW, AID_MEDIA_RW);
        chmod(c_target, 0775);
    }

    if (res != 0) {
        PLOG(WARNING) << "f2fs RW mount failed for " << source << "; retrying read-only";
        std::string roOpts = opts.empty() ? "norecovery" : (opts + ",norecovery");
        res = mount(c_source, c_target, "f2fs", flags | MS_RDONLY, roOpts.c_str());
        if (res != 0) {
            res = mount(c_source, c_target, "f2fs", flags | MS_RDONLY, nullptr);
        }
        if (res != 0) {
            PLOG(ERROR) << "Failed to mount f2fs read-only " << source;
        }
    }

    return res;
}

}  // namespace f2fs
}  // namespace volmgr
}  // namespace android
