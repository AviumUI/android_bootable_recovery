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

#include "Squashfs.h"

#define LOG_TAG "Vold"

#include <android-base/logging.h>
#include <sys/mount.h>

namespace android {
namespace volmgr {
namespace squashfs {

status_t Mount(const std::string& source, const std::string& target) {
    unsigned long flags = MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC | MS_NOATIME;
    if (mount(source.c_str(), target.c_str(), "squashfs", flags, nullptr) == 0) {
        return OK;
    }
    PLOG(ERROR) << "Failed to mount squashfs " << source;
    return -errno;
}

}  // namespace squashfs
}  // namespace volmgr
}  // namespace android
