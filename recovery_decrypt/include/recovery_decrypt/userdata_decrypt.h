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

#pragma once

#include <functional>
#include <string>

namespace android {
namespace recovery_decrypt {

enum class DecryptStatus {
    kOk = 0,
    kAlreadyDecrypted,
    kUnencrypted,
    kCancelled,
    kWrongPassword,
    kHalUnavailable,
    kError,
};

struct DecryptResult {
    DecryptStatus status = DecryptStatus::kError;
    std::string message;
    std::string data_mount_point = "/data";
    std::string sdcard_path = "/data/media/0";
};

// Callback to prompt the user for lockscreen PIN/password.
// Parameters: (title, prompt_message, out_password)
// Return true if user submitted a password, false if user cancelled.
using PasswordPromptFn =
    std::function<bool(const std::string&, const std::string&, std::string*)>;

// Callback for progress / diagnostic messages shown to recovery UI.
using StatusLogFn = std::function<void(const std::string&)>;

// Returns true if /data is mounted and user 0 internal storage (/data/media/0)
// is already decrypted and readable in plaintext.
bool IsUserdataDecrypted();

// Returns true if /data is currently mounted (either encrypted or decrypted).
bool IsUserdataMounted();

// Opt-in decryption & mounting of userdata (/data):
//  1. Mounts /metadata if needed and unwraps dm-default-key metadata encryption.
//  2. Mounts /data with inlinecrypt / fstab options.
//  3. Installs FBE (fscrypt v2/v1) system DE key, user 0 DE key, and user 0 CE key
//     (automatically with empty auth if unlocked, or via prompt_fn + SyntheticPassword).
//  4. Verifies /data/media/0 readability and bind-mounts it to /sdcard.
//
// Never called automatically on recovery boot — only invoked on explicit user action.
DecryptResult DecryptAndMountUserdata(const PasswordPromptFn& prompt_fn,
                                      const StatusLogFn& log_fn);

// Cleanly unmounts /sdcard, /data, tears down dm-default-key userdata device (if created),
// and unmounts /metadata if mounted by recovery_decrypt.
bool UnmountUserdata(const StatusLogFn& log_fn);

}  // namespace recovery_decrypt
}  // namespace android
