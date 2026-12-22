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

#include "crypto_hal_client.h"
#include "key_buffer.h"

#include <string>
#include <vector>

namespace android {
namespace recovery_decrypt {

struct SpDeriveResult {
    bool ok = false;
    bool hal_missing = false;
    bool wrong_password = false;
    bool throttled = false;
    int64_t throttle_ms = 0;
    std::vector<KeyBuffer> candidate_ce_secrets;
    std::string error;
};

// Derives the FBE CE storage secret(s) for user 0 from /data/system_de/0/spblob/
// given the user's PIN/password credential (or empty string for passwordless SP).
SpDeriveResult DeriveUser0CeSecretsFromSpBlob(const std::string& spblob_dir,
                                              const SecureString& password,
                                              CryptoHalClient* hal);

// Helper crypto primitives shared with userdata_decrypt.cpp:
void Sha512WithPrefix(const char* prefix, const uint8_t* data, size_t len, KeyBuffer* out);
bool Aes256GcmDecrypt(const uint8_t* key32, const uint8_t* iv12,
                      const uint8_t* ciphertext_and_tag, size_t total_len,
                      KeyBuffer* out_plaintext);

}  // namespace recovery_decrypt
}  // namespace android
