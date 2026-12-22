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

#include "key_buffer.h"

#include <cstdint>
#include <string>
#include <vector>

namespace android {
namespace recovery_decrypt {

// Unified NDK Binder client for Android 16 Keystore2, direct KeyMint HAL, and Weaver HAL.
// Uses raw libbinder_ndk transactions (recovery_available) with zero dependency on
// non-recovery AIDL client libraries.
class CryptoHalClient {
  public:
    enum class Backend {
        kNone,
        kKeystore2,
        kKeyMintDirect,
    };

    CryptoHalClient() = default;

    // Connects to Keystore2 (if running in recovery) or falls back to direct KeyMint HAL
    // (android.hardware.security.keymint.IKeyMintDevice/default).
    bool Connect(std::string* err_out = nullptr);

    Backend backend() const { return backend_; }
    const char* backend_name() const;

    // Decrypts a KeyStorage AES-256-GCM key blob (metadata key, system DE key, user DE/CE key).
    bool DecryptKeyBlob(const std::vector<uint8_t>& key_blob,
                        const std::vector<uint8_t>& app_id,
                        const std::vector<uint8_t>& nonce,
                        const std::vector<uint8_t>& ciphertext_and_tag,
                        KeyBuffer* out_plaintext,
                        std::string* err_out = nullptr);

    // Converts a hardware-wrapped storage key blob (TAG_STORAGE_KEY) into a per-boot
    // ephemeral wrapped key for dm-default-key (wrappedkey_v0) or fscrypt HW_WRAPPED.
    bool ConvertStorageKeyToEphemeral(const KeyBuffer& storage_key_blob,
                                      KeyBuffer* out_ephemeral_key,
                                      std::string* err_out = nullptr);

    // Decrypts a Synthetic Password protector blob using a Keystore2 SELinux-namespace key
    // (Domain::SELINUX, nspace=103 NAMESPACE_LOCKSETTINGS, alias="synthetic_password_<hex>").
    // Requires Keystore2 to be running.
    bool DecryptLocksettingsAliasKey(const std::string& alias,
                                     const std::vector<uint8_t>& nonce,
                                     const std::vector<uint8_t>& ciphertext_and_tag,
                                     KeyBuffer* out_plaintext,
                                     std::string* err_out = nullptr);

    // Queries Weaver AIDL HAL (android.hardware.weaver.IWeaver/default) if running in recovery.
    struct WeaverResult {
        bool hal_available = false;
        int32_t status = 1;  // 0=OK, 1=FAILED, 2=INCORRECT_KEY, 3=THROTTLE
        int64_t timeout_ms = 0;
        KeyBuffer value;
        std::string error;
    };
    static WeaverResult WeaverRead(int32_t slot_id,
                                   const std::vector<uint8_t>& key_64_bytes);

  private:
    bool ConnectKeystore2();
    bool ConnectKeyMintDirect();

    Backend backend_ = Backend::kNone;
    void* binder_handle_ = nullptr;  // Holds AIBinder* (managed via incStrong/decStrong)
  public:
    ~CryptoHalClient();
    CryptoHalClient(const CryptoHalClient&) = delete;
    CryptoHalClient& operator=(const CryptoHalClient&) = delete;
};

}  // namespace recovery_decrypt
}  // namespace android
