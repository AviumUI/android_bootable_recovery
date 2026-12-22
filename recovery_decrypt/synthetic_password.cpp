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

#include "synthetic_password.h"

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <dirent.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace android {
namespace recovery_decrypt {

namespace {

using android::base::EndsWith;
using android::base::ReadFileToString;
using android::base::StringPrintf;

constexpr size_t kAesKeyBytes = 32;
constexpr size_t kGcmIvBytes = 12;
constexpr size_t kGcmTagBytes = 16;
constexpr size_t kStretchedLskfLen = 32;

constexpr uint8_t kSpVersionV1 = 1;
constexpr uint8_t kSpVersionV2 = 2;
constexpr uint8_t kSpVersionV3 = 3;
constexpr uint8_t kProtectorTypeLskf = 0;
constexpr uint8_t kWeaverVersion = 1;

constexpr const char* kDefaultPassword = "default-password";
constexpr const char* kPersApplicationId = "application-id";
constexpr const char* kPersSecdiscardable = "secdiscardable-transform";
constexpr const char* kPersWeaverKey = "weaver-key";
constexpr const char* kPersWeaverPwd = "weaver-pwd";
constexpr const char* kPersFbeKey = "fbe-key";
constexpr const char* kPersContext = "android-synthetic-password-personalization-context";
constexpr const char* kProtectorKeyAliasPrefix = "synthetic_password_";

uint32_t ReadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

void WriteBe32(uint8_t* out, uint32_t v) {
    out[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    out[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    out[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    out[3] = static_cast<uint8_t>(v & 0xFF);
}

// Android SyntheticPasswordCrypto.personalizedHash (SHA-512 with 128-byte padded prefix).
void PersonalizedHash(const char* personalization, const uint8_t* msg, size_t msg_len,
                      KeyBuffer* out) {
    Sha512WithPrefix(personalization, msg, msg_len, out);
}

// Android SP800Derive.withContext (NIST SP800-108 counter mode, HMAC-SHA256, 256-bit output).
bool Sp800DeriveWithContext(const KeyBuffer& key, const char* label, const char* context,
                            KeyBuffer* out) {
    size_t label_len = strlen(label);
    size_t ctx_len = strlen(context);
    std::vector<uint8_t> buf;
    buf.reserve(4 + label_len + 1 + ctx_len + 4 + 4);

    uint8_t be[4];
    WriteBe32(be, 1u);  // Counter = 1
    buf.insert(buf.end(), be, be + 4);
    buf.insert(buf.end(), label, label + label_len);
    buf.push_back(0x00);
    buf.insert(buf.end(), context, context + ctx_len);
    WriteBe32(be, static_cast<uint32_t>(ctx_len * 8));
    buf.insert(buf.end(), be, be + 4);
    WriteBe32(be, 256u);  // Output length in bits
    buf.insert(buf.end(), be, be + 4);

    out->assign(32, 0);
    unsigned int out_len = 0;
    uint8_t* res = HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), buf.data(),
                        buf.size(), out->data(), &out_len);
    WipeMemory(buf.data(), buf.size());
    return (res != nullptr && out_len == 32);
}

struct PasswordData {
    int16_t credential_type = -1;
    uint8_t scrypt_log_n = 0;
    uint8_t scrypt_log_r = 0;
    uint8_t scrypt_log_p = 0;
    std::vector<uint8_t> salt;
    std::vector<uint8_t> gk_handle;
};

bool ParsePasswordData(const std::string& raw, PasswordData* out) {
    if (raw.size() < 4 + 3 + 4) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(raw.data());
    size_t off = 0;

    out->credential_type = static_cast<int16_t>(ReadBe32(p + off) & 0xFFFF);
    off += 4;
    out->scrypt_log_n = p[off++];
    out->scrypt_log_r = p[off++];
    out->scrypt_log_p = p[off++];

    if (off + 4 > raw.size()) return false;
    uint32_t salt_len = ReadBe32(p + off);
    off += 4;
    if (salt_len > 1024 || off + salt_len > raw.size()) return false;
    out->salt.assign(p + off, p + off + salt_len);
    off += salt_len;

    if (off + 4 <= raw.size()) {
        uint32_t handle_len = ReadBe32(p + off);
        off += 4;
        if (handle_len > 0 && handle_len <= 4096 && off + handle_len <= raw.size()) {
            out->gk_handle.assign(p + off, p + off + handle_len);
        }
    }
    return true;
}

bool StretchLskf(const SecureString& password, const PasswordData* pwd, KeyBuffer* out) {
    const char* pw_ptr = password.empty() ? kDefaultPassword : password.data();
    size_t pw_len = password.empty() ? strlen(kDefaultPassword) : password.size();

    if (pwd == nullptr) {
        // Passwordless protector without pwd file: zero-padded copy of DEFAULT_PASSWORD to 32 bytes.
        out->assign(kStretchedLskfLen, 0);
        memcpy(out->data(), pw_ptr, std::min(pw_len, kStretchedLskfLen));
        return true;
    }

    if (pwd->scrypt_log_n > 20 || pwd->scrypt_log_r > 10 || pwd->scrypt_log_p > 10) {
        LOG(ERROR) << "Unreasonable scrypt parameters in pwd file";
        return false;
    }
    uint64_t N = 1ULL << pwd->scrypt_log_n;
    uint64_t r = 1ULL << pwd->scrypt_log_r;
    uint64_t p = 1ULL << pwd->scrypt_log_p;

    out->assign(kStretchedLskfLen, 0);
    // Allow up to 64 MiB for scrypt work memory.
    int rc = EVP_PBE_scrypt(pw_ptr, pw_len, pwd->salt.data(), pwd->salt.size(), N, r, p,
                            64ULL * 1024 * 1024, out->data(), out->size());
    return rc == 1;
}

std::string FormatProtectorKeyAlias(const std::string& hex_handle) {
    // SyntheticPasswordManager.getProtectorKeyAlias uses "%s%x" (unpadded lower-case hex).
    uint64_t id = strtoull(hex_handle.c_str(), nullptr, 16);
    return StringPrintf("%s%llx", kProtectorKeyAliasPrefix,
                        static_cast<unsigned long long>(id));
}

bool DecryptSoftwareLayer(const KeyBuffer& protector_secret, const uint8_t* blob, size_t blob_len,
                          KeyBuffer* out) {
    if (blob_len < kGcmIvBytes + kGcmTagBytes) return false;
    KeyBuffer key_hash;
    PersonalizedHash(kPersApplicationId, protector_secret.data(), protector_secret.size(),
                     &key_hash);
    if (key_hash.size() < kAesKeyBytes) return false;
    return Aes256GcmDecrypt(key_hash.data(), blob, blob + kGcmIvBytes, blob_len - kGcmIvBytes, out);
}

bool DeriveFbeKeyFromSp(uint8_t version, const KeyBuffer& sp_secret, KeyBuffer* out_fbe_key) {
    if (version == kSpVersionV3) {
        return Sp800DeriveWithContext(sp_secret, kPersFbeKey, kPersContext, out_fbe_key);
    }
    PersonalizedHash(kPersFbeKey, sp_secret.data(), sp_secret.size(), out_fbe_key);
    return !out_fbe_key->empty();
}

}  // namespace

void Sha512WithPrefix(const char* prefix, const uint8_t* data, size_t len, KeyBuffer* out) {
    uint8_t prefix_block[SHA512_CBLOCK];
    memset(prefix_block, 0, sizeof(prefix_block));
    size_t plen = std::min(strlen(prefix), sizeof(prefix_block));
    memcpy(prefix_block, prefix, plen);

    SHA512_CTX ctx;
    SHA512_Init(&ctx);
    SHA512_Update(&ctx, prefix_block, sizeof(prefix_block));
    if (data != nullptr && len > 0) {
        SHA512_Update(&ctx, data, len);
    }
    out->assign(SHA512_DIGEST_LENGTH, 0);
    SHA512_Final(out->data(), &ctx);
    WipeMemory(&ctx, sizeof(ctx));
}

bool Aes256GcmDecrypt(const uint8_t* key32, const uint8_t* iv12,
                      const uint8_t* ciphertext_and_tag, size_t total_len,
                      KeyBuffer* out_plaintext) {
    if (total_len < kGcmTagBytes) return false;
    size_t ct_len = total_len - kGcmTagBytes;
    const uint8_t* tag = ciphertext_and_tag + ct_len;

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        EVP_CIPHER_CTX_free);
    if (!ctx) return false;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key32, iv12) != 1) {
        return false;
    }

    out_plaintext->assign(ct_len, 0);
    int out_len = 0;
    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), out_plaintext->data(), &out_len, ciphertext_and_tag,
                              static_cast<int>(ct_len)) != 1) {
            out_plaintext->clear();
            return false;
        }
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kGcmTagBytes,
                            const_cast<uint8_t*>(tag)) != 1) {
        out_plaintext->clear();
        return false;
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), out_plaintext->data() + out_len, &final_len) != 1) {
        out_plaintext->clear();
        return false;
    }
    out_plaintext->resize(static_cast<size_t>(out_len + final_len));
    return true;
}

SpDeriveResult DeriveUser0CeSecretsFromSpBlob(const std::string& spblob_dir,
                                              const SecureString& password,
                                              CryptoHalClient* hal) {
    SpDeriveResult result;

    DIR* dir = opendir(spblob_dir.c_str());
    if (!dir) {
        result.error = "Synthetic password directory not found: " + spblob_dir;
        return result;
    }

    std::vector<std::string> handles;
    while (auto* ent = readdir(dir)) {
        std::string name(ent->d_name);
        if (EndsWith(name, ".spblob") && name.size() > 7) {
            handles.push_back(name.substr(0, name.size() - 7));
        }
    }
    closedir(dir);
    std::sort(handles.begin(), handles.end());

    if (handles.empty()) {
        result.error = "No .spblob protectors found in " + spblob_dir;
        return result;
    }

    std::string last_error;
    for (const auto& handle : handles) {
        std::string spblob_raw;
        if (!ReadFileToString(spblob_dir + "/" + handle + ".spblob", &spblob_raw) ||
            spblob_raw.size() < 2 + kGcmIvBytes + kGcmTagBytes) {
            continue;
        }

        uint8_t version = static_cast<uint8_t>(spblob_raw[0]);
        uint8_t protector_type = static_cast<uint8_t>(spblob_raw[1]);
        if (protector_type != kProtectorTypeLskf) {
            continue;  // Skip escrow/token protectors; we want LSKF-based protectors.
        }
        if (version != kSpVersionV1 && version != kSpVersionV2 && version != kSpVersionV3) {
            last_error = StringPrintf("Unsupported spblob version %u", version);
            continue;
        }

        // Load optional PasswordData (<handle>.pwd)
        PasswordData pwd_data;
        const PasswordData* pwd_ptr = nullptr;
        std::string pwd_raw;
        if (ReadFileToString(spblob_dir + "/" + handle + ".pwd", &pwd_raw)) {
            if (!ParsePasswordData(pwd_raw, &pwd_data)) {
                last_error = "Failed to parse " + handle + ".pwd";
                continue;
            }
            pwd_ptr = &pwd_data;
        }

        KeyBuffer stretched_lskf;
        if (!StretchLskf(password, pwd_ptr, &stretched_lskf)) {
            last_error = "scrypt key stretching failed for protector " + handle;
            continue;
        }

        // Determine protectorSecret via Weaver or secdis
        KeyBuffer protector_secret;
        std::string weaver_raw;
        if (ReadFileToString(spblob_dir + "/" + handle + ".weaver", &weaver_raw) &&
            weaver_raw.size() == 5 &&
            static_cast<uint8_t>(weaver_raw[0]) == kWeaverVersion) {
            int32_t slot_id = static_cast<int32_t>(
                ReadBe32(reinterpret_cast<const uint8_t*>(weaver_raw.data() + 1)));
            KeyBuffer weaver_key_hash;
            PersonalizedHash(kPersWeaverKey, stretched_lskf.data(), stretched_lskf.size(),
                             &weaver_key_hash);
            std::vector<uint8_t> key_vec(weaver_key_hash.begin(), weaver_key_hash.end());
            auto wres = CryptoHalClient::WeaverRead(slot_id, key_vec);
            WipeMemory(key_vec.data(), key_vec.size());

            if (!wres.hal_available) {
                result.hal_missing = true;
                last_error = wres.error;
                continue;
            }
            if (wres.status == 2) {  // INCORRECT_KEY
                result.wrong_password = true;
                last_error = "Incorrect PIN/password (rejected by Weaver)";
                continue;
            }
            if (wres.status == 3) {  // THROTTLE
                result.throttled = true;
                result.throttle_ms = wres.timeout_ms;
                last_error = StringPrintf("Weaver throttled; retry in %lld ms",
                                          static_cast<long long>(wres.timeout_ms));
                continue;
            }
            if (wres.status != 0 || wres.value.empty()) {
                last_error = wres.error.empty() ? "Weaver read failed" : wres.error;
                continue;
            }

            KeyBuffer hashed_weaver_secret;
            PersonalizedHash(kPersWeaverPwd, wres.value.data(), wres.value.size(),
                             &hashed_weaver_secret);
            protector_secret.insert(protector_secret.end(), stretched_lskf.begin(),
                                    stretched_lskf.end());
            protector_secret.insert(protector_secret.end(), hashed_weaver_secret.begin(),
                                    hashed_weaver_secret.end());
        } else {
            std::string secdis_raw;
            if (!ReadFileToString(spblob_dir + "/" + handle + ".secdis", &secdis_raw)) {
                last_error = "Missing " + handle + ".secdis";
                continue;
            }
            KeyBuffer secdis_hash;
            PersonalizedHash(kPersSecdiscardable,
                             reinterpret_cast<const uint8_t*>(secdis_raw.data()),
                             secdis_raw.size(), &secdis_hash);
            protector_secret.insert(protector_secret.end(), stretched_lskf.begin(),
                                    stretched_lskf.end());
            protector_secret.insert(protector_secret.end(), secdis_hash.begin(),
                                    secdis_hash.end());
        }

        const auto* content = reinterpret_cast<const uint8_t*>(spblob_raw.data() + 2);
        size_t content_len = spblob_raw.size() - 2;
        std::string alias = FormatProtectorKeyAlias(handle);

        KeyBuffer sp_secret;
        if (version == kSpVersionV1) {
            // V1: inner Keystore, outer software layer
            KeyBuffer intermediate;
            if (!DecryptSoftwareLayer(protector_secret, content, content_len, &intermediate)) {
                result.wrong_password = true;
                last_error = "Incorrect PIN/password (V1 software layer failed)";
                continue;
            }
            if (intermediate.size() >= kGcmIvBytes + kGcmTagBytes && hal != nullptr &&
                hal->backend() == CryptoHalClient::Backend::kKeystore2) {
                std::vector<uint8_t> iv(intermediate.begin(), intermediate.begin() + kGcmIvBytes);
                std::vector<uint8_t> ct(intermediate.begin() + kGcmIvBytes, intermediate.end());
                std::string ks_err;
                if (!hal->DecryptLocksettingsAliasKey(alias, iv, ct, &sp_secret, &ks_err)) {
                    last_error = ks_err;
                    continue;
                }
            } else {
                result.hal_missing = true;
                last_error =
                    "Keystore2 is required to unwrap SP protector key (" + alias + ")";
                continue;
            }
        } else {
            // V2/V3: outer Keystore layer, inner software layer
            if (hal != nullptr && hal->backend() == CryptoHalClient::Backend::kKeystore2) {
                std::vector<uint8_t> iv(content, content + kGcmIvBytes);
                std::vector<uint8_t> ct(content + kGcmIvBytes, content + content_len);
                KeyBuffer intermediate;
                std::string ks_err;
                if (!hal->DecryptLocksettingsAliasKey(alias, iv, ct, &intermediate, &ks_err)) {
                    if (ks_err.find("not running") != std::string::npos) {
                        result.hal_missing = true;
                    }
                    last_error = ks_err;
                    continue;
                }
                if (!DecryptSoftwareLayer(protector_secret, intermediate.data(),
                                          intermediate.size(), &sp_secret)) {
                    result.wrong_password = true;
                    last_error = "Incorrect PIN/password (inner SP decryption failed)";
                    continue;
                }
            } else {
                // Attempt direct software decryption in case a custom/recovery-only protector has no outer Keystore wrap.
                if (!DecryptSoftwareLayer(protector_secret, content, content_len, &sp_secret)) {
                    result.hal_missing = true;
                    last_error =
                        "Keystore2 is not running in recovery (needed for locksettings SP key " +
                        alias + ")";
                    continue;
                }
            }
        }

        KeyBuffer fbe_key;
        if (DeriveFbeKeyFromSp(version, sp_secret, &fbe_key)) {
            result.candidate_ce_secrets.push_back(std::move(fbe_key));
            result.ok = true;
        }
    }

    if (!result.ok && result.error.empty()) {
        result.error = last_error.empty() ? "Failed to derive CE secret from spblob" : last_error;
    }
    return result;
}

}  // namespace recovery_decrypt
}  // namespace android
