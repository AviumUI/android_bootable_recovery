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

#include "recovery_decrypt/userdata_decrypt.h"

#include "crypto_hal_client.h"
#include "key_buffer.h"
#include "synthetic_password.h"

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/unique_fd.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fscrypt/fscrypt.h>
#include <fstab/fstab.h>
#include <libdm/dm.h>
#include <libdm/dm_table.h>
#include <libdm/dm_target.h>
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <openssl/sha.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace android {
namespace recovery_decrypt {

namespace {

using android::base::GetBoolProperty;
using android::base::GetUintProperty;
using android::base::ReadFileToString;
using android::base::Split;
using android::base::StartsWith;
using android::base::StringPrintf;
using android::base::Trim;
using android::base::unique_fd;
using android::dm::DeviceMapper;
using android::dm::DmDeviceState;
using android::dm::DmTable;
using android::dm::DmTargetDefaultKey;
using android::fs_mgr::Fstab;
using android::fs_mgr::FstabEntry;
using android::fs_mgr::GetEntryForMountPoint;
using android::fs_mgr::ReadDefaultFstab;
using android::fs_mgr::ReadFstabFromFile;
using android::fscrypt::EncryptionOptions;
using android::fscrypt::EncryptionPolicy;
using android::fscrypt::GetFirstApiLevel;
using android::fscrypt::ParseOptions;
using namespace std::chrono_literals;

constexpr const char* kDataMountPoint = "/data";
constexpr const char* kMetadataMountPoint = "/metadata";
constexpr const char* kSdcardMountPoint = "/sdcard";
constexpr const char* kSdcardSourcePath = "/data/media/0";
constexpr const char* kDmNameUserdata = "userdata";

constexpr const char* kHashPrefixSecdiscardable = "Android secdiscardable SHA512";
constexpr const char* kHashPrefixKeygen = "Android key wrapping key generation SHA512";

constexpr size_t kGcmNonceBytes = 12;
constexpr size_t kGcmTagBytes = 16;
constexpr size_t kAesKeyBytes = 32;
constexpr int kMaxPasswordAttempts = 5;

bool g_decrypted = false;
bool g_created_dm_userdata = false;
bool g_mounted_metadata = false;
bool g_bind_mounted_sdcard = false;

void EmitLog(const StatusLogFn& log_fn, const std::string& msg) {
    LOG(INFO) << "recovery_decrypt: " << msg;
    if (log_fn) {
        log_fn(msg);
    }
}

bool PathExists(const std::string& path) {
    return access(path.c_str(), F_OK) == 0;
}

bool IsMountPointMounted(const std::string& mount_point) {
    Fstab mounts;
    if (!ReadFstabFromFile("/proc/mounts", &mounts)) {
        return false;
    }
    for (const auto& entry : mounts) {
        if (entry.mount_point == mount_point) {
            return true;
        }
    }
    return false;
}

bool GetBlockDev512Sectors(const std::string& blk_device, uint64_t* out_sectors) {
    unique_fd fd(open(blk_device.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd.ok()) return false;
    uint64_t bytes = 0;
    if (ioctl(fd.get(), BLKGETSIZE64, &bytes) != 0) return false;
    *out_sectors = bytes / 512;
    return true;
}

void BytesToHexSecure(const KeyBuffer& bytes, SecureString* out_hex) {
    static constexpr char kHex[] = "0123456789abcdef";
    out_hex->Clear();
    auto& s = out_hex->mutable_str();
    s.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        s.push_back(kHex[(b >> 4) & 0xF]);
        s.push_back(kHex[b & 0xF]);
    }
}

// Retrieve a vold KeyStorage key (version 1) either via Keystore2/KeyMint (empty secret)
// or via software AES-256-GCM (non-empty secret).
bool RetrieveVoldKey(const std::string& key_dir, const KeyBuffer& secret, CryptoHalClient* hal,
                     KeyBuffer* out_key, std::string* err_out) {
    std::string version;
    if (!ReadFileToString(key_dir + "/version", &version)) {
        if (err_out) *err_out = "Failed to read " + key_dir + "/version";
        return false;
    }
    if (version != "1") {
        if (err_out) *err_out = "Unsupported key storage version: " + version;
        return false;
    }

    // Read secdiscardable hash if present.
    KeyBuffer secdiscardable_hash;
    std::string secdis_path = key_dir + "/secdiscardable";
    if (PathExists(secdis_path)) {
        std::string secdis_data;
        if (!ReadFileToString(secdis_path, &secdis_data)) {
            if (err_out) *err_out = "Failed to read " + secdis_path;
            return false;
        }
        Sha512WithPrefix(kHashPrefixSecdiscardable,
                         reinterpret_cast<const uint8_t*>(secdis_data.data()), secdis_data.size(),
                         &secdiscardable_hash);
    }

    // appId = secdiscardable_hash || secret
    KeyBuffer app_id;
    app_id.insert(app_id.end(), secdiscardable_hash.begin(), secdiscardable_hash.end());
    app_id.insert(app_id.end(), secret.begin(), secret.end());

    std::string encrypted_key;
    if (!ReadFileToString(key_dir + "/encrypted_key", &encrypted_key)) {
        if (err_out) *err_out = "Failed to read " + key_dir + "/encrypted_key";
        return false;
    }
    if (encrypted_key.size() < kGcmNonceBytes + kGcmTagBytes) {
        if (err_out) *err_out = "Corrupted encrypted_key in " + key_dir;
        return false;
    }

    const auto* enc_bytes = reinterpret_cast<const uint8_t*>(encrypted_key.data());
    if (secret.empty()) {
        // Keystore / KeyMint wrapped key.
        if (!hal || hal->backend() == CryptoHalClient::Backend::kNone) {
            if (err_out) *err_out = "KeyMint/Keystore2 HAL unavailable to unwrap " + key_dir;
            return false;
        }
        std::string blob_path = key_dir + "/keymaster_key_blob";
        std::string upgraded_path = key_dir + "/keymaster_key_blob_upgraded";
        std::string blob_str;
        if (PathExists(upgraded_path) && ReadFileToString(upgraded_path, &blob_str)) {
            // Prefer upgraded blob if a previous boot left one pending commit.
        } else if (!ReadFileToString(blob_path, &blob_str)) {
            if (err_out) *err_out = "Failed to read " + blob_path;
            return false;
        }

        std::vector<uint8_t> key_blob(blob_str.begin(), blob_str.end());
        std::vector<uint8_t> app_id_vec(app_id.begin(), app_id.end());
        std::vector<uint8_t> nonce(enc_bytes, enc_bytes + kGcmNonceBytes);
        std::vector<uint8_t> body_and_mac(enc_bytes + kGcmNonceBytes,
                                          enc_bytes + encrypted_key.size());

        bool ok = hal->DecryptKeyBlob(key_blob, app_id_vec, nonce, body_and_mac, out_key, err_out);
        WipeMemory(app_id_vec.data(), app_id_vec.size());
        return ok;
    }

    // Software AES-256-GCM decryption (decryptWithoutKeystore in system/vold/KeyStorage.cpp)
    KeyBuffer wrapping_key;
    Sha512WithPrefix(kHashPrefixKeygen, app_id.data(), app_id.size(), &wrapping_key);
    if (wrapping_key.size() < kAesKeyBytes) {
        if (err_out) *err_out = "Failed to derive wrapping key";
        return false;
    }

    if (!Aes256GcmDecrypt(wrapping_key.data(), enc_bytes, enc_bytes + kGcmNonceBytes,
                          encrypted_key.size() - kGcmNonceBytes, out_key)) {
        if (err_out) *err_out = "AES-GCM decryption failed for " + key_dir;
        return false;
    }
    return true;
}

struct MetadataCryptoOptions {
    std::string cipher_kernel_name = "aes-xts-plain64";
    bool use_legacy_options_format = false;
    bool set_dun = true;
    bool use_hw_wrapped_key = false;
};

bool ParseMetadataCryptoOptions(const Fstab& fstab, const FstabEntry& data_entry,
                                MetadataCryptoOptions* opts, std::string* err_out) {
    unsigned int format_ver = GetUintProperty<unsigned int>(
        "ro.crypto.dm_default_key.options_format.version",
        (GetFirstApiLevel() <= 29 ? 1u : 2u));

    if (format_ver == 1) {
        opts->cipher_kernel_name = "AES-256-XTS";
        opts->use_legacy_options_format = true;
        opts->set_dun = GetBoolProperty("ro.crypto.set_dun", false);
        const FstabEntry* meta_entry = GetEntryForMountPoint(&fstab, kMetadataMountPoint);
        opts->use_hw_wrapped_key = (meta_entry != nullptr && meta_entry->fs_mgr_flags.wrapped_key);
        return true;
    }

    if (data_entry.metadata_encryption_options.empty()) {
        opts->cipher_kernel_name = "aes-xts-plain64";
        opts->set_dun = true;
        opts->use_hw_wrapped_key = false;
        return true;
    }

    auto parts = Split(data_entry.metadata_encryption_options, ":");
    if (parts.empty() || parts.size() > 2) {
        if (err_out) {
            *err_out = "Invalid metadata_encryption options: " +
                       data_entry.metadata_encryption_options;
        }
        return false;
    }

    if (parts[0].empty() || parts[0] == "aes-256-xts") {
        opts->cipher_kernel_name = "aes-xts-plain64";
    } else if (parts[0] == "adiantum") {
        opts->cipher_kernel_name = "xchacha12,aes-adiantum-plain64";
    } else {
        if (err_out) *err_out = "Unsupported metadata cipher: " + parts[0];
        return false;
    }

    if (parts.size() == 2) {
        if (parts[1] == "wrappedkey_v0") {
            opts->use_hw_wrapped_key = true;
        } else {
            if (err_out) *err_out = "Unsupported metadata flag: " + parts[1];
            return false;
        }
    }
    return true;
}

bool MountMetadataPartition(const Fstab& fstab, std::string* err_out) {
    if (IsMountPointMounted(kMetadataMountPoint)) {
        return true;
    }
    const FstabEntry* meta = GetEntryForMountPoint(&fstab, kMetadataMountPoint);
    if (!meta) {
        if (err_out) *err_out = "No /metadata entry in recovery fstab";
        return false;
    }

    mkdir(kMetadataMountPoint, 0755);
    unsigned long flags = MS_NOATIME | MS_NODEV | MS_NOSUID;
    int rc = mount(meta->blk_device.c_str(), kMetadataMountPoint, meta->fs_type.c_str(), flags,
                   meta->fs_options.empty() ? nullptr : meta->fs_options.c_str());
    if (rc != 0) {
        rc = mount(meta->blk_device.c_str(), kMetadataMountPoint, meta->fs_type.c_str(),
                   flags | MS_RDONLY, nullptr);
    }
    if (rc != 0) {
        if (err_out) {
            *err_out = StringPrintf("Failed to mount /metadata (%s): %s",
                                    meta->blk_device.c_str(), strerror(errno));
        }
        return false;
    }
    g_mounted_metadata = true;
    return true;
}

std::string FilterDataMountOptions(const std::string& raw_opts) {
    if (raw_opts.empty()) return {};
    auto tokens = Split(raw_opts, ",");
    std::vector<std::string> kept;
    for (const auto& tok : tokens) {
        std::string t = Trim(tok);
        if (t.empty()) continue;
        // Strip checkpoint/quota/usrquota options that can reject recovery mount cleanly,
        // while preserving critical flags like inlinecrypt, barrier, discard, etc.
        if (StartsWith(t, "checkpoint=")) continue;
        kept.push_back(t);
    }
    return android::base::Join(kept, ",");
}

bool MountDataBlockDevice(const FstabEntry& data_entry, const std::string& blk_device,
                          std::string* err_out) {
    if (IsMountPointMounted(kDataMountPoint)) {
        return true;
    }
    mkdir(kDataMountPoint, 0771);

    std::string opts = FilterDataMountOptions(data_entry.fs_options);
    unsigned long flags = MS_NOATIME | MS_NODEV | MS_NOSUID;

    std::vector<std::string> fs_candidates;
    if (!data_entry.fs_type.empty() && data_entry.fs_type != "auto") {
        fs_candidates.push_back(data_entry.fs_type);
    }
    for (const char* fallback_fs : {"f2fs", "ext4"}) {
        if (std::find(fs_candidates.begin(), fs_candidates.end(), fallback_fs) ==
            fs_candidates.end()) {
            fs_candidates.push_back(fallback_fs);
        }
    }

    int last_errno = 0;
    for (const auto& fs_type : fs_candidates) {
        if (mount(blk_device.c_str(), kDataMountPoint, fs_type.c_str(), flags,
                  opts.empty() ? nullptr : opts.c_str()) == 0) {
            return true;
        }
        last_errno = errno;

        // Retry with minimal inlinecrypt-only option if fstab contained kernel-rejected options.
        const char* min_opts = (opts.find("inlinecrypt") != std::string::npos) ? "inlinecrypt"
                                                                                : nullptr;
        if (mount(blk_device.c_str(), kDataMountPoint, fs_type.c_str(), flags, min_opts) == 0) {
            return true;
        }
        last_errno = errno;

        // Read-only fallback so user can still read/flash zips from /sdcard.
        if (mount(blk_device.c_str(), kDataMountPoint, fs_type.c_str(), flags | MS_RDONLY,
                  min_opts) == 0) {
            LOG(WARNING) << "Mounted /data read-only (" << fs_type << ")";
            return true;
        }
        last_errno = errno;
    }

    if (err_out) {
        *err_out = StringPrintf("Failed to mount %s on /data: %s", blk_device.c_str(),
                                strerror(last_errno));
    }
    return false;
}

std::string GenerateV1KeyDescriptor(const KeyBuffer& key, bool hw_wrapped) {
    size_t hash_len = hw_wrapped ? (key.size() / 2) : key.size();
    uint8_t digest1[SHA512_DIGEST_LENGTH];
    uint8_t digest2[SHA512_DIGEST_LENGTH];
    SHA512(key.data(), hash_len, digest1);
    SHA512(digest1, sizeof(digest1), digest2);
    std::string desc(reinterpret_cast<const char*>(digest2), FSCRYPT_KEY_DESCRIPTOR_SIZE);
    WipeMemory(digest1, sizeof(digest1));
    WipeMemory(digest2, sizeof(digest2));
    return desc;
}

bool InstallFscryptKey(const std::string& mountpoint, const EncryptionOptions& options,
                       const KeyBuffer& raw_key, CryptoHalClient* hal, EncryptionPolicy* out_policy,
                       std::string* err_out) {
    KeyBuffer ephemeral_key;
    const KeyBuffer* key_to_install = &raw_key;
    if (options.use_hw_wrapped_key) {
        if (!hal || !hal->ConvertStorageKeyToEphemeral(raw_key, &ephemeral_key, err_out)) {
            return false;
        }
        key_to_install = &ephemeral_key;
    }

    KeyBuffer arg_buf(sizeof(struct fscrypt_add_key_arg) + key_to_install->size(), 0);
    auto* arg = reinterpret_cast<struct fscrypt_add_key_arg*>(arg_buf.data());

    if (options.version == 2) {
        arg->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
    } else if (options.version == 1) {
        std::string desc = GenerateV1KeyDescriptor(*key_to_install, options.use_hw_wrapped_key);
        arg->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
        memcpy(arg->key_spec.u.descriptor, desc.data(), FSCRYPT_KEY_DESCRIPTOR_SIZE);
        if (out_policy) out_policy->key_raw_ref = desc;
    } else {
        if (err_out) *err_out = StringPrintf("Unsupported fscrypt policy version %d", options.version);
        return false;
    }

    if (options.use_hw_wrapped_key) {
        arg->__flags |= __FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED;
    }
    arg->raw_size = static_cast<uint32_t>(key_to_install->size());
    memcpy(arg->raw, key_to_install->data(), key_to_install->size());

    unique_fd fd(open(mountpoint.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!fd.ok()) {
        if (err_out) *err_out = StringPrintf("Failed to open %s: %s", mountpoint.c_str(),
                                             strerror(errno));
        return false;
    }

    if (ioctl(fd.get(), FS_IOC_ADD_ENCRYPTION_KEY, arg) != 0) {
        int saved_errno = errno;
        if (options.use_hw_wrapped_key && saved_errno == EINVAL) {
            // Retry using upstream `flags` field in case kernel moved HW_WRAPPED out of `__flags`.
            arg->__flags = 0;
            arg->flags |= FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED;
            if (ioctl(fd.get(), FS_IOC_ADD_ENCRYPTION_KEY, arg) == 0) {
                saved_errno = 0;
            } else {
                saved_errno = errno;
            }
        }
        if (saved_errno != 0) {
            if (err_out) {
                *err_out = StringPrintf("FS_IOC_ADD_ENCRYPTION_KEY failed: %s",
                                        strerror(saved_errno));
            }
            return false;
        }
    }

    if (out_policy) {
        out_policy->options = options;
        if (arg->key_spec.type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER) {
            out_policy->key_raw_ref.assign(
                reinterpret_cast<const char*>(arg->key_spec.u.identifier),
                FSCRYPT_KEY_IDENTIFIER_SIZE);
        }
    }
    return true;
}

std::vector<std::string> FindCeKeyPaths(const std::string& ce_dir) {
    std::vector<std::string> paths;
    DIR* dir = opendir(ce_dir.c_str());
    if (!dir) return paths;
    while (auto* ent = readdir(dir)) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        if (name[0] != 'c') continue;
        std::string full = ce_dir + "/" + name;
        struct stat st {};
        if (stat(full.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            paths.push_back(std::move(full));
        }
    }
    closedir(dir);
    std::sort(paths.begin(), paths.end());
    std::reverse(paths.begin(), paths.end());  // Newest first (cx* then current)
    return paths;
}

// Heuristic check: returns true if /data/media/0 exists, can be opened, and does NOT look like
// locked fscrypt ciphertext filenames (base64url-encoded 40+ char names with no normal dirs).
bool VerifySdcardReadablePlaintext() {
    struct stat st {};
    if (stat(kSdcardSourcePath, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return false;
    }

    DIR* dir = opendir(kSdcardSourcePath);
    if (!dir) return false;

    int total_entries = 0;
    int normal_entries = 0;
    while (auto* ent = readdir(dir)) {
        std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        total_entries++;
        // Standard Android media subdirectories or normal short/dotted filenames.
        if (name == "Android" || name == "Download" || name == "DCIM" || name == "Documents" ||
            name == "Pictures" || name == "Music" || name == "Movies" || name == "Notifications" ||
            name == "Alarms" || name == "Ringtones" || name.find('.') != std::string::npos ||
            name.size() < 22) {
            normal_entries++;
        }
    }
    closedir(dir);

    // Empty /data/media/0 or at least one plaintext-looking entry means CE is readable.
    return (total_entries == 0 || normal_entries > 0);
}

void BindMountSdcardIfPossible() {
    if (!PathExists(kSdcardSourcePath)) return;
    if (IsMountPointMounted(kSdcardMountPoint)) return;

    struct stat st {};
    if (lstat(kSdcardMountPoint, &st) == 0 && S_ISLNK(st.st_mode)) {
        unlink(kSdcardMountPoint);
    }
    mkdir(kSdcardMountPoint, 0755);
    if (mount(kSdcardSourcePath, kSdcardMountPoint, "", MS_BIND, nullptr) == 0) {
        g_bind_mounted_sdcard = true;
    } else {
        PLOG(WARNING) << "Failed to bind-mount " << kSdcardSourcePath << " to "
                      << kSdcardMountPoint;
    }
}

}  // namespace

bool IsUserdataMounted() {
    return IsMountPointMounted(kDataMountPoint);
}

bool IsUserdataDecrypted() {
    if (!IsUserdataMounted()) {
        g_decrypted = false;
        return false;
    }
    if (g_decrypted && VerifySdcardReadablePlaintext()) {
        return true;
    }
    // Also detect unencrypted /data that happens to be mounted already.
    if (!PathExists("/data/unencrypted/key/encrypted_key") && VerifySdcardReadablePlaintext()) {
        return true;
    }
    return false;
}

DecryptResult DecryptAndMountUserdata(const PasswordPromptFn& prompt_fn,
                                      const StatusLogFn& log_fn) {
    DecryptResult result;

    if (IsUserdataDecrypted()) {
        BindMountSdcardIfPossible();
        result.status = DecryptStatus::kAlreadyDecrypted;
        result.message = "/data is already decrypted and mounted.";
        return result;
    }

    Fstab fstab;
    if (!ReadDefaultFstab(&fstab)) {
        result.status = DecryptStatus::kError;
        result.message = "Failed to read default recovery fstab.";
        return result;
    }

    FstabEntry* data_entry = GetEntryForMountPoint(&fstab, kDataMountPoint);
    if (!data_entry) {
        result.status = DecryptStatus::kError;
        result.message = "No /data entry found in recovery fstab.";
        return result;
    }

    CryptoHalClient hal;
    std::string hal_err;
    bool hal_connected = hal.Connect(&hal_err);
    if (hal_connected) {
        EmitLog(log_fn, std::string("Crypto backend: ") + hal.backend_name());
    } else {
        EmitLog(log_fn, "Warning: " + hal_err);
    }

    // -------------------------------------------------------------------------
    // Step 1: Metadata encryption (dm-default-key)
    // -------------------------------------------------------------------------
    std::string data_blk_device = data_entry->blk_device;
    if (!IsUserdataMounted() && !data_entry->metadata_key_dir.empty()) {
        std::string meta_err;
        if (!MountMetadataPartition(fstab, &meta_err)) {
            result.status = DecryptStatus::kError;
            result.message = meta_err;
            return result;
        }

        std::string meta_key_dir = data_entry->metadata_key_dir + "/key";
        if (!PathExists(meta_key_dir + "/encrypted_key") &&
            PathExists(data_entry->metadata_key_dir + "/default/key/encrypted_key")) {
            meta_key_dir = data_entry->metadata_key_dir + "/default/key";
        }

        if (PathExists(meta_key_dir + "/encrypted_key")) {
            auto& dm = DeviceMapper::Instance();
            std::string dm_path;
            if (dm.GetState(kDmNameUserdata) == DmDeviceState::ACTIVE &&
                dm.GetDmDevicePathByName(kDmNameUserdata, &dm_path)) {
                EmitLog(log_fn, "Reusing active dm-default-key device: " + dm_path);
                data_blk_device = dm_path;
            } else {
                if (!hal_connected) {
                    result.status = DecryptStatus::kHalUnavailable;
                    result.message =
                        "Cannot unwrap metadata key: " + hal_err +
                        " (KeyMint/Keystore2 HAL is required in recovery).";
                    return result;
                }

                EmitLog(log_fn, "Unwrapping metadata encryption key...");
                MetadataCryptoOptions meta_opts;
                std::string opt_err;
                if (!ParseMetadataCryptoOptions(fstab, *data_entry, &meta_opts, &opt_err)) {
                    result.status = DecryptStatus::kError;
                    result.message = opt_err;
                    return result;
                }

                KeyBuffer meta_key;
                KeyBuffer empty_secret;
                std::string key_err;
                if (!RetrieveVoldKey(meta_key_dir, empty_secret, &hal, &meta_key, &key_err)) {
                    result.status = DecryptStatus::kError;
                    result.message = "Failed to unwrap metadata key: " + key_err;
                    return result;
                }

                KeyBuffer dm_raw_key;
                if (meta_opts.use_hw_wrapped_key) {
                    if (!hal.ConvertStorageKeyToEphemeral(meta_key, &dm_raw_key, &key_err)) {
                        result.status = DecryptStatus::kError;
                        result.message =
                            "Failed to convert wrapped metadata key to ephemeral: " + key_err;
                        return result;
                    }
                } else {
                    dm_raw_key = std::move(meta_key);
                }

                uint64_t nr_sec = 0;
                if (!GetBlockDev512Sectors(data_entry->blk_device, &nr_sec)) {
                    result.status = DecryptStatus::kError;
                    result.message = "Failed to query size of " + data_entry->blk_device;
                    return result;
                }
                nr_sec &= ~7ULL;  // Align to 4096-byte sectors.

                SecureString hex_key;
                BytesToHexSecure(dm_raw_key, &hex_key);

                auto target = std::make_unique<DmTargetDefaultKey>(
                    0, nr_sec, meta_opts.cipher_kernel_name, hex_key.str(),
                    data_entry->blk_device, 0);
                if (meta_opts.use_legacy_options_format) target->SetUseLegacyOptionsFormat();
                if (meta_opts.set_dun) target->SetSetDun();
                if (meta_opts.use_hw_wrapped_key) target->SetWrappedKeyV0();

                DmTable table;
                table.AddTarget(std::move(target));

                std::string created_dev;
                if (dm.GetState(kDmNameUserdata) == DmDeviceState::SUSPENDED) {
                    if (!dm.LoadTableAndActivate(kDmNameUserdata, table) ||
                        !dm.WaitForDevice(kDmNameUserdata, 10s, &created_dev)) {
                        result.status = DecryptStatus::kError;
                        result.message = "Failed to activate dm-default-key userdata device.";
                        return result;
                    }
                } else if (!dm.CreateDevice(kDmNameUserdata, table, &created_dev, 10s)) {
                    result.status = DecryptStatus::kError;
                    result.message = "Failed to create dm-default-key userdata device.";
                    return result;
                }

                g_created_dm_userdata = true;
                data_blk_device = created_dev;
                EmitLog(log_fn, "Created dm-default-key device: " + data_blk_device);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Step 2: Mount /data
    // -------------------------------------------------------------------------
    std::string mount_err;
    if (!MountDataBlockDevice(*data_entry, data_blk_device, &mount_err)) {
        result.status = DecryptStatus::kError;
        result.message = mount_err;
        return result;
    }
    EmitLog(log_fn, "Mounted /data from " + data_blk_device);

    // -------------------------------------------------------------------------
    // Step 3: FBE (fscrypt v2/v1) DE & CE key unlock
    // -------------------------------------------------------------------------
    const std::string system_de_key_dir = "/data/unencrypted/key";
    if (!PathExists(system_de_key_dir + "/encrypted_key")) {
        g_decrypted = true;
        BindMountSdcardIfPossible();
        result.status = DecryptStatus::kUnencrypted;
        result.message = "/data is not FBE-encrypted; mounted directly.";
        return result;
    }

    // Parse fscrypt EncryptionOptions (fstab first, fallback to /data/unencrypted/mode).
    EncryptionOptions fbe_opts;
    std::string enc_opts_str = data_entry->encryption_options;
    if (enc_opts_str.empty()) {
        ReadFileToString("/data/unencrypted/mode", &enc_opts_str);
        enc_opts_str = Trim(enc_opts_str);
    }
    if (!ParseOptions(enc_opts_str, &fbe_opts)) {
        result.status = DecryptStatus::kError;
        result.message = "Failed to parse FBE encryption options: " + enc_opts_str;
        return result;
    }
    if (fbe_opts.version == 1) {
        fbe_opts.use_hw_wrapped_key = data_entry->fs_mgr_flags.wrapped_key;
    }

    if (!hal_connected) {
        result.status = DecryptStatus::kHalUnavailable;
        result.message = "Cannot unlock FBE DE keys: " + hal_err;
        return result;
    }

    KeyBuffer empty_secret;
    std::string err;

    // 3a. System DE key (/data/unencrypted/key)
    {
        EmitLog(log_fn, "Unlocking system DE key...");
        KeyBuffer sys_de_key;
        if (!RetrieveVoldKey(system_de_key_dir, empty_secret, &hal, &sys_de_key, &err)) {
            result.status = DecryptStatus::kError;
            result.message = "Failed to unwrap system DE key: " + err;
            return result;
        }
        EncryptionPolicy sys_policy;
        if (!InstallFscryptKey(kDataMountPoint, fbe_opts, sys_de_key, &hal, &sys_policy, &err)) {
            result.status = DecryptStatus::kError;
            result.message = "Failed to install system DE key: " + err;
            return result;
        }
    }

    // 3b. User 0 DE key (/data/misc/vold/user_keys/de/0)
    const std::string user0_de_dir = "/data/misc/vold/user_keys/de/0";
    if (PathExists(user0_de_dir + "/encrypted_key")) {
        EmitLog(log_fn, "Unlocking user 0 DE key...");
        KeyBuffer de0_key;
        if (!RetrieveVoldKey(user0_de_dir, empty_secret, &hal, &de0_key, &err)) {
            result.status = DecryptStatus::kError;
            result.message = "Failed to unwrap user 0 DE key: " + err;
            return result;
        }
        EncryptionPolicy de0_policy;
        if (!InstallFscryptKey(kDataMountPoint, fbe_opts, de0_key, &hal, &de0_policy, &err)) {
            result.status = DecryptStatus::kError;
            result.message = "Failed to install user 0 DE key: " + err;
            return result;
        }
    }

    // 3c. User 0 CE key (/data/misc/vold/user_keys/ce/0/{cx*,current})
    const std::string user0_ce_root = "/data/misc/vold/user_keys/ce/0";
    auto ce_paths = FindCeKeyPaths(user0_ce_root);
    if (ce_paths.empty()) {
        if (VerifySdcardReadablePlaintext()) {
            g_decrypted = true;
            BindMountSdcardIfPossible();
            result.status = DecryptStatus::kOk;
            result.message = "Decrypted /data (no user 0 CE key present).";
            return result;
        }
        result.status = DecryptStatus::kError;
        result.message = "No user 0 CE key directory found under " + user0_ce_root;
        return result;
    }

    auto try_install_ce_with_secret = [&](const KeyBuffer& secret, std::string* ce_err) -> bool {
        for (const auto& ce_path : ce_paths) {
            KeyBuffer ce_key;
            if (RetrieveVoldKey(ce_path, secret, &hal, &ce_key, ce_err)) {
                EncryptionPolicy ce_policy;
                if (InstallFscryptKey(kDataMountPoint, fbe_opts, ce_key, &hal, &ce_policy,
                                      ce_err)) {
                    return true;
                }
            }
        }
        return false;
    };

    // First attempt automatic unlock with empty auth (no lockscreen PIN/password set).
    EmitLog(log_fn, "Attempting passwordless CE unlock...");
    bool ce_unlocked = try_install_ce_with_secret(empty_secret, &err);

    // Also try passwordless Synthetic Password if spblob exists with no lockscreen credential.
    const std::string spblob_dir = "/data/system_de/0/spblob";
    if (!ce_unlocked && PathExists(spblob_dir)) {
        SecureString empty_pw;
        auto sp_res = DeriveUser0CeSecretsFromSpBlob(spblob_dir, empty_pw, &hal);
        for (const auto& candidate : sp_res.candidate_ce_secrets) {
            if (try_install_ce_with_secret(candidate, &err)) {
                ce_unlocked = true;
                break;
            }
        }
    }

    // If still locked, prompt the user interactively for PIN/password!
    if (!ce_unlocked) {
        if (!prompt_fn) {
            result.status = DecryptStatus::kWrongPassword;
            result.message = "User 0 CE storage requires lockscreen PIN/password.";
            return result;
        }

        std::string prompt_msg = "Enter lockscreen PIN or password to decrypt /data:";
        for (int attempt = 1; attempt <= kMaxPasswordAttempts; ++attempt) {
            std::string raw_pw;
            ScopedStringWiper raw_pw_wiper(&raw_pw);
            if (!prompt_fn("Decrypt /data", prompt_msg, &raw_pw)) {
                result.status = DecryptStatus::kCancelled;
                result.message = "Decryption cancelled by user.";
                return result;
            }

            SecureString sec_pw(std::move(raw_pw));

            // 1. Try Synthetic Password derivation (/data/system_de/0/spblob/)
            bool hal_missing = false;
            std::string sp_err;
            if (PathExists(spblob_dir)) {
                auto sp_res = DeriveUser0CeSecretsFromSpBlob(spblob_dir, sec_pw, &hal);
                if (sp_res.ok) {
                    for (const auto& candidate : sp_res.candidate_ce_secrets) {
                        if (try_install_ce_with_secret(candidate, &err)) {
                            ce_unlocked = true;
                            break;
                        }
                    }
                } else {
                    hal_missing = sp_res.hal_missing;
                    sp_err = sp_res.error;
                    if (sp_res.throttled) {
                        prompt_msg = StringPrintf("Throttled (%lld s). Try again or Cancel:",
                                                  static_cast<long long>(sp_res.throttle_ms / 1000));
                        continue;
                    }
                }
            }

            // 2. Fallback: direct CE secret (non-SP legacy setups)
            if (!ce_unlocked && !sec_pw.empty()) {
                KeyBuffer direct_secret(sec_pw.data(), sec_pw.data() + sec_pw.size());
                if (try_install_ce_with_secret(direct_secret, &err)) {
                    ce_unlocked = true;
                }
            }

            if (ce_unlocked) {
                break;
            }

            if (hal_missing) {
                result.status = DecryptStatus::kHalUnavailable;
                result.message = "Cannot verify lockscreen credential in recovery: " + sp_err;
                return result;
            }

            prompt_msg = StringPrintf("Wrong PIN/password (attempt %d/%d). Try again:", attempt,
                                      kMaxPasswordAttempts);
        }

        if (!ce_unlocked) {
            result.status = DecryptStatus::kWrongPassword;
            result.message = "Failed to unlock /data CE key: wrong PIN/password.";
            return result;
        }
    }

    // -------------------------------------------------------------------------
    // Step 4: Verify /data/media/0 readability & bind-mount /sdcard
    // -------------------------------------------------------------------------
    if (!VerifySdcardReadablePlaintext()) {
        result.status = DecryptStatus::kError;
        result.message = "Keys installed, but /data/media/0 is still not readable in plaintext.";
        return result;
    }

    g_decrypted = true;
    BindMountSdcardIfPossible();

    result.status = DecryptStatus::kOk;
    result.message = "Successfully decrypted /data (/data/media/0 is now accessible).";
    EmitLog(log_fn, result.message);
    return result;
}

bool UnmountUserdata(const StatusLogFn& log_fn) {
    bool ok = true;

    if (g_bind_mounted_sdcard || IsMountPointMounted(kSdcardMountPoint)) {
        if (umount2(kSdcardMountPoint, MNT_DETACH) != 0 && errno != EINVAL && errno != ENOENT) {
            PLOG(WARNING) << "Failed to unmount /sdcard";
            ok = false;
        }
        g_bind_mounted_sdcard = false;
    }

    if (IsMountPointMounted(kDataMountPoint)) {
        if (umount2(kDataMountPoint, 0) != 0 && errno != EINVAL && errno != ENOENT) {
            if (umount2(kDataMountPoint, MNT_DETACH) != 0 && errno != EINVAL && errno != ENOENT) {
                PLOG(ERROR) << "Failed to unmount /data";
                ok = false;
            }
        }
    }
    g_decrypted = false;

    if (g_created_dm_userdata) {
        auto& dm = DeviceMapper::Instance();
        if (dm.GetState(kDmNameUserdata) != DmDeviceState::INVALID) {
            if (!dm.DeleteDevice(kDmNameUserdata)) {
                LOG(WARNING) << "Failed to delete dm-default-key userdata device";
            }
        }
        g_created_dm_userdata = false;
    }

    if (g_mounted_metadata && IsMountPointMounted(kMetadataMountPoint)) {
        if (umount2(kMetadataMountPoint, 0) != 0 && errno != EINVAL && errno != ENOENT) {
            umount2(kMetadataMountPoint, MNT_DETACH);
        }
        g_mounted_metadata = false;
    }

    EmitLog(log_fn, ok ? "Unmounted /data." : "Unmounted /data with warnings.");
    return ok;
}

}  // namespace recovery_decrypt
}  // namespace android
