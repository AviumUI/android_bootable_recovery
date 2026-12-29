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

#include "crypto_hal_client.h"

#include <android-base/logging.h>
#include <android-base/stringprintf.h>
#include <android/binder_ibinder.h>
#include <android/binder_ibinder_platform.h>
#include <android/binder_manager.h>
#include <android/binder_parcel.h>
#include <android/binder_parcel_platform.h>
#include <android/binder_parcel_utils.h>
#include <android/binder_status.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace android {
namespace recovery_decrypt {

namespace {

using android::base::StringPrintf;

// Service instance names
constexpr const char* kKeystore2ServiceName =
    "android.system.keystore2.IKeystoreService/default";
constexpr const char* kKeyMintDeviceServiceName =
    "android.hardware.security.keymint.IKeyMintDevice/default";
constexpr const char* kWeaverServiceName =
    "android.hardware.weaver.IWeaver/default";

// Interface descriptors
constexpr const char* kDescKeystoreService =
    "android.system.keystore2.IKeystoreService";
constexpr const char* kDescKeystoreSecurityLevel =
    "android.system.keystore2.IKeystoreSecurityLevel";
constexpr const char* kDescKeystoreOperation =
    "android.system.keystore2.IKeystoreOperation";
constexpr const char* kDescKeyMintDevice =
    "android.hardware.security.keymint.IKeyMintDevice";
constexpr const char* kDescKeyMintOperation =
    "android.hardware.security.keymint.IKeyMintOperation";
constexpr const char* kDescWeaver =
    "android.hardware.weaver.IWeaver";

// Keystore2 Domain & Namespaces
constexpr int32_t kDomainSelinux = 2;
constexpr int32_t kDomainBlob = 3;
constexpr int64_t kVoldNamespace = 100;
constexpr int64_t kLocksettingsNamespace = 103;

// KeyMint SecurityLevel / KeyPurpose / BlockMode / PaddingMode / Tag
constexpr int32_t kSecurityLevelTee = 1;
constexpr int32_t kPurposeDecrypt = 1;
constexpr int32_t kBlockModeGcm = 32;
constexpr int32_t kPaddingNone = 1;

constexpr int32_t kTagPurpose = 536870913;
constexpr int32_t kTagBlockMode = 536870916;
constexpr int32_t kTagPadding = 536870918;
constexpr int32_t kTagApplicationId = -1879047591;
constexpr int32_t kTagNonce = -1879047191;
constexpr int32_t kTagMacLength = 805307371;

// KeyParameterValue union discriminator tags (KeyParameterValue.aidl)
constexpr int32_t kValTagBlockMode = 2;
constexpr int32_t kValTagPaddingMode = 3;
constexpr int32_t kValTagKeyPurpose = 7;
constexpr int32_t kValTagInteger = 11;
constexpr int32_t kValTagBlob = 14;

// Transaction codes (verified against Android 16 AIDL NDK generated sources)
constexpr uint32_t kTxKs2GetSecurityLevel = FIRST_CALL_TRANSACTION + 0;
constexpr uint32_t kTxKs2SecCreateOperation = FIRST_CALL_TRANSACTION + 0;
constexpr uint32_t kTxKs2SecConvertStorageKey = FIRST_CALL_TRANSACTION + 4;
constexpr uint32_t kTxKs2OpUpdate = FIRST_CALL_TRANSACTION + 1;
constexpr uint32_t kTxKs2OpFinish = FIRST_CALL_TRANSACTION + 2;
constexpr uint32_t kTxKs2OpAbort = FIRST_CALL_TRANSACTION + 3;

constexpr uint32_t kTxKmBegin = FIRST_CALL_TRANSACTION + 9;
constexpr uint32_t kTxKmConvertStorageKey = FIRST_CALL_TRANSACTION + 12;
constexpr uint32_t kTxKmOpUpdate = FIRST_CALL_TRANSACTION + 1;
constexpr uint32_t kTxKmOpFinish = FIRST_CALL_TRANSACTION + 2;
constexpr uint32_t kTxKmOpAbort = FIRST_CALL_TRANSACTION + 3;

constexpr uint32_t kTxWeaverGetConfig = FIRST_CALL_TRANSACTION + 0;
constexpr uint32_t kTxWeaverRead = FIRST_CALL_TRANSACTION + 1;

constexpr size_t kUpdateChunkMax = 32 * 1024;

AIBinder_Class* GetOrDefineClass(const char* descriptor) {
    auto onCreate = [](void* args) -> void* { return args; };
    auto onDestroy = [](void*) {};
    auto onTransact = [](AIBinder*, transaction_code_t, const AParcel*,
                         AParcel*) -> binder_status_t { return STATUS_UNKNOWN_TRANSACTION; };
    return AIBinder_Class_define(descriptor, onCreate, onDestroy, onTransact);
}

bool AssociateBinderClass(AIBinder* binder, AIBinder_Class* clazz, const char* descriptor) {
    if (!binder || !clazz) return false;
    if (AIBinder_associateClass(binder, clazz)) return true;
    const AIBinder_Class* existing = AIBinder_getClass(binder);
    if (existing && strcmp(AIBinder_Class_getDescriptor(existing), descriptor) == 0) {
        return true;
    }
    return false;
}

AIBinder_Class* ClazzKeystoreService() {
    static AIBinder_Class* c = GetOrDefineClass(kDescKeystoreService);
    return c;
}
AIBinder_Class* ClazzKeystoreSecurityLevel() {
    static AIBinder_Class* c = GetOrDefineClass(kDescKeystoreSecurityLevel);
    return c;
}
AIBinder_Class* ClazzKeystoreOperation() {
    static AIBinder_Class* c = GetOrDefineClass(kDescKeystoreOperation);
    return c;
}
AIBinder_Class* ClazzKeyMintDevice() {
    static AIBinder_Class* c = GetOrDefineClass(kDescKeyMintDevice);
    return c;
}
AIBinder_Class* ClazzKeyMintOperation() {
    static AIBinder_Class* c = GetOrDefineClass(kDescKeyMintOperation);
    return c;
}
AIBinder_Class* ClazzWeaver() {
    static AIBinder_Class* c = GetOrDefineClass(kDescWeaver);
    return c;
}

// Non-blocking check with a brief wait ONLY if the service is declared in VINTF manifest.
::ndk::SpAIBinder CheckServiceQuick(const char* service_name) {
    ::ndk::SpAIBinder binder(AServiceManager_checkService(service_name));
    if (binder.get() != nullptr) {
        return binder;
    }
    if (AServiceManager_isDeclared(service_name)) {
        for (int i = 0; i < 15; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            binder.set(AServiceManager_checkService(service_name));
            if (binder.get() != nullptr) {
                return binder;
            }
        }
    }
    return {};
}

struct WireKeyParam {
    int32_t tag = 0;
    int32_t val_tag = 0;
    int32_t int_val = 0;
    std::vector<uint8_t> blob_val;

    binder_status_t writeToParcel(AParcel* parcel) const {
        int32_t start_pos = AParcel_getDataPosition(parcel);
        binder_status_t st = AParcel_writeInt32(parcel, 0);
        if (st != STATUS_OK) return st;

        st = AParcel_writeInt32(parcel, tag);
        if (st != STATUS_OK) return st;

        // KeyParameterValue is an AIDL union parcelable, so AParcel_writeData writes
        // a 1-int32 non-null marker before the union discriminator tag.
        st = AParcel_writeInt32(parcel, 1);
        if (st != STATUS_OK) return st;

        st = AParcel_writeInt32(parcel, val_tag);
        if (st != STATUS_OK) return st;

        if (val_tag == kValTagBlob) {
            st = ::ndk::AParcel_writeData(parcel, blob_val);
        } else {
            st = AParcel_writeInt32(parcel, int_val);
        }
        if (st != STATUS_OK) return st;

        int32_t end_pos = AParcel_getDataPosition(parcel);
        AParcel_setDataPosition(parcel, start_pos);
        AParcel_writeInt32(parcel, end_pos - start_pos);
        AParcel_setDataPosition(parcel, end_pos);
        return STATUS_OK;
    }

    static WireKeyParam MakeInt(int32_t tag, int32_t val_tag, int32_t v) {
        WireKeyParam p;
        p.tag = tag;
        p.val_tag = val_tag;
        p.int_val = v;
        return p;
    }

    static WireKeyParam MakeBlob(int32_t tag, const std::vector<uint8_t>& blob) {
        WireKeyParam p;
        p.tag = tag;
        p.val_tag = kValTagBlob;
        p.blob_val = blob;
        return p;
    }
};

binder_status_t WriteKeyParamVector(AParcel* parcel, const std::vector<WireKeyParam>& params) {
    binder_status_t st = AParcel_writeInt32(parcel, static_cast<int32_t>(params.size()));
    if (st != STATUS_OK) return st;
    for (const auto& p : params) {
        // AIDL parcelable array elements have a 1-int32 non-null marker followed by the parcelable.
        st = AParcel_writeInt32(parcel, 1);
        if (st != STATUS_OK) return st;
        st = p.writeToParcel(parcel);
        if (st != STATUS_OK) return st;
    }
    return STATUS_OK;
}

binder_status_t WriteKeyDescriptor(AParcel* parcel, int32_t domain, int64_t nspace,
                                   const std::optional<std::string>& alias,
                                   const std::optional<std::vector<uint8_t>>& blob) {
    // KeyDescriptor is an AIDL structured parcelable; AParcel_writeData prefixes it with
    // a 1-int32 non-null marker before the length-prefixed parcelable body.
    binder_status_t st = AParcel_writeInt32(parcel, 1);
    if (st != STATUS_OK) return st;

    int32_t start_pos = AParcel_getDataPosition(parcel);
    st = AParcel_writeInt32(parcel, 0);
    if (st != STATUS_OK) return st;

    st = AParcel_writeInt32(parcel, domain);
    if (st != STATUS_OK) return st;

    st = AParcel_writeInt64(parcel, nspace);
    if (st != STATUS_OK) return st;

    st = ::ndk::AParcel_writeNullableData(parcel, alias);
    if (st != STATUS_OK) return st;

    st = ::ndk::AParcel_writeNullableData(parcel, blob);
    if (st != STATUS_OK) return st;

    int32_t end_pos = AParcel_getDataPosition(parcel);
    AParcel_setDataPosition(parcel, start_pos);
    AParcel_writeInt32(parcel, end_pos - start_pos);
    AParcel_setDataPosition(parcel, end_pos);
    return STATUS_OK;
}

// Skips one AIDL structured parcelable (reads its length prefix and advances past it).
binder_status_t SkipParcelable(const AParcel* parcel) {
    int32_t start_pos = AParcel_getDataPosition(parcel);
    int32_t size = 0;
    binder_status_t st = AParcel_readInt32(parcel, &size);
    if (st != STATUS_OK) return st;
    if (size < 4 || start_pos > INT32_MAX - size) return STATUS_BAD_VALUE;
    return AParcel_setDataPosition(parcel, start_pos + size);
}

// Skips an array of AIDL structured parcelables (count + count nullable parcelables).
binder_status_t SkipParcelableArray(const AParcel* parcel) {
    int32_t count = 0;
    binder_status_t st = AParcel_readInt32(parcel, &count);
    if (st != STATUS_OK) return st;
    if (count < 0) return STATUS_OK;  // null array
    for (int32_t i = 0; i < count; ++i) {
        int32_t non_null = 0;
        st = AParcel_readInt32(parcel, &non_null);
        if (st != STATUS_OK) return st;
        if (non_null != 0) {
            st = SkipParcelable(parcel);
            if (st != STATUS_OK) return st;
        }
    }
    return STATUS_OK;
}

std::string FormatAStatusError(const ::ndk::ScopedAStatus& status, const char* op) {
    if (status.getExceptionCode() == EX_SERVICE_SPECIFIC) {
        return StringPrintf("%s failed: service error %d (%s)", op,
                            status.getServiceSpecificError(),
                            status.getMessage() ? status.getMessage() : "");
    }
    return StringPrintf("%s failed: exception=%d status=%d", op, status.getExceptionCode(),
                        status.getStatus());
}

void AbortOperation(AIBinder* op_binder, uint32_t tx_abort) {
    if (!op_binder) return;
    ::ndk::ScopedAParcel in, out;
    if (AIBinder_prepareTransaction(op_binder, in.getR()) == STATUS_OK) {
        AParcel_markSensitive(in.get());
        AIBinder_transact(op_binder, tx_abort, in.getR(), out.getR(), FLAG_CLEAR_BUF);
    }
}

bool RunKeystore2Operation(AIBinder* op_binder, const std::vector<uint8_t>& input,
                           KeyBuffer* out_plaintext, std::string* err_out) {
    if (!AssociateBinderClass(op_binder, ClazzKeystoreOperation(), kDescKeystoreOperation)) {
        if (err_out) *err_out = "Failed to associate IKeystoreOperation binder class";
        return false;
    }

    out_plaintext->clear();
    size_t offset = 0;
    while (offset < input.size()) {
        size_t chunk_len = std::min(input.size() - offset, kUpdateChunkMax);
        std::vector<uint8_t> chunk(input.begin() + offset, input.begin() + offset + chunk_len);
        offset += chunk_len;

        ::ndk::ScopedAParcel in, out;
        ::ndk::ScopedAStatus status;
        binder_status_t st = AIBinder_prepareTransaction(op_binder, in.getR());
        if (st == STATUS_OK) {
            AParcel_markSensitive(in.get());
            st = ::ndk::AParcel_writeData(in.get(), chunk);
        }
        WipeMemory(chunk.data(), chunk.size());
        if (st != STATUS_OK) {
            AbortOperation(op_binder, kTxKs2OpAbort);
            if (err_out) *err_out = StringPrintf("KeystoreOperation::update write failed: %d", st);
            return false;
        }

        st = AIBinder_transact(op_binder, kTxKs2OpUpdate, in.getR(), out.getR(), FLAG_CLEAR_BUF);
        if (st != STATUS_OK ||
            (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
            AbortOperation(op_binder, kTxKs2OpAbort);
            if (err_out) *err_out = StringPrintf("KeystoreOperation::update transact failed: %d", st);
            return false;
        }
        if (!status.isOk()) {
            if (err_out) *err_out = FormatAStatusError(status, "KeystoreOperation::update");
            return false;
        }
        std::optional<std::vector<uint8_t>> out_chunk;
        st = ::ndk::AParcel_readNullableData(out.get(), &out_chunk);
        if (st != STATUS_OK) {
            AbortOperation(op_binder, kTxKs2OpAbort);
            if (err_out) *err_out = StringPrintf("KeystoreOperation::update read failed: %d", st);
            return false;
        }
        if (out_chunk.has_value()) {
            out_plaintext->insert(out_plaintext->end(), out_chunk->begin(), out_chunk->end());
            WipeMemory(out_chunk->data(), out_chunk->size());
        }
    }

    // finish(nullopt, nullopt)
    ::ndk::ScopedAParcel in, out;
    ::ndk::ScopedAStatus status;
    std::optional<std::vector<uint8_t>> null_vec = std::nullopt;
    binder_status_t st = AIBinder_prepareTransaction(op_binder, in.getR());
    if (st == STATUS_OK) {
        AParcel_markSensitive(in.get());
        st = ::ndk::AParcel_writeNullableData(in.get(), null_vec);
    }
    if (st == STATUS_OK) st = ::ndk::AParcel_writeNullableData(in.get(), null_vec);
    if (st != STATUS_OK) {
        AbortOperation(op_binder, kTxKs2OpAbort);
        if (err_out) *err_out = StringPrintf("KeystoreOperation::finish write failed: %d", st);
        return false;
    }

    st = AIBinder_transact(op_binder, kTxKs2OpFinish, in.getR(), out.getR(), FLAG_CLEAR_BUF);
    if (st != STATUS_OK ||
        (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("KeystoreOperation::finish transact failed: %d", st);
        return false;
    }
    if (!status.isOk()) {
        if (err_out) *err_out = FormatAStatusError(status, "KeystoreOperation::finish");
        return false;
    }
    std::optional<std::vector<uint8_t>> final_chunk;
    st = ::ndk::AParcel_readNullableData(out.get(), &final_chunk);
    if (st != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("KeystoreOperation::finish read failed: %d", st);
        return false;
    }
    if (final_chunk.has_value()) {
        out_plaintext->insert(out_plaintext->end(), final_chunk->begin(), final_chunk->end());
        WipeMemory(final_chunk->data(), final_chunk->size());
    }
    return true;
}

bool RunKeyMintOperation(AIBinder* op_binder, const std::vector<uint8_t>& input,
                         KeyBuffer* out_plaintext, std::string* err_out) {
    if (!AssociateBinderClass(op_binder, ClazzKeyMintOperation(), kDescKeyMintOperation)) {
        if (err_out) *err_out = "Failed to associate IKeyMintOperation binder class";
        return false;
    }

    out_plaintext->clear();
    size_t offset = 0;
    while (offset < input.size()) {
        size_t chunk_len = std::min(input.size() - offset, kUpdateChunkMax);
        std::vector<uint8_t> chunk(input.begin() + offset, input.begin() + offset + chunk_len);
        offset += chunk_len;

        ::ndk::ScopedAParcel in, out;
        ::ndk::ScopedAStatus status;
        binder_status_t st = AIBinder_prepareTransaction(op_binder, in.getR());
        if (st == STATUS_OK) {
            AParcel_markSensitive(in.get());
            st = ::ndk::AParcel_writeData(in.get(), chunk);
        }
        WipeMemory(chunk.data(), chunk.size());
        // nullable authToken = null (0), nullable timeStampToken = null (0)
        if (st == STATUS_OK) st = AParcel_writeInt32(in.get(), 0);
        if (st == STATUS_OK) st = AParcel_writeInt32(in.get(), 0);
        if (st != STATUS_OK) {
            AbortOperation(op_binder, kTxKmOpAbort);
            if (err_out) *err_out = StringPrintf("KeyMintOperation::update write failed: %d", st);
            return false;
        }

        st = AIBinder_transact(op_binder, kTxKmOpUpdate, in.getR(), out.getR(), FLAG_CLEAR_BUF);
        if (st != STATUS_OK ||
            (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
            AbortOperation(op_binder, kTxKmOpAbort);
            if (err_out) *err_out = StringPrintf("KeyMintOperation::update transact failed: %d", st);
            return false;
        }
        if (!status.isOk()) {
            if (err_out) *err_out = FormatAStatusError(status, "KeyMintOperation::update");
            return false;
        }
        std::vector<uint8_t> out_chunk;
        st = ::ndk::AParcel_readData(out.get(), &out_chunk);
        if (st != STATUS_OK) {
            AbortOperation(op_binder, kTxKmOpAbort);
            if (err_out) *err_out = StringPrintf("KeyMintOperation::update read failed: %d", st);
            return false;
        }
        out_plaintext->insert(out_plaintext->end(), out_chunk.begin(), out_chunk.end());
        WipeMemory(out_chunk.data(), out_chunk.size());
    }

    // finish(null, null, null, null, null)
    ::ndk::ScopedAParcel in, out;
    ::ndk::ScopedAStatus status;
    std::optional<std::vector<uint8_t>> null_vec = std::nullopt;
    binder_status_t st = AIBinder_prepareTransaction(op_binder, in.getR());
    if (st == STATUS_OK) {
        AParcel_markSensitive(in.get());
        st = ::ndk::AParcel_writeNullableData(in.get(), null_vec);       // in_input
    }
    if (st == STATUS_OK) st = ::ndk::AParcel_writeNullableData(in.get(), null_vec);  // in_signature
    if (st == STATUS_OK) st = AParcel_writeInt32(in.get(), 0);  // in_authToken = null
    if (st == STATUS_OK) st = AParcel_writeInt32(in.get(), 0);  // in_timestampToken = null
    if (st == STATUS_OK) st = ::ndk::AParcel_writeNullableData(in.get(), null_vec);  // in_confirmationToken
    if (st != STATUS_OK) {
        AbortOperation(op_binder, kTxKmOpAbort);
        if (err_out) *err_out = StringPrintf("KeyMintOperation::finish write failed: %d", st);
        return false;
    }

    st = AIBinder_transact(op_binder, kTxKmOpFinish, in.getR(), out.getR(), FLAG_CLEAR_BUF);
    if (st != STATUS_OK ||
        (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("KeyMintOperation::finish transact failed: %d", st);
        return false;
    }
    if (!status.isOk()) {
        if (err_out) *err_out = FormatAStatusError(status, "KeyMintOperation::finish");
        return false;
    }
    std::vector<uint8_t> final_chunk;
    st = ::ndk::AParcel_readData(out.get(), &final_chunk);
    if (st != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("KeyMintOperation::finish read failed: %d", st);
        return false;
    }
    out_plaintext->insert(out_plaintext->end(), final_chunk.begin(), final_chunk.end());
    WipeMemory(final_chunk.data(), final_chunk.size());
    return true;
}

}  // namespace

CryptoHalClient::~CryptoHalClient() {
    if (binder_handle_) {
        AIBinder_decStrong(static_cast<AIBinder*>(binder_handle_));
        binder_handle_ = nullptr;
    }
}

const char* CryptoHalClient::backend_name() const {
    switch (backend_) {
        case Backend::kKeystore2:
            return "Keystore2";
        case Backend::kKeyMintDirect:
            return "KeyMint HAL";
        case Backend::kNone:
        default:
            return "None";
    }
}

bool CryptoHalClient::ConnectKeystore2() {
    auto ks_binder = CheckServiceQuick(kKeystore2ServiceName);
    if (!ks_binder.get()) return false;
    if (!AssociateBinderClass(ks_binder.get(), ClazzKeystoreService(), kDescKeystoreService)) {
        return false;
    }

    ::ndk::ScopedAParcel in, out;
    ::ndk::ScopedAStatus status;
    binder_status_t st = AIBinder_prepareTransaction(ks_binder.get(), in.getR());
    if (st == STATUS_OK) st = AParcel_writeInt32(in.get(), kSecurityLevelTee);
    if (st != STATUS_OK) return false;

    st = AIBinder_transact(ks_binder.get(), kTxKs2GetSecurityLevel, in.getR(), out.getR(), 0);
    if (st != STATUS_OK ||
        (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK || !status.isOk()) {
        return false;
    }

    ::ndk::SpAIBinder sec_level;
    st = AParcel_readStrongBinder(out.get(), sec_level.getR());
    if (st != STATUS_OK || !sec_level.get()) return false;
    if (!AssociateBinderClass(sec_level.get(), ClazzKeystoreSecurityLevel(),
                              kDescKeystoreSecurityLevel)) {
        return false;
    }

    AIBinder* raw = sec_level.get();
    AIBinder_incStrong(raw);
    binder_handle_ = raw;
    backend_ = Backend::kKeystore2;
    LOG(INFO) << "Connected to Keystore2 TEE security level";
    return true;
}

bool CryptoHalClient::ConnectKeyMintDirect() {
    auto km_binder = CheckServiceQuick(kKeyMintDeviceServiceName);
    if (!km_binder.get()) return false;
    if (!AssociateBinderClass(km_binder.get(), ClazzKeyMintDevice(), kDescKeyMintDevice)) {
        return false;
    }
    AIBinder* raw = km_binder.get();
    AIBinder_incStrong(raw);
    binder_handle_ = raw;
    backend_ = Backend::kKeyMintDirect;
    LOG(INFO) << "Connected directly to KeyMint HAL (" << kKeyMintDeviceServiceName << ")";
    return true;
}

bool CryptoHalClient::Connect(std::string* err_out) {
    if (binder_handle_) {
        AIBinder_decStrong(static_cast<AIBinder*>(binder_handle_));
        binder_handle_ = nullptr;
        backend_ = Backend::kNone;
    }

    if (ConnectKeystore2()) return true;
    if (ConnectKeyMintDirect()) return true;

    if (err_out) {
        *err_out =
            "Neither Keystore2 nor KeyMint HAL (IKeyMintDevice/default) is running in recovery";
    }
    return false;
}

bool CryptoHalClient::DecryptKeyBlob(const std::vector<uint8_t>& key_blob,
                                     const std::vector<uint8_t>& app_id,
                                     const std::vector<uint8_t>& nonce,
                                     const std::vector<uint8_t>& ciphertext_and_tag,
                                     KeyBuffer* out_plaintext,
                                     std::string* err_out) {
    if (!binder_handle_ || backend_ == Backend::kNone) {
        if (err_out) *err_out = "Crypto HAL not connected";
        return false;
    }

    AIBinder* svc = static_cast<AIBinder*>(binder_handle_);

    if (backend_ == Backend::kKeystore2) {
        std::vector<WireKeyParam> params;
        params.push_back(WireKeyParam::MakeInt(kTagBlockMode, kValTagBlockMode, kBlockModeGcm));
        params.push_back(WireKeyParam::MakeInt(kTagPadding, kValTagPaddingMode, kPaddingNone));
        params.push_back(WireKeyParam::MakeInt(kTagMacLength, kValTagInteger, 128));
        params.push_back(WireKeyParam::MakeBlob(kTagApplicationId, app_id));
        params.push_back(WireKeyParam::MakeBlob(kTagNonce, nonce));
        params.push_back(WireKeyParam::MakeInt(kTagPurpose, kValTagKeyPurpose, kPurposeDecrypt));

        ::ndk::ScopedAParcel in, out;
        ::ndk::ScopedAStatus status;
        binder_status_t st = AIBinder_prepareTransaction(svc, in.getR());
        if (st == STATUS_OK) {
            AParcel_markSensitive(in.get());
            st = WriteKeyDescriptor(in.get(), kDomainBlob, kVoldNamespace, std::nullopt, key_blob);
        }
        if (st == STATUS_OK) st = WriteKeyParamVector(in.get(), params);
        if (st == STATUS_OK) st = AParcel_writeBool(in.get(), true /* forced */);
        if (st != STATUS_OK) {
            if (err_out) *err_out = StringPrintf("Keystore2 createOperation write failed: %d", st);
            return false;
        }

        st = AIBinder_transact(svc, kTxKs2SecCreateOperation, in.getR(), out.getR(),
                               FLAG_CLEAR_BUF);
        if (st != STATUS_OK ||
            (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
            if (err_out)
                *err_out = StringPrintf("Keystore2 createOperation transact failed: %d", st);
            return false;
        }
        if (!status.isOk()) {
            if (err_out) *err_out = FormatAStatusError(status, "Keystore2::createOperation");
            return false;
        }

        // Parse CreateOperationResponse parcelable: first field is iOperation (StrongBinder).
        int32_t non_null = 0;
        st = AParcel_readInt32(out.get(), &non_null);
        if (st != STATUS_OK || non_null == 0) {
            if (err_out) *err_out = "Keystore2 createOperation returned null response";
            return false;
        }
        int32_t start_pos = AParcel_getDataPosition(out.get());
        int32_t psize = 0;
        st = AParcel_readInt32(out.get(), &psize);
        if (st != STATUS_OK || psize < 4) {
            if (err_out) *err_out = "Malformed CreateOperationResponse";
            return false;
        }
        ::ndk::SpAIBinder op_binder;
        st = AParcel_readStrongBinder(out.get(), op_binder.getR());
        AParcel_setDataPosition(out.get(), start_pos + psize);
        if (st != STATUS_OK || !op_binder.get()) {
            if (err_out) *err_out = "Keystore2 createOperation returned null IKeystoreOperation";
            return false;
        }

        return RunKeystore2Operation(op_binder.get(), ciphertext_and_tag, out_plaintext, err_out);
    }

    // Direct KeyMint HAL path: IKeyMintDevice::begin(DECRYPT, keyBlob, params, nullAuthToken)
    std::vector<WireKeyParam> params;
    params.push_back(WireKeyParam::MakeInt(kTagBlockMode, kValTagBlockMode, kBlockModeGcm));
    params.push_back(WireKeyParam::MakeInt(kTagPadding, kValTagPaddingMode, kPaddingNone));
    params.push_back(WireKeyParam::MakeInt(kTagMacLength, kValTagInteger, 128));
    params.push_back(WireKeyParam::MakeBlob(kTagApplicationId, app_id));
    params.push_back(WireKeyParam::MakeBlob(kTagNonce, nonce));

    ::ndk::ScopedAParcel in, out;
    ::ndk::ScopedAStatus status;
    binder_status_t st = AIBinder_prepareTransaction(svc, in.getR());
    if (st == STATUS_OK) {
        AParcel_markSensitive(in.get());
        st = AParcel_writeInt32(in.get(), kPurposeDecrypt);
    }
    if (st == STATUS_OK) st = ::ndk::AParcel_writeData(in.get(), key_blob);
    if (st == STATUS_OK) st = WriteKeyParamVector(in.get(), params);
    if (st == STATUS_OK) st = AParcel_writeInt32(in.get(), 0);  // authToken = null
    if (st != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("KeyMint::begin write failed: %d", st);
        return false;
    }

    st = AIBinder_transact(svc, kTxKmBegin, in.getR(), out.getR(), FLAG_CLEAR_BUF);
    if (st != STATUS_OK ||
        (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("KeyMint::begin transact failed: %d", st);
        return false;
    }
    if (!status.isOk()) {
        if (err_out) *err_out = FormatAStatusError(status, "KeyMint::begin");
        return false;
    }

    // Parse BeginResult parcelable: { int64 challenge; KeyParameter[] params; IKeyMintOperation op; }
    int32_t non_null = 0;
    st = AParcel_readInt32(out.get(), &non_null);
    if (st != STATUS_OK || non_null == 0) {
        if (err_out) *err_out = "KeyMint::begin returned null BeginResult";
        return false;
    }
    int32_t start_pos = AParcel_getDataPosition(out.get());
    int32_t psize = 0;
    st = AParcel_readInt32(out.get(), &psize);
    if (st != STATUS_OK || psize < 4) {
        if (err_out) *err_out = "Malformed BeginResult";
        return false;
    }
    int64_t challenge = 0;
    st = AParcel_readInt64(out.get(), &challenge);
    if (st == STATUS_OK) st = SkipParcelableArray(out.get());
    ::ndk::SpAIBinder op_binder;
    if (st == STATUS_OK) st = AParcel_readStrongBinder(out.get(), op_binder.getR());
    AParcel_setDataPosition(out.get(), start_pos + psize);
    if (st != STATUS_OK || !op_binder.get()) {
        if (err_out) *err_out = "KeyMint::begin returned null operation handle";
        return false;
    }

    return RunKeyMintOperation(op_binder.get(), ciphertext_and_tag, out_plaintext, err_out);
}

bool CryptoHalClient::ConvertStorageKeyToEphemeral(const KeyBuffer& storage_key_blob,
                                                   KeyBuffer* out_ephemeral_key,
                                                   std::string* err_out) {
    if (!binder_handle_ || backend_ == Backend::kNone) {
        if (err_out) *err_out = "Crypto HAL not connected";
        return false;
    }

    AIBinder* svc = static_cast<AIBinder*>(binder_handle_);
    std::vector<uint8_t> blob(storage_key_blob.begin(), storage_key_blob.end());

    ::ndk::ScopedAParcel in, out;
    ::ndk::ScopedAStatus status;
    binder_status_t st = AIBinder_prepareTransaction(svc, in.getR());
    if (st == STATUS_OK) {
        AParcel_markSensitive(in.get());
        if (backend_ == Backend::kKeystore2) {
            st = WriteKeyDescriptor(in.get(), kDomainBlob, kVoldNamespace, std::nullopt, blob);
        } else {
            st = ::ndk::AParcel_writeData(in.get(), blob);
        }
    }
    WipeMemory(blob.data(), blob.size());
    if (st != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("convertStorageKeyToEphemeral write failed: %d", st);
        return false;
    }

    uint32_t tx = (backend_ == Backend::kKeystore2) ? kTxKs2SecConvertStorageKey
                                                    : kTxKmConvertStorageKey;
    st = AIBinder_transact(svc, tx, in.getR(), out.getR(), FLAG_CLEAR_BUF);
    if (st != STATUS_OK ||
        (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
        if (err_out)
            *err_out = StringPrintf("convertStorageKeyToEphemeral transact failed: %d", st);
        return false;
    }
    if (!status.isOk()) {
        if (err_out) *err_out = FormatAStatusError(status, "convertStorageKeyToEphemeral");
        return false;
    }

    std::vector<uint8_t> eph;
    if (backend_ == Backend::kKeystore2) {
        // EphemeralStorageKeyResponse parcelable: { byte[] ephemeralKey; @nullable byte[] upgradedBlob; }
        int32_t non_null = 0;
        st = AParcel_readInt32(out.get(), &non_null);
        if (st != STATUS_OK || non_null == 0) {
            if (err_out) *err_out = "Null EphemeralStorageKeyResponse";
            return false;
        }
        int32_t start_pos = AParcel_getDataPosition(out.get());
        int32_t psize = 0;
        st = AParcel_readInt32(out.get(), &psize);
        if (st == STATUS_OK) st = ::ndk::AParcel_readData(out.get(), &eph);
        if (st == STATUS_OK && psize >= 4) {
            AParcel_setDataPosition(out.get(), start_pos + psize);
        }
    } else {
        st = ::ndk::AParcel_readData(out.get(), &eph);
    }

    if (st != STATUS_OK || eph.empty()) {
        WipeMemory(eph.data(), eph.size());
        if (err_out) *err_out = StringPrintf("Failed to read ephemeral storage key: %d", st);
        return false;
    }

    out_ephemeral_key->assign(eph.begin(), eph.end());
    WipeMemory(eph.data(), eph.size());
    return true;
}

bool CryptoHalClient::DecryptLocksettingsAliasKey(const std::string& alias,
                                                  const std::vector<uint8_t>& nonce,
                                                  const std::vector<uint8_t>& ciphertext_and_tag,
                                                  KeyBuffer* out_plaintext,
                                                  std::string* err_out) {
    if (backend_ != Backend::kKeystore2 || !binder_handle_) {
        if (err_out) {
            *err_out =
                "Keystore2 is not running in recovery (required to unwrap locksettings protector key)";
        }
        return false;
    }

    AIBinder* svc = static_cast<AIBinder*>(binder_handle_);
    std::vector<WireKeyParam> params;
    params.push_back(WireKeyParam::MakeInt(kTagBlockMode, kValTagBlockMode, kBlockModeGcm));
    params.push_back(WireKeyParam::MakeInt(kTagPadding, kValTagPaddingMode, kPaddingNone));
    params.push_back(WireKeyParam::MakeInt(kTagMacLength, kValTagInteger, 128));
    params.push_back(WireKeyParam::MakeBlob(kTagNonce, nonce));
    params.push_back(WireKeyParam::MakeInt(kTagPurpose, kValTagKeyPurpose, kPurposeDecrypt));

    ::ndk::ScopedAParcel in, out;
    ::ndk::ScopedAStatus status;
    binder_status_t st = AIBinder_prepareTransaction(svc, in.getR());
    if (st == STATUS_OK) {
        AParcel_markSensitive(in.get());
        st = WriteKeyDescriptor(in.get(), kDomainSelinux, kLocksettingsNamespace, alias,
                                std::nullopt);
    }
    if (st == STATUS_OK) st = WriteKeyParamVector(in.get(), params);
    if (st == STATUS_OK) st = AParcel_writeBool(in.get(), true /* forced */);
    if (st != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("Keystore2 locksettings op write failed: %d", st);
        return false;
    }

    st = AIBinder_transact(svc, kTxKs2SecCreateOperation, in.getR(), out.getR(), FLAG_CLEAR_BUF);
    if (st != STATUS_OK ||
        (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
        if (err_out) *err_out = StringPrintf("Keystore2 locksettings op transact failed: %d", st);
        return false;
    }
    if (!status.isOk()) {
        if (err_out) *err_out = FormatAStatusError(status, "Keystore2::createOperation(locksettings)");
        return false;
    }

    int32_t non_null = 0;
    st = AParcel_readInt32(out.get(), &non_null);
    if (st != STATUS_OK || non_null == 0) {
        if (err_out) *err_out = "Null CreateOperationResponse for locksettings key";
        return false;
    }
    int32_t start_pos = AParcel_getDataPosition(out.get());
    int32_t psize = 0;
    st = AParcel_readInt32(out.get(), &psize);
    ::ndk::SpAIBinder op_binder;
    if (st == STATUS_OK) st = AParcel_readStrongBinder(out.get(), op_binder.getR());
    if (psize >= 4) AParcel_setDataPosition(out.get(), start_pos + psize);
    if (st != STATUS_OK || !op_binder.get()) {
        if (err_out) *err_out = "Null IKeystoreOperation for locksettings key";
        return false;
    }

    return RunKeystore2Operation(op_binder.get(), ciphertext_and_tag, out_plaintext, err_out);
}

CryptoHalClient::WeaverResult CryptoHalClient::WeaverRead(
    int32_t slot_id, const std::vector<uint8_t>& key_64_bytes) {
    WeaverResult res;
    auto weaver = CheckServiceQuick(kWeaverServiceName);
    if (!weaver.get()) {
        res.hal_available = false;
        res.error = "Weaver HAL (android.hardware.weaver.IWeaver/default) is not running in recovery";
        return res;
    }
    if (!AssociateBinderClass(weaver.get(), ClazzWeaver(), kDescWeaver)) {
        res.hal_available = false;
        res.error = "Failed to associate IWeaver binder class";
        return res;
    }
    res.hal_available = true;

    // 1. getConfig() -> WeaverConfig { int32 slots; int32 keySize; int32 valueSize; }
    int32_t key_size = 16;
    {
        ::ndk::ScopedAParcel in, out;
        ::ndk::ScopedAStatus status;
        binder_status_t st = AIBinder_prepareTransaction(weaver.get(), in.getR());
        if (st == STATUS_OK) {
            st = AIBinder_transact(weaver.get(), kTxWeaverGetConfig, in.getR(), out.getR(), 0);
        }
        if (st == STATUS_OK && AParcel_readStatusHeader(out.get(), status.getR()) == STATUS_OK &&
            status.isOk()) {
            int32_t non_null = 0;
            if (AParcel_readInt32(out.get(), &non_null) == STATUS_OK && non_null != 0) {
                int32_t start_pos = AParcel_getDataPosition(out.get());
                int32_t psize = 0;
                int32_t slots = 0;
                if (AParcel_readInt32(out.get(), &psize) == STATUS_OK &&
                    AParcel_readInt32(out.get(), &slots) == STATUS_OK &&
                    AParcel_readInt32(out.get(), &key_size) == STATUS_OK) {
                    if (key_size <= 0 || static_cast<size_t>(key_size) > key_64_bytes.size()) {
                        key_size = 16;
                    }
                }
                if (psize >= 4) AParcel_setDataPosition(out.get(), start_pos + psize);
            }
        }
    }

    std::vector<uint8_t> weaver_key(key_64_bytes.begin(),
                                    key_64_bytes.begin() +
                                        std::min<size_t>(key_64_bytes.size(), key_size));

    // 2. read(slotId, weaverKey) -> WeaverReadResponse { int64 timeout; byte[] value; int32 status; }
    ::ndk::ScopedAParcel in, out;
    ::ndk::ScopedAStatus status;
    binder_status_t st = AIBinder_prepareTransaction(weaver.get(), in.getR());
    if (st == STATUS_OK) {
        AParcel_markSensitive(in.get());
        st = AParcel_writeInt32(in.get(), slot_id);
    }
    if (st == STATUS_OK) st = ::ndk::AParcel_writeData(in.get(), weaver_key);
    WipeMemory(weaver_key.data(), weaver_key.size());
    if (st != STATUS_OK) {
        res.error = StringPrintf("IWeaver::read write failed: %d", st);
        return res;
    }

    st = AIBinder_transact(weaver.get(), kTxWeaverRead, in.getR(), out.getR(), FLAG_CLEAR_BUF);
    if (st != STATUS_OK ||
        (st = AParcel_readStatusHeader(out.get(), status.getR())) != STATUS_OK) {
        res.error = StringPrintf("IWeaver::read transact failed: %d", st);
        return res;
    }
    if (!status.isOk()) {
        res.error = FormatAStatusError(status, "IWeaver::read");
        return res;
    }

    int32_t non_null = 0;
    st = AParcel_readInt32(out.get(), &non_null);
    if (st != STATUS_OK || non_null == 0) {
        res.error = "IWeaver::read returned null WeaverReadResponse";
        return res;
    }
    int32_t start_pos = AParcel_getDataPosition(out.get());
    int32_t psize = 0;
    std::vector<uint8_t> val;
    st = AParcel_readInt32(out.get(), &psize);
    if (st == STATUS_OK) st = AParcel_readInt64(out.get(), &res.timeout_ms);
    if (st == STATUS_OK) st = ::ndk::AParcel_readData(out.get(), &val);
    if (st == STATUS_OK) st = AParcel_readInt32(out.get(), &res.status);
    if (psize >= 4) AParcel_setDataPosition(out.get(), start_pos + psize);
    if (st != STATUS_OK) {
        WipeMemory(val.data(), val.size());
        res.error = StringPrintf("Failed to parse WeaverReadResponse: %d", st);
        return res;
    }

    res.value.assign(val.begin(), val.end());
    WipeMemory(val.data(), val.size());
    return res;
}

}  // namespace recovery_decrypt
}  // namespace android
