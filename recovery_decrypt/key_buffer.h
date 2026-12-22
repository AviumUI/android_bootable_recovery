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

#include <string.h>

#include <cstdint>
#include <memory>
#include <string>
#include <type_traits>
#include <vector>

namespace android {
namespace recovery_decrypt {

inline void WipeMemory(void* ptr, size_t len) {
    if (ptr != nullptr && len > 0) {
        memset_explicit(ptr, 0, len);
    }
}

template <typename T>
class ZeroingAllocator : public std::allocator<T> {
  public:
    using value_type = T;
    using size_type = std::size_t;

    ZeroingAllocator() noexcept = default;
    template <typename U>
    ZeroingAllocator(const ZeroingAllocator<U>&) noexcept {}

    void deallocate(T* p, size_type n) noexcept {
        WipeMemory(p, n * sizeof(T));
        std::allocator<T>::deallocate(p, n);
    }

    template <typename U>
    struct rebind {
        using other = ZeroingAllocator<U>;
    };
};

template <typename T, typename U>
bool operator==(const ZeroingAllocator<T>&, const ZeroingAllocator<U>&) noexcept {
    return true;
}

template <typename T, typename U>
bool operator!=(const ZeroingAllocator<T>&, const ZeroingAllocator<U>&) noexcept {
    return false;
}

using KeyBuffer = std::vector<uint8_t, ZeroingAllocator<uint8_t>>;

// RAII wrapper for sensitive strings (passwords, hex keys, secrets) wiped on destruction.
class SecureString {
  public:
    SecureString() = default;
    explicit SecureString(std::string&& s) : data_(std::move(s)) {}
    explicit SecureString(const std::string& s) : data_(s) {}
    SecureString(const char* ptr, size_t len) : data_(ptr, len) {}

    SecureString(SecureString&& other) noexcept : data_(std::move(other.data_)) {
        other.Clear();
    }
    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            Clear();
            data_ = std::move(other.data_);
            other.Clear();
        }
        return *this;
    }

    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    ~SecureString() { Clear(); }

    void Clear() {
        if (!data_.empty()) {
            WipeMemory(data_.data(), data_.size());
            data_.clear();
        }
    }

    std::string& mutable_str() { return data_; }
    const std::string& str() const { return data_; }
    const char* data() const { return data_.data(); }
    size_t size() const { return data_.size(); }
    bool empty() const { return data_.empty(); }

  private:
    std::string data_;
};

// RAII scope guard to wipe a plain std::string on scope exit.
class ScopedStringWiper {
  public:
    explicit ScopedStringWiper(std::string* target) : target_(target) {}
    ~ScopedStringWiper() {
        if (target_ != nullptr && !target_->empty()) {
            WipeMemory(target_->data(), target_->size());
            target_->clear();
        }
    }

  private:
    std::string* target_;
};

}  // namespace recovery_decrypt
}  // namespace android
