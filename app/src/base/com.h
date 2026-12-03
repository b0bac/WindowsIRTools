#pragma once
#include <functional>
#include <thread>

#include "base/error.h"

namespace wh {

// Minimal COM smart pointer: releases on destruction, no exception handling.
template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    // Takes ownership of an already referenced pointer.
    explicit ComPtr(T* pointer) noexcept : pointer_(pointer) {}
    ~ComPtr() { Reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ComPtr(ComPtr&& other) noexcept : pointer_(other.Detach()) {}
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            Reset(other.Detach());
        }
        return *this;
    }

    T* Get() const noexcept { return pointer_; }
    T* operator->() const noexcept { return pointer_; }
    explicit operator bool() const noexcept { return pointer_ != nullptr; }

    // Address for an out parameter (CoCreateInstance, QueryInterface); releases the held pointer.
    T** operator&() noexcept {
        Reset();
        return &pointer_;
    }
    T* Detach() noexcept {
        T* pointer = pointer_;
        pointer_ = nullptr;
        return pointer;
    }
    void Reset(T* pointer = nullptr) noexcept {
        if (pointer_ != nullptr) {
            pointer_->Release();
        }
        pointer_ = pointer;
    }

private:
    T* pointer_ = nullptr;
};

// Initializes COM for the current scope (a worker thread typically) and balances the call.
class ComScope {
public:
    explicit ComScope(COINIT apartment = COINIT_MULTITHREADED) noexcept : result_(CoInitializeEx(nullptr, apartment)) {}
    ~ComScope() {
        if (SUCCEEDED(result_)) {
            CoUninitialize();  // balances S_OK and S_FALSE alike
        }
    }
    ComScope(const ComScope&) = delete;
    ComScope& operator=(const ComScope&) = delete;
    HRESULT result() const noexcept { return result_; }
    bool ok() const noexcept { return SUCCEEDED(result_); }

private:
    HRESULT result_;
};

// Runs 'work' in a multithreaded apartment: on the calling thread when it has no apartment
// yet or already an MTA, otherwise on a short-lived thread (the UI thread belongs to an STA).
inline Status InMtaApartment(const std::function<Status()>& work) {
    const ComScope scope;
    if (scope.ok()) {
        return work();
    }
    Status result = Status::FromWin32(static_cast<uint32_t>(scope.result()));
    std::thread([&result, &work] {
        const ComScope worker;
        if (worker.ok()) {
            result = work();
        }
    }).join();
    return result;
}

// Runs 'work' in a single-threaded apartment, which is what the shell's configuration
// components (the firewall, for instance) are written for. On a thread that belongs to the
// multithreaded apartment the work moves to a short-lived thread.
inline Status InStaApartment(const std::function<Status()>& work) {
    const ComScope scope(COINIT_APARTMENTTHREADED);
    if (scope.ok()) {
        return work();
    }
    Status result = Status::FromWin32(static_cast<uint32_t>(scope.result()));
    std::thread([&result, &work] {
        const ComScope worker(COINIT_APARTMENTTHREADED);
        if (worker.ok()) {
            result = work();
        }
    }).join();
    return result;
}

}  // namespace wh
