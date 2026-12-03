#pragma once
#include <cstdint>
#include <string>

namespace wh {

// Either a Win32 error code or an NTSTATUS. Ok() covers both (NTSTATUS >= 0 is success).
struct Status {
    uint32_t code = 0;
    bool isNt = false;

    constexpr bool Ok() const noexcept { return isNt ? static_cast<int32_t>(code) >= 0 : code == 0; }
    constexpr bool Failed() const noexcept { return !Ok(); }

    std::wstring Hex() const;       // "0xC0000005" / "0x00000005"
    std::wstring Message() const;   // readable text, falls back to Hex()
    uint32_t ToWin32() const noexcept;

    static constexpr Status None() noexcept { return Status{}; }
    static Status FromWin32(uint32_t errorCode) noexcept { return Status{errorCode, false}; }
    static Status FromNt(uint32_t ntstatus) noexcept { return Status{ntstatus, true}; }
};

std::wstring NtStatusMessage(uint32_t status);
std::wstring Win32ErrorMessage(uint32_t errorCode);
// HRESULT / trust status text; 'moduleName' lets FormatMessage look in a specific DLL first.
std::wstring HresultMessage(uint32_t hresult, const wchar_t* moduleName = nullptr);

}  // namespace wh
