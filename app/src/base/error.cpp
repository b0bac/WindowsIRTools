#include "pch.h"
#include "base/error.h"
#include "base/string_util.h"

namespace wh {

namespace {

using RtlNtStatusToDosErrorFn = ULONG(NTAPI*)(LONG);

RtlNtStatusToDosErrorFn RtlNtStatusToDosError() noexcept {
    static RtlNtStatusToDosErrorFn fn = reinterpret_cast<RtlNtStatusToDosErrorFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlNtStatusToDosError"));
    return fn;
}

std::wstring MessageFrom(HMODULE module, uint32_t messageId) {
    wchar_t* text = nullptr;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS;
    if (module) {
        flags |= FORMAT_MESSAGE_FROM_HMODULE;
    } else {
        flags |= FORMAT_MESSAGE_FROM_SYSTEM;
    }
    const DWORD length = FormatMessageW(flags, module, messageId, 0, reinterpret_cast<LPWSTR>(&text), 0, nullptr);
    if (length == 0 || text == nullptr) {
        return std::wstring();
    }
    std::wstring out(text, length);
    LocalFree(text);
    while (!out.empty() && (iswspace(out.back()) || out.back() == L'.')) {
        out.pop_back();
    }
    return out;
}

}  // namespace

std::wstring Status::Hex() const {
    return Format(L"0x%08X", code);
}

std::wstring Status::Message() const {
    std::wstring text = isNt ? NtStatusMessage(code) : Win32ErrorMessage(code);
    return text.empty() ? Hex() : text;
}

uint32_t Status::ToWin32() const noexcept {
    if (!isNt) {
        return code;
    }
    const RtlNtStatusToDosErrorFn convert = RtlNtStatusToDosError();
    return convert ? convert(static_cast<LONG>(code)) : ERROR_GEN_FAILURE;
}

std::wstring NtStatusMessage(uint32_t status) {
    std::wstring text = MessageFrom(GetModuleHandleW(L"ntdll.dll"), status);
    if (text.empty()) {
        if (const RtlNtStatusToDosErrorFn convert = RtlNtStatusToDosError()) {
            text = MessageFrom(nullptr, convert(static_cast<LONG>(status)));
        }
    }
    return text;
}

std::wstring Win32ErrorMessage(uint32_t errorCode) {
    std::wstring text = MessageFrom(nullptr, errorCode);
    if (text.empty()) {
        // The network management functions (NetUser*, NetShare*, ...) have their own codes;
        // their texts live in netmsg.dll rather than in the system table.
        wchar_t path[MAX_PATH];
        if (GetSystemDirectoryW(path, MAX_PATH) != 0) {
            wcscat_s(path, L"\\netmsg.dll");
            if (const HMODULE netmsg = LoadLibraryExW(path, nullptr, LOAD_LIBRARY_AS_DATAFILE)) {
                text = MessageFrom(netmsg, errorCode);
                FreeLibrary(netmsg);
            }
        }
    }
    return text;
}

std::wstring HresultMessage(uint32_t hresult, const wchar_t* moduleName) {
    std::wstring text;
    if (moduleName) {
        text = MessageFrom(GetModuleHandleW(moduleName), hresult);
    }
    if (text.empty()) {
        text = MessageFrom(GetModuleHandleW(L"wintrust.dll"), hresult);
    }
    if (text.empty()) {
        text = MessageFrom(nullptr, hresult);
    }
    return text;
}

}  // namespace wh
