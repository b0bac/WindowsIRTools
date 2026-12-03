#include "pch.h"
#include "sys/indirect.h"

#include "base/string_util.h"

namespace wh::sys {

namespace {

std::mutex& CacheMutex() {
    static std::mutex mutex;
    return mutex;
}

std::unordered_map<std::wstring, std::wstring>& Cache() {
    static std::unordered_map<std::wstring, std::wstring> cache;
    return cache;
}

// setupapi!pSetupLoadIndirectString resolves "@inf,%key%;default" references that
// SHLoadIndirectString cannot handle. Undocumented, but exported since Windows 2000.
using LoadIndirectFn = DWORD(WINAPI*)(LPCWSTR source, LPWSTR buffer, DWORD bufferChars, LPVOID reserved);

LoadIndirectFn SetupLoadIndirect() {
    static const LoadIndirectFn api = [] {
        const HMODULE module = GetModuleHandleW(L"setupapi.dll");
        return module != nullptr ? reinterpret_cast<LoadIndirectFn>(GetProcAddress(module, "pSetupLoadIndirectString"))
                                 : nullptr;
    }();
    return api;
}

}  // namespace

std::wstring ExpandEnvironment(const std::wstring& text) {
    if (text.find(L'%') == std::wstring::npos) {
        return text;
    }
    wchar_t expanded[1024];
    const DWORD length = ExpandEnvironmentStringsW(text.c_str(), expanded, _countof(expanded));
    return length != 0 && length <= _countof(expanded) ? std::wstring(expanded, length - 1) : text;
}

std::wstring ResolveIndirectString(const std::wstring& raw) {
    if (raw.empty() || raw[0] != L'@') {
        return raw;
    }
    {
        std::lock_guard<std::mutex> lock(CacheMutex());
        const auto found = Cache().find(raw);
        if (found != Cache().end()) {
            return found->second;
        }
    }
    std::wstring result;
    wchar_t text[1024] = {};
    if (SUCCEEDED(SHLoadIndirectString(ExpandEnvironment(raw).c_str(), text, _countof(text), nullptr)) && text[0] != 0) {
        result = text;
    } else if (const LoadIndirectFn load = SetupLoadIndirect(); load != nullptr) {
        text[0] = 0;
        load(raw.c_str(), text, _countof(text), nullptr);
        result = text;
    }
    if (result.empty()) {
        // Fall back to the default text behind the separator, if the author supplied one.
        const size_t separator = raw.find(L';');
        result = separator != std::wstring::npos && separator + 1 < raw.size() ? raw.substr(separator + 1) : raw.substr(1);
    }
    std::lock_guard<std::mutex> lock(CacheMutex());
    Cache()[raw] = result;
    return result;
}

}  // namespace wh::sys
