#include "pch.h"
#include "sys/sid.h"
#include "base/handle.h"

namespace wh::sys {

namespace {
std::shared_mutex g_accountMutex;
std::unordered_map<std::wstring, std::wstring> g_accounts;
}  // namespace

std::wstring SidToString(const void* sid) {
    if (sid == nullptr) {
        return std::wstring();
    }
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(const_cast<PSID>(sid), &text) || text == nullptr) {
        return std::wstring();
    }
    std::wstring out(text);
    LocalFree(text);
    return out;
}

std::wstring AccountFromSid(const void* sid) {
    if (sid == nullptr) {
        return std::wstring();
    }
    return AccountFromSidString(SidToString(sid));
}

std::wstring AccountFromSidString(const std::wstring& sidString) {
    if (sidString.empty()) {
        return std::wstring();
    }
    {
        std::shared_lock<std::shared_mutex> lock(g_accountMutex);
        auto it = g_accounts.find(sidString);
        if (it != g_accounts.end()) {
            return it->second;
        }
    }

    std::wstring result;
    PSID sid = nullptr;
    if (ConvertStringSidToSidW(sidString.c_str(), &sid) && sid != nullptr) {
        auto freeSid = MakeScopeExit([sid] { LocalFree(sid); });
        wchar_t name[256];
        wchar_t domain[256];
        DWORD nameLength = _countof(name);
        DWORD domainLength = _countof(domain);
        SID_NAME_USE use;
        if (LookupAccountSidW(nullptr, sid, name, &nameLength, domain, &domainLength, &use)) {
            result = domain[0] ? std::wstring(domain) + L"\\" + name : std::wstring(name);
        }
    }
    if (result.empty()) {
        result = sidString;  // unresolved (e.g. a deleted or foreign domain account) - show the SID itself
    }

    std::unique_lock<std::shared_mutex> lock(g_accountMutex);
    g_accounts[sidString] = result;
    return result;
}

}  // namespace wh::sys
