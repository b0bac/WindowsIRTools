#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- Local accounts (账户) ---------------------------------------------------------------

struct LocalGroup {
    std::wstring name;
    std::wstring comment;
    std::vector<std::wstring> memberSids;
};

struct AccountEntry {
    std::wstring name;
    std::wstring fullName;
    std::wstring comment;
    std::wstring sid;
    uint32_t rid = 0;
    uint32_t flags = 0;  // UF_*
    uint32_t primaryGroupId = 0;
    uint32_t logonCount = 0;
    uint32_t badPasswordCount = 0;
    uint64_t lastLogon = 0;     // FILETIME, 0 when it never logged on
    uint64_t passwordSet = 0;   // FILETIME of the last password change, 0 when unknown
    std::wstring homeDirectory;
    std::wstring scriptPath;
    std::vector<std::wstring> groups;  // local groups the account is a member of
    bool hiddenInSam = false;          // in SAM, but the account enumeration does not list it
    bool hiddenAtLogon = false;        // SpecialAccounts\UserList keeps it off the logon screen
    std::wstring profilePath;
    uint64_t profileCreated = 0;       // creation time of the profile directory
    unsigned sessions = 0;             // logon sessions the account has right now
    std::wstring sessionClients;       // where they come from
};

struct AccountPolicy {
    uint32_t minPasswordLength = 0;
    uint32_t passwordHistory = 0;
    uint32_t maxPasswordAgeSeconds = 0;
    uint32_t minPasswordAgeSeconds = 0;
    uint32_t lockoutThreshold = 0;        // 0 = never
    uint32_t lockoutDurationSeconds = 0;
};

// Lists every local account together with the local groups and the password policy. Parts
// that need elevation (SAM, SpecialAccounts) are reported in 'note' when they are missing.
Status QueryAccounts(std::vector<AccountEntry>& accounts, std::vector<LocalGroup>& groups, AccountPolicy& policy,
                     std::wstring& note);

// One account by name, hidden ones included.
Status QueryAccount(const std::wstring& name, AccountEntry& account);
// Password and lockout policy of the local machine.
Status QueryAccountPolicy(AccountPolicy& policy);

// Account changes; all of them need elevation.
Status CreateAccount(const std::wstring& name, const std::wstring& password);
Status SetAccountDisabled(const std::wstring& name, bool disabled);
Status SetAccountPassword(const std::wstring& name, const std::wstring& password);
Status RemoveAccountFromGroup(const std::wstring& group, const std::wstring& sid);
Status DeleteAccount(const std::wstring& name);

}  // namespace wh::sys
