#include "pch.h"
#include "sys/accounts.h"

#include <lm.h>
#include <wtsapi32.h>

#include "base/string_util.h"
#include "sys/registry.h"
#include "sys/sid.h"

// NetUserModalsGetInfo only exists as a header wrapper on current SDKs; the DLL exports this.
extern "C" NET_API_STATUS NET_API_FUNCTION NetUserModalsGet(LPCWSTR servername, DWORD level, LPBYTE* bufptr);

namespace wh::sys {

namespace {

constexpr wchar_t kSamNames[] = L"SAM\\SAM\\Domains\\Account\\Users\\Names";
constexpr wchar_t kUserList[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList";
constexpr wchar_t kProfileList[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";

template <typename T>
class NetBuffer {
public:
    explicit NetBuffer(T* data) : data_(data) {}
    ~NetBuffer() {
        if (data_ != nullptr) {
            NetApiBufferFree(data_);
        }
    }
    NetBuffer(const NetBuffer&) = delete;
    NetBuffer& operator=(const NetBuffer&) = delete;
    T* Get() const noexcept { return data_; }
    T* operator->() const noexcept { return data_; }

private:
    T* data_ = nullptr;
};

Status NetStatus(NET_API_STATUS status) {
    return status == NERR_Success ? Status::None() : Status::FromWin32(static_cast<uint32_t>(status));
}

std::wstring Text(const wchar_t* value) {
    return value != nullptr ? value : std::wstring();
}

std::wstring Join(const std::vector<std::wstring>& parts, const wchar_t* separator) {
    std::wstring text;
    for (const auto& part : parts) {
        if (!text.empty()) {
            text += separator;
        }
        text += part;
    }
    return text;
}

// Seconds since 1970 (0 = unknown) to FILETIME.
uint64_t FileTimeFromUnix(DWORD seconds) {
    if (seconds == 0) {
        return 0;
    }
    return (static_cast<uint64_t>(seconds) + 11644473600ull) * 10000000ull;
}

uint64_t Now() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

void FillAccount(USER_INFO_4* user, AccountEntry& entry) {
    entry.name = Text(user->usri4_name);
    entry.fullName = Text(user->usri4_full_name);
    entry.comment = Text(user->usri4_usr_comment);
    entry.sid = SidToString(user->usri4_user_sid);
    entry.flags = user->usri4_flags;
    entry.primaryGroupId = user->usri4_primary_group_id;
    entry.logonCount = user->usri4_num_logons;
    entry.badPasswordCount = user->usri4_bad_pw_count;
    entry.lastLogon = FileTimeFromUnix(user->usri4_last_logon);
    if (user->usri4_password_age != 0) {
        const uint64_t age = static_cast<uint64_t>(user->usri4_password_age) * 10000000ull;
        const uint64_t now = Now();
        entry.passwordSet = now > age ? now - age : 0;
    }
    entry.homeDirectory = Text(user->usri4_home_dir);
    entry.scriptPath = Text(user->usri4_script_path);
}

bool ReadAccount(const std::wstring& name, AccountEntry& entry) {
    USER_INFO_4* raw = nullptr;
    if (NetUserGetInfo(nullptr, const_cast<LPWSTR>(name.c_str()), 4, reinterpret_cast<LPBYTE*>(&raw)) != NERR_Success || raw == nullptr) {
        return false;
    }
    const NetBuffer<USER_INFO_4> user(raw);
    FillAccount(user.Get(), entry);
    return true;
}

void ReadGroups(std::vector<LocalGroup>& groups, Status& status) {
    LOCALGROUP_INFO_1* raw = nullptr;
    DWORD read = 0, total = 0;
    NET_API_STATUS result = NetLocalGroupEnum(nullptr, 1, reinterpret_cast<LPBYTE*>(&raw), MAX_PREFERRED_LENGTH, &read, &total, nullptr);
    if (result != NERR_Success && result != ERROR_MORE_DATA) {
        status = NetStatus(result);
        return;
    }
    const NetBuffer<LOCALGROUP_INFO_1> buffer(raw);
    for (DWORD index = 0; index < read; ++index) {
        LocalGroup group;
        group.name = Text(buffer.Get()[index].lgrpi1_name);
        group.comment = Text(buffer.Get()[index].lgrpi1_comment);
        LOCALGROUP_MEMBERS_INFO_2* rawMembers = nullptr;
        DWORD membersRead = 0, membersTotal = 0;
        if (NetLocalGroupGetMembers(nullptr, buffer.Get()[index].lgrpi1_name, 2, reinterpret_cast<LPBYTE*>(&rawMembers), MAX_PREFERRED_LENGTH,
                                    &membersRead, &membersTotal, nullptr) == NERR_Success) {
            const NetBuffer<LOCALGROUP_MEMBERS_INFO_2> members(rawMembers);
            for (DWORD member = 0; member < membersRead; ++member) {
                group.memberSids.push_back(SidToString(members.Get()[member].lgrmi2_sid));
            }
        }
        groups.push_back(std::move(group));
    }
}

void ReadPolicy(AccountPolicy& policy) {
    USER_MODALS_INFO_0* rawGeneral = nullptr;
    if (NetUserModalsGet(nullptr, 0, reinterpret_cast<LPBYTE*>(&rawGeneral)) == NERR_Success && rawGeneral != nullptr) {
        const NetBuffer<USER_MODALS_INFO_0> general(rawGeneral);
        policy.minPasswordLength = general->usrmod0_min_passwd_len;
        policy.passwordHistory = general->usrmod0_password_hist_len;
        policy.maxPasswordAgeSeconds = general->usrmod0_max_passwd_age;
        policy.minPasswordAgeSeconds = general->usrmod0_min_passwd_age;
    }
    USER_MODALS_INFO_3* rawLockout = nullptr;
    if (NetUserModalsGet(nullptr, 3, reinterpret_cast<LPBYTE*>(&rawLockout)) == NERR_Success && rawLockout != nullptr) {
        const NetBuffer<USER_MODALS_INFO_3> lockout(rawLockout);
        policy.lockoutThreshold = lockout->usrmod3_lockout_threshold;
        policy.lockoutDurationSeconds = lockout->usrmod3_lockout_duration;
    }
}

// Accounts that exist in SAM but are never enumerated (names ending in '$'): needs the
// backup privilege, hence elevation.
void ReadHiddenAccounts(std::vector<AccountEntry>& accounts, std::wstring& note) {
    RegKey names;
    if (names.OpenForBackup(HKEY_LOCAL_MACHINE, kSamNames).Failed()) {
        note += L"需要管理员权限才能核对 SAM 中的隐藏账户";
        return;
    }
    std::unordered_set<std::wstring> known;
    for (const auto& account : accounts) {
        known.insert(ToLower(account.name));
    }
    for (const auto& name : names.SubKeyNames()) {
        if (known.count(ToLower(name)) != 0) {
            continue;
        }
        AccountEntry entry;
        if (ReadAccount(name, entry)) {
            entry.hiddenInSam = true;
            accounts.push_back(std::move(entry));
        }
    }
}

// SpecialAccounts\UserList = 0 keeps an account off the logon screen.
void ReadLogonHidden(std::vector<AccountEntry>& accounts) {
    RegKey list;
    if (list.Open(HKEY_LOCAL_MACHINE, kUserList).Failed()) {
        return;  // the key only exists once somebody set it
    }
    for (const auto& value : list.Values()) {
        if (value.type != REG_DWORD || value.data.size() < sizeof(uint32_t)) {
            continue;
        }
        uint32_t shown = 0;
        memcpy(&shown, value.data.data(), sizeof(shown));
        if (shown != 0) {
            continue;
        }
        for (auto& account : accounts) {
            if (IEquals(account.name, value.name)) {
                account.hiddenAtLogon = true;
            }
        }
    }
}

// The profile directory appears at the first logon, which dates the account roughly.
void ReadProfiles(std::vector<AccountEntry>& accounts) {
    RegKey profiles;
    if (profiles.Open(HKEY_LOCAL_MACHINE, kProfileList).Failed()) {
        return;
    }
    for (auto& account : accounts) {
        RegKey profile;
        if (profile.Open(profiles.Get(), account.sid.c_str()).Failed()) {
            continue;
        }
        account.profilePath = profile.ReadExpandedString(L"ProfileImagePath").value_or(L"");
        WIN32_FILE_ATTRIBUTE_DATA data{};
        if (!account.profilePath.empty() && GetFileAttributesExW(account.profilePath.c_str(), GetFileExInfoStandard, &data)) {
            account.profileCreated = (static_cast<uint64_t>(data.ftCreationTime.dwHighDateTime) << 32) | data.ftCreationTime.dwLowDateTime;
        }
    }
}

void ReadSessions(std::vector<AccountEntry>& accounts) {
    PWTS_SESSION_INFOW sessions = nullptr;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) {
        return;
    }
    std::map<std::wstring, std::vector<std::wstring>> perUser;
    for (DWORD index = 0; index < count; ++index) {
        const WTS_CONNECTSTATE_CLASS state = sessions[index].State;
        if (state == WTSListen || state == WTSReset || state == WTSDown || state == WTSInit) {
            continue;  // no user behind these
        }
        LPWSTR buffer = nullptr;
        DWORD bytes = 0;
        if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[index].SessionId, WTSUserName, &buffer, &bytes) || buffer == nullptr) {
            continue;
        }
        const std::wstring user(buffer);
        WTSFreeMemory(buffer);
        if (user.empty()) {
            continue;
        }
        std::wstring where;
        USHORT protocol = 0;
        buffer = nullptr;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[index].SessionId, WTSClientProtocolType, &buffer, &bytes) && buffer != nullptr) {
            protocol = *reinterpret_cast<USHORT*>(buffer);
            WTSFreeMemory(buffer);
        }
        if (protocol == 0) {
            where = L"控制台";
        } else {
            buffer = nullptr;
            std::wstring client;
            if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[index].SessionId, WTSClientAddress, &buffer, &bytes) && buffer != nullptr) {
                const auto* address = reinterpret_cast<WTS_CLIENT_ADDRESS*>(buffer);
                if (address->AddressFamily == AF_INET) {
                    client = std::to_wstring(address->Address[0]) + L"." + std::to_wstring(address->Address[1]) + L"." +
                             std::to_wstring(address->Address[2]) + L"." + std::to_wstring(address->Address[3]);
                }
                WTSFreeMemory(buffer);
            }
            if (client.empty()) {
                buffer = nullptr;
                if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessions[index].SessionId, WTSClientName, &buffer, &bytes) && buffer != nullptr) {
                    client = buffer;
                    WTSFreeMemory(buffer);
                }
            }
            where = protocol == 2 ? L"RDP" : protocol == 1 ? L"ICA" : L"远程";
            if (!client.empty()) {
                where += L" " + client;
            }
        }
        if (state == WTSDisconnected) {
            where += L"（已断开）";
        }
        perUser[ToLower(user)].push_back(std::move(where));
    }
    WTSFreeMemory(sessions);
    for (auto& account : accounts) {
        const auto found = perUser.find(ToLower(account.name));
        if (found == perUser.end()) {
            continue;
        }
        account.sessions = static_cast<unsigned>(found->second.size());
        account.sessionClients = Join(found->second, L"；");
    }
}

}  // namespace

Status QueryAccounts(std::vector<AccountEntry>& accounts, std::vector<LocalGroup>& groups, AccountPolicy& policy,
                     std::wstring& note) {
    // ---- accounts ----
    // The names are listed first: the full record (level 4) is readable by name for a standard
    // user, but enumerating at that level is reserved for administrators.
    USER_INFO_0* raw = nullptr;
    DWORD read = 0, total = 0;
    NET_API_STATUS result = NetUserEnum(nullptr, 0, FILTER_NORMAL_ACCOUNT, reinterpret_cast<LPBYTE*>(&raw), MAX_PREFERRED_LENGTH, &read, &total, nullptr);
    if (result != NERR_Success && result != ERROR_MORE_DATA) {
        return NetStatus(result);
    }
    {
        const NetBuffer<USER_INFO_0> names(raw);
        for (DWORD index = 0; index < read; ++index) {
            AccountEntry entry;
            if (ReadAccount(Text(names.Get()[index].usri0_name), entry)) {
                accounts.push_back(std::move(entry));
            }
        }
    }
    if (total > read) {
        note += Format(L"只读取到 %u / %u 个账户", static_cast<unsigned>(read), static_cast<unsigned>(total));
    }

    ReadHiddenAccounts(accounts, note);
    ReadLogonHidden(accounts);

    // ---- groups ----
    Status status = Status::None();
    ReadGroups(groups, status);
    for (auto& account : accounts) {
        for (const auto& group : groups) {
            if (std::find(group.memberSids.begin(), group.memberSids.end(), account.sid) != group.memberSids.end()) {
                account.groups.push_back(group.name);
            }
        }
    }

    ReadPolicy(policy);
    ReadProfiles(accounts);
    ReadSessions(accounts);
    return status;
}

Status SetAccountDisabled(const std::wstring& name, bool disabled) {
    USER_INFO_1* raw = nullptr;
    const NET_API_STATUS got = NetUserGetInfo(nullptr, const_cast<LPWSTR>(name.c_str()), 1, reinterpret_cast<LPBYTE*>(&raw));
    if (got != NERR_Success || raw == nullptr) {
        return NetStatus(got);
    }
    const NetBuffer<USER_INFO_1> user(raw);
    USER_INFO_1008 info;
    info.usri1008_flags = disabled ? (user->usri1_flags | UF_ACCOUNTDISABLE) : (user->usri1_flags & ~UF_ACCOUNTDISABLE);
    DWORD parameter = 0;
    const NET_API_STATUS set = NetUserSetInfo(nullptr, const_cast<LPWSTR>(name.c_str()), 1008, reinterpret_cast<LPBYTE>(&info), &parameter);
    return NetStatus(set);
}

Status SetAccountPassword(const std::wstring& name, const std::wstring& password) {
    USER_INFO_1003 info;
    info.usri1003_password = const_cast<LPWSTR>(password.c_str());
    DWORD parameter = 0;
    const NET_API_STATUS set = NetUserSetInfo(nullptr, const_cast<LPWSTR>(name.c_str()), 1003, reinterpret_cast<LPBYTE>(&info), &parameter);
    return NetStatus(set);
}

Status RemoveAccountFromGroup(const std::wstring& group, const std::wstring& sid) {
    PSID rawSid = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &rawSid)) {
        return Status::FromWin32(GetLastError());
    }
    LOCALGROUP_MEMBERS_INFO_0 member;
    member.lgrmi0_sid = rawSid;
    const NET_API_STATUS removed = NetLocalGroupDelMembers(nullptr, const_cast<LPWSTR>(group.c_str()), 0, reinterpret_cast<LPBYTE>(&member), 1);
    LocalFree(rawSid);
    return NetStatus(removed);
}

Status QueryAccountPolicy(AccountPolicy& policy) {
    policy = AccountPolicy{};
    ReadPolicy(policy);
    return Status::None();
}

Status QueryAccount(const std::wstring& name, AccountEntry& account) {
    account = AccountEntry{};
    if (!ReadAccount(name, account)) {
        // The record level is refused for some accounts; the basic one still tells what it is.
        USER_INFO_3* raw = nullptr;
        const NET_API_STATUS got = NetUserGetInfo(nullptr, const_cast<LPWSTR>(name.c_str()), 3, reinterpret_cast<LPBYTE*>(&raw));
        if (got != NERR_Success || raw == nullptr) {
            return NetStatus(got);
        }
        const NetBuffer<USER_INFO_3> user(raw);
        account.name = Text(user->usri3_name);
        account.fullName = Text(user->usri3_full_name);
        account.comment = Text(user->usri3_comment);
        account.flags = user->usri3_flags;
        account.rid = user->usri3_user_id;
        account.lastLogon = FileTimeFromUnix(user->usri3_last_logon);
    }
    return Status::None();
}

Status CreateAccount(const std::wstring& name, const std::wstring& password) {
    USER_INFO_1 info;
    ZeroMemory(&info, sizeof(info));
    info.usri1_name = const_cast<LPWSTR>(name.c_str());
    info.usri1_password = const_cast<LPWSTR>(password.c_str());
    info.usri1_priv = USER_PRIV_USER;
    info.usri1_comment = const_cast<LPWSTR>(L"WinHunter self test");
    info.usri1_flags = UF_NORMAL_ACCOUNT | UF_SCRIPT;  // a standard user, expiring never by default
    const NET_API_STATUS added = NetUserAdd(nullptr, 1, reinterpret_cast<LPBYTE>(&info), nullptr);
    return NetStatus(added);
}

Status DeleteAccount(const std::wstring& name) {
    return NetStatus(NetUserDel(nullptr, const_cast<LPWSTR>(name.c_str())));
}

}  // namespace wh::sys
