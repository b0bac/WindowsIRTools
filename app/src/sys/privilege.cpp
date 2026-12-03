#include "pch.h"
#include "sys/privilege.h"

#include "base/handle.h"

namespace wh::sys {

Status SetPrivilege(const wchar_t* name, bool enable) {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) {
        return Status::FromWin32(GetLastError());
    }
    UniqueHandle token(rawToken);
    TOKEN_PRIVILEGES privileges;
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    if (!LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid)) {
        return Status::FromWin32(GetLastError());
    }
    SetLastError(ERROR_SUCCESS);
    if (!AdjustTokenPrivileges(token.Get(), FALSE, &privileges, 0, nullptr, nullptr)) {
        return Status::FromWin32(GetLastError());
    }
    // AdjustTokenPrivileges reports "not held by this token" through GetLastError().
    const DWORD error = GetLastError();
    return error == ERROR_SUCCESS ? Status::None() : Status::FromWin32(error);
}

void EnableToolPrivileges() {
    static const wchar_t* const kPrivileges[] = {L"SeDebugPrivilege",        L"SeLoadDriverPrivilege", L"SeBackupPrivilege",
                                                 L"SeRestorePrivilege",      L"SeSecurityPrivilege",  L"SeTakeOwnershipPrivilege",
                                                 L"SeManageVolumePrivilege", L"SeImpersonatePrivilege"};
    for (const wchar_t* privilege : kPrivileges) {
        SetPrivilege(privilege, true);  // absent privileges are simply skipped
    }
}

bool IsElevated() noexcept {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return false;
    }
    UniqueHandle token(rawToken);
    TOKEN_ELEVATION elevation;
    DWORD size = 0;
    if (GetTokenInformation(token.Get(), TokenElevation, &elevation, sizeof(elevation), &size)) {
        return elevation.TokenIsElevated != 0;
    }
    return false;
}

}  // namespace wh::sys
