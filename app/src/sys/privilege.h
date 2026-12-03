#pragma once
#include "base/error.h"

namespace wh::sys {

// Enables or disables a privilege in the process token.
Status SetPrivilege(const wchar_t* name, bool enable);

// Enables the privileges an incident-response tool needs when they are present in the token:
// SeDebugPrivilege (open any process), SeLoadDriverPrivilege (load the kernel driver),
// SeBackupPrivilege/SeRestorePrivilege (read/write files regardless of ACLs) and
// SeSecurityPrivilege (read the Security event log and SACLs).
void EnableToolPrivileges();

// True when the process token is elevated (or UAC is off and the user is an administrator).
bool IsElevated() noexcept;

}  // namespace wh::sys
