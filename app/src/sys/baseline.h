#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- Host baseline -------------------------------------------------------------------------

// How much a setting exposes the host.
enum class CheckLevel : uint8_t { Ok = 0, Low, Medium, High };

// Another page that shows what a check is about.
enum class CheckTarget : uint8_t { None, Processes, Services, FirewallRules, Connections, Adapters, Accounts, Autostarts };

struct CheckItem {
    std::wstring category;
    std::wstring name;        // unique within its category
    std::wstring value;       // the current setting, in short
    CheckLevel level = CheckLevel::Ok;
    std::wstring advice;      // why it matters and what to do about it
    bool unverified = false;  // could not be read: needs elevation, timed out, not available
    std::vector<std::pair<std::wstring, std::wstring>> details;
    std::wstring file;             // a file the user may want to open (hosts)
    CheckTarget target = CheckTarget::None;
    std::wstring targetArgument;   // PID, service name, ...
};

// The categories in display order.
const std::vector<std::wstring>& CheckCategories();

// Checks the configuration of this host against the settings that matter in an incident
// (network, remote access, logon, hardening, protection and updates). Every check only
// reads local data; nothing leaves the machine.
Status QueryBaseline(std::vector<CheckItem>& out, std::wstring& note);

}  // namespace wh::sys
