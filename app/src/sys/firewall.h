#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- Windows Firewall ----------------------------------------------------------------------

// NET_FW_PROFILE2_* flags.
constexpr uint32_t kFwProfileDomain = 0x1;
constexpr uint32_t kFwProfilePrivate = 0x2;
constexpr uint32_t kFwProfilePublic = 0x4;
constexpr uint32_t kFwProfileAll = 0x7FFFFFFF;

// One inbound or outbound rule, as stored by the firewall service.
struct FirewallRule {
    std::wstring id;            // value name in the registry
    std::wstring name;          // rule name (as the firewall API reports it, possibly "@dll,-id")
    std::wstring description;
    std::wstring group;         // EmbedCtxt: the group a rule belongs to
    bool inbound = true;
    bool allow = true;
    bool enabled = true;
    bool edgeTraversal = false;  // reachable from outside a NAT
    bool fromPolicy = false;     // deployed by policy; cannot be changed locally
    uint32_t profiles = kFwProfileAll;
    std::wstring application;   // program the rule is for; "System" for any; "" when by port or service only
    std::wstring service;       // service the traffic belongs to ("" = any program)
    uint32_t protocol = 256;    // 256 any, 6 TCP, 17 UDP, 1 / 58 ICMP
    std::wstring localPorts;
    std::wstring remotePorts;
    std::wstring remoteAddresses;  // "" = any address
    std::wstring icmpType;
    std::wstring package;       // app package full name
    std::wstring localUser;     // rule restricted to one local user or app container
};

// One network location profile (domain, private, public).
struct FirewallProfile {
    uint32_t type = 0;
    bool enabled = true;
    bool inboundBlocked = true;   // default inbound action is Block
    bool outboundBlocked = false;
    bool blockAllInbound = false;
    bool notificationsDisabled = false;
    bool fromPolicy = false;
};

struct FirewallState {
    bool available = false;        // the firewall service answered
    bool registryRead = false;     // EnableFirewall of at least one profile came from the registry
    uint32_t currentProfiles = 0;  // profiles of the networks the machine is connected to
    std::vector<FirewallProfile> profiles;
    long ruleCount = 0;            // rules the firewall service holds
};

// Rules from the registry: readable without elevation.
Status QueryFirewallRules(std::vector<FirewallRule>& out);
// The three profiles with their live settings, plus which one is active now.
Status QueryFirewallState(FirewallState& out);

std::wstring FirewallProfileText(uint32_t profiles);
const wchar_t* FirewallProtocolName(uint32_t protocol);
// Localized rule name / group ("@FirewallAPI.dll,-28502" -> text).
std::wstring FirewallRuleText(const std::wstring& raw);
// True for rules shipped with Windows (resource group inside a Windows DLL or an inbox app).
bool IsBuiltInFirewallRule(const FirewallRule& rule);

// Changes need an elevated process.
Status SetFirewallRuleEnabled(const FirewallRule& rule, bool enabled);
// Enabled state as the firewall service holds it.
Status QueryFirewallRuleState(const FirewallRule& rule, bool& enabled);
// Removes every rule that carries the rule's name.
Status DeleteFirewallRule(const FirewallRule& rule);

// A containment rule: traffic to or from one remote address is blocked.
struct FirewallBlockRequest {
    std::wstring remoteAddress;  // "*" = any, or an address, a CIDR prefix ("10.0.0.0/8", "2001:db8::/32") or a range
    uint32_t protocol = 256;     // 256 any, 6 TCP, 17 UDP
    std::wstring localPorts;     // "" = any port
    bool outboundToo = true;     // blocks the address in both directions
    std::wstring name;           // "" = "WinHunter 封禁 <address>"
    std::wstring description;
};
// Adds enabled block rules for a remote address and returns the name they are listed under
// (inbound and outbound rules share it). A rule of that name is replaced. Administrators only.
Status AddFirewallBlockRule(const FirewallBlockRequest& request, std::wstring& name);
// Removes every rule that carries 'name', whatever its program or direction. Administrators only.
Status DeleteFirewallRuleByName(const std::wstring& name);

// Exercises the rule interface on a temporary block rule for one TCP port; only
// administrators may change rules. One line for the self-test report.
std::wstring FirewallWriteTest();

}  // namespace wh::sys
