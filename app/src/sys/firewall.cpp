#include "pch.h"
#include "sys/firewall.h"

#include <netfw.h>
#include <oleauto.h>

#include "base/com.h"
#include "base/string_util.h"
#include "sys/indirect.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "sys/registry.h"

namespace wh::sys {

namespace {

constexpr wchar_t kPolicyRoot[] = L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
constexpr wchar_t kPolicyRules[] = L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\FirewallRules";
constexpr wchar_t kGroupPolicyProfiles[] = L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall";
constexpr wchar_t kTestRule[] = L"WinHunterSelfTest";

// The registry subkey of each profile; the private one is still called "StandardProfile".
struct ProfileKey {
    uint32_t type;
    const wchar_t* name;
};

const ProfileKey kProfileKeys[] = {
    {kFwProfileDomain, L"DomainProfile"},
    {kFwProfilePrivate, L"StandardProfile"},
    {kFwProfilePublic, L"PublicProfile"},
};

Status HresultStatus(HRESULT result) {
    return Status::FromWin32(static_cast<uint32_t>(result));
}

// A BSTR for interfaces that take real length-prefixed strings.
class Bstr {
public:
    explicit Bstr(const wchar_t* text) : value_(SysAllocString(text)) {}
    ~Bstr() { SysFreeString(value_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    BSTR Get() const noexcept { return value_; }

private:
    BSTR value_ = nullptr;
};

using StringGetter = HRESULT(STDMETHODCALLTYPE INetFwRule::*)(BSTR*);

// Text of a rule's string property.
std::wstring Text(INetFwRule* rule, StringGetter getter) {
    BSTR text = nullptr;
    if (FAILED((rule->*getter)(&text)) || text == nullptr) {
        return std::wstring();
    }
    std::wstring result(text);
    SysFreeString(text);
    return result;
}

ComPtr<INetFwPolicy2> OpenPolicy(Status& status) {
    INetFwPolicy2* raw = nullptr;
    const HRESULT hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2),
                                        reinterpret_cast<void**>(&raw));
    if (FAILED(hr) || raw == nullptr) {
        status = HresultStatus(hr);
        return ComPtr<INetFwPolicy2>();
    }
    return ComPtr<INetFwPolicy2>(raw);
}

ComPtr<INetFwRules> RulesOf(INetFwPolicy2* policy) {
    INetFwRules* raw = nullptr;
    if (SUCCEEDED(policy->get_Rules(&raw)) && raw != nullptr) {
        return ComPtr<INetFwRules>(raw);
    }
    return ComPtr<INetFwRules>();
}

ComPtr<IEnumVARIANT> OpenRuleEnumerator(INetFwRules* rules, Status& status) {
    IUnknown* rawEnumerator = nullptr;
    HRESULT hr = rules != nullptr ? rules->get__NewEnum(&rawEnumerator) : E_POINTER;
    ComPtr<IEnumVARIANT> enumerator;
    if (SUCCEEDED(hr) && rawEnumerator != nullptr) {
        hr = rawEnumerator->QueryInterface(IID_PPV_ARGS(&enumerator));
        rawEnumerator->Release();
    }
    if (FAILED(hr) || !enumerator) {
        status = HresultStatus(hr);
        return ComPtr<IEnumVARIANT>();
    }
    return enumerator;
}

// The firewall service identifies rules by name alone, and names repeat: the program,
// direction, protocol and profiles must agree as well.
bool SameRule(INetFwRule* candidate, const FirewallRule& rule) {
    if (!IEquals(Text(candidate, &INetFwRule::get_Name), rule.name)) {
        return false;
    }
    NET_FW_RULE_DIRECTION direction = NET_FW_RULE_DIR_MAX;
    long protocol = 0, profiles = 0;
    candidate->get_Direction(&direction);
    candidate->get_Protocol(&protocol);
    candidate->get_Profiles(&profiles);
    if ((direction == NET_FW_RULE_DIR_IN) != rule.inbound || static_cast<uint32_t>(protocol) != rule.protocol ||
        (static_cast<uint32_t>(profiles) & kFwProfileAll) != rule.profiles) {
        return false;
    }
    return IEquals(Text(candidate, &INetFwRule::get_ApplicationName), rule.application) &&
           IEquals(Text(candidate, &INetFwRule::get_ServiceName), rule.service);
}

// Every rule object, or only those equal to 'match'. False when the list could not be read.
bool CollectRules(INetFwPolicy2* policy, const FirewallRule* match, std::vector<ComPtr<INetFwRule>>& out, Status& status) {
    const ComPtr<INetFwRules> rules = RulesOf(policy);
    const ComPtr<IEnumVARIANT> enumerator = OpenRuleEnumerator(rules.Get(), status);
    if (!enumerator) {
        return false;
    }
    for (;;) {
        VARIANT item;
        VariantInit(&item);
        const HRESULT hr = enumerator->Next(1, &item, nullptr);
        if (hr == S_FALSE) {
            return true;  // the end of the list
        }
        if (FAILED(hr)) {
            status = HresultStatus(hr);
            return false;
        }
        ComPtr<INetFwRule> rule;
        if (item.pdispVal != nullptr && SUCCEEDED(item.pdispVal->QueryInterface(IID_PPV_ARGS(&rule))) && rule) {
            if (match == nullptr || SameRule(rule.Get(), *match)) {
                out.push_back(std::move(rule));
            }
        }
        VariantClear(&item);
    }
}

// Enables or disables every rule object behind 'rule'.
Status EnableRule(INetFwPolicy2* policy, const FirewallRule& rule, bool enabled) {
    std::vector<ComPtr<INetFwRule>> found;
    Status status = Status::None();
    if (!CollectRules(policy, &rule, found, status)) {
        return status;
    }
    if (found.empty()) {
        return Status::FromWin32(ERROR_NOT_FOUND);
    }
    for (const auto& item : found) {
        const HRESULT hr = item->put_Enabled(enabled ? VARIANT_TRUE : VARIANT_FALSE);
        if (FAILED(hr)) {
            status = HresultStatus(hr);
        }
    }
    return status;
}

// Enabled state of the first rule object behind 'rule'.
Status ReadRuleEnabled(INetFwPolicy2* policy, const FirewallRule& rule, bool& enabled) {
    enabled = false;
    std::vector<ComPtr<INetFwRule>> found;
    Status status = Status::None();
    if (!CollectRules(policy, &rule, found, status) || found.empty()) {
        return status.Failed() ? status : Status::FromWin32(ERROR_NOT_FOUND);
    }
    VARIANT_BOOL flag = VARIANT_FALSE;
    const HRESULT hr = found.front()->get_Enabled(&flag);
    enabled = flag != VARIANT_FALSE;
    return FAILED(hr) ? HresultStatus(hr) : Status::None();
}

void Append(std::wstring& text, const wchar_t* separator, const std::wstring_view value) {
    if (!text.empty()) {
        text += separator;
    }
    text += value;
}

uint32_t ProfileFlag(const std::wstring_view name) {
    if (IEquals(name, L"Domain")) {
        return kFwProfileDomain;
    }
    if (IEquals(name, L"Private")) {
        return kFwProfilePrivate;
    }
    return IEquals(name, L"Public") ? kFwProfilePublic : 0;
}

// The SID inside the SDDL of a rule that only applies to one local user or app container.
std::wstring SidOfSecurityDescriptor(const std::wstring_view descriptor) {
    const size_t start = IFind(descriptor, L"S-1-");
    if (start == std::wstring_view::npos) {
        return std::wstring();
    }
    size_t end = start + 4;
    while (end < descriptor.size() && (iswdigit(descriptor[end]) || descriptor[end] == L'-')) {
        ++end;
    }
    return std::wstring(descriptor.substr(start, end - start));
}

// One value of the FirewallRules key: "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=139|App=...|Name=...".
FirewallRule ParseRule(const std::wstring& id, const std::wstring& text, bool fromPolicy) {
    FirewallRule rule;
    rule.id = id;
    rule.fromPolicy = fromPolicy;
    std::wstring application, user;
    bool anyProfile = false;
    size_t position = 0;
    while (position <= text.size()) {
        const size_t end = (std::min)(text.find(L'|', position), text.size());
        const std::wstring_view field(text.data() + position, end - position);
        const size_t equal = field.find(L'=');
        if (equal != std::wstring_view::npos) {
            const std::wstring key = Trim(field.substr(0, equal));
            const std::wstring value = Trim(field.substr(equal + 1));
            if (key == L"Name") {
                rule.name.assign(value);
            } else if (key == L"Desc") {
                rule.description.assign(value);
            } else if (key == L"EmbedCtxt") {
                rule.group.assign(value);
            } else if (key == L"Dir") {
                rule.inbound = IEquals(value, L"In");
            } else if (key == L"Action") {
                rule.allow = IEquals(value, L"Allow");
            } else if (key == L"Active") {
                rule.enabled = IEquals(value, L"TRUE");
            } else if (key == L"Edge") {
                rule.edgeTraversal = IEquals(value, L"TRUE");
            } else if (key == L"Profile") {
                // Several profiles: either listed in one field or one field per profile.
                if (!anyProfile) {
                    rule.profiles = 0;
                    anyProfile = true;
                }
                for (const auto& part : Split(value, L',', true)) {
                    rule.profiles |= ProfileFlag(Trim(part));
                }
            } else if (key == L"App") {
                application.assign(value);
            } else if (key == L"Svc") {
                rule.service.assign(value);
            } else if (key == L"Protocol") {
                uint64_t protocol = 256;
                if (ParseUint(value, protocol) && protocol <= 255) {
                    rule.protocol = static_cast<uint32_t>(protocol);
                }
            } else if (key == L"LPort") {
                Append(rule.localPorts, L",", value);
            } else if (key == L"RPort") {
                Append(rule.remotePorts, L",", value);
            } else if (key == L"RA4") {
                Append(rule.remoteAddresses, L"；", L"IPv4 " + std::wstring(value));
            } else if (key == L"RA6") {
                Append(rule.remoteAddresses, L"；", L"IPv6 " + std::wstring(value));
            } else if (key == L"ICMP4" || key == L"ICMP6") {
                Append(rule.icmpType, L",", value);
            } else if (key == L"PFN") {
                rule.package.assign(value);
            } else if (key == L"LUAuth" || key == L"LUOwn") {
                Append(user, L" ", value);
            }
        }
        position = end + 1;
    }
    if (!anyProfile || rule.profiles == 0) {
        rule.profiles = kFwProfileAll;
    }
    if (rule.name.empty()) {
        rule.name = text.substr(0, text.find(L'|'));  // old rules: the name opens the value
    }
    rule.application = application == L"System" ? application : ExpandEnvironment(application);
    rule.localUser = SidOfSecurityDescriptor(user);
    return rule;
}

void LoadRules(const wchar_t* path, bool fromPolicy, std::vector<FirewallRule>& out) {
    RegKey key;
    if (key.Open(HKEY_LOCAL_MACHINE, path).Failed()) {
        return;
    }
    for (const auto& value : key.Values()) {
        if (value.type != REG_SZ || value.data.empty()) {
            continue;
        }
        const auto* first = reinterpret_cast<const wchar_t*>(value.data.data());
        size_t characters = value.data.size() / sizeof(wchar_t);
        while (characters > 0 && first[characters - 1] == 0) {
            --characters;
        }
        out.push_back(ParseRule(value.name, std::wstring(first, characters), fromPolicy));
    }
}

// EnableFirewall of the three profiles from the registry: the fallback when the firewall
// service does not answer, and the only source on a system without it.
void ReadProfileRegistry(FirewallState& state) {
    RegKey root;
    if (root.Open(HKEY_LOCAL_MACHINE, kPolicyRoot).Failed()) {
        return;
    }
    for (const auto& key : kProfileKeys) {
        RegKey profile;
        if (profile.Open(root.Get(), key.name).Failed()) {
            continue;
        }
        uint32_t enabled = 1;
        profile.ReadDword(L"EnableFirewall", enabled);
        state.registryRead = true;
        for (auto& item : state.profiles) {
            if (item.type == key.type) {
                item.enabled = enabled != 0;
            }
        }
    }
}

}  // namespace

// ---- settings -----------------------------------------------------------------------------

Status QueryFirewallState(FirewallState& out) {
    out = FirewallState{};
    for (const auto& key : kProfileKeys) {
        FirewallProfile profile;
        profile.type = key.type;
        out.profiles.push_back(profile);
    }
    ReadProfileRegistry(out);
    const Status status = InStaApartment([&]() -> Status {
        Status opened;
        const ComPtr<INetFwPolicy2> policy = OpenPolicy(opened);
        if (!policy) {
            return opened;
        }
        out.available = true;
        long current = 0;
        if (SUCCEEDED(policy->get_CurrentProfileTypes(&current))) {
            out.currentProfiles = static_cast<uint32_t>(current) & kFwProfileAll;
        }
        long count = 0;
        const ComPtr<INetFwRules> rules = RulesOf(policy.Get());
        if (rules && SUCCEEDED(rules->get_Count(&count))) {
            out.ruleCount = count;
        }
        for (auto& profile : out.profiles) {
            const auto type = static_cast<NET_FW_PROFILE_TYPE2>(profile.type);
            VARIANT_BOOL flag = VARIANT_FALSE;
            NET_FW_ACTION action = NET_FW_ACTION_BLOCK;
            if (SUCCEEDED(policy->get_FirewallEnabled(type, &flag))) {
                profile.enabled = flag != VARIANT_FALSE;
            }
            if (SUCCEEDED(policy->get_DefaultInboundAction(type, &action))) {
                profile.inboundBlocked = action == NET_FW_ACTION_BLOCK;
            }
            if (SUCCEEDED(policy->get_DefaultOutboundAction(type, &action))) {
                profile.outboundBlocked = action == NET_FW_ACTION_BLOCK;
            }
            if (SUCCEEDED(policy->get_BlockAllInboundTraffic(type, &flag))) {
                profile.blockAllInbound = flag != VARIANT_FALSE;
            }
            if (SUCCEEDED(policy->get_NotificationsDisabled(type, &flag))) {
                profile.notificationsDisabled = flag != VARIANT_FALSE;
            }
        }
        return Status::None();
    });
    // Settings deployed by policy carry more weight: the local firewall page cannot turn them back on.
    RegKey policies;
    if (policies.Open(HKEY_LOCAL_MACHINE, kGroupPolicyProfiles).Ok()) {
        for (const auto& name : policies.SubKeyNames()) {
            const uint32_t type = name == L"DomainProfile" ? kFwProfileDomain : name == L"PublicProfile" ? kFwProfilePublic : kFwProfilePrivate;
            RegKey profile;
            if (profile.Open(policies.Get(), name.c_str()).Failed()) {
                continue;
            }
            uint32_t enabled = 0;
            if (profile.ReadDword(L"EnableFirewall", enabled)) {
                for (auto& item : out.profiles) {
                    if (item.type == type) {
                        item.fromPolicy = true;
                    }
                }
            }
        }
    }
    return status;
}

Status QueryFirewallRules(std::vector<FirewallRule>& out) {
    LoadRules((std::wstring(kPolicyRoot) + L"\\FirewallRules").c_str(), false, out);
    LoadRules(kPolicyRules, true, out);
    return out.empty() ? Status::FromWin32(ERROR_FILE_NOT_FOUND) : Status::None();
}

std::wstring FirewallProfileText(uint32_t profiles) {
    if ((profiles & kFwProfileAll) == kFwProfileAll) {
        return L"所有配置文件";
    }
    std::wstring text;
    if ((profiles & kFwProfileDomain) != 0) {
        text += L"域";
    }
    if ((profiles & kFwProfilePrivate) != 0) {
        Append(text, L"/", L"专用");
    }
    if ((profiles & kFwProfilePublic) != 0) {
        Append(text, L"/", L"公用");
    }
    return text.empty() ? L"所有配置文件" : text;
}

const wchar_t* FirewallProtocolName(uint32_t protocol) {
    switch (protocol) {
    case 256: return L"任何";
    case 6: return L"TCP";
    case 17: return L"UDP";
    case 1: return L"ICMPv4";
    case 2: return L"IGMP";
    case 41: return L"IPv6";
    case 47: return L"GRE";
    case 50: return L"ESP";
    case 51: return L"AH";
    case 58: return L"ICMPv6";
    default: return L"";
    }
}

std::wstring FirewallRuleText(const std::wstring& raw) {
    if (raw.empty() || raw[0] != L'@') {
        return raw;
    }
    // The resource is usually named without a path; it lives in the system directory.
    const size_t comma = raw.find(L',');
    if (comma != std::wstring::npos && raw.find(L'\\', 1) > comma) {
        return ResolveIndirectString(L"@" + paths::SystemDirectory() + L"\\" + raw.substr(1));
    }
    return ResolveIndirectString(raw);
}

bool IsBuiltInFirewallRule(const FirewallRule& rule) {
    if (!rule.group.empty() && rule.group[0] == L'@') {
        if (rule.group.size() > 1 && rule.group[1] == L'{') {
            return true;  // packaged Windows app resource
        }
        const size_t comma = rule.group.find(L',');
        if (comma != std::wstring::npos) {
            const std::wstring module = ExpandEnvironment(rule.group.substr(1, comma - 1));
            if (module.find(L'\\') == std::wstring::npos || paths::IsUnder(module, paths::WindowsDirectory())) {
                return true;
            }
        }
    }
    if (IStartsWith(rule.name, L"ms-resource:") &&
        (paths::IsUnder(rule.application, paths::WindowsDirectory() + L"\\SystemApps") ||
         paths::IsUnder(rule.application, paths::ProgramFilesDirectory() + L"\\WindowsApps"))) {
        return true;
    }
    return false;
}

// ---- changes ------------------------------------------------------------------------------

Status SetFirewallRuleEnabled(const FirewallRule& rule, bool enabled) {
    if (!IsElevated()) {
        return Status::FromWin32(ERROR_ELEVATION_REQUIRED);
    }
    return InStaApartment([&]() -> Status {
        Status opened;
        const ComPtr<INetFwPolicy2> policy = OpenPolicy(opened);
        return policy ? EnableRule(policy.Get(), rule, enabled) : opened;
    });
}

Status QueryFirewallRuleState(const FirewallRule& rule, bool& enabled) {
    return InStaApartment([&]() -> Status {
        Status status;
        const ComPtr<INetFwPolicy2> policy = OpenPolicy(status);
        return policy ? ReadRuleEnabled(policy.Get(), rule, enabled) : status;
    });
}

Status DeleteFirewallRule(const FirewallRule& rule) {
    if (!IsElevated()) {
        return Status::FromWin32(ERROR_ELEVATION_REQUIRED);
    }
    return InStaApartment([&]() -> Status {
        Status opened;
        const ComPtr<INetFwPolicy2> policy = OpenPolicy(opened);
        const ComPtr<INetFwRules> rules = RulesOf(policy.Get());
        if (!rules) {
            return policy ? Status::FromWin32(ERROR_SERVICE_NOT_ACTIVE) : opened;
        }
        // A name can cover several rules (one per profile); all of them go.
        const Bstr name(rule.name.c_str());
        const HRESULT hr = rules->Remove(name.Get());
        return FAILED(hr) ? HresultStatus(hr) : Status::None();
    });
}

Status DeleteFirewallRuleByName(const std::wstring& name) {
    FirewallRule rule;
    rule.name = name;
    return DeleteFirewallRule(rule);
}

Status AddFirewallBlockRule(const FirewallBlockRequest& request, std::wstring& name) {
    name.clear();
    const std::wstring address = Trim(request.remoteAddress);
    const std::wstring ports = Trim(request.localPorts);
    // An address, a prefix length and a range: the firewall API takes nothing else here.
    const bool addressOk = !address.empty() && address.size() <= 200 &&
                           std::all_of(address.begin(), address.end(), [](wchar_t c) {
                               return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F') ||
                                      c == L':' || c == L'.' || c == L'/' || c == L'-' || c == L'*' || c == L',' || c == L' ';
                           });
    const bool portsOk =
        ports.empty() ||
        (((request.protocol == 6 || request.protocol == 17)) && std::all_of(ports.begin(), ports.end(), [](wchar_t c) {
            return (c >= L'0' && c <= L'9') || c == L',' || c == L'-' || c == L' ';
        }));
    if (!addressOk || !portsOk || request.protocol > 256) {
        return Status::FromWin32(ERROR_INVALID_PARAMETER);
    }
    if (!IsElevated()) {
        return Status::FromWin32(ERROR_ELEVATION_REQUIRED);
    }
    return InStaApartment([&]() -> Status {
        Status opened;
        const ComPtr<INetFwPolicy2> policy = OpenPolicy(opened);
        const ComPtr<INetFwRules> rules = RulesOf(policy.Get());
        if (!rules) {
            return policy ? Status::FromWin32(ERROR_SERVICE_NOT_ACTIVE) : opened;
        }
        const std::wstring base = request.name.empty() ? L"WinHunter 封禁 " + address : request.name;
        const int directions = request.outboundToo ? 2 : 1;
        for (int direction = 0; direction < directions; ++direction) {
            const std::wstring ruleName = directions == 2 ? base + (direction == 0 ? L"（入站）" : L"（出站）") : base;
            const Bstr existing(ruleName.c_str());
            rules->Remove(existing.Get());  // a rule of this name is replaced
            INetFwRule* rawRule = nullptr;
            Status status = HresultStatus(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule),
                                                           reinterpret_cast<void**>(&rawRule)));
            const ComPtr<INetFwRule> object(rawRule);
            if (!object) {
                return status;
            }
            const Bstr title(ruleName.c_str());
            const Bstr remote(address.c_str());
            const Bstr group(L"WinHunter");
            const std::wstring noteText = request.description.empty() ? std::wstring(L"由 WinHunter 应急响应工具添加") : request.description;
            const Bstr note(noteText.c_str());
            object->put_Name(title.Get());
            object->put_Direction(direction == 0 ? NET_FW_RULE_DIR_IN : NET_FW_RULE_DIR_OUT);
            object->put_Action(NET_FW_ACTION_BLOCK);
            object->put_Enabled(VARIANT_TRUE);
            object->put_Protocol(static_cast<NET_FW_IP_PROTOCOL>(request.protocol));
            object->put_RemoteAddresses(remote.Get());
            object->put_Description(note.Get());
            // The group is a property of the newer rule interface; it only sorts the rule in the firewall page.
            INetFwRule2* newer = nullptr;
            if (SUCCEEDED(object->QueryInterface(__uuidof(INetFwRule2), reinterpret_cast<void**>(&newer)))) {
                newer->put_Grouping(group.Get());
                newer->Release();
            }
            if (!ports.empty()) {
                const Bstr local(ports.c_str());
                object->put_LocalPorts(local.Get());
            }
            status = HresultStatus(rules->Add(object.Get()));
            if (status.Failed()) {
                return status;
            }
        }
        name = base;
        return Status::None();
    });
}

std::wstring FirewallWriteTest() {
    if (!IsElevated()) {
        return L"  write test: skipped (需要管理员权限)\n";
    }
    struct Result {
        Status added, disabled, enabled, removed;
        bool foundDisabled = false, foundEnabled = false, gone = false;
    } result;
    InStaApartment([&]() -> Status {
        Status opened;
        const ComPtr<INetFwPolicy2> policy = OpenPolicy(opened);
        const ComPtr<INetFwRules> rules = RulesOf(policy.Get());
        if (!rules) {
            result.added = policy ? Status::FromWin32(ERROR_SERVICE_NOT_ACTIVE) : opened;
            return Status::None();
        }
        // A leftover of an earlier run goes first.
        const Bstr name(kTestRule);
        rules->Remove(name.Get());
        INetFwRule* rawRule = nullptr;
        result.added = HresultStatus(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule),
                                                       reinterpret_cast<void**>(&rawRule)));
        const ComPtr<INetFwRule> object(rawRule);
        if (object) {
            // A block rule for one TCP port changes nothing about what the machine accepts.
            object->put_Name(name.Get());
            object->put_Direction(NET_FW_RULE_DIR_IN);
            object->put_Action(NET_FW_ACTION_BLOCK);
            object->put_Protocol(6);
            const Bstr port(L"65534");
            object->put_LocalPorts(port.Get());
            result.added = HresultStatus(rules->Add(object.Get()));
        }
        // What was just added, as the rule objects describe themselves.
        FirewallRule rule;
        rule.name = kTestRule;
        rule.inbound = true;
        rule.allow = false;
        rule.protocol = 6;
        Status read;
        result.disabled = EnableRule(policy.Get(), rule, false);
        read = ReadRuleEnabled(policy.Get(), rule, result.foundDisabled);
        result.enabled = EnableRule(policy.Get(), rule, true);
        read = ReadRuleEnabled(policy.Get(), rule, result.foundEnabled);
        result.removed = HresultStatus(rules->Remove(name.Get()));
        std::vector<ComPtr<INetFwRule>> left;
        Status ignored;
        CollectRules(policy.Get(), &rule, left, ignored);
        result.gone = left.empty();
        return read;
    });
    return Format(L"  write test: add=%ls disable=%ls(state %u) enable=%ls(state %u) delete=%ls gone=%u\n", result.added.Hex().c_str(),
                  result.disabled.Hex().c_str(), result.foundDisabled ? 0 : 1, result.enabled.Hex().c_str(), result.foundEnabled ? 1 : 0,
                  result.removed.Hex().c_str(), result.gone ? 1 : 0);
}

}  // namespace wh::sys
