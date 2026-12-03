#include "pch.h"
#include "views/firewall_view.h"

#include "app.h"
#include "base/string_util.h"
#include "sys/path_util.h"
#include "ui/ui.h"
#include "views/common.h"
#include "views/views.h"

namespace wh::views {

namespace {

enum Column {
    ColName = 0,
    ColDirection,
    ColAction,
    ColEnabled,
    ColProfiles,
    ColProgram,
    ColService,
    ColProtocol,
    ColLocalPorts,
    ColRemotePorts,
    ColRemoteAddresses,
    ColGroup,
    ColSigner,
    ColDescription
};

enum Command {
    CmdToggle = kCmdUser + 0,
    CmdDelete,
    CmdGotoService,
};

// The profiles as they were at the last load; the status bar shows them.
std::mutex g_stateMutex;
std::shared_ptr<const sys::FirewallState> g_state;

bool IsTempOrPublic(const std::wstring& path) {
    return IContains(path, L"\\temp\\") || IContains(path, L"\\tmp\\") || IContains(path, L"\\users\\public\\") ||
           paths::IsUnder(path, paths::ProgramDataDirectory());
}

void EvaluateFirewallRisk(const FirewallItem& item, RiskAccumulator& risk) {
    const sys::FirewallRule& rule = item.rule;
    // Outbound rules, block rules and disabled rules open nothing.
    if (!rule.enabled || !rule.inbound || !rule.allow) {
        return;
    }
    // Rules of app packages and rules tied to one local user belong to a sandbox.
    if (!rule.package.empty() || !rule.localUser.empty()) {
        return;
    }
    const bool builtIn = sys::IsBuiltInFirewallRule(rule);
    const std::wstring& path = rule.application;
    const bool byProgram = !path.empty() && !IEquals(path, L"System");

    const bool microsoftSigned =
        item.file != nullptr && item.file->signature == sys::SignatureStatus::Trusted && IContains(item.file->signer, L"microsoft");
    if (!builtIn && (!byProgram || (item.file != nullptr && !microsoftSigned))) {
        const std::wstring name = ToLower(item.name + L" " + rule.name);
        if (IContains(name, L"windows") || IContains(name, L"microsoft") || IContains(name, L"系统") || IContains(name, L"defender")) {
            risk.Add(ui::Risk::Medium, L"规则名称借用系统组件之名，但程序并非 Microsoft 签名且不属于 Windows 自带规则组");
        }
    }
    if (byProgram) {
        if (item.fileMissing) {
            risk.Add(ui::Risk::Low, L"规则指向的程序已不存在（卸载残留，或文件被删除）");
        } else {
            AddSignatureRisk(risk, item.file.get(), path, false, false);
            if (IsTempOrPublic(path)) {
                risk.Add(ui::Risk::Medium, L"允许临时或公共目录中的程序接收入站连接");
            } else if (paths::IsUserWritableLocation(path)) {
                const bool unsignedKnown = item.file != nullptr && item.file->signature != sys::SignatureStatus::Trusted &&
                                           item.file->signature != sys::SignatureStatus::NotChecked;
                risk.Add(unsignedKnown ? ui::Risk::Medium : ui::Risk::Low,
                         L"允许用户可写目录中的程序接收入站连接：这个位置上的文件普通用户也能替换");
            } else if (!builtIn && rule.service.empty()) {
                const std::wstring dir = paths::Directory(path);
                if (IEquals(dir, paths::SystemDirectory()) || IEquals(dir, paths::WindowsDirectory() + L"\\SysWOW64")) {
                    risk.Add(ui::Risk::Medium, L"系统目录中的程序被开放入站，但规则不属于 Windows 自带的规则组");
                }
            }
        }
        if (rule.edgeTraversal && !builtIn) {
            risk.Add(ui::Risk::Low, L"允许边缘遍历：局域网 (NAT) 之外也能访问");
        }
    } else if (rule.service.empty() && !builtIn) {
        if (rule.protocol == 1 || rule.protocol == 58) {
            risk.Add(ui::Risk::Low, L"允许入站 ICMP（如 Ping 探测）");
        } else {
            risk.Add(rule.remoteAddresses.empty() ? ui::Risk::Medium : ui::Risk::Low,
                     rule.remoteAddresses.empty() ? L"对所有程序开放端口，不限制来源地址" : L"对所有程序开放端口");
        }
    }
}

std::wstring ElevationHint() {
    return L"\n\n提示：修改防火墙规则需要以管理员身份运行。";
}

}  // namespace

void FirewallView::Load(std::vector<FirewallItem>& items, CancellationToken&) {
    std::vector<sys::FirewallRule> rules;
    if (sys::QueryFirewallRules(rules).Failed() && rules.empty()) {
        return;
    }
    auto state = std::make_shared<sys::FirewallState>();
    sys::QueryFirewallState(*state);
    {
        std::lock_guard<std::mutex> lock(g_stateMutex);
        g_state = std::move(state);
    }
    items.reserve(rules.size());
    for (auto& rule : rules) {
        FirewallItem item;
        item.name = sys::FirewallRuleText(rule.name);
        item.group = sys::FirewallRuleText(rule.group);
        item.rule = std::move(rule);
        item.fileMissing = !FirewallTraits::Path(item).empty() && FileMissing(item.rule.application);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> FirewallView::DefineColumns() const {
    return {
        {L"规则名", 240},      {L"方向", 50},          {L"操作", 50},        {L"启用", 50},        {L"配置文件", 100},
        {L"程序", 330},        {L"服务", 130},         {L"协议", 70},        {L"本地端口", 100},   {L"远程端口", 100},
        {L"远程地址", 170},    {L"规则组", 180},       {L"签名者", 170},     {L"描述", 230},
    };
}

std::wstring FirewallView::CountText(size_t count) const { return Format(L"%u 条防火墙规则", static_cast<unsigned>(count)); }

std::wstring FirewallView::StatusText() const {
    std::shared_ptr<const sys::FirewallState> state;
    {
        std::lock_guard<std::mutex> lock(g_stateMutex);
        state = g_state;
    }
    std::wstring text = ListPage::StatusText();
    if (state == nullptr || state->profiles.empty()) {
        return text;
    }
    unsigned enabled = 0;
    for (const auto& profile : state->profiles) {
        enabled += profile.enabled;
    }
    std::wstring summary = Format(L"防火墙：%ls", enabled == 0 ? L"已关闭" : enabled == state->profiles.size() ? L"已启用" : L"部分配置文件已关闭");
    if (state->available && state->currentProfiles != 0) {
        summary += L"（当前网络：" + sys::FirewallProfileText(state->currentProfiles) + L"）";
    }
    return summary + L"；" + text;
}

std::wstring FirewallTraits::Key(const FirewallItem& item) { return item.rule.id; }

std::wstring FirewallTraits::Path(const FirewallItem& item) {
    const std::wstring& path = item.rule.application;
    // "System" (any program) and the names of app packages are not file paths.
    const bool filePath = path.size() > 3 && (path[1] == L':' || (path[0] == L'\\' && path[1] == L'\\'));
    return filePath ? path : std::wstring();
}

std::wstring FirewallTraits::Text(const FirewallItem& item, int column, const Model&) {
    const sys::FirewallRule& rule = item.rule;
    switch (column) {
    case ColName: return item.name;
    case ColDirection: return rule.inbound ? L"入站" : L"出站";
    case ColAction: return rule.allow ? L"允许" : L"阻止";
    case ColEnabled: return rule.enabled ? L"是" : L"否";
    case ColProfiles: return sys::FirewallProfileText(rule.profiles);
    case ColProgram: return rule.application;
    case ColService: return rule.service;
    case ColProtocol: return sys::FirewallProtocolName(rule.protocol);
    case ColLocalPorts: return rule.localPorts;
    case ColRemotePorts: return rule.remotePorts;
    case ColRemoteAddresses: return rule.remoteAddresses;
    case ColGroup: return item.group;
    case ColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    case ColDescription: return sys::FirewallRuleText(rule.description);
    default: return std::wstring();
    }
}

ui::Risk FirewallTraits::RiskOf(const FirewallItem& item) {
    RiskAccumulator risk;
    EvaluateFirewallRisk(item, risk);
    return risk.Level();
}

std::wstring FirewallRiskText(const FirewallItem& item) {
    RiskAccumulator risk;
    EvaluateFirewallRisk(item, risk);
    return risk.Text();
}

std::wstring FirewallTraits::Details(const FirewallItem& item, const Model&) {
    RiskAccumulator risk;
    EvaluateFirewallRisk(item, risk);
    const sys::FirewallRule& rule = item.rule;
    DetailText text;
    risk.Describe(text);
    text.Add(L"规则名", item.name);
    if (!IEquals(item.name, rule.name)) {
        text.Add(L"规则名（存储形式）", rule.name);
    }
    text.Add(L"描述", sys::FirewallRuleText(rule.description));
    text.Add(L"方向 / 操作", Format(L"%ls / %ls", rule.inbound ? L"入站" : L"出站", rule.allow ? L"允许" : L"阻止"));
    text.Add(L"状态", rule.enabled ? L"已启用" : L"已禁用");
    text.Add(L"配置文件", sys::FirewallProfileText(rule.profiles));
    text.Add(L"程序", rule.application);
    text.Add(L"服务", rule.service);
    if (rule.protocol != 256) {
        text.Add(L"协议", sys::FirewallProtocolName(rule.protocol));
    }
    text.Add(L"本地端口", rule.localPorts);
    text.Add(L"远程端口", rule.remotePorts);
    text.Add(L"远程地址", rule.remoteAddresses.empty() ? std::wstring(L"任何地址") : rule.remoteAddresses);
    text.Add(L"ICMP 类型", rule.icmpType);
    text.Add(L"边缘遍历", rule.edgeTraversal ? L"允许" : std::wstring());
    text.Add(L"规则组", item.group);
    text.Add(L"应用包", rule.package);
    text.Add(L"适用的本地用户", rule.localUser);
    text.Add(L"来源", rule.fromPolicy ? L"组策略" : L"本地");
    text.Add(L"标识", rule.id);
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    return text.Build();
}

bool FirewallTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& left = model.Item(a).rule;
    const auto& right = model.Item(b).rule;
    switch (column) {
    case ColDirection: return left.inbound != right.inbound && left.inbound;  // inbound first
    case ColAction: return left.allow != right.allow && !left.allow;         // blocks first
    case ColEnabled: return left.enabled != right.enabled && left.enabled;
    case ColProtocol: return left.protocol < right.protocol;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void FirewallTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const FirewallItem& item = model.Item(rows[0]);
    const bool local = !item.rule.fromPolicy;
    if (local) {
        menu.Add(CmdToggle, item.rule.enabled ? L"禁用规则" : L"启用规则");
    } else {
        menu.AddDisabled(L"由组策略部署，无法在本地修改");
    }
    menu.Separator();
    if (!item.rule.service.empty()) {
        menu.Add(CmdGotoService, Format(L"查看服务 %ls…", item.rule.service.c_str()));
    }
    const std::wstring path = FirewallTraits::Path(item);
    if (!path.empty()) {
        menu.AddOpenLocation(path);
        menu.AddFileProperties(path);
    }
    menu.AddCopy(L"规则名", item.name);
    menu.AddCopy(L"程序", item.rule.application);
    menu.AddCopy(L"标识", item.rule.id);
    if (local) {
        menu.Separator();
        menu.Add(CmdDelete, L"删除规则…");
    }
}

bool FirewallTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    const HWND window = OwnerWindow();
    const sys::FirewallRule rule = model.Item(rows[0]).rule;  // copied: the page may reload meanwhile
    switch (command) {
    case CmdToggle: {
        const bool enable = !rule.enabled;
        RunOffUiThread(L"防火墙规则", [rule, enable] {
            const Status status = sys::SetFirewallRuleEnabled(rule, enable);
            return status.Failed() ? Format(L"无法%ls规则“%ls”：%ls%ls", enable ? L"启用" : L"禁用", sys::FirewallRuleText(rule.name).c_str(),
                                            status.Message().c_str(), ElevationHint().c_str())
                                   : std::wstring();
        });
        return true;
    }
    case CmdGotoService:
        if (ui::MainWindow* main = App::Get().main()) {
            main->NavigateTo(NodeId::Services, rule.service);
        }
        return true;
    case CmdDelete: {
        // The firewall service removes rules by name: every rule with that name goes.
        unsigned sameName = 0;
        for (size_t row = 0; row < model.RowCount(); ++row) {
            sameName += IEquals(model.Item(row).rule.name, rule.name);
        }
        const std::wstring name = sys::FirewallRuleText(rule.name);
        const std::wstring question =
            sameName > 1 ? Format(L"共有 %u 条名为“%ls”的规则，它们将一并删除。\n\n确定要删除吗？", sameName, name.c_str())
                         : Format(L"确定要删除规则“%ls”吗？\n\n%ls  %ls  %ls\n\n删除后，这个程序或端口将不再接受连接，此操作无法撤消。",
                                  name.c_str(), rule.inbound ? L"入站" : L"出站", rule.allow ? L"允许" : L"阻止",
                                  rule.application.empty() ? rule.localPorts.c_str() : rule.application.c_str());
        if (!App::Confirm(window, question, L"删除防火墙规则")) {
            return true;
        }
        RunOffUiThread(L"删除防火墙规则", [rule, name] {
            const Status status = sys::DeleteFirewallRule(rule);
            return status.Failed() ? Format(L"无法删除规则“%ls”：%ls%ls", name.c_str(), status.Message().c_str(), ElevationHint().c_str())
                                   : std::wstring();
        });
        return true;
    }
    default: return false;
    }
}

void FirewallSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::FirewallRule> rules;
    const Status status = sys::QueryFirewallRules(rules);
    report += Format(L"[firewall-rules] status=%ls count=%u time=%ums\n", status.Hex().c_str(), static_cast<unsigned>(rules.size()),
                     static_cast<unsigned>(GetTickCount64() - start));
    sys::FirewallState state;
    const Status stateStatus = sys::QueryFirewallState(state);
    report += Format(L"  state: status=%ls available=%u registry=%u current=%ls rules=%ld\n", stateStatus.Hex().c_str(), state.available ? 1 : 0,
                     state.registryRead ? 1 : 0, sys::FirewallProfileText(state.currentProfiles).c_str(), state.ruleCount);
    for (const auto& profile : state.profiles) {
        report += Format(L"  profile 0x%X: enabled=%u inboundBlocked=%u outboundBlocked=%u blockAll=%u policy=%u\n", profile.type,
                         profile.enabled ? 1 : 0, profile.inboundBlocked ? 1 : 0, profile.outboundBlocked ? 1 : 0, profile.blockAllInbound ? 1 : 0,
                         profile.fromPolicy ? 1 : 0);
    }
    unsigned enabled = 0, inboundAllow = 0, flagged = 0, unlocalized = 0;
    for (const auto& rule : rules) {
        enabled += rule.enabled;
        inboundAllow += rule.enabled && rule.inbound && rule.allow;
        FirewallItem item;
        item.rule = rule;
        item.name = sys::FirewallRuleText(rule.name);
        item.group = sys::FirewallRuleText(rule.group);
        item.fileMissing = !FirewallTraits::Path(item).empty() && FileMissing(rule.application);
        unlocalized += IStartsWith(item.name, L"@") || IStartsWith(item.group, L"@");
        RiskAccumulator risk;
        EvaluateFirewallRisk(item, risk);
        if (risk.Flagged()) {
            ++flagged;
            report += Format(L"  RISK(%u) %ls | %ls | %ls\n", static_cast<unsigned>(risk.Level()), item.name.c_str(),
                             rule.application.empty() ? rule.service.c_str() : rule.application.c_str(), risk.Text().c_str());
        }
    }
    report += Format(L"  enabled=%u inboundAllow=%u flagged=%u unresolvedIndirectStrings=%u\n", enabled, inboundAllow, flagged, unlocalized);
    report += sys::FirewallWriteTest();
}

}  // namespace wh::views
