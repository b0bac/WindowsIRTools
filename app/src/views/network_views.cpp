#include "pch.h"
#include "views/network_views.h"

#include <windns.h>

#include "app.h"
#include "base/handle.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "ui/ui.h"
#include "views/common.h"
#include "views/views.h"

namespace wh::views {

namespace {

// "1.0.0.127.in-addr.arpa" -> "127.0.0.1"
std::wstring ReverseName(const std::wstring& name) {
    if (!IEndsWith(name, L".in-addr.arpa")) {
        return std::wstring();
    }
    const std::vector<std::wstring> labels = Split(name, L'.');
    if (labels.size() != 7) {
        return std::wstring();
    }
    return labels[3] + L"." + labels[2] + L"." + labels[1] + L"." + labels[0];
}

std::wstring Join(const std::vector<std::wstring>& items) {
    std::wstring text;
    for (const auto& item : items) {
        if (item.empty()) {
            continue;
        }
        if (!text.empty()) {
            text += L",\u00A0";  // non-breaking space keeps cells on one line
        }
        text += item;
    }
    return text;
}

std::wstring SpeedText(uint64_t bitsPerSecond) {
    return bitsPerSecond != 0 ? Format(L"%s bps", FormatNumber(static_cast<int64_t>(bitsPerSecond)).c_str()) : std::wstring();
}

// ---- 网络连接 -----------------------------------------------------------------

enum Column {
    ColProtocol = 0,
    ColLocalAddress,
    ColLocalPort,
    ColRemoteAddress,
    ColRemotePort,
    ColState,
    ColPid,
    ColProcess,
    ColPath,
    ColCreated,
    ColHost,
    ColSigner,
};

enum Command { CmdGotoProcess = kCmdUser + 0 };

// ---- Winsock -----------------------------------------------------------------------

enum WinsockColumn {
    WColKind = 0,
    WColName,
    WColDll,
    WColProviderId,
    WColFamily,
    WColDetail,
    WColBitness,
    WColSigner,
};

const wchar_t* WinsockKindName(sys::WinsockKind kind) {
    switch (kind) {
    case sys::WinsockKind::Base: return L"基础提供者";
    case sys::WinsockKind::Layered: return L"分层提供者 (LSP)";
    case sys::WinsockKind::LayerProtocol: return L"LSP 分层协议";
    case sys::WinsockKind::Namespace: return L"名称空间提供者";
    default: return L"";
    }
}

// ---- 适配器 ------------------------------------------------------------------------

enum AdapterColumn {
    AColName = 0,
    AColDescription,
    AColType,
    AColStatus,
    AColMac,
    AColAddresses,
    AColGateways,
    AColDns,
    AColMtu,
    AColSpeed,
    AColBytesIn,
    AColBytesOut,
};

// ---- 共享 --------------------------------------------------------------------------

enum ShareColumn {
    SColKind = 0,
    SColName,
    SColPath,
    SColUser,
    SColAccess,
    SColType,
    SColRemark,
    SColUses,
};

bool IsLocalComputer(const std::wstring& computer) {
    if (computer.empty()) {
        return true;
    }
    std::wstring name = computer;
    if (!name.empty() && name[0] == L'\\') {
        name.erase(0, 1);
    }
    if (!name.empty() && name[0] == L'\\') {
        name.erase(0, 1);
    }
    wchar_t local[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD length = _countof(local);
    GetComputerNameW(local, &length);
    return IEquals(name, local);
}

}  // namespace

void EvaluateConnectionRisk(const ConnectionItem& item, RiskAccumulator& risk) {
    const sys::Connection& connection = item.connection;
    const bool server = sys::IsUdp(connection) || sys::IsListening(connection);
    if (item.hiddenProcess) {
        risk.Add(ui::Risk::High, L"套接字所属的进程不在系统进程列表中（进程可能被隐藏）");
    }
    if (item.processGone) {
        risk.Add(ui::Risk::Low, L"所属进程已退出或无法确认");
    }
    if (server && IsPublicEndpoint(connection) && !item.processPath.empty()) {
        if (paths::IsUserWritableLocation(item.processPath)) {
            risk.Add(ui::Risk::High, Format(L"位于用户可写目录的程序对外开放 %u 端口", connection.localPort));
        } else if (!paths::IsSystemOwned(item.processPath) && connection.localPort < 1024) {
            risk.Add(ui::Risk::Medium, Format(L"非系统目录的程序监听低位端口 %u", connection.localPort));
        }
    }
    AddSignatureRisk(risk, item.file.get(), item.processPath, item.fileMissing, false);
    std::wstring reason;
    const ui::Risk commandRisk = CommandLineRisk(item.commandLine, reason);
    risk.Add(commandRisk, reason);
}

// ---- 网络连接 ---------------------------------------------------------------------

void ConnectionView::Load(std::vector<ConnectionItem>& items, CancellationToken& token) {
    sys::ProcessIndex processes;
    std::vector<sys::Connection> connections;
    const Status status = sys::QueryConnections(connections);
    if (token.Cancelled()) {
        return;
    }
    if (status.Failed()) {
        SetLoadNote(L"部分协议的连接表读取失败 (" + status.Hex() + L")");
    }

    // Reverse names come from the local DNS cache only; nothing is resolved on the network.
    std::vector<sys::DnsEntry> dns;
    sys::QueryDnsCache(dns);  // host names are optional
    std::unordered_map<std::wstring, std::wstring> hosts;
    for (const auto& entry : dns) {
        const std::wstring address = ReverseName(entry.name);
        if (address.empty()) {
            continue;
        }
        for (const auto& record : entry.records) {
            if (record.type == DNS_TYPE_PTR && !record.data.empty()) {
                hosts.emplace(address, record.data);
            }
        }
    }

    items.reserve(connections.size());
    for (auto& connection : connections) {
        ConnectionItem item;
        const std::wstring remote = connection.remoteAddress;
        const auto host = hosts.find(remote);
        if (host != hosts.end()) {
            item.hostName = host->second;
        }
        const uint32_t pid = connection.processId;
        item.connection = std::move(connection);
        if (pid == 4) {
            item.processName = L"System";
        } else if (pid != 0) {
            const sys::ProcessSnapshot* snapshot = processes.Find(pid);
            const sys::ProcessBasic* basic = processes.Basic(pid);
            if (basic != nullptr) {
                item.processPath = basic->path;
                item.commandLine = basic->commandLine;
                item.user = basic->user;
            }
            if (snapshot != nullptr) {
                item.processName = snapshot->imageName;
            } else if (basic != nullptr && !basic->exited) {
                // Alive, openable and missing from the process list: unlinked from it.
                item.hiddenProcess = true;
                item.processName = basic->path.empty() ? L"(未知)" : paths::FileName(basic->path);
            } else {
                // The process is gone and its connections (a FIN wait, for example) outlive it.
                item.processGone = true;
                item.processName = L"(已退出)";
            }
        }
        item.fileMissing = FileMissing(item.processPath);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> ConnectionView::DefineColumns() const {
    return {
        {L"协议", 60},          {L"本地地址", 150},        {L"本地端口", 70, LVCFMT_RIGHT}, {L"远程地址", 170},
        {L"远程端口", 70, LVCFMT_RIGHT}, {L"状态", 80},    {L"PID", 60, LVCFMT_RIGHT},     {L"进程名", 170},
        {L"进程路径", 320},     {L"创建时间", 140},        {L"远程主机名", 170},           {L"签名者", 170},
    };
}

std::wstring ConnectionView::CountText(size_t count) const {
    if (model_ == nullptr) {
        return Format(L"%u 个连接", static_cast<unsigned>(count));
    }
    unsigned listeners = 0;
    for (size_t row = 0; row < model_->RowCount(); ++row) {
        listeners += sys::IsListening(model_->Item(row).connection) ? 1u : 0u;
    }
    return Format(L"%u 个连接，%u 个监听", static_cast<unsigned>(count), listeners);
}

std::wstring ConnectionTraits::Key(const ConnectionItem& item) {
    const sys::Connection& c = item.connection;
    return Format(L"%d|%ls:%u|%ls:%u|%u", static_cast<int>(c.protocol), c.localAddress.c_str(), c.localPort,
                  c.remoteAddress.c_str(), c.remotePort, c.processId);
}

std::wstring ConnectionTraits::Text(const ConnectionItem& item, int column, const Model&) {
    const sys::Connection& c = item.connection;
    switch (column) {
    case ColProtocol: return sys::ProtocolName(c.protocol);
    case ColLocalAddress: return c.localAddress;
    case ColLocalPort: return std::to_wstring(c.localPort);
    case ColRemoteAddress: return c.remoteAddress;
    case ColRemotePort: return c.remotePort != 0 ? std::to_wstring(c.remotePort) : std::wstring();
    case ColState: return sys::IsUdp(c) ? L"绑定" : sys::TcpStateName(c.state);
    case ColPid: return c.processId != 0 ? FormatNumber(c.processId) : std::wstring();
    case ColProcess: return item.processName;
    case ColPath: return item.processPath;
    case ColCreated: return FormatDateTime(c.createTime);
    case ColHost: return item.hostName;
    case ColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    default: return std::wstring();
    }
}

ui::Risk ConnectionTraits::RiskOf(const ConnectionItem& item) {
    RiskAccumulator risk;
    EvaluateConnectionRisk(item, risk);
    return risk.Level();
}

std::wstring ConnectionTraits::Details(const ConnectionItem& item, const Model&) {
    const sys::Connection& c = item.connection;
    RiskAccumulator risk;
    EvaluateConnectionRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"协议", sys::ProtocolName(c.protocol));
    text.Add(L"本地端点", Format(L"[%ls]:%u", c.localAddress.c_str(), c.localPort));
    text.Add(L"远程端点", c.remotePort != 0 ? Format(L"[%ls]:%u", c.remoteAddress.c_str(), c.remotePort) : std::wstring());
    text.Add(L"状态", sys::IsUdp(c) ? std::wstring(L"绑定（UDP）") : std::wstring(sys::TcpStateName(c.state)));
    text.Add(L"远程主机名", item.hostName.empty() ? std::wstring() : item.hostName + L"（来自本机 DNS 缓存）");
    if (sys::IsPublicEndpoint(c)) {
        text.Add(L"开放范围", L"对所有网络接口开放");
    } else if (sys::IsUdp(c) || sys::IsListening(c)) {
        text.Add(L"开放范围", L"仅本机");
    }
    text.Add(L"进程", Format(L"%ls (PID %u)", item.processName.c_str(), c.processId));
    text.Add(L"映像路径", item.processPath);
    text.Add(L"命令行", item.commandLine);
    text.Add(L"用户", item.user);
    text.Add(L"创建时间", FormatDateTime(c.createTime));
    if (item.file != nullptr) {
        text.Add(L"签名", item.file->SignatureText());
    }
    return text.Build();
}

bool ConnectionTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const sys::Connection& left = model.Item(a).connection;
    const sys::Connection& right = model.Item(b).connection;
    switch (column) {
    case ColLocalPort: return left.localPort < right.localPort;
    case ColRemotePort: return left.remotePort < right.remotePort;
    case ColPid: return left.processId < right.processId;
    case ColState: return left.state < right.state;
    case ColCreated: return left.createTime < right.createTime;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void ConnectionTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const ConnectionItem& item = model.Item(rows[0]);
    const sys::Connection& c = item.connection;
    if (c.processId != 0) {
        menu.Add(CmdGotoProcess, Format(L"转到进程 (PID %u)", c.processId));
        menu.Separator();
    }
    menu.AddOpenLocation(item.processPath);
    menu.AddFileProperties(item.processPath);
    menu.AddCopy(L"本地端点", Format(L"%ls:%u", c.localAddress.c_str(), c.localPort));
    menu.AddCopy(L"远程端点", c.remotePort != 0 ? Format(L"%ls:%u", c.remoteAddress.c_str(), c.remotePort) : c.remoteAddress);
    menu.AddCopy(L"进程路径", item.processPath);
    menu.AddCopy(L"命令行", item.commandLine);
}

bool ConnectionTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    if (command != CmdGotoProcess) {
        return false;
    }
    const uint32_t pid = model.Item(rows[0]).connection.processId;
    if (pid != 0 && App::Get().main() != nullptr) {
        App::Get().main()->NavigateTo(NodeId::Processes, std::to_wstring(pid));
    }
    return true;
}

bool ConnectionView::OnActivate(ConnectionItem& item, ConnectionModel&) {
    if (item.connection.processId != 0 && App::Get().main() != nullptr) {
        App::Get().main()->NavigateTo(NodeId::Processes, std::to_wstring(item.connection.processId));
    }
    return true;
}

// ---- DNS 缓存 ------------------------------------------------------------------------

enum DnsColumn { DColName = 0, DColType, DColRecords, DColTtl, DColSection, DColFlags };

void DnsCacheView::Load(std::vector<sys::DnsEntry>& items, CancellationToken&) {
    std::wstring method;
    const Status status = sys::QueryDnsCache(items, true, &method);
    if (status.Failed()) {
        SetLoadNote(L"读取系统 DNS 缓存需要管理员权限");
    } else if (!method.empty()) {
        SetLoadNote(L"当前 Windows 版本只允许系统工具读取解析器缓存，以下内容由 " + method + L" 导出");
    }
}

std::vector<ui::Column> DnsCacheView::DefineColumns() const {
    return {{L"域名", 300}, {L"类型", 70}, {L"记录", 500}, {L"TTL", 70, LVCFMT_RIGHT}, {L"段", 70}, {L"标志", 80}};
}

std::wstring DnsCacheView::CountText(size_t count) const { return Format(L"%u 条缓存记录", static_cast<unsigned>(count)); }

std::wstring DnsTraits::Text(const sys::DnsEntry& item, int column, const Model&) {
    switch (column) {
    case DColName: return item.name;
    case DColType: return sys::DnsTypeName(item.type);
    case DColRecords: {
        std::wstring text;
        for (const auto& record : item.records) {
            if (!text.empty()) {
                text += L"；";
            }
            text += sys::DnsTypeName(record.type) + L" " + record.data;
        }
        return text;
    }
    case DColTtl: {
        uint32_t ttl = 0;
        for (const auto& record : item.records) {
            ttl = (std::max)(ttl, record.ttl);
        }
        return item.records.empty() ? std::wstring() : std::to_wstring(ttl);
    }
    case DColSection: return item.records.empty() ? std::wstring() : item.records.front().section;
    case DColFlags: return item.flags != 0 ? Format(L"0x%X", item.flags) : std::wstring(L"-");
    default: return std::wstring();
    }
}

std::wstring DnsTraits::Details(const sys::DnsEntry& item, const Model&) {
    DetailText text;
    text.Add(L"域名", item.name);
    text.Add(L"记录数", item.records.empty() ? std::wstring() : std::to_wstring(item.records.size()));
    text.Add(L"标志", item.flags != 0 ? Format(L"0x%08X", item.flags) : std::wstring(L"（系统工具导出，无此信息）"));
    for (const auto& record : item.records) {
        std::wstring label = Format(L"%ls (TTL %u", sys::DnsTypeName(record.type).c_str(), record.ttl);
        if (!record.section.empty()) {
            label += L"，" + record.section;
        }
        text.Add((label + L")").c_str(), record.data);
    }
    return text.Build();
}

void EvaluateWinsockRisk(const WinsockItem& item, RiskAccumulator& risk) {
    const sys::WinsockEntry& entry = item.entry;
    if (entry.kind == sys::WinsockKind::Layered || entry.kind == sys::WinsockKind::LayerProtocol) {
        risk.Add(ui::Risk::Medium, L"分层服务提供者 (LSP)：本机的全部网络调用都会经过该 DLL");
    }
    if (entry.kind == sys::WinsockKind::Namespace) {
        // {409D0522-9E7E-CF11-AE5A-00AA00A7112B} is the TCP/IP namespace provider; it must be mswsock.dll.
        if (IEquals(entry.providerId, L"{409D0522-9E7E-CF11-AE5A-00AA00A7112B}") &&
            !IEquals(paths::FileName(entry.dllPath), L"mswsock.dll")) {
            risk.Add(ui::Risk::High, L"TCP/IP 名称解析提供者被替换");
        } else if (!entry.enabled && (IContains(entry.detail, L"NLA") || IContains(entry.detail, L"NetBT") ||
                                      IEquals(entry.detail, L"DNS"))) {
            risk.Add(ui::Risk::Medium, L"系统名称空间提供者已被禁用（名称解析可能被劫持）");
        } else if (!entry.dllPath.empty() && !paths::IsSystemOwned(entry.dllPath)) {
            risk.Add(ui::Risk::Medium, L"名称空间提供程序 DLL 不在系统目录中");
        }
        static const wchar_t* const kMicrosoftProviders[] = {L"mswsock.dll",  L"napinsp.dll", L"winrnr.dll", L"nlansp_c.dll",
                                                            L"wshbth.dll",   L"nlaapi.dll",  L"pnrpnsp.dll", L"pnrpnsp.dll"};
        const std::wstring file = ToLower(paths::FileName(entry.dllPath));
        if (std::find(std::begin(kMicrosoftProviders), std::end(kMicrosoftProviders), file) == std::end(kMicrosoftProviders)) {
            risk.Add(ui::Risk::Low, L"第三方名称空间提供程序（参与本机的名称解析）");
        }
    }
    AddSignatureRisk(risk, item.file.get(), entry.dllPath, item.fileMissing, false);
}

// ---- Winsock 目录 ----------------------------------------------------------------------

void WinsockView::Load(std::vector<WinsockItem>& items, CancellationToken&) {
    std::vector<sys::WinsockEntry> entries;
    if (sys::QueryWinsockCatalog(entries).Failed()) {
        return;
    }
    items.reserve(entries.size());
    for (auto& entry : entries) {
        WinsockItem item;
        item.fileMissing = FileMissing(entry.dllPath);
        item.entry = std::move(entry);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> WinsockView::DefineColumns() const {
    return {
        {L"类别", 130}, {L"名称", 220}, {L"DLL 路径", 300}, {L"提供者 ID", 230}, {L"地址族", 80}, {L"说明", 210}, {L"目录", 60},
        {L"签名者", 180},
    };
}

std::wstring WinsockView::CountText(size_t count) const { return Format(L"%u 个目录项", static_cast<unsigned>(count)); }

std::wstring WinsockTraits::Key(const WinsockItem& item) {
    return Format(L"%d|%ls|%ls|%d", static_cast<int>(item.entry.kind), item.entry.providerId.c_str(), item.entry.name.c_str(),
                  item.entry.wow64 ? 1 : 0);
}

std::wstring WinsockTraits::Text(const WinsockItem& item, int column, const Model&) {
    const sys::WinsockEntry& entry = item.entry;
    switch (column) {
    case WColKind: return WinsockKindName(entry.kind);
    case WColName: return entry.name;
    case WColDll: return entry.dllPath;
    case WColProviderId: return entry.providerId;
    case WColFamily: return entry.kind == sys::WinsockKind::Namespace ? entry.detail : entry.family;
    case WColDetail: return entry.kind == sys::WinsockKind::Namespace ? (entry.enabled ? L"已启用" : L"已禁用") : entry.detail;
    case WColBitness: return entry.wow64 ? L"32 位" : L"64 位";
    case WColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    default: return std::wstring();
    }
}

ui::Risk WinsockTraits::RiskOf(const WinsockItem& item) {
    RiskAccumulator risk;
    EvaluateWinsockRisk(item, risk);
    return risk.Level();
}

std::wstring WinsockTraits::Details(const WinsockItem& item, const Model&) {
    const sys::WinsockEntry& entry = item.entry;
    RiskAccumulator risk;
    EvaluateWinsockRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"类别", WinsockKindName(entry.kind));
    text.Add(L"名称", entry.name);
    text.Add(L"DLL 路径", entry.dllPath);
    text.Add(L"提供者 ID", entry.providerId);
    text.Add(L"地址族 / 命名空间", entry.family);
    text.Add(L"说明", entry.detail);
    text.Add(L"目录", entry.wow64 ? L"32 位 (WOW64)" : L"64 位");
    text.Add(L"启用", entry.enabled ? L"是" : L"否");
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"签名", item.file->SignatureText());
    }
    return text.Build();
}

// ---- 网络适配器 -----------------------------------------------------------------------

void AdapterView::Load(std::vector<sys::Adapter>& items, CancellationToken&) {
    sys::QueryAdapters(items);
}

std::vector<ui::Column> AdapterView::DefineColumns() const {
    return {
        {L"名称", 200},      {L"描述", 260},         {L"类型", 80},          {L"状态", 70},         {L"MAC 地址", 120},
        {L"IP 地址", 260},   {L"网关", 160},         {L"DNS 服务器", 200},   {L"MTU", 60, LVCFMT_RIGHT},
        {L"速率", 100, LVCFMT_RIGHT}, {L"已接收", 95, LVCFMT_RIGHT}, {L"已发送", 95, LVCFMT_RIGHT},
    };
}

std::wstring AdapterView::CountText(size_t count) const { return Format(L"%u 个网络适配器", static_cast<unsigned>(count)); }

std::wstring AdapterTraits::Text(const sys::Adapter& item, int column, const Model&) {
    switch (column) {
    case AColName: return item.name;
    case AColDescription: return item.description;
    case AColType: return item.type;
    case AColStatus: return item.status;
    case AColMac: return item.mac;
    case AColAddresses: return Join(item.addresses);
    case AColGateways: return Join(item.gateways);
    case AColDns: return Join(item.dnsServers);
    case AColMtu: return item.mtu != 0 ? std::to_wstring(item.mtu) : std::wstring();
    case AColSpeed: return SpeedText(item.speed);
    case AColBytesIn: return FormatSize(item.bytesIn);
    case AColBytesOut: return FormatSize(item.bytesOut);
    default: return std::wstring();
    }
}

ui::Risk AdapterTraits::RiskOf(const sys::Adapter& item) {
    if (item.virtualAdapter) {
        return ui::Risk::Low;
    }
    return ui::Risk::None;
}

std::wstring AdapterTraits::Details(const sys::Adapter& item, const Model&) {
    DetailText text;
    text.Add(L"名称", item.name);
    text.Add(L"描述", item.description);
    text.Add(L"类型", item.type + (item.virtualAdapter ? L"（虚拟适配器）" : L""));
    text.Add(L"状态", item.status);
    text.Add(L"MAC 地址", item.mac);
    text.AddList(L"IP 地址", item.addresses);
    text.AddList(L"网关", item.gateways);
    text.AddList(L"DNS 服务器", item.dnsServers);
    text.Add(L"DNS 后缀", item.dnsSuffix);
    text.Add(L"DHCP", item.dhcp ? L"已启用" : L"未启用");
    text.Add(L"MTU", item.mtu != 0 ? std::to_wstring(item.mtu) : std::wstring());
    text.Add(L"链路速率", SpeedText(item.speed));
    text.Add(L"流量", Format(L"接收 %s / 发送 %s", FormatSize(item.bytesIn).c_str(), FormatSize(item.bytesOut).c_str()));
    return text.Build();
}

bool IsDefaultShare(const std::wstring& name) {
    if (IEquals(name, L"ADMIN$") || IEquals(name, L"IPC$") || IEquals(name, L"print$") || IEquals(name, L"FAX$") ||
        IEquals(name, L"NETLOGON") || IEquals(name, L"SYSVOL")) {
        return true;
    }
    return name.size() == 2 && name[1] == L'$' && (name[0] >= L'A' && name[0] <= L'Z' || name[0] >= L'a' && name[0] <= L'z');
}

void EvaluateShareRisk(const ShareItem& item, RiskAccumulator& risk) {
    switch (item.kind) {
    case ShareItem::Kind::Share: {
        const sys::Share& share = item.share;
        if (share.hidden && !IsDefaultShare(share.name)) {
            risk.Add(ui::Risk::Medium, L"非系统默认的隐藏共享");
        }
        if (IContains(share.permissions, L"Everyone：完全控制") || IContains(share.permissions, L"所有人：完全控制") ||
            IContains(share.permissions, L"Everyone：修改")) {
            risk.Add(ui::Risk::Medium, L"共享对所有人开放写权限");
        } else if (IContains(share.permissions, L"Everyone：") || IContains(share.permissions, L"所有人：")) {
            risk.Add(ui::Risk::Low, L"共享对所有人开放读权限");
        }
        break;
    }
    case ShareItem::Kind::Session: {
        const sys::ShareSession& session = item.session;
        if (session.user.empty()) {
            risk.Add(ui::Risk::High, L"空会话 (Null Session) 连接");
        } else if (!IsLocalComputer(session.computer)) {
            risk.Add(ui::Risk::Medium, L"来自其他主机的网络会话（远程管理或横向移动）");
        }
        break;
    }
    case ShareItem::Kind::File:
    default: break;
    }
}


void ShareView::Load(std::vector<ShareItem>& items, CancellationToken&) {
    std::vector<sys::Share> shares;
    sys::QueryShares(shares);
    std::vector<sys::ShareSession> sessions;
    const Status sessionStatus = sys::QueryShareSessions(sessions);
    std::vector<sys::SharedFile> files;
    const Status fileStatus = sys::QuerySharedFiles(files);
    if (sessionStatus.Failed() || fileStatus.Failed()) {
        SetLoadNote(L"网络会话与打开文件信息需要管理员权限");
    }
    items.reserve(shares.size() + sessions.size() + files.size());
    for (auto& share : shares) {
        ShareItem item;
        item.kind = ShareItem::Kind::Share;
        item.share = std::move(share);
        items.push_back(std::move(item));
    }
    for (auto& session : sessions) {
        ShareItem item;
        item.kind = ShareItem::Kind::Session;
        item.session = std::move(session);
        items.push_back(std::move(item));
    }
    for (auto& file : files) {
        ShareItem item;
        item.kind = ShareItem::Kind::File;
        item.file = std::move(file);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> ShareView::DefineColumns() const {
    return {
        {L"类型", 70}, {L"名称", 170}, {L"路径 / 计算机", 320}, {L"用户", 150}, {L"权限 / 时长", 260}, {L"共享类型", 90},
        {L"备注", 200}, {L"连接数", 60, LVCFMT_RIGHT},
    };
}

std::wstring ShareView::CountText(size_t count) const {
    if (model_ == nullptr) {
        return Format(L"%u 项", static_cast<unsigned>(count));
    }
    unsigned shares = 0;
    unsigned sessions = 0;
    for (size_t row = 0; row < model_->RowCount(); ++row) {
        shares += model_->Item(row).kind == ShareItem::Kind::Share ? 1u : 0u;
        sessions += model_->Item(row).kind == ShareItem::Kind::Session ? 1u : 0u;
    }
    return Format(L"%u 个共享，%u 个会话", shares, sessions);
}

std::wstring ShareTraits::Key(const ShareItem& item) {
    switch (item.kind) {
    case ShareItem::Kind::Share: return L"S|" + item.share.name;
    case ShareItem::Kind::Session: return L"C|" + item.session.computer + L"|" + item.session.user;
    case ShareItem::Kind::File: return L"F|" + std::to_wstring(item.file.id);
    default: return std::wstring();
    }
}

std::wstring ShareTraits::Text(const ShareItem& item, int column, const Model&) {
    const bool share = item.kind == ShareItem::Kind::Share;
    const bool session = item.kind == ShareItem::Kind::Session;
    switch (column) {
    case SColKind: return share ? L"共享" : (session ? L"会话" : L"打开文件");
    case SColName: return share ? item.share.name : (session ? item.session.computer : std::to_wstring(item.file.id));
    case SColPath: return share ? item.share.path : (session ? std::wstring() : item.file.path);
    case SColUser: return session ? item.session.user : (!share ? item.file.user : std::wstring());
    case SColAccess:
        if (share) {
            return item.share.permissions;
        }
        if (session) {
            return Format(L"已连接 %s，空闲 %s", FormatDuration(item.session.secondsConnected).c_str(),
                          FormatDuration(item.session.secondsIdle).c_str());
        }
        return Format(L"%u 个锁定", item.file.locks);
    case SColType: return share ? item.share.type + (item.share.hidden ? L"（隐藏）" : L"") : std::wstring();
    case SColRemark: return share ? item.share.remark : std::wstring();
    case SColUses: return share && item.share.currentUses != 0 ? std::to_wstring(item.share.currentUses) : std::wstring();
    default: return std::wstring();
    }
}

ui::Risk ShareTraits::RiskOf(const ShareItem& item) {
    RiskAccumulator risk;
    EvaluateShareRisk(item, risk);
    return risk.Level();
}

std::wstring ShareTraits::Details(const ShareItem& item, const Model&) {
    DetailText text;
    switch (item.kind) {
    case ShareItem::Kind::Share:
        text.Add(L"共享名", item.share.name);
        text.Add(L"路径", item.share.path);
        text.Add(L"类型", item.share.type + (item.share.hidden ? L"（隐藏）" : L""));
        text.Add(L"备注", item.share.remark);
        text.Add(L"权限", item.share.permissions);
        text.Add(L"当前连接数", item.share.currentUses != 0 ? std::to_wstring(item.share.currentUses) : std::wstring());
        break;
    case ShareItem::Kind::Session:
        text.Add(L"计算机", item.session.computer);
        text.Add(L"用户", item.session.user);
        text.Add(L"连接时长", FormatDuration(item.session.secondsConnected));
        text.Add(L"空闲时间", FormatDuration(item.session.secondsIdle));
        break;
    case ShareItem::Kind::File:
        text.Add(L"文件 ID", std::to_wstring(item.file.id));
        text.Add(L"路径", item.file.path);
        text.Add(L"用户", item.file.user);
        text.Add(L"锁定数", std::to_wstring(item.file.locks));
        break;
    default: break;
    }
    return text.Build();
}

// ---- 自检 -----------------------------------------------------------------------------

void NetworkSelfTest(std::wstring& report) {
    {
        const ULONGLONG start = GetTickCount64();
        std::vector<sys::Connection> connections;
        const Status status = sys::QueryConnections(connections);
        unsigned listening = 0;
        unsigned established = 0;
        unsigned withProcess = 0;
        unsigned withTime = 0;
        for (const auto& connection : connections) {
            listening += sys::IsListening(connection) ? 1u : 0u;
            established += sys::IsEstablished(connection) ? 1u : 0u;
            withProcess += connection.processId != 0 ? 1u : 0u;
            withTime += connection.createTime != 0 ? 1u : 0u;
        }
        report += Format(L"[connections] status=%ls count=%u listening=%u established=%u withProcess=%u withTime=%u time=%ums\n",
                         status.Hex().c_str(), static_cast<unsigned>(connections.size()), listening, established, withProcess,
                         withTime, static_cast<unsigned>(GetTickCount64() - start));
        size_t shown = 0;
        for (const auto& connection : connections) {
            if (!sys::IsListening(connection) || shown >= 10) {
                continue;
            }
            report += Format(L"  %ls [%ls]:%u pid=%u created=%ls\n", sys::ProtocolName(connection.protocol),
                             connection.localAddress.c_str(), connection.localPort, connection.processId,
                             FormatDateTime(connection.createTime).c_str());
            ++shown;
        }
    }
    {
        // A finished process stays openable while a handle to it is held. Its connections can outlive it
        // (a FIN wait on loopback, for example), so it must be told apart from a hidden process.
        std::wstring command = L"\"" + paths::SystemDirectory() + L"\\cmd.exe\" /d /s /c \"echo WinHunterSelfTest\"";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        unsigned created = 0;
        unsigned opened = 0;
        unsigned exited = 0;
        unsigned listed = 1;
        unsigned ownExited = 0;
        DWORD error = 0;
        if (CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
            created = 1;
            UniqueHandle thread(process.hThread);
            UniqueHandle held(process.hProcess);  // keeps the process object alive for the checks below
            WaitForSingleObject(held.Get(), 10000);
            const auto pid = static_cast<uint32_t>(process.dwProcessId);
            sys::ProcessBasic basic;
            sys::QueryProcessBasic(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid)), basic);
            opened = basic.openStatus.Failed() ? 0u : 1u;
            exited = basic.exited ? 1u : 0u;
            std::vector<sys::ProcessSnapshot> processes;
            for (int attempt = 0; attempt < 40 && listed != 0; ++attempt) {
                sys::QueryProcessSnapshot(processes);
                listed = 0;
                for (const auto& entry : processes) {
                    listed += static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(entry.pid)) == pid ? 1u : 0u;
                }
                if (listed != 0) {
                    Sleep(50);
                }
            }
        } else {
            error = GetLastError();
        }
        sys::ProcessBasic own;
        sys::QueryProcessBasic(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(GetCurrentProcessId())), own);
        ownExited = own.exited ? 1u : 0u;
        const bool ok = created != 0 && opened != 0 && exited != 0 && listed == 0 && ownExited == 0;
        report += Format(L"[process-exited] created=%u opened=%u exited=%u listed=%u ownExited=%u err=%lu %ls\n", created, opened,
                         exited, listed, ownExited, error, ok ? L"OK" : L"FAILED");
    }
    {
        const ULONGLONG start = GetTickCount64();
        std::wstring method;
        std::vector<sys::DnsEntry> dns;
        const Status status = sys::QueryDnsCache(dns, true, &method);
        unsigned withRecords = 0;
        for (const auto& entry : dns) {
            withRecords += entry.records.empty() ? 0u : 1u;
        }
        report += Format(L"[dns] status=%ls entries=%u withRecords=%u method=%ls time=%ums\n", status.Hex().c_str(),
                         static_cast<unsigned>(dns.size()), withRecords, method.empty() ? L"<resolver table>" : method.c_str(),
                         static_cast<unsigned>(GetTickCount64() - start));
        for (size_t i = 0; i < dns.size() && i < 6; ++i) {
            std::wstring line = Format(L"  %ls type=%u flags=0x%X:", dns[i].name.c_str(), dns[i].type, dns[i].flags);
            for (size_t r = 0; r < dns[i].records.size() && r < 3; ++r) {
                line += Format(L" %ls=%ls;", sys::DnsTypeName(dns[i].records[r].type).c_str(), dns[i].records[r].data.c_str());
            }
            report += line + L"\n";
        }
        // Exercise the RPC-allocated list repeatedly: a wrong free would corrupt the heap.
        for (int round = 0; round < 200 && !dns.empty() && method.empty(); ++round) {
            std::vector<sys::DnsEntry> again;
            sys::QueryDnsCache(again, false);
        }
        // The text of "ipconfig /displaydns" in Chinese and in English, with the header
        // separated from the record and glued to it.
        const wchar_t* kDisplayDns =
            L"Windows IP 配置\r\n\r\n    cloud.example.com\r\n    ----------------------------------------\r\n\r\n"
            L"    记录名称. . . . . . . : cloud.example.com\r\n    记录类型. . . . . . . : 1\r\n    生存时间. . . . . . . : 531\r\n"
            L"    数据长度. . . . . . . : 4\r\n    部分. . . . . . . . . : 答案\r\n    A (主机)记录  . . . . : 49.4.19.250\r\n\r\n"
            L"    记录名称. . . . . . . : cloud.example.com\r\n    记录类型. . . . . . . : 1\r\n    生存时间. . . . . . . : 531\r\n"
            L"    数据长度. . . . . . . : 4\r\n    部分. . . . . . . . . : 答案\r\n    A (主机)记录  . . . . : 49.4.46.170\r\n\r\n"
            L"    _ldap._tcp.dc._msdcs.example.com\r\n    ----------------------------------------\r\n"
            L"    Record Name . . . . . : _ldap._tcp.dc._msdcs.example.com\r\n    Record Type . . . . . : 33\r\n"
            L"    Time To Live  . . . . : 599\r\n    Data Length . . . . . : 31\r\n    Section . . . . . . . : Additional\r\n"
            L"    SRV (Server) Record . : dc01.example.com\r\n                            [Priority]  [Weight]  [Port]\r\n"
            L"                            0           100       389\r\n\r\n"
            L"    Record Name . . . . . : example.com\r\n    Record Type . . . . . : 16\r\n    Time To Live  . . . . : 3600\r\n"
            L"    Data Length . . . . . : 40\r\n    Section . . . . . . . : Answer\r\n    TXT Record . . . . . . : \"v=spf1 mx\"\r\n"
            L"                            \"part two\"\r\n\r\n"
            L"    Record Name . . . . . : example.com\r\n    Record Type . . . . . : 28\r\n    Time To Live  . . . . : 60\r\n"
            L"    Data Length . . . . . : 16\r\n    Section . . . . . . . : Answer\r\n    AAAA Record . . . . . . : 2408:8742:1102:1::6\r\n";
        const std::vector<sys::DnsEntry> parsed = sys::ParseDnsDisplayOutput(kDisplayDns);
        unsigned dnsOk = parsed.size() == 4 ? 1u : 0u;
        for (const auto& entry : parsed) {
            report += Format(L"  parsed: %ls type=%ls ttl=%u section=%ls data=%ls\n", entry.name.c_str(),
                             sys::DnsTypeName(entry.type).c_str(), entry.records.front().ttl,
                             entry.records.front().section.c_str(), entry.records.front().data.c_str());
        }
        if (parsed.size() == 4 && parsed[0].records.size() == 2) {
            dnsOk += parsed[0].records[1].data == L"49.4.46.170";
            dnsOk += parsed[1].records[0].data == L"dc01.example.com (优先级 0, 权重 100, 端口 389)" &&
                     parsed[1].records[0].section == L"附加";
            dnsOk += parsed[2].records[0].data == L"v=spf1 mx part two" && parsed[2].records[0].section == L"应答";
            dnsOk += parsed[3].records[0].data == L"2408:8742:1102:1::6";
        }
        report += Format(L"[dns-parse] %s (%u entries from the sample)\n", dnsOk == 5 ? L"OK" : L"FAILED",
                         static_cast<unsigned>(parsed.size()));
    }
    {
        std::vector<sys::WinsockEntry> entries;
        const Status status = sys::QueryWinsockCatalog(entries);
        report += Format(L"[winsock] status=%ls count=%u\n", status.Hex().c_str(), static_cast<unsigned>(entries.size()));
        for (const auto& entry : entries) {
            WinsockItem witem;
            witem.entry = entry;
            witem.fileMissing = FileMissing(entry.dllPath);
            if (!witem.fileMissing) {
                witem.file = sys::FileVerService::Get().Get(entry.dllPath);
            }
            RiskAccumulator risk;
            EvaluateWinsockRisk(witem, risk);
            if (risk.Flagged()) {
                report += Format(L"  RISK %ls (%ls): %ls\n", entry.name.c_str(), entry.dllPath.c_str(), risk.Text().c_str());
            }
            report += Format(L"  kind=%d wow64=%d name=<%ls> dll=<%ls> detail=<%ls> enabled=%d\n", static_cast<int>(entry.kind),
                             entry.wow64 ? 1 : 0, entry.name.c_str(), entry.dllPath.c_str(), entry.detail.c_str(),
                             entry.enabled ? 1 : 0);
        }
    }
    {
        std::vector<sys::Adapter> adapters;
        const Status status = sys::QueryAdapters(adapters);
        report += Format(L"[adapters] status=%ls count=%u\n", status.Hex().c_str(), static_cast<unsigned>(adapters.size()));
        for (const auto& adapter : adapters) {
            if (!adapter.up && adapters.size() > 6) {
                continue;
            }
            std::wstring line = Format(L"  %ls | %ls | %ls | %ls | mac=%ls | ip=", adapter.name.c_str(), adapter.description.c_str(),
                                       adapter.type.c_str(), adapter.status.c_str(), adapter.mac.c_str());
            for (const auto& address : adapter.addresses) {
                line += address + L" ";
            }
            line += Format(L"| speed=%llu | in=%llu out=%llu | virtual=%d", static_cast<unsigned long long>(adapter.speed),
                           static_cast<unsigned long long>(adapter.bytesIn), static_cast<unsigned long long>(adapter.bytesOut),
                           adapter.virtualAdapter ? 1 : 0);
            report += line + L"\n";
        }
    }
    {
        std::vector<sys::Share> shares;
        const Status shareStatus = sys::QueryShares(shares);
        std::vector<sys::ShareSession> sessions;
        const Status sessionStatus = sys::QueryShareSessions(sessions);
        std::vector<sys::SharedFile> files;
        const Status fileStatus = sys::QuerySharedFiles(files);
        report += Format(L"[shares] status=%ls count=%u | sessions=%ls count=%u | files=%ls count=%u\n", shareStatus.Hex().c_str(),
                         static_cast<unsigned>(shares.size()), sessionStatus.Hex().c_str(), static_cast<unsigned>(sessions.size()),
                         fileStatus.Hex().c_str(), static_cast<unsigned>(files.size()));
        for (const auto& share : shares) {
            report += Format(L"  %ls  %ls  %ls  %ls  perms=<%ls>\n", share.name.c_str(), share.type.c_str(), share.path.c_str(),
                             share.remark.c_str(), share.permissions.c_str());
        }
        for (const auto& share : shares) {
            ShareItem item;
            item.share = share;
            RiskAccumulator risk;
            EvaluateShareRisk(item, risk);
            if (risk.Flagged()) {
                report += Format(L"  RISK %ls: %ls\n", share.name.c_str(), risk.Text().c_str());
            }
        }
    }
}

}  // namespace wh::views
