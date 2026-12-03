#include "pch.h"
#include "views/driver_views.h"

#include "app.h"
#include "base/string_util.h"
#include "sys/testsign.h"
#include "ui/context_menu.h"
#include "views/common.h"
#include "views/views.h"

namespace wh::views {

namespace {

enum DriverViewCmd : int {
    CmdJumpModule = kCmdUser,
    CmdJumpProcess,
    CmdLoadDriverPrompt,
};

constexpr const wchar_t* kDriverNotLoadedHint =
    L"此视图需要内核驱动 WinHunterDrv.sys：请点击工具栏「驱动：未加载」→「加载内核驱动」（需管理员权限与测试签名模式）";

bool IsMicrosoftSigned(const sys::FileInfo* info) {
    if (info == nullptr || info->signature != sys::SignatureStatus::Trusted) {
        return false;
    }
    const std::wstring s = ToLower(info->signer);
    return s.find(L"microsoft") != std::wstring::npos;
}

}  // namespace

// ============================================================================
// SSDT / Shadow SSDT View
// ============================================================================

std::wstring SsdtTraits::Text(const sys::SsdtEntryInfo& item, int column, const Model&) {
    switch (column) {
        case 0: return Format(L"0x%04X", item.index);
        case 1: return item.table == 0 ? L"SSDT (nt)" : L"Shadow (win32k)";
        case 2: return item.syscallName;
        case 3: return std::to_wstring(item.argCount);
        case 4: return FormatPtr(item.address);
        case 5: return item.moduleName;
        case 6: return item.unbacked ? L"未归属模块 (Hook)" : (item.hooked ? L"被劫持 (Hook)" : L"正常");
        case 7: return item.file ? item.file->SignatureText() : L"";
        default: return {};
    }
}

ui::Risk SsdtTraits::RiskOf(const sys::SsdtEntryInfo& item) {
    if (item.unbacked || item.hooked) {
        return ui::Risk::High;
    }
    return ui::Risk::None;
}

std::wstring SsdtTraits::Details(const sys::SsdtEntryInfo& item, const Model&) {
    DetailText d;
    if (item.unbacked) {
        d.Add(L"风险提示", L"高风险：系统调用地址不归属于任何已加载内核模块，疑似内核 Shellcode 或隐藏驱动 Hook");
    } else if (item.hooked) {
        d.Add(L"风险提示", Format(L"高风险：SSDT 表项被重定向至非预期模块 %ls", item.moduleName.c_str()));
    }
    d.Add(L"服务表", item.table == 0 ? L"KeServiceDescriptorTable (ntoskrnl)" : L"KeServiceDescriptorTableShadow (win32k)");
    d.Add(L"调用号", Format(L"%u (0x%04X)", item.index, item.index));
    d.Add(L"函数名", item.syscallName);
    d.Add(L"栈参数数", std::to_wstring(item.argCount));
    d.Add(L"当前地址", FormatPtr(item.address));
    d.Add(L"归属模块", item.moduleName);
    if (!item.unbacked) {
        d.Add(L"模块偏移", Format(L"+0x%llX", item.moduleOffset));
    }
    if (!item.modulePath.empty()) {
        d.Add(L"模块路径", item.modulePath);
    }
    if (item.file != nullptr) {
        d.Add(L"数字签名", item.file->SignatureText());
        if (!item.file->signer.empty()) {
            d.Add(L"签名者", item.file->signer);
        }
    }
    return d.Build();
}

bool SsdtTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& ia = model.Item(a);
    const auto& ib = model.Item(b);
    switch (column) {
        case 0: return ia.index < ib.index;
        case 3: return ia.argCount < ib.argCount;
        case 4: return ia.address < ib.address;
        case 6: return (ia.hooked ? 1 : 0) > (ib.hooked ? 1 : 0);
        default: return ui::NaturalCellLess(model, a, b, column);
    }
}

std::wstring SsdtTraits::Key(const sys::SsdtEntryInfo& item) {
    return Format(L"%u:%u", item.table, item.index);
}

void SsdtTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    if (rows.empty()) {
        return;
    }
    const auto& item = model.Item(rows[0]);
    if (!item.unbacked && !item.moduleName.empty()) {
        menu.Add(CmdJumpModule, L"在「驱动模块」中定位 " + item.moduleName);
    }
    if (!item.modulePath.empty()) {
        menu.AddOpenLocation(item.modulePath);
        menu.AddFileProperties(item.modulePath);
    }
    menu.Separator();
    menu.AddCopy(L"函数名", item.syscallName);
    menu.AddCopy(L"内核地址", FormatPtr(item.address));
    menu.AddCopy(L"模块路径", item.modulePath);
}

bool SsdtTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    if (command == CmdJumpModule && !rows.empty() && App::Get().main() != nullptr) {
        App::Get().main()->NavigateTo(NodeId::KernelModules, model.Item(rows[0]).moduleName);
        return true;
    }
    return false;
}

void SsdtView::Load(std::vector<sys::SsdtEntryInfo>& items, CancellationToken&) {
    if (!sys::DriverClient::Get().IsLoaded()) {
        SetLoadNote(kDriverNotLoadedHint);
        return;
    }
    sys::SsdtSnapshot snap;
    const Status st = sys::DriverClient::Get().QuerySsdt(snap);
    if (st.Failed()) {
        SetLoadNote(Format(L"读取 SSDT 失败：%ls", st.Message().c_str()));
        return;
    }
    items = std::move(snap.entries);
    SetLoadNote(Format(L"SSDT=%ls (%u 项)，Shadow=%ls (%u 项)",
                       FormatPtr(snap.tableAddress).c_str(), snap.ntCount,
                       FormatPtr(snap.shadowTableAddress).c_str(), snap.win32kCount));
}

std::vector<ui::Column> SsdtView::DefineColumns() const {
    return {
        {L"序号", 72, LVCFMT_LEFT},
        {L"服务表", 118, LVCFMT_LEFT},
        {L"系统调用名", 210, LVCFMT_LEFT},
        {L"参数", 48, LVCFMT_RIGHT},
        {L"当前地址", 145, LVCFMT_LEFT},
        {L"归属模块", 145, LVCFMT_LEFT},
        {L"状态", 118, LVCFMT_LEFT},
        {L"数字签名", 160, LVCFMT_LEFT},
    };
}

std::wstring SsdtView::CountText(size_t count) const {
    return Format(L"%u 项系统调用", static_cast<unsigned>(count));
}

std::wstring SsdtView::StatusText() const {
    if (model_ == nullptr || model_->RowCount() == 0) {
        return loadNote_.empty() ? kDriverNotLoadedHint : loadNote_;
    }
    unsigned hooked = 0;
    for (const auto& e : model_->Items()) {
        if (e.hooked || e.unbacked) {
            ++hooked;
        }
    }
    std::wstring s = hooked > 0 ? Format(L"发现 %u 项 SSDT 异常 / Hook！", hooked) : L"全部 SSDT 表项正常（未发现 Hook）";
    if (!loadNote_.empty()) {
        s += L"；" + loadNote_;
    }
    return s;
}

std::wstring SsdtView::EmptyText() const {
    return sys::DriverClient::Get().IsLoaded() ? L"未能定位 SSDT 表项" : kDriverNotLoadedHint;
}

void SsdtView::OnItemsSet() {
    VerifyFileSignatures(&sys::SsdtEntryInfo::file);
}

// ============================================================================
// Kernel Notify Callbacks View
// ============================================================================

std::wstring CallbackTraits::Text(const sys::KernelCallbackInfo& item, int column, const Model&) {
    switch (column) {
        case 0: return item.typeName;
        case 1: return std::to_wstring(item.index);
        case 2: return FormatPtr(item.address);
        case 3: return item.moduleName;
        case 4: return item.unbacked ? L"—" : Format(L"+0x%llX", item.moduleOffset);
        case 5: return item.file ? item.file->SignatureText() : (item.unbacked ? L"未归属模块" : L"");
        case 6: return item.modulePath;
        default: return {};
    }
}

ui::Risk CallbackTraits::RiskOf(const sys::KernelCallbackInfo& item) {
    if (item.unbacked) {
        return ui::Risk::High;
    }
    if (item.file != nullptr) {
        const auto sig = item.file->signature;
        if (sig == sys::SignatureStatus::Corrupted || sig == sys::SignatureStatus::Revoked ||
            sig == sys::SignatureStatus::NotSigned) {
            return ui::Risk::High;
        }
        if (sig == sys::SignatureStatus::UntrustedRoot || sig == sys::SignatureStatus::Expired ||
            sig == sys::SignatureStatus::Failed) {
            return ui::Risk::Medium;
        }
        if (!IsMicrosoftSigned(item.file.get())) {
            return ui::Risk::Low;
        }
    }
    return ui::Risk::None;
}

std::wstring CallbackTraits::Details(const sys::KernelCallbackInfo& item, const Model&) {
    DetailText d;
    if (item.unbacked) {
        d.Add(L"风险提示", L"高风险：回调地址不归属于任何已加载内核模块（疑似无文件内核驱动 / 隐藏 Rootkit）");
    } else if (item.file != nullptr && item.file->signature == sys::SignatureStatus::NotSigned) {
        d.Add(L"风险提示", L"高风险：注册内核回调的驱动没有有效数字签名");
    } else if (item.file != nullptr && !IsMicrosoftSigned(item.file.get())) {
        d.Add(L"提示", L"第三方驱动注册的内核回调（常见于安全软件 / EDR / 驱动工具，请核实来源）");
    }
    d.Add(L"回调类型", item.typeName);
    d.Add(L"槽位 / 序号", std::to_wstring(item.index));
    d.Add(L"回调地址", FormatPtr(item.address));
    if (item.context != 0) {
        d.Add(L"上下文指针", FormatPtr(item.context));
    }
    if (item.cookie != 0) {
        d.Add(L"注册表 Cookie", Format(L"0x%016llX", item.cookie));
    }
    d.Add(L"归属模块", item.moduleName);
    if (!item.unbacked) {
        d.Add(L"模块偏移", Format(L"+0x%llX", item.moduleOffset));
    }
    if (!item.modulePath.empty()) {
        d.Add(L"模块路径", item.modulePath);
    }
    if (item.file != nullptr) {
        d.Add(L"数字签名", item.file->SignatureText());
        if (!item.file->signer.empty()) {
            d.Add(L"签名者", item.file->signer);
        }
        if (!item.file->company.empty()) {
            d.Add(L"厂商", item.file->company);
        }
    }
    return d.Build();
}

bool CallbackTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& ia = model.Item(a);
    const auto& ib = model.Item(b);
    switch (column) {
        case 0: return ia.type != ib.type ? ia.type < ib.type : ia.index < ib.index;
        case 1: return ia.index < ib.index;
        case 2: return ia.address < ib.address;
        case 4: return ia.moduleOffset < ib.moduleOffset;
        default: return ui::NaturalCellLess(model, a, b, column);
    }
}

std::wstring CallbackTraits::Key(const sys::KernelCallbackInfo& item) {
    return Format(L"%u:%u:%llX", item.type, item.index, item.address);
}

void CallbackTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    if (rows.empty()) {
        return;
    }
    const auto& item = model.Item(rows[0]);
    if (!item.unbacked && !item.moduleName.empty()) {
        menu.Add(CmdJumpModule, L"在「驱动模块」中定位 " + item.moduleName);
    }
    if (!item.modulePath.empty()) {
        menu.AddOpenLocation(item.modulePath);
        menu.AddFileProperties(item.modulePath);
    }
    menu.Separator();
    menu.AddCopy(L"回调地址", FormatPtr(item.address));
    menu.AddCopy(L"模块路径", item.modulePath);
}

bool CallbackTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    if (command == CmdJumpModule && !rows.empty() && App::Get().main() != nullptr) {
        App::Get().main()->NavigateTo(NodeId::KernelModules, model.Item(rows[0]).moduleName);
        return true;
    }
    return false;
}

void KernelCallbackView::Load(std::vector<sys::KernelCallbackInfo>& items, CancellationToken&) {
    if (!sys::DriverClient::Get().IsLoaded()) {
        SetLoadNote(kDriverNotLoadedHint);
        return;
    }
    uint32_t probeMask = 0;
    const Status st = sys::DriverClient::Get().QueryCallbacks(items, probeMask);
    if (st.Failed()) {
        SetLoadNote(Format(L"枚举内核回调失败：%ls", st.Message().c_str()));
        return;
    }
    std::wstring probed;
    if ((probeMask & 1u) != 0) probed += L"进程 ";
    if ((probeMask & 2u) != 0) probed += L"线程 ";
    if ((probeMask & 4u) != 0) probed += L"映像 ";
    if ((probeMask & 8u) != 0) probed += L"注册表 ";
    SetLoadNote(L"已定位回调表：" + (probed.empty() ? std::wstring(L"无") : Trim(probed)));
}

std::vector<ui::Column> KernelCallbackView::DefineColumns() const {
    return {
        {L"回调类型", 115, LVCFMT_LEFT},
        {L"槽位", 48, LVCFMT_RIGHT},
        {L"回调地址", 145, LVCFMT_LEFT},
        {L"归属模块", 160, LVCFMT_LEFT},
        {L"模块偏移", 92, LVCFMT_LEFT},
        {L"数字签名", 165, LVCFMT_LEFT},
        {L"模块路径", 280, LVCFMT_LEFT},
    };
}

std::wstring KernelCallbackView::CountText(size_t count) const {
    return Format(L"%u 个内核回调", static_cast<unsigned>(count));
}

std::wstring KernelCallbackView::StatusText() const {
    if (model_ == nullptr || model_->RowCount() == 0) {
        return loadNote_.empty() ? kDriverNotLoadedHint : loadNote_;
    }
    unsigned unbacked = 0;
    for (const auto& c : model_->Items()) {
        if (c.unbacked) ++unbacked;
    }
    std::wstring s = unbacked > 0 ? Format(L"发现 %u 个未归属模块的可疑内核回调！", unbacked)
                                  : Format(L"共枚举 %u 个内核回调", static_cast<unsigned>(model_->RowCount()));
    if (!loadNote_.empty()) {
        s += L"；" + loadNote_;
    }
    return s;
}

std::wstring KernelCallbackView::EmptyText() const {
    return sys::DriverClient::Get().IsLoaded() ? L"未发现已注册的内核通知回调" : kDriverNotLoadedHint;
}

void KernelCallbackView::OnItemsSet() {
    VerifyFileSignatures(&sys::KernelCallbackInfo::file);
}

// ============================================================================
// Hidden Process (Kernel PID Sweep) View
// ============================================================================

std::wstring HiddenProcessTraits::Text(const sys::KernelProcessInfo& item, int column, const Model&) {
    switch (column) {
        case 0: return std::to_wstring(item.pid);
        case 1: return std::to_wstring(item.parentPid);
        case 2: return item.name.empty() ? L"<未知>" : item.name;
        case 3:
            if (item.hiddenFromUserMode) return L"疑似隐藏进程 (DKOM)";
            if (item.exiting) return L"已退出残留";
            return L"正常（用户态可见）";
        case 4: return std::to_wstring(item.sessionId);
        case 5: return FormatPtr(item.eprocess);
        case 6: return item.protectedProcess ? L"受保护" : (item.wow64 ? L"WOW64" : L"");
        case 7: return FormatDateTime(item.createTime);
        case 8: return item.path;
        default: return {};
    }
}

ui::Risk HiddenProcessTraits::RiskOf(const sys::KernelProcessInfo& item) {
    if (item.hiddenFromUserMode) {
        return ui::Risk::High;
    }
    if (item.exiting) {
        return ui::Risk::Low;
    }
    return ui::Risk::None;
}

std::wstring HiddenProcessTraits::Details(const sys::KernelProcessInfo& item, const Model&) {
    DetailText d;
    if (item.hiddenFromUserMode) {
        d.Add(L"风险提示", L"高风险：该进程存在于内核 PspCidTable 且尚未退出，但未出现在用户态 NtQuerySystemInformation 列表中，高度疑似 Rootkit 断链隐藏进程 (DKOM)！");
    } else if (item.exiting) {
        d.Add(L"说明", Format(L"该进程已退出（ExitStatus=0x%08X），因仍有未关闭句柄而保留 EPROCESS 对象",
                              static_cast<uint32_t>(item.exitStatus)));
    }
    d.Add(L"PID", std::to_wstring(item.pid));
    d.Add(L"父进程 PID", std::to_wstring(item.parentPid));
    d.Add(L"进程名", item.name);
    d.Add(L"映像路径", item.path);
    d.Add(L"会话 ID", std::to_wstring(item.sessionId));
    d.Add(L"EPROCESS", FormatPtr(item.eprocess));
    d.Add(L"创建时间", FormatDateTime(item.createTime));
    d.Add(L"保护标志", item.protectedProcess ? L"Protected Process" : L"否");
    d.Add(L"架构", item.wow64 ? L"32 位 (WOW64)" : L"64 位");
    return d.Build();
}

bool HiddenProcessTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& ia = model.Item(a);
    const auto& ib = model.Item(b);
    switch (column) {
        case 0: return ia.pid < ib.pid;
        case 1: return ia.parentPid < ib.parentPid;
        case 3: {
            auto rank = [](const sys::KernelProcessInfo& p) {
                return p.hiddenFromUserMode ? 0 : (p.exiting ? 1 : 2);
            };
            return rank(ia) < rank(ib);
        }
        case 4: return ia.sessionId < ib.sessionId;
        case 5: return ia.eprocess < ib.eprocess;
        case 7: return ia.createTime < ib.createTime;
        default: return ui::NaturalCellLess(model, a, b, column);
    }
}

std::wstring HiddenProcessTraits::Key(const sys::KernelProcessInfo& item) {
    return std::to_wstring(item.pid);
}

void HiddenProcessTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    if (rows.empty()) {
        return;
    }
    const auto& item = model.Item(rows[0]);
    if (!item.hiddenFromUserMode && !item.exiting) {
        menu.Add(CmdJumpProcess, Format(L"在「进程」视图中定位 PID %u", item.pid));
    }
    if (!item.path.empty()) {
        menu.AddOpenLocation(item.path);
        menu.AddFileProperties(item.path);
    }
    menu.Separator();
    menu.AddCopy(L"PID", std::to_wstring(item.pid));
    menu.AddCopy(L"EPROCESS", FormatPtr(item.eprocess));
    menu.AddCopy(L"映像路径", item.path);
}

bool HiddenProcessTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    if (command == CmdJumpProcess && !rows.empty() && App::Get().main() != nullptr) {
        App::Get().main()->NavigateTo(NodeId::Processes, std::to_wstring(model.Item(rows[0]).pid));
        return true;
    }
    return false;
}

void HiddenProcessView::Load(std::vector<sys::KernelProcessInfo>& items, CancellationToken&) {
    if (!sys::DriverClient::Get().IsLoaded()) {
        SetLoadNote(kDriverNotLoadedHint);
        return;
    }
    const Status st = sys::DriverClient::Get().QueryKernelProcesses(items);
    if (st.Failed()) {
        SetLoadNote(Format(L"内核 PID 枚举失败：%ls", st.Message().c_str()));
        return;
    }
    // Sort hidden processes to the very top, then exiting zombies, then normal processes by PID.
    std::sort(items.begin(), items.end(), [](const sys::KernelProcessInfo& a, const sys::KernelProcessInfo& b) {
        auto rank = [](const sys::KernelProcessInfo& p) {
            return p.hiddenFromUserMode ? 0 : (p.exiting ? 1 : 2);
        };
        const int ra = rank(a);
        const int rb = rank(b);
        return ra != rb ? ra < rb : a.pid < b.pid;
    });
}

std::vector<ui::Column> HiddenProcessView::DefineColumns() const {
    return {
        {L"PID", 66, LVCFMT_RIGHT},
        {L"PPID", 66, LVCFMT_RIGHT},
        {L"进程名", 160, LVCFMT_LEFT},
        {L"检测结论", 155, LVCFMT_LEFT},
        {L"会话", 48, LVCFMT_RIGHT},
        {L"EPROCESS", 145, LVCFMT_LEFT},
        {L"标记", 68, LVCFMT_LEFT},
        {L"创建时间", 138, LVCFMT_LEFT},
        {L"映像路径", 260, LVCFMT_LEFT},
    };
}

std::wstring HiddenProcessView::CountText(size_t count) const {
    return Format(L"%u 个内核进程对象", static_cast<unsigned>(count));
}

std::wstring HiddenProcessView::StatusText() const {
    if (model_ == nullptr || model_->RowCount() == 0) {
        return loadNote_.empty() ? kDriverNotLoadedHint : loadNote_;
    }
    unsigned hidden = 0;
    unsigned exiting = 0;
    for (const auto& p : model_->Items()) {
        if (p.hiddenFromUserMode) ++hidden;
        if (p.exiting) ++exiting;
    }
    if (hidden > 0) {
        return Format(L"警告：发现 %u 个疑似 DKOM 隐藏进程！（共扫描 %u 个 EPROCESS，含 %u 个已退出残留）",
                      hidden, static_cast<unsigned>(model_->RowCount()), exiting);
    }
    return Format(L"未发现 DKOM 隐藏进程（内核 PspCidTable 共 %u 个对象，含 %u 个已退出残留）",
                  static_cast<unsigned>(model_->RowCount()), exiting);
}

std::wstring HiddenProcessView::EmptyText() const {
    return sys::DriverClient::Get().IsLoaded() ? L"未扫描到内核进程对象" : kDriverNotLoadedHint;
}

// ============================================================================
// Self-test
// ============================================================================

void DriverClientSelfTest(std::wstring& report) {
    const ULONGLONG t0 = GetTickCount64();
    size_t sysBytes = 0;
    const bool embedded = sys::DriverClient::Get().EmbeddedDriverPresent(&sysBytes);
    const auto syscalls = sys::DriverClient::BuildNtSyscallTable();
    bool hasNtClose = false;
    bool hasNtCreateFile = false;
    for (const auto& kv : syscalls) {
        if (kv.second == L"NtClose") hasNtClose = true;
        if (kv.second == L"NtCreateFile") hasNtCreateFile = true;
    }
    const bool loaded = sys::DriverClient::Get().IsLoaded();
    std::wstring liveExtra;
    if (loaded) {
        std::vector<sys::KernelProcessInfo> kprocs;
        const Status ps = sys::DriverClient::Get().QueryKernelProcesses(kprocs);
        sys::SsdtSnapshot ssdt;
        const Status ss = sys::DriverClient::Get().QuerySsdt(ssdt);
        std::vector<sys::KernelCallbackInfo> cbs;
        uint32_t mask = 0;
        const Status cs = sys::DriverClient::Get().QueryCallbacks(cbs, mask);
        liveExtra = Format(L" kprocs=%u(%ls) ssdt=%u+%u(%ls) cbs=%u(mask=0x%X,%ls)",
                           static_cast<unsigned>(kprocs.size()), ps.Ok() ? L"ok" : ps.Hex().c_str(),
                           ssdt.ntCount, ssdt.win32kCount, ss.Ok() ? L"ok" : ss.Hex().c_str(),
                           static_cast<unsigned>(cbs.size()), mask, cs.Ok() ? L"ok" : cs.Hex().c_str());
    }
    const ULONGLONG elapsed = GetTickCount64() - t0;
    report += Format(L"[driver] embedded=%u(%u bytes) syscalls=%u(NtClose=%u,NtCreateFile=%u) loaded=%u%ls time=%llums\r\n",
                     embedded ? 1u : 0u, static_cast<unsigned>(sysBytes),
                     static_cast<unsigned>(syscalls.size()),
                     hasNtClose ? 1u : 0u, hasNtCreateFile ? 1u : 0u,
                     loaded ? 1u : 0u, liveExtra.c_str(), elapsed);

    // The test-signing facts of this machine, so that a report shows what a driver test ran against.
    const sys::TestSignState testSign = sys::QueryTestSignState();
    report += Format(L"[testsign] elevated=%u secureBoot=%u/%u testSigning=%d embeddedCert=%u certInStores=%u/%u signedByEmbeddedCert=%u\r\n",
                     testSign.elevated ? 1u : 0u, testSign.secureBootCapable ? 1u : 0u, testSign.secureBootOn ? 1u : 0u,
                     testSign.testSigning, testSign.embeddedCertPresent ? 1u : 0u, testSign.certInRoot ? 1u : 0u,
                     testSign.certInTrustedPublisher ? 1u : 0u, testSign.driverSignedByEmbeddedCert ? 1u : 0u);
}

}  // namespace wh::views
