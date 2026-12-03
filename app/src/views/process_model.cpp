#include "pch.h"
#include "views/process_model.h"

#include "app.h"
#include "base/handle.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "ui/util.h"
#include "views/common.h"
#include "views/process_detail.h"

namespace wh::views {

namespace {

enum Column {
    ColPid = 0,
    ColName,
    ColParent,
    ColThreads,
    ColHandles,
    ColCpu,
    ColWorkingSet,
    ColPrivate,
    ColSession,
    ColStart,
    ColUser,
    ColPath,
    ColCmdLine,
    ColCompany,
    ColSigner,
    ColDescription,
    ColIntegrity,
    ColCount
};

enum Command {
    CmdEndProcess = kCmdUser + 0,
    CmdEndTree,
    CmdSuspend,
    CmdResume,
    CmdPropertiesDialog,  // reserved for the process detail window
};

enum class Home {
    Windows,          // %SystemRoot%
    System32,         // %SystemRoot%\System32
    System32OrWow64,  // %SystemRoot%\System32 or SysWOW64
    SystemApps,       // %SystemRoot%\System32 or anywhere below %SystemRoot%\SystemApps
    Wbem,             // %SystemRoot%\System32\wbem
};

// Images that must run from their system location; anything else with these names is suspicious.
struct WellKnownImage {
    const wchar_t* name;  // lower case
    Home home;
};

const WellKnownImage kWellKnown[] = {
    {L"svchost.exe", Home::System32},     {L"lsass.exe", Home::System32},           {L"csrss.exe", Home::System32},
    {L"services.exe", Home::System32},    {L"smss.exe", Home::System32},            {L"wininit.exe", Home::System32},
    {L"winlogon.exe", Home::System32},    {L"lsm.exe", Home::System32},             {L"dwm.exe", Home::System32},
    {L"spoolsv.exe", Home::System32},     {L"searchindexer.exe", Home::System32},   {L"fontdrvhost.exe", Home::System32},
    {L"sihost.exe", Home::System32},      {L"ctfmon.exe", Home::System32},          {L"logonui.exe", Home::System32},
    {L"audiodg.exe", Home::System32},     {L"sppsvc.exe", Home::System32},          {L"tiworker.exe", Home::System32},
    {L"trustedinstaller.exe", Home::System32}, {L"wuauclt.exe", Home::System32},     {L"taskhostw.exe", Home::System32},
    {L"searchprotocolhost.exe", Home::System32}, {L"searchfilterhost.exe", Home::System32},
    {L"securityhealthservice.exe", Home::System32}, {L"useraccountbroker.exe", Home::System32},
    {L"explorer.exe", Home::Windows},
    {L"dllhost.exe", Home::System32OrWow64}, {L"rundll32.exe", Home::System32OrWow64},
    {L"regsvr32.exe", Home::System32OrWow64}, {L"mmc.exe", Home::System32OrWow64},
    {L"conhost.exe", Home::System32OrWow64}, {L"taskmgr.exe", Home::System32OrWow64},
    {L"wmiprvse.exe", Home::Wbem},
    {L"runtimebroker.exe", Home::SystemApps}, {L"shellexperiencehost.exe", Home::SystemApps},
    {L"startmenuexperiencehost.exe", Home::SystemApps}, {L"searchhost.exe", Home::SystemApps},
    {L"textinputhost.exe", Home::SystemApps}, {L"applicationframehost.exe", Home::SystemApps},
};

const WellKnownImage* FindWellKnown(const std::wstring& lowerName) {
    for (const auto& image : kWellKnown) {
        if (lowerName == image.name) {
            return &image;
        }
    }
    return nullptr;
}

bool LivesInExpectedHome(const std::wstring& path, const WellKnownImage& image) {
    const std::wstring& windows = paths::WindowsDirectory();
    const std::wstring& system32 = paths::SystemDirectory();
    switch (image.home) {
    case Home::Windows: return IEquals(path, windows + L"\\" + image.name);
    case Home::System32: return IEquals(path, system32 + L"\\" + image.name);
    case Home::System32OrWow64:
        return IEquals(path, system32 + L"\\" + image.name) || IEquals(path, windows + L"\\SysWOW64\\" + image.name);
    case Home::Wbem: return IEquals(path, system32 + L"\\wbem\\" + image.name);
    case Home::SystemApps:
        return IEquals(path, system32 + L"\\" + image.name) || paths::IsUnder(path, windows + L"\\SystemApps");
    }
    return true;
}

bool OpenAndAct(ULONG_PTR pid, DWORD access, const std::function<bool(HANDLE)>& action) {
    HANDLE raw = OpenProcess(access, FALSE, static_cast<DWORD>(pid));
    if (raw == nullptr) {
        return false;
    }
    UniqueHandle process(raw);
    return action(process.Get());
}

}  // namespace

std::vector<ui::Column> ProcessColumns() {
    return {
        {L"PID", 60, LVCFMT_RIGHT},         {L"进程名", 190},        {L"父进程", 170},          {L"线程", 50, LVCFMT_RIGHT},
        {L"句柄", 62, LVCFMT_RIGHT},        {L"CPU 时间", 110, LVCFMT_RIGHT}, {L"工作集", 90, LVCFMT_RIGHT}, {L"专用字节", 92, LVCFMT_RIGHT},
        {L"会话", 45, LVCFMT_RIGHT},        {L"启动时间", 140},      {L"用户", 150},            {L"映像路径", 340},
        {L"命令行", 420},                   {L"公司", 170},          {L"签名者", 170},          {L"描述", 220},
        {L"完整性", 110},
    };
}

std::wstring ProcessTraits::Text(const ProcessItem& item, int column, const ProcModelBase&) {
    const sys::ProcessSnapshot& snap = item.snap;
    const ULONG_PTR pid = reinterpret_cast<ULONG_PTR>(snap.pid);
    switch (column) {
    case ColPid: return FormatNumber(static_cast<int64_t>(pid));
    case ColName: return snap.imageName;
    case ColParent: {
        const ULONG_PTR parentPid = reinterpret_cast<ULONG_PTR>(snap.parentPid);
        if (parentPid == 0) {
            return L"-";
        }
        return Format(L"%llu (%s)", parentPid, item.parentName.empty() ? L"已退出" : item.parentName.c_str());
    }
    case ColThreads: return FormatNumber(snap.threadCount);
    case ColHandles: return FormatNumber(snap.handleCount);
    case ColCpu: return FormatCpuTime(snap.kernelTime + snap.userTime);
    case ColWorkingSet: return FormatSize(snap.workingSet);
    case ColPrivate: return FormatSize(snap.privateBytes);
    case ColSession: return FormatNumber(snap.sessionId);
    case ColStart: return FormatDateTime(snap.createTime);
    case ColUser: return item.user;
    case ColPath: return item.path;
    case ColCmdLine: return item.commandLine;
    case ColCompany: return item.file ? item.file->company : std::wstring();
    case ColSigner:
        if (item.file) {
            return item.file->SignatureText();
        }
        if (!item.enriched) {
            return L"验证中…";
        }
        return item.noFile ? std::wstring() : std::wstring(L"…");
    case ColDescription: return item.file ? item.file->description : std::wstring();
    case ColIntegrity: {
        std::wstring text = item.integrity;
        if (!item.protection.empty()) {
            if (!text.empty()) {
                text += L" / ";
            }
            text += item.protection;
        }
        return text;
    }
    default: return std::wstring();
    }
}

ui::Risk EvaluateProcessRisk(const ProcessItem& item, std::wstring& reason) {
    RiskAccumulator risk;
    if (item.noFile || !item.enriched) {
        reason.clear();
        return ui::Risk::None;
    }

    const std::wstring name = ToLower(paths::FileName(item.path.empty() ? item.snap.imageName : item.path));
    if (const WellKnownImage* known = FindWellKnown(name)) {
        if (!item.path.empty() && !LivesInExpectedHome(item.path, *known)) {
            risk.Add(ui::Risk::High, L"系统进程名被冒用（运行路径异常）");
        } else if (known->home == Home::System32 && name == L"svchost.exe" && !IContains(item.commandLine, L" -k")) {
            risk.Add(ui::Risk::Medium, L"svchost.exe 未带 -k 参数");
        }
    }

    const bool missing = FileMissing(item.path);  // raw NT paths cannot be judged and count as present
    AddSignatureRisk(risk, item.file.get(), item.path, missing, false);
    if (item.file == nullptr && item.path.empty() && sys::IsElevated()) {
        risk.Add(ui::Risk::Low, L"无法打开进程读取映像路径");
    }

    std::wstring commandReason;
    const ui::Risk commandRisk = CommandLineRisk(item.commandLine, commandReason);
    risk.Add(commandRisk, commandReason);
    reason = risk.Text();
    return risk.Level();
}

ui::Risk ProcessTraits::RiskOf(const ProcessItem& item) {
    std::wstring reason;
    return EvaluateProcessRisk(item, reason);
}

std::wstring ProcessTraits::Details(const ProcessItem& item, const ProcModelBase&) {
    const sys::ProcessSnapshot& snap = item.snap;
    DetailText text;
    std::wstring reason;
    const ui::Risk risk = EvaluateProcessRisk(item, reason);
    if (risk != ui::Risk::None) {
        text.Add(L"风险", reason);
    }
    text.Add(L"进程", Format(L"%s (PID %llu)", snap.imageName.c_str(), reinterpret_cast<ULONG_PTR>(snap.pid)));
    text.Add(L"父进程",
             Format(L"%llu (%s)", reinterpret_cast<ULONG_PTR>(snap.parentPid), item.parentName.empty() ? L"已退出" : item.parentName.c_str()));
    text.Add(L"映像路径", item.path);
    text.Add(L"命令行", item.commandLine);
    text.Add(L"用户", item.user);
    text.Add(L"完整性", item.integrity);
    text.Add(L"保护", item.protection);
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"描述", item.file->description);
        text.Add(L"产品", item.file->productName);
        text.Add(L"文件版本", item.file->fileVersion);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    text.Add(L"会话", std::to_wstring(snap.sessionId));
    text.Add(L"启动时间", FormatDateTime(snap.createTime));
    text.Add(L"线程 / 句柄", Format(L"%u / %u", snap.threadCount, snap.handleCount));
    text.Add(L"工作集 / 专用字节", Format(L"%s / %s", FormatSize(snap.workingSet).c_str(), FormatSize(snap.privateBytes).c_str()));
    text.Add(L"CPU 时间（内核 + 用户）", Format(L"%s + %s", FormatCpuTime(snap.kernelTime).c_str(), FormatCpuTime(snap.userTime).c_str()));
    return text.Build();
}

bool ProcessTraits::LessThan(size_t rowIndexA, size_t rowIndexB, int column, const ProcModelBase& model) {
    const ProcessItem& a = model.Item(rowIndexA);
    const ProcessItem& b = model.Item(rowIndexB);
    switch (column) {
    case ColPid: return reinterpret_cast<ULONG_PTR>(a.snap.pid) < reinterpret_cast<ULONG_PTR>(b.snap.pid);
    case ColParent: return reinterpret_cast<ULONG_PTR>(a.snap.parentPid) < reinterpret_cast<ULONG_PTR>(b.snap.parentPid);
    case ColThreads: return a.snap.threadCount < b.snap.threadCount;
    case ColHandles: return a.snap.handleCount < b.snap.handleCount;
    case ColCpu: return a.snap.kernelTime + a.snap.userTime < b.snap.kernelTime + b.snap.userTime;
    case ColWorkingSet: return a.snap.workingSet < b.snap.workingSet;
    case ColPrivate: return a.snap.privateBytes < b.snap.privateBytes;
    case ColSession: return a.snap.sessionId < b.snap.sessionId;
    case ColStart: return a.snap.createTime < b.snap.createTime;
    default: return ui::NaturalCellLess(model, rowIndexA, rowIndexB, column);
    }
}

void ProcessTraits::FillContextMenu(HMENU, const ProcModelBase& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const ProcessItem& item = model.Item(rows[0]);
    const bool native = reinterpret_cast<ULONG_PTR>(item.snap.pid) > 4;
    menu.Add(CmdPropertiesDialog, L"查看进程详情（线程 / 模块 / 句柄 / 内存 / Hook）…");
    menu.Separator();
    if (native) {
        menu.Add(CmdEndProcess, L"结束进程");
        menu.Add(CmdEndTree, L"结束进程树");
        menu.Add(CmdSuspend, L"挂起进程");
        menu.Add(CmdResume, L"恢复进程");
        menu.Separator();
    }
    menu.AddOpenLocation(item.path);
    menu.AddFileProperties(item.path);
    menu.AddCopy(L"映像路径", item.path);
    menu.AddCopy(L"命令行", item.commandLine);
}

namespace {

// Collects 'pid' and every descendant so children can be terminated first.
std::vector<ULONG_PTR> ProcessTree(const ProcModelBase& model, ULONG_PTR pid) {
    std::vector<ULONG_PTR> tree{pid};
    for (size_t index = 0; index < tree.size(); ++index) {
        for (const ProcessItem& item : model.Items()) {
            if (reinterpret_cast<ULONG_PTR>(item.snap.parentPid) == tree[index] &&
                reinterpret_cast<ULONG_PTR>(item.snap.pid) != tree[index]) {
                const ULONG_PTR child = reinterpret_cast<ULONG_PTR>(item.snap.pid);
                if (std::find(tree.begin(), tree.end(), child) == tree.end()) {
                    tree.push_back(child);
                }
            }
        }
    }
    return tree;
}

}  // namespace

bool ProcessTraits::InvokeCommand(int command, ProcModelBase& model, const std::vector<size_t>& rows) {
    const HWND window = OwnerWindow();
    const ProcessItem& item = model.Item(rows[0]);
    const ULONG_PTR pid = reinterpret_cast<ULONG_PTR>(item.snap.pid);
    const bool suspendAvailable = nt::Nt().NtSuspendProcess != nullptr && nt::Nt().NtResumeProcess != nullptr;
    const auto fail = [&window, &item, pid](const wchar_t* action) {
        App::ShowError(window, action, Format(L"对 %s (PID %llu) 执行操作失败：权限不足、进程受保护或进程已退出。",
                                              item.snap.imageName.c_str(), pid));
    };

    switch (command) {
    case CmdPropertiesDialog:
        ShowProcessDetail(window, static_cast<uint32_t>(pid), item.snap.imageName, item.path, item.commandLine);
        return true;
    case CmdEndProcess:
    case CmdEndTree: {
        const bool wholeTree = command == CmdEndTree;
        if (!App::Confirm(window,
                          Format(L"确定要%s %s (PID %llu) 吗？", wholeTree ? L"结束进程树" : L"结束进程",
                                 item.snap.imageName.c_str(), pid),
                          L"结束进程")) {
            return true;
        }
        const auto terminate = [](HANDLE process) { return TerminateProcess(process, 1) != FALSE; };
        if (wholeTree) {
            const std::vector<ULONG_PTR> tree = ProcessTree(model, pid);
            for (size_t i = tree.size(); i-- > 0;) {  // children first
                OpenAndAct(tree[i], PROCESS_TERMINATE, terminate);
            }
        } else if (!OpenAndAct(pid, PROCESS_TERMINATE, terminate)) {
            fail(L"结束进程");
        }
        App::Get().RefreshActiveViewLater(600);
        return true;
    }
    case CmdSuspend:
    case CmdResume: {
        const bool suspend = command == CmdSuspend;
        if (!App::Confirm(window,
                          Format(L"确定要%s %s (PID %llu) 吗？", suspend ? L"挂起" : L"恢复", item.snap.imageName.c_str(), pid),
                          suspend ? L"挂起进程" : L"恢复进程")) {
            return true;
        }
        if (!suspendAvailable ||
            !OpenAndAct(pid, PROCESS_SUSPEND_RESUME, [suspend](HANDLE process) {
                return (suspend ? nt::Nt().NtSuspendProcess(process) : nt::Nt().NtResumeProcess(process)) == 0;
            })) {
            fail(suspend ? L"挂起进程" : L"恢复进程");
        }
        return true;
    }
    default:
        return false;
    }
}

void ProcessSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::ProcessSnapshot> processes;
    const Status status = sys::QueryProcessSnapshot(processes);
    size_t threads = 0;
    for (const auto& process : processes) {
        threads += process.threads.size();
    }
    report += Format(L"[process] status=%s processes=%u threads=%u snapshot=%ums\n", status.Hex().c_str(),
                     static_cast<unsigned>(processes.size()), static_cast<unsigned>(threads),
                     static_cast<unsigned>(GetTickCount64() - start));

    // Enrich a few processes with paths and signatures to exercise the helpers.
    size_t shown = 0;
    for (const auto& process : processes) {
        if (shown >= 8) {
            break;
        }
        sys::ProcessBasic basic;
        sys::QueryProcessBasic(process.pid, basic);
        if (basic.path.empty()) {
            continue;
        }
        const auto info = sys::FileVerService::Get().Get(basic.path);
        ProcessItem item;
        item.snap = process;
        item.path = basic.path;
        item.commandLine = basic.commandLine;
        item.user = basic.user;
        item.file = info;
        item.enriched = true;
        std::wstring reason;
        const ui::Risk risk = EvaluateProcessRisk(item, reason);
        report += Format(L"  pid=%-6llu %-24s risk=%u %ls\n      path=%ls\n      signature: %ls %ls\n",
                         reinterpret_cast<ULONG_PTR>(process.pid), process.imageName.c_str(), static_cast<unsigned>(risk),
                         reason.c_str(), basic.path.c_str(), info->SignatureText().c_str(), info->fromCatalog ? L"(catalog)" : L"");
        ++shown;
    }
}

}  // namespace wh::views
