#include "pch.h"
#include "views/task_view.h"

#include "app.h"
#include "base/error.h"
#include "base/string_util.h"
#include "sys/command.h"
#include "sys/path_util.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "ui/util.h"
#include "views/common.h"

namespace wh::views {

namespace {

enum Column {
    ColName = 0,
    ColFolder,
    ColAction,
    ColArguments,
    ColTriggers,
    ColState,
    ColUser,
    ColLastRun,
    ColResult,
    ColNextRun,
    ColAuthor,
    ColRegistered,
    ColSigner
};

enum Command {
    CmdRun = kCmdUser + 0,
    CmdStop,
    CmdDisable,
    CmdEnable,
    CmdXml,
    CmdExportXml,
    CmdDelete,
};

// Tasks registered within this period are pointed out: a fresh task stands out.
constexpr uint64_t kRecentInterval = 7ull * 24 * 60 * 60 * 10000000;  // FILETIME ticks (100 ns)

bool IsMicrosoft(const sys::FileInfo& file) {
    return file.signature == sys::SignatureStatus::Trusted && IContains(ToLower(file.signer), L"microsoft");
}

bool IsDrivePath(const std::wstring& text) {
    return text.size() >= 3 && text[1] == L':';
}

bool IsScript(const std::wstring& path) {
    for (const wchar_t* extension : {L".bat", L".cmd", L".vbs", L".vbe", L".js", L".jse", L".wsf", L".wsh", L".ps1", L".hta"}) {
        if (IEndsWith(path, extension)) {
            return true;
        }
    }
    return false;
}

// The name belongs to a program that ships with Windows (notepad.exe, sc.exe, ...).
bool IsWindowsProgramName(const std::wstring& name) {
    const std::wstring lower = ToLower(name);
    return sys::FileExists(paths::SystemDirectory() + L"\\" + lower) || sys::FileExists(paths::WindowsDirectory() + L"\\" + lower);
}

// Accounts (and the Administrators group) that give a task system-wide rights.
bool IsPrivilegedAccount(const std::wstring& user) {
    static const wchar_t* const kAccounts[] = {L"SYSTEM",           L"LOCAL SERVICE", L"NETWORK SERVICE", L"S-1-5-18",
                                               L"S-1-5-19",         L"S-1-5-20",      L"LOCALSERVICE",   L"NETWORKSERVICE",
                                               L"Administrators",   L"S-1-5-32-544"};
    for (const wchar_t* account : kAccounts) {
        if (IEquals(user, account)) {
            return true;
        }
    }
    return IStartsWith(user, L"NT SERVICE\\") || IStartsWith(user, L"NT AUTHORITY\\");
}

// "\MicrosoftEdgeUpdateTaskMachineCore" outside \Microsoft: Windows' own tasks are signed by
// Microsoft, so an unsigned or third-party program under such a name is an impostor.
bool MimicsSystemName(const std::wstring& path) {
    const std::wstring name = ToLower(paths::FileName(path));
    return IStartsWith(name, L"microsoft") || IStartsWith(name, L"windows ") || IEquals(name, L"windows");
}

std::wstring JoinTriggers(const sys::TaskEntry& entry, const wchar_t* separator) {
    std::wstring text;
    for (const auto& trigger : entry.triggers) {
        if (!text.empty()) {
            text += separator;
        }
        text += trigger.text;
    }
    return text;
}

// The program behind the first action, resolved to a full path where possible.
std::wstring ActionText(const sys::TaskEntry& entry) {
    if (entry.actions.empty()) {
        return std::wstring();
    }
    const sys::TaskAction& first = entry.actions.front();
    if (first.type != sys::kTaskActionComHandler) {
        return entry.imagePath.empty() ? sys::TaskActionText(first) : entry.imagePath;
    }
    if (entry.extra == L"COM 类未注册") {
        return L"COM 类未注册：" + first.comClass;
    }
    if (!entry.comPackage.empty()) {
        return L"COM " + entry.extra;  // already names the app package
    }
    return L"COM " + (entry.extra.empty() ? first.comClass : entry.extra) + (entry.imagePath.empty() ? L"" : L"：" + entry.imagePath);
}

// Package names Microsoft signs its store components with (the name part is reserved for it too).
bool IsMicrosoftPackage(const std::wstring& package) {
    const std::wstring lower = ToLower(package);
    return IEndsWith(lower, L"__cw5n1h2txyewy") || IStartsWith(lower, L"microsoft") || IStartsWith(lower, L"windows.");
}

std::wstring FirstCommandLine(const sys::TaskEntry& entry) {
    return entry.actions.empty() ? std::wstring() : sys::TaskActionText(entry.actions.front());
}

std::wstring StateText(const sys::TaskEntry& entry) {
    std::wstring text = sys::TaskStateName(entry.state);
    if (entry.hidden) {
        text += L"（隐藏）";
    }
    return text;
}

std::wstring ResultText(uint32_t result) {
    // The scheduler's housekeeping codes are shorter without their number.
    if (result == 0x41303) {
        return L"尚未运行";
    }
    if (result == 0x41301) {
        return L"正在运行";
    }
    return sys::TaskResultText(result);
}

void EvaluateTaskRisk(const TaskItem& item, RiskAccumulator& risk) {
    const sys::TaskEntry& entry = item.entry;
    const std::wstring& path = entry.imagePath;
    const bool microsoftFolder = IStartsWith(entry.path, L"\\Microsoft\\");

    // ---- the program behind the task ----
    bool microsoft = false;
    if (item.fileMissing) {
        risk.Add(ui::Risk::High, L"程序文件不存在（已被删除、改名，或路径无法访问）");
    } else if (item.file != nullptr) {
        microsoft = IsMicrosoft(*item.file);
        AddSignatureRisk(risk, item.file.get(), path, false, false);
        // Vendor-signed code in a place any user can overwrite is normal for user software
        // but is exactly where malware plants itself.
        if (paths::IsUserWritableLocation(path) && item.file->signature == sys::SignatureStatus::Trusted && !microsoft) {
            risk.Add(ui::Risk::Medium, L"程序位于用户可写目录（签名者：" + item.file->signer + L"）");
        }
    }
    if (IStartsWith(path, L"\\\\")) {
        risk.Add(ui::Risk::High, L"程序位于网络共享上（可被远程替换）");
    } else if (!path.empty() && path.find(L'\\') == std::wstring::npos && path.find(L':') == std::wstring::npos &&
               !IsWindowsProgramName(path)) {
        risk.Add(ui::Risk::Medium, L"程序是不带路径的名称，按搜索顺序解析，可被同名程序顶替");
    }

    // ---- what an interpreter or COM handler was told to run ----
    if (!entry.payload.empty() && IsDrivePath(entry.payload) && !IEquals(entry.payload, path)) {
        if (item.payloadMissing) {
            risk.Add(ui::Risk::High, L"计划任务引用的脚本或 DLL 不存在");
        } else if (item.payloadFile != nullptr) {
            AddSignatureRisk(risk, item.payloadFile.get(), entry.payload, false, false);
        }
    }
    // A script that Windows itself ships is routine; anything else deserves a look.
    if (IsScript(entry.payload) && !(item.payloadFile != nullptr && IsMicrosoft(*item.payloadFile))) {
        risk.Add(ui::Risk::Medium, L"计划任务执行的是脚本文件");
    }
    if (IStartsWith(entry.payload, L"http://") || IStartsWith(entry.payload, L"https://")) {
        risk.Add(ui::Risk::High, L"从网络地址加载脚本或载荷");
    }

    // ---- every action's command line ----
    for (const auto& action : entry.actions) {
        if (action.type == sys::kTaskActionExec) {
            std::wstring reason;
            risk.Add(CommandLineRisk(action.program + L" " + action.arguments, reason), reason);
        } else if (action.type == sys::kTaskActionComHandler &&
                   (IStartsWith(action.comData, L"http://") || IStartsWith(action.comData, L"https://"))) {
            risk.Add(ui::Risk::High, L"COM 处理程序被要求加载网络地址");
        }
    }
    // Under \Microsoft\ this is routine (components of Windows editions that are not
    // installed); elsewhere the task is a leftover whose handler is gone.
    if (entry.extra == L"COM 类未注册" && !microsoftFolder) {
        risk.Add(ui::Risk::Low, L"COM 处理程序的类未注册（任务无法运行）");
    }
    if (!entry.comPackage.empty() && !IsMicrosoftPackage(entry.comPackage)) {
        risk.Add(ui::Risk::Medium, L"COM 处理程序由第三方应用包提供：" + entry.comPackage);
    }

    // ---- placement, name and rights ----
    if (item.file != nullptr && !microsoft) {
        if (microsoftFolder) {
            risk.Add(ui::Risk::High, L"位于 \\Microsoft 任务文件夹，但程序不是 Microsoft 签名的");
        } else if (MimicsSystemName(entry.path)) {
            risk.Add(ui::Risk::High, L"任务名模仿系统任务");
        }
        if (IsPrivilegedAccount(entry.user)) {
            risk.Add(ui::Risk::Medium, L"以高权限账户 " + entry.user + L" 运行第三方程序");
        }
        for (const auto& trigger : entry.triggers) {
            if (trigger.repeatMinutes != 0 && trigger.repeatMinutes <= 5) {
                risk.Add(ui::Risk::Medium, Format(L"每 %u 分钟重复执行", trigger.repeatMinutes));
                break;
            }
        }
    }
    if (entry.hidden && !microsoftFolder) {
        risk.Add(ui::Risk::Medium, L"隐藏的计划任务（任务计划程序默认不显示）");
    }

    // ---- recent change ----
    // Windows' own tasks are re-registered by every update; only elsewhere a fresh date says
    // something.
    const bool windowsOwn = microsoft || (!entry.comPackage.empty() && IsMicrosoftPackage(entry.comPackage));
    if (entry.date != 0 && !(windowsOwn && (microsoftFolder || !entry.comPackage.empty()))) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const uint64_t now64 = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        if (now64 > entry.date && now64 - entry.date < kRecentInterval) {
            risk.Add(ui::Risk::Low, L"任务在最近 7 天内注册");
        }
    }

    // ---- not in effect ----
    if (!entry.enabled || entry.state == sys::kTaskStateDisabled) {
        risk.Cap(ui::Risk::Low, L"计划任务已禁用，不会自动运行");
    }
}

std::wstring ElevationHint() {
    return L"\n\n提示：修改其他账户的计划任务（多数位于 \\Microsoft 文件夹）需要以管理员身份运行。";
}

// The write paths, exercised on a temporary task of the current user that has a trigger far in
// the future, so it never runs; the task is removed again whatever happens.
std::wstring TaskWriteTest() {
    const wchar_t* path = L"\\WinHunterSelfTest";
    const std::wstring xml =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <RegistrationInfo><Description>WinHunter self test (removed automatically)</Description></RegistrationInfo>\r\n"
        L"  <Triggers><TimeTrigger><StartBoundary>2030-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>\r\n"
        L"  <Principals><Principal id=\"Author\"></Principal></Principals>\r\n"
        L"  <Settings><Enabled>true</Enabled><Hidden>false</Hidden></Settings>\r\n"
        L"  <Actions Context=\"Author\"><Exec><Command>C:\\Windows\\System32\\whoami.exe</Command></Exec></Actions>\r\n"
        L"</Task>";
    const Status registered = sys::RegisterTaskXml(path, xml);
    int createdState = 0;
    bool createdFlag = false;
    sys::QueryTaskState(path, createdState, createdFlag);
    const Status disable = sys::SetTaskEnabled(path, false);
    int disabledState = 0;
    bool disabledFlag = true;
    sys::QueryTaskState(path, disabledState, disabledFlag);
    const Status enable = sys::SetTaskEnabled(path, true);
    int enabledState = 0;
    bool enabledFlag = false;
    sys::QueryTaskState(path, enabledState, enabledFlag);
    const Status remove = sys::DeleteTask(path);
    int afterState = 0;
    bool afterFlag = true;
    const Status after = sys::QueryTaskState(path, afterState, afterFlag);  // must fail: no longer there
    return Format(L"  write test: register=%ls(state %d%s) disable=%ls(state %d%s) enable=%ls(state %d%s) delete=%ls gone=%u\n",
                  registered.Hex().c_str(), createdState, createdFlag ? L", enabled" : L"", disable.Hex().c_str(), disabledState,
                  disabledFlag ? L", enabled" : L", disabled", enable.Hex().c_str(), enabledState, enabledFlag ? L", enabled" : L", disabled",
                  remove.Hex().c_str(), after.Failed() ? 1 : 0);
}

}  // namespace

void TaskView::Load(std::vector<TaskItem>& items, CancellationToken&) {
    std::vector<sys::TaskEntry> entries;
    std::wstring note;
    const Status status = sys::QueryTasks(entries, note);
    if (status.Failed() && entries.empty()) {
        note += Format(L"无法连接任务计划程序：%ls", status.Message().c_str());
    }
    if (!note.empty()) {
        SetLoadNote(std::move(note));
    }
    items.reserve(entries.size());
    for (auto& entry : entries) {
        TaskItem item;
        item.fileMissing = FileMissing(entry.imagePath);
        item.payloadMissing = IsDrivePath(entry.payload) && FileMissing(entry.payload);
        item.entry = std::move(entry);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> TaskView::DefineColumns() const {
    return {
        {L"任务名", 190},      {L"文件夹", 150},     {L"操作", 280},         {L"参数", 200},         {L"触发器", 190},
        {L"状态", 90},         {L"运行身份", 100},   {L"上次运行", 130},     {L"上次结果", 130},     {L"下次运行", 130},
        {L"作者", 130},        {L"注册时间", 130},   {L"签名者", 150},
    };
}

std::wstring TaskView::CountText(size_t count) const { return Format(L"%u 个计划任务", static_cast<unsigned>(count)); }

std::wstring TaskTraits::Path(const TaskItem& item) { return item.entry.imagePath; }

std::wstring TaskTraits::Key(const TaskItem& item) { return item.entry.path; }

std::wstring TaskTraits::Text(const TaskItem& item, int column, const Model&) {
    const sys::TaskEntry& entry = item.entry;
    switch (column) {
    case ColName: return entry.name;
    case ColFolder: return entry.folder;
    case ColAction: return ActionText(entry);
    case ColArguments: return entry.arguments;
    case ColTriggers: return JoinTriggers(entry, L"；");
    case ColState: return StateText(entry);
    case ColUser: return entry.user;
    case ColLastRun: return FormatDateTime(entry.lastRunTime);
    case ColResult: return ResultText(entry.lastResult);
    case ColNextRun: return FormatDateTime(entry.nextRunTime);
    case ColAuthor: return entry.author;
    case ColRegistered: return FormatDateTime(entry.date);
    case ColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    default: return std::wstring();
    }
}

ui::Risk TaskTraits::RiskOf(const TaskItem& item) {
    RiskAccumulator risk;
    EvaluateTaskRisk(item, risk);
    return risk.Level();
}

std::wstring TaskRiskText(const TaskItem& item) {
    RiskAccumulator risk;
    EvaluateTaskRisk(item, risk);
    return risk.Text();
}

std::wstring TaskTraits::Details(const TaskItem& item, const Model&) {
    const sys::TaskEntry& entry = item.entry;
    RiskAccumulator risk;
    EvaluateTaskRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"任务", entry.path);
    text.Add(L"描述", entry.description);
    std::vector<std::wstring> actions;
    for (const auto& action : entry.actions) {
        actions.push_back(sys::TaskActionText(action));
    }
    text.AddList(L"操作", actions, L"\r\n        ");
    std::vector<std::wstring> triggers;
    for (const auto& trigger : entry.triggers) {
        triggers.push_back(trigger.text);
    }
    text.AddList(L"触发器", triggers, L"；");
    text.Add(L"状态", StateText(entry));
    text.Add(L"运行身份", entry.user);
    text.Add(L"登录类型", sys::TaskLogonTypeName(entry.logonType));
    text.Add(L"运行级别", entry.runLevel == sys::kTaskRunLevelHighest ? L"最高权限" : L"最低权限");
    text.Add(L"上次运行", FormatDateTime(entry.lastRunTime) + L"，结果：" + sys::TaskResultText(entry.lastResult));
    text.Add(L"下次运行", FormatDateTime(entry.nextRunTime));
    text.Add(L"作者", entry.author);
    text.Add(L"注册时间", FormatDateTime(entry.date));
    text.Add(L"来源", entry.source);
    if (!entry.actions.empty() && entry.actions.front().type == sys::kTaskActionComHandler) {
        text.Add(L"COM 类", entry.actions.front().comClass);
        text.Add(L"COM 类名", entry.extra);
        text.Add(L"应用包", entry.comPackage);
        text.Add(L"COM 数据", entry.actions.front().comData);
    }
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"文件版本", item.file->fileVersion);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    text.Add(L"安全描述符", entry.sddl);
    return text.Build();
}

bool TaskTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& left = model.Item(a).entry;
    const auto& right = model.Item(b).entry;
    switch (column) {
    case ColState: return left.enabled != right.enabled ? left.enabled < right.enabled : left.state < right.state;
    case ColLastRun: return left.lastRunTime < right.lastRunTime;
    case ColNextRun: return left.nextRunTime < right.nextRunTime;
    case ColRegistered: return left.date < right.date;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void TaskTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::TaskEntry& entry = model.Item(rows[0]).entry;
    menu.Add(CmdRun, L"运行任务…");
    if (entry.state == sys::kTaskStateRunning) {
        menu.Add(CmdStop, L"停止任务");
    }
    menu.Separator();
    menu.Add(entry.enabled ? CmdDisable : CmdEnable, entry.enabled ? L"禁用计划任务" : L"启用计划任务");
    menu.Separator();
    menu.Add(CmdXml, L"查看任务 XML");
    menu.Add(CmdExportXml, L"导出任务 XML…");
    if (!entry.imagePath.empty()) {
        menu.AddOpenLocation(entry.imagePath);
        menu.AddFileProperties(entry.imagePath);
    }
    menu.AddCopy(L"任务名", entry.name);
    menu.AddCopy(L"任务路径", entry.path);
    menu.AddCopy(L"命令", FirstCommandLine(entry));
    menu.Separator();
    menu.Add(CmdDelete, L"删除计划任务…");
}

bool TaskTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    const HWND window = OwnerWindow();
    const sys::TaskEntry entry = model.Item(rows[0]).entry;  // copied: the page may reload meanwhile
    switch (command) {
    case CmdRun:
        // Running a task starts a program; in an investigation that must never happen by accident.
        if (App::Confirm(window, Format(L"确定要立即运行计划任务“%ls”吗？\n\n命令：%ls", entry.name.c_str(), FirstCommandLine(entry).c_str()),
                         L"运行计划任务")) {
            RunOffUiThread(L"运行计划任务", [path = entry.path, name = entry.name] {
                const Status status = sys::RunTask(path);
                return status.Failed() ? Format(L"无法运行计划任务“%ls”：%ls%ls", name.c_str(), status.Message().c_str(), ElevationHint().c_str())
                                       : std::wstring();
            });
        }
        return true;
    case CmdStop:
        RunOffUiThread(L"停止计划任务", [path = entry.path, name = entry.name] {
            const Status status = sys::StopTask(path);
            return status.Failed() ? Format(L"无法停止计划任务“%ls”：%ls%ls", name.c_str(), status.Message().c_str(), ElevationHint().c_str())
                                   : std::wstring();
        });
        return true;
    case CmdDisable:
    case CmdEnable: {
        const bool disable = command == CmdDisable;
        RunOffUiThread(L"计划任务", [path = entry.path, name = entry.name, disable] {
            const Status status = sys::SetTaskEnabled(path, !disable);
            return status.Failed()
                       ? Format(L"无法%s计划任务“%ls”：%ls%ls", disable ? L"禁用" : L"启用", name.c_str(), status.Message().c_str(),
                                ElevationHint().c_str())
                       : std::wstring();
        });
        return true;
    }
    case CmdXml:
        ui::ShowTextView(window, L"任务 XML：" + entry.path, entry.xml.empty() ? L"（无法读取任务 XML）" : entry.xml, entry.name + L".xml");
        return true;
    case CmdExportXml: {
        const std::wstring target = ui::SaveFileDialog(window, L"XML 文件 (*.xml)\0*.xml\0所有文件 (*.*)\0*.*\0", L"xml", entry.name + L".xml");
        if (!target.empty() && !ui::WriteUtf16File(target, entry.xml)) {
            App::ShowError(window, L"导出任务 XML", Format(L"无法写入文件：%ls", Win32ErrorMessage(GetLastError()).c_str()));
        }
        return true;
    }
    case CmdDelete:
        if (App::Confirm(window,
                         Format(L"确定要删除计划任务“%ls”吗？\n\n任务路径：%ls\n命令：%ls\n\n删除后无法恢复，需要重新创建任务。",
                                entry.name.c_str(), entry.path.c_str(), FirstCommandLine(entry).c_str()),
                         L"删除计划任务")) {
            RunOffUiThread(L"删除计划任务", [path = entry.path, name = entry.name] {
                const Status status = sys::DeleteTask(path);
                return status.Failed() ? Format(L"删除计划任务“%ls”失败：%ls%ls", name.c_str(), status.Message().c_str(), ElevationHint().c_str())
                                       : std::wstring();
            });
        }
        return true;
    default:
        return false;
    }
}

bool TaskView::OnActivate(TaskItem& item, Model&) {
    const sys::TaskEntry& entry = item.entry;
    ui::ShowTextView(OwnerWindow(), L"任务 XML：" + entry.path, entry.xml.empty() ? L"（无法读取任务 XML）" : entry.xml,
                     entry.name + L".xml");
    return true;
}

void TaskView::OnItemsSet() {
    VerifyFileSignatures(&TaskItem::file);
    // Scripts handed to an interpreter or a COM handler get their own signature check.
    RequestSignatures(&TaskItem::payloadFile,
                      [](const TaskItem& item) { return IsDrivePath(item.entry.payload) ? item.entry.payload : std::wstring(); });
}

void TaskSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::TaskEntry> entries;
    std::wstring note;
    const Status status = sys::QueryTasks(entries, note);
    report += Format(L"[tasks] status=%ls count=%u time=%ums note=<%ls>\n", status.Hex().c_str(), static_cast<unsigned>(entries.size()),
                     static_cast<unsigned>(GetTickCount64() - start), note.c_str());
    unsigned hidden = 0, disabled = 0, comHandlers = 0, noXml = 0, running = 0, noActions = 0;
    std::map<std::wstring, unsigned> folders;
    for (const auto& entry : entries) {
        hidden += entry.hidden;
        disabled += !entry.enabled;
        running += entry.state == sys::kTaskStateRunning;
        noActions += entry.actions.empty();
        noXml += entry.xml.empty();
        comHandlers += !entry.actions.empty() && entry.actions.front().type == sys::kTaskActionComHandler;
        ++folders[entry.folder];
    }
    report += Format(L"  folders=%u hidden=%u disabled=%u running=%u comHandlers=%u noActions=%u noXml=%u\n",
                     static_cast<unsigned>(folders.size()), hidden, disabled, running, comHandlers, noActions, noXml);
    // Risk evaluation with signatures resolved synchronously.
    sys::FileVerService& files = sys::FileVerService::Get();
    std::unordered_map<std::wstring, std::shared_ptr<const sys::FileInfo>> cache;
    unsigned flagged = 0;
    for (const auto& entry : entries) {
        TaskItem item;
        item.entry = entry;
        item.fileMissing = FileMissing(entry.imagePath);
        item.payloadMissing = IsDrivePath(entry.payload) && FileMissing(entry.payload);
        const auto info = [&](const std::wstring& path) {
            if (path.empty() || !IsDrivePath(path)) {
                return std::shared_ptr<const sys::FileInfo>();
            }
            auto found = cache.find(path);
            if (found == cache.end()) {
                found = cache.emplace(path, files.Get(path)).first;
            }
            return found->second;
        };
        item.file = info(entry.imagePath);
        item.payloadFile = info(entry.payload);
        RiskAccumulator risk;
        EvaluateTaskRisk(item, risk);
        report += Format(L"  %ls | %ls | user=<%ls> | action=<%ls> | args=<%ls> | payload=<%ls> | triggers=<%ls> | file=%ls%s\n",
                         entry.path.c_str(), StateText(entry).c_str(), entry.user.c_str(), ActionText(entry).c_str(),
                         entry.arguments.c_str(), entry.payload.c_str(), JoinTriggers(entry, L"; ").c_str(),
                         item.file ? item.file->SignatureText().c_str() : L"?", risk.Flagged() ? L" | RISK" : L"");
        if (risk.Flagged()) {
            ++flagged;
            report += Format(L"      RISK(%u) %ls\n", static_cast<unsigned>(risk.Level()), risk.Text().c_str());
        }
    }
    report += Format(L"  flagged=%u\n", flagged);
    report += TaskWriteTest();
}

}  // namespace wh::views
