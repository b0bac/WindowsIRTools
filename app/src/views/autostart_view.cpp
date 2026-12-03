#include "pch.h"
#include "views/autostart_view.h"

#include "app.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/command.h"
#include "sys/file_ver.h"
#include "sys/path_util.h"
#include "ui/ui.h"
#include "views/common.h"

namespace wh::views {

namespace {

enum Column {
    ColCategory = 0,
    ColName,
    ColImage,
    ColArguments,
    ColPayload,
    ColLocation,
    ColUser,
    ColState,
    ColModified,
    ColSigner,
    ColCompany
};

enum Command {
    CmdDisable = kCmdUser + 0,
    CmdEnable,
    CmdDelete,
};

// Keys changed within this period are pointed out: a fresh persistence entry stands out.
constexpr uint64_t kRecentInterval = 7ull * 24 * 60 * 60 * 10000000;  // FILETIME ticks (100 ns)

// Exercises the disable/enable/delete paths on a temporary value; defined next to the self-test.
std::wstring AutostartWriteTest();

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

// The name belongs to a program that ships with Windows (notepad.exe, taskmgr.exe, ...).
bool IsWindowsProgramName(const std::wstring& name) {
    const std::wstring lower = ToLower(name);
    return sys::FileExists(paths::SystemDirectory() + L"\\" + lower) || sys::FileExists(paths::WindowsDirectory() + L"\\" + lower);
}

std::wstring LocationText(const sys::AutostartEntry& entry) {
    return entry.fileEntry ? entry.keyPath : sys::FullRegPath(entry);
}

const wchar_t* StateText(const sys::AutostartEntry& entry) {
    if (entry.disabled) {
        return L"已禁用";
    }
    return entry.active ? L"已启用" : L"未启用";
}

void EvaluateAutostartRisk(const AutostartItem& item, RiskAccumulator& risk) {
    const sys::AutostartEntry& entry = item.entry;
    const std::wstring& path = entry.imagePath;

    // ---- the program behind the entry ----
    if (item.fileMissing) {
        risk.Add(ui::Risk::High, L"目标文件不存在（已被删除、改名，或路径无法访问）");
    } else if (item.file != nullptr) {
        AddSignatureRisk(risk, item.file.get(), path, false, false);
        // Vendor-signed code in a place any user can overwrite is normal for per-user software
        // but is exactly where malware plants itself.
        if (paths::IsUserWritableLocation(path) && item.file->signature == sys::SignatureStatus::Trusted && !IsMicrosoft(*item.file)) {
            risk.Add(ui::Risk::Medium, L"目标位于用户可写目录（签名者：" + item.file->signer + L"）");
        }
    }

    // ---- what an interpreter was told to run ----
    if (!entry.payload.empty() && IsDrivePath(entry.payload) && !IEquals(entry.payload, path)) {
        if (item.payloadMissing) {
            risk.Add(ui::Risk::High, L"启动项引用的脚本或 DLL 不存在");
        } else if (item.payloadFile != nullptr) {
            AddSignatureRisk(risk, item.payloadFile.get(), entry.payload, false, false);
        }
    }
    if (IsScript(entry.payload)) {
        risk.Add(ui::Risk::Medium, L"启动项执行的是脚本文件");
    }
    if (IStartsWith(entry.payload, L"http://") || IStartsWith(entry.payload, L"https://")) {
        risk.Add(ui::Risk::High, L"从网络地址加载脚本或载荷");
    }

    std::wstring reason;
    risk.Add(CommandLineRisk(entry.command, reason), reason);

    // ---- rules of the autostart kind ----
    switch (entry.kind) {
    case sys::AutostartKind::ImageHijack:
        // A debugger replaces whatever program the key is named after.
        risk.Add(IsWindowsProgramName(entry.name) ? ui::Risk::High : ui::Risk::Medium,
                 L"映像劫持：启动 " + entry.name + L" 时实际运行的是调试器");
        break;
    case sys::AutostartKind::EnvironmentInject:
        risk.Add(ui::Risk::High, L"环境变量注入：启动 " + entry.name + L" 时会加载 .NET Profiler DLL（代码注入 / 绕过 AMSI 的常用手法）");
        break;
    case sys::AutostartKind::SilentProcessExit:
        risk.Add(ui::Risk::Medium, L"进程退出监视器（可被用来自动启动程序）");
        break;
    case sys::AutostartKind::AppInit:
        risk.Add(ui::Risk::High, L"AppInit_DLLs 会被注入到所有加载 user32.dll 的进程");
        break;
    case sys::AutostartKind::AppCertDll:
        risk.Add(ui::Risk::High, L"AppCertDlls 会被注入到通过 CreateProcess 创建的进程");
        break;
    case sys::AutostartKind::BootExecute:
        if (entry.command != L"autocheck autochk *") {
            risk.Add(ui::Risk::High, L"开机时由会话管理器执行的非默认程序");
        }
        break;
    case sys::AutostartKind::Winlogon: {
        const std::wstring program = ToLower(paths::FileName(path));
        if (entry.name == L"Shell") {
            if (program != L"explorer.exe" || !paths::IsSystemOwned(path)) {
                risk.Add(ui::Risk::High, L"系统 Shell 不是 Windows 目录中的 explorer.exe");
            }
        } else if (entry.name == L"Userinit") {
            if (program != L"userinit.exe" || !paths::IsSystemOwned(path)) {
                risk.Add(ui::Risk::High, L"Userinit 不是 Windows 目录中的 userinit.exe");
            }
        } else if (entry.name == L"Taskman") {
            risk.Add(ui::Risk::High, L"注册了自定义任务管理器 (Taskman)");
        } else if (entry.name == L"GinaDll") {
            risk.Add(ui::Risk::High, L"注册了自定义登录界面 (GinaDll)");
        }
        break;
    }
    case sys::AutostartKind::ComClass:
        if (entry.shadowsMachine) {
            risk.Add(ui::Risk::High, L"用户级 COM 注册覆盖了计算机级组件（典型的 COM 劫持手法）");
        } else if (IContains(entry.extra, L"TreatAs")) {
            // The standard version-independent CLSIDs use TreatAs as well; it only matters
            // when the redirected server is remarkable, which the file rules above cover.
            risk.Add(ui::Risk::Low, L"COM 类被重定向到其他类 (TreatAs)");
        }
        break;
    case sys::AutostartKind::ShellObject:
        if (path.empty()) {
            risk.Add(ui::Risk::Low, L"CLSID 未注册（残留项）");
        }
        break;
    case sys::AutostartKind::CredentialProvider:
        if (path.empty()) {
            risk.Add(ui::Risk::Medium, L"凭据提供程序的 CLSID 未注册");
        }
        break;
    case sys::AutostartKind::NetworkProvider:
        if (path.empty()) {
            risk.Add(ui::Risk::High, L"网络提供程序没有注册 DLL");
        }
        break;
    case sys::AutostartKind::AppPaths:
        // A per-user App Paths key turns a program name into another program.
        if (entry.perUser && IsWindowsProgramName(entry.name) && item.file != nullptr && !IsMicrosoft(*item.file)) {
            risk.Add(ui::Risk::Medium, L"把系统程序名 " + entry.name + L" 重定向到了其他程序");
        }
        break;
    case sys::AutostartKind::CommandProcessor:
        risk.Add(ui::Risk::High, L"每次启动 cmd.exe 都会先执行 AutoRun 命令");
        break;
    case sys::AutostartKind::LogonScript:
        risk.Add(ui::Risk::Low, L"登录/启动脚本");
        break;
    case sys::AutostartKind::SafeBoot:
        risk.Add(ui::Risk::Low, L"仅在安全模式下生效");
        break;
    default:
        break;
    }

    // ---- code that system processes load: only Microsoft's own binaries belong there ----
    ui::Risk foreign = ui::Risk::None;
    const wchar_t* foreignReason = nullptr;
    switch (entry.kind) {
    case sys::AutostartKind::LsaPackage: foreign = ui::Risk::High; foreignReason = L"非 Microsoft 的 LSA 包会被加载进 lsass.exe"; break;
    case sys::AutostartKind::PrintMonitor:
        foreign = ui::Risk::High;
        foreignReason = L"非 Microsoft 的打印监视器会被加载进打印后台处理程序 (spoolsv.exe)";
        break;
    case sys::AutostartKind::Winlogon: foreign = ui::Risk::High; foreignReason = L"Winlogon 值指向非 Microsoft 的程序"; break;
    case sys::AutostartKind::CredentialProvider:
        foreign = ui::Risk::Medium;
        foreignReason = L"非 Microsoft 的凭据提供程序会被加载进登录界面 (LogonUI.exe)";
        break;
    case sys::AutostartKind::NetworkProvider: foreign = ui::Risk::Medium; foreignReason = L"非 Microsoft 的网络提供程序"; break;
    case sys::AutostartKind::NetshHelper: foreign = ui::Risk::Medium; foreignReason = L"第三方 Netsh 扩展 DLL"; break;
    case sys::AutostartKind::ShellObject: foreign = ui::Risk::Medium; foreignReason = L"非 Microsoft 的 Shell 扩展会被加载进资源管理器"; break;
    default: break;
    }
    if (foreignReason != nullptr && item.file != nullptr && !IsMicrosoft(*item.file)) {
        risk.Add(foreign, foreignReason);
    }

    // ---- recent change ----
    // Only keys that belong to this entry alone say when it appeared; a shared key such as
    // Run or Winlogon changes whenever any of its values does.
    if ((entry.wholeKey || entry.fileEntry) && entry.lastWriteTime != 0) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const uint64_t now64 = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        if (now64 > entry.lastWriteTime && now64 - entry.lastWriteTime < kRecentInterval) {
            risk.Add(ui::Risk::Low, entry.fileEntry ? L"文件在最近 7 天内被修改" : L"注册表项在最近 7 天内被修改");
        }
    }

    // ---- not in effect ----
    if (entry.disabled) {
        risk.Cap(ui::Risk::Low, L"已在启动应用中禁用，不会自动运行");
    } else if (!entry.active) {
        risk.Cap(ui::Risk::Low, L"所在功能未启用，不会自动运行");
    }
}

}  // namespace

void AutostartView::Load(std::vector<AutostartItem>& items, CancellationToken&) {
    std::vector<sys::AutostartEntry> entries;
    std::wstring note;
    sys::QueryAutostarts(entries, note);
    if (!note.empty()) {
        SetLoadNote(std::move(note));
    }
    items.reserve(entries.size());
    for (auto& entry : entries) {
        AutostartItem item;
        item.fileMissing = FileMissing(entry.imagePath);
        item.payloadMissing = IsDrivePath(entry.payload) && FileMissing(entry.payload);
        item.entry = std::move(entry);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> AutostartView::DefineColumns() const {
    return {
        {L"类别", 200},        {L"名称", 190},          {L"映像路径", 300},      {L"参数", 180},          {L"载荷", 220},
        {L"位置", 330},        {L"用户", 100},          {L"状态", 70},           {L"修改时间", 140},      {L"签名者", 170},
        {L"公司", 150},
    };
}

std::wstring AutostartView::CountText(size_t count) const { return Format(L"%u 个启动项", static_cast<unsigned>(count)); }

std::wstring AutostartTraits::Path(const AutostartItem& item) { return item.entry.imagePath; }

std::wstring AutostartTraits::Key(const AutostartItem& item) {
    return item.entry.root + L"\\" + item.entry.keyPath + L"\\" + item.entry.valueName;
}

std::wstring AutostartTraits::Text(const AutostartItem& item, int column, const Model&) {
    const sys::AutostartEntry& entry = item.entry;
    switch (column) {
    case ColCategory: return entry.category;
    case ColName: return entry.name;
    case ColImage: return entry.imagePath.empty() ? entry.command : entry.imagePath;
    case ColArguments: return entry.arguments;
    case ColPayload: return entry.payload;
    case ColLocation: return LocationText(entry);
    case ColUser: return entry.perUser ? entry.user : std::wstring(L"所有用户");
    case ColState: return StateText(entry);
    case ColModified: return FormatDateTime(entry.lastWriteTime);
    case ColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    case ColCompany: return item.file ? item.file->company : std::wstring();
    default: return std::wstring();
    }
}

ui::Risk AutostartTraits::RiskOf(const AutostartItem& item) {
    RiskAccumulator risk;
    EvaluateAutostartRisk(item, risk);
    return risk.Level();
}

std::wstring AutostartRiskText(const AutostartItem& item) {
    RiskAccumulator risk;
    EvaluateAutostartRisk(item, risk);
    return risk.Text();
}

std::wstring AutostartTraits::Details(const AutostartItem& item, const Model&) {
    const sys::AutostartEntry& entry = item.entry;
    RiskAccumulator risk;
    EvaluateAutostartRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"类别", entry.category);
    text.Add(L"名称", entry.name);
    text.Add(L"命令", entry.command);
    text.Add(L"映像", entry.imagePath);
    text.Add(L"参数", entry.arguments);
    text.Add(L"载荷", entry.payload);
    text.Add(L"说明", entry.extra);
    text.Add(entry.fileEntry ? L"文件" : L"注册表项", LocationText(entry));
    if (!entry.fileEntry && !entry.wholeKey) {
        text.Add(L"注册表值", entry.valueName.empty() ? L"(默认)" : entry.valueName);
    }
    text.Add(L"用户", entry.perUser ? entry.user : L"所有用户");
    text.Add(L"状态", StateText(entry));
    text.Add(L"修改时间", FormatDateTime(entry.lastWriteTime));
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"文件版本", item.file->fileVersion);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    return text.Build();
}

bool AutostartTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& left = model.Item(a).entry;
    const auto& right = model.Item(b).entry;
    switch (column) {
    case ColState: return left.disabled != right.disabled ? left.disabled : left.active < right.active;
    case ColModified: return left.lastWriteTime < right.lastWriteTime;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void AutostartTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::AutostartEntry& entry = model.Item(rows[0]).entry;
    if (!entry.approvedKey.empty()) {
        menu.Add(entry.disabled ? CmdEnable : CmdDisable, entry.disabled ? L"启用启动项" : L"禁用启动项");
        menu.Separator();
    }
    if (!entry.imagePath.empty()) {
        menu.AddOpenLocation(entry.imagePath);
        menu.AddFileProperties(entry.imagePath);
    }
    menu.AddCopy(L"名称", entry.name);
    menu.AddCopy(L"命令", entry.command);
    if (!entry.fileEntry) {
        menu.AddOpenRegistryKey(sys::FullRegPath(entry));
        menu.AddCopy(L"注册表项", sys::FullRegPath(entry));
    }
    menu.Separator();
    menu.Add(CmdDelete, entry.fileEntry ? L"删除启动文件…" : L"删除启动项…");
}

bool AutostartTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    const HWND window = OwnerWindow();
    const sys::AutostartEntry& entry = model.Item(rows[0]).entry;
    Status status;
    switch (command) {
    case CmdDisable:
    case CmdEnable: {
        const bool disable = command == CmdDisable;
        status = sys::SetAutostartDisabled(entry, disable);
        if (status.Failed()) {
            App::ShowError(window, L"启动项",
                           Format(L"无法%s启动项“%ls”：%ls\n\n提示：修改计算机级启动项需要以管理员身份运行。", disable ? L"禁用" : L"启用",
                                  entry.name.c_str(), status.Message().c_str()));
            return true;
        }
        break;
    }
    case CmdDelete: {
        std::wstring message = Format(L"确定要删除启动项“%ls”吗？\n\n类别：%ls\n命令：%ls\n位置：%ls\n", entry.name.c_str(), entry.category,
                                      entry.command.c_str(), LocationText(entry).c_str());
        if (entry.fileEntry) {
            message += L"\n文件将移入回收站。";
        } else if (entry.wholeKey) {
            message += L"\n整个注册表项将被删除。";
        } else {
            message += L"\n只删除这一个注册表值，程序文件保持不变。";
        }
        if (!App::Confirm(window, message, L"删除启动项")) {
            return true;
        }
        status = sys::DeleteAutostart(entry);
        if (status.Failed()) {
            App::ShowError(window, L"删除启动项",
                           Format(L"删除“%ls”失败：%ls\n\n提示：修改计算机级启动项需要以管理员身份运行。", entry.name.c_str(),
                                  status.Message().c_str()));
            return true;
        }
        break;
    }
    default:
        return false;
    }
    App::Get().RefreshActiveViewLater(300);
    return true;
}

void AutostartView::OnItemsSet() {
    VerifyFileSignatures(&AutostartItem::file);
    // Scripts and DLLs behind an interpreter get their own signature check.
    RequestSignatures(&AutostartItem::payloadFile,
                      [](const AutostartItem& item) { return IsDrivePath(item.entry.payload) ? item.entry.payload : std::wstring(); });
}

void AutostartSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::AutostartEntry> entries;
    std::wstring note;
    sys::QueryAutostarts(entries, note);
    report += Format(L"[autostarts] count=%u time=%ums note=<%ls>\n", static_cast<unsigned>(entries.size()),
                     static_cast<unsigned>(GetTickCount64() - start), note.c_str());
    std::map<std::wstring, unsigned> categories;
    unsigned disabled = 0;
    for (const auto& entry : entries) {
        ++categories[entry.category];
        disabled += entry.disabled;
    }
    for (const auto& category : categories) {
        report += Format(L"  %u\t%ls\n", category.second, category.first.c_str());
    }
    report += Format(L"  disabled=%u\n", disabled);
    for (const auto& entry : entries) {
        report += Format(L"  [%ls] %ls | image=<%ls> | args=<%ls> | payload=<%ls> | cmd=<%ls> | %ls\n", entry.category, entry.name.c_str(),
                         entry.imagePath.c_str(), entry.arguments.c_str(), entry.payload.c_str(), entry.command.c_str(),
                         LocationText(entry).c_str());
    }
    // Risk evaluation with signatures resolved synchronously.
    sys::FileVerService& files = sys::FileVerService::Get();
    std::unordered_map<std::wstring, std::shared_ptr<const sys::FileInfo>> cache;
    unsigned flagged = 0;
    for (const auto& entry : entries) {
        AutostartItem item;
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
        EvaluateAutostartRisk(item, risk);
        if (risk.Flagged()) {
            ++flagged;
            report += Format(L"  RISK(%u) %ls: %ls\n", static_cast<unsigned>(risk.Level()), risk.Text().c_str(), entry.name.c_str());
        }
    }
    report += Format(L"  flagged=%u\n", flagged);
        report += AutostartWriteTest();
}

// The write paths, exercised inside a temporary key of the current user (so the real Run and
// StartupApproved keys stay untouched); the key is removed again whatever happens.
namespace {

std::wstring AutostartWriteTest() {
    const wchar_t* name = L"test";
    const std::wstring rootKey = L"SOFTWARE\\WinHunterSelfTest";
    const std::wstring approvedKey = rootKey + L"\\Approved";
    sys::RegKey run;
    Status status = run.Create(HKEY_CURRENT_USER, (rootKey + L"\\Run").c_str(), KEY_ALL_ACCESS);
    if (status.Failed()) {
        return Format(L"  write test skipped: %ls\n", status.Message().c_str());
    }
    status = run.WriteString(name, L"C:\\Windows\\System32\\notepad.exe");
    sys::AutostartEntry entry;
    entry.root = L"HKCU";
    entry.keyPath = rootKey + L"\\Run";
    entry.valueName = name;
    entry.approvedKey = approvedKey;  // created by the first call, as StartupApproved groups are
    entry.approvedName = name;
    const auto approvalState = [&approvedKey, name](uint8_t& state) {
        state = 0;
        sys::RegKey approved;
        if (approved.Open(HKEY_CURRENT_USER, approvedKey.c_str(), KEY_QUERY_VALUE).Ok()) {
            const auto data = approved.ReadBinary(name);
            if (data && !data->empty()) {
                state = (*data)[0];
            }
        }
    };
    const Status disable = sys::SetAutostartDisabled(entry, true);
    uint8_t disabledState = 0;
    approvalState(disabledState);
    const Status enable = sys::SetAutostartDisabled(entry, false);
    uint8_t enabledState = 0;
    approvalState(enabledState);
    const Status remove = sys::DeleteAutostart(entry);
    const bool gone = !run.ReadString(name).has_value();
    // Whole-key removal (browser helper objects, per-user COM servers) through the parent.
    sys::RegKey monitor;
    const Status created = monitor.Create(HKEY_CURRENT_USER, (rootKey + L"\\Monitors\\Test Monitor").c_str(), KEY_ALL_ACCESS);
    sys::AutostartEntry whole;
    whole.root = L"HKCU";
    whole.keyPath = rootKey + L"\\Monitors\\Test Monitor";
    whole.wholeKey = true;
    const Status removeKey = created.Ok() ? sys::DeleteAutostart(whole) : created;
    sys::RegKey check;
    const bool keyGone = check.Open(HKEY_CURRENT_USER, (rootKey + L"\\Monitors\\Test Monitor").c_str(), KEY_READ).Failed();
    SHDeleteKeyW(HKEY_CURRENT_USER, rootKey.c_str());  // clean up
    sys::RegKey leftover;
    const bool clean = leftover.Open(HKEY_CURRENT_USER, rootKey.c_str(), KEY_READ).Failed();
    return Format(L"  write test: setup=%ls disable=%ls(state %u) enable=%ls(state %u) deleteValue=%ls gone=%u deleteKey=%ls gone=%u clean=%u\n",
                  status.Hex().c_str(), disable.Hex().c_str(), static_cast<unsigned>(disabledState), enable.Hex().c_str(),
                  static_cast<unsigned>(enabledState), remove.Hex().c_str(), gone ? 1 : 0, removeKey.Hex().c_str(), keyGone ? 1 : 0,
                  clean ? 1 : 0);
}

}  // namespace

}  // namespace wh::views
