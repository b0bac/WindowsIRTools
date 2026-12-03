#include "pch.h"
#include "views/sysinfo_view.h"

#include "base/string_util.h"
#include "sys/command.h"
#include "sys/path_util.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "views/common.h"

namespace wh::views {

namespace {

// ---- System information helpers ------------------------------------------------------------

enum SysCol { SysColCategory = 0, SysColName, SysColValue, SysColNote };
enum SysCmd { CmdShowSysSummary = kCmdUser + 0 };

size_t SysCategoryIndex(const std::wstring& category) {
    const auto& categories = sys::SystemInfoCategories();
    for (size_t i = 0; i < categories.size(); ++i) {
        if (categories[i] == category) {
            return i;
        }
    }
    return categories.size();
}

std::vector<sys::SystemInfoItem> CollectItems(const SystemInfoTraits::Model& model) {
    std::vector<sys::SystemInfoItem> items;
    items.reserve(model.RowCount());
    for (size_t row = 0; row < model.RowCount(); ++row) {
        items.push_back(model.Item(row));
    }
    return items;
}

// ---- Installed software helpers ------------------------------------------------------------

enum AppCol { AppColName = 0, AppColVersion, AppColPublisher, AppColDate, AppColScope, AppColSize, AppColLocation };

bool MatchesWordStart(const std::wstring& lower, const wchar_t* keyword) {
    size_t pos = lower.find(keyword);
    while (pos != std::wstring::npos) {
        if (pos == 0 || lower[pos - 1] < L'a' || lower[pos - 1] > L'z') {
            return true;
        }
        pos = lower.find(keyword, pos + 1);
    }
    return false;
}

void EvaluateAppRisk(const sys::InstalledApp& app, RiskAccumulator& risk) {
    static const wchar_t* const kRemoteTools[] = {
        L"teamviewer", L"anydesk",       L"todesk",     L"sunlogin",    L"oray",        L"rustdesk",      L"radmin",
        L"rserver",    L"famatech",      L"ammyy",      L"tightvnc",    L"realvnc",     L"ultravnc",      L"tigervnc",
        L"splashtop",  L"screenconnect", L"connectwise", L"netsupport", L"dameware",    L"logmein",       L"parsec",
        L"supremo",    L"remotepc",      L"aeroadmin",  L"ultraviewer", L"meshagent",   L"action1",       L"向日葵",
    };
    static const wchar_t* const kNetTools[] = {
        L"npcap",         L"winpcap",       L"wireshark",   L"nmap",          L"proxifier",     L"wireguard",
        L"zerotier",      L"tailscale",     L"openvpn",     L"ngrok",         L"cloudflared",   L"fiddler",
        L"charles",       L"burp suite",    L"angry ip",    L"advanced ip",   L"metasploit",    L"chisel",
    };

    const std::wstring lower = ToLower(app.name + L" " + app.publisher + L" " + app.installLocation);
    for (const wchar_t* kw : kRemoteTools) {
        if (MatchesWordStart(lower, kw)) {
            risk.Add(ui::Risk::Medium, L"远程控制软件，排查时请确认是否为本人安装");
            break;
        }
    }
    for (const wchar_t* kw : kNetTools) {
        if (MatchesWordStart(lower, kw)) {
            risk.Add(ui::Risk::Low, L"网络抓包、扫描或隧道工具，请确认是否为本人安装");
            break;
        }
    }
    if (!app.installLocation.empty() &&
        (IContains(app.installLocation, L"\\temp\\") || IContains(app.installLocation, L"\\tmp\\") ||
         IContains(app.installLocation, L"\\users\\public\\"))) {
        risk.Add(ui::Risk::Medium, L"安装路径位于临时或公共目录");
    }
    if (!app.uninstallString.empty() && !IStartsWith(app.uninstallString, L"msiexec")) {
        std::wstring reason;
        const ui::Risk cmdRisk = CommandLineRisk(app.uninstallString, reason);
        if (cmdRisk >= ui::Risk::Medium) {
            risk.Add(cmdRisk, L"卸载命令异常：" + reason);
        }
    }
}

std::wstring UninstallerPath(const sys::InstalledApp& app) {
    if (app.uninstallString.empty()) {
        return std::wstring();
    }
    std::wstring program, arguments;
    if (!sys::SplitCommandLine(app.uninstallString, program, arguments) || program.empty()) {
        return std::wstring();
    }
    // Opening msiexec.exe in System32 is not useful.
    if (IEquals(paths::FileName(program), L"msiexec.exe")) {
        return std::wstring();
    }
    return program;
}

}  // namespace

// ---- SystemInfoView ------------------------------------------------------------------------

void SystemInfoView::Load(std::vector<sys::SystemInfoItem>& items, CancellationToken&) { sys::QuerySystemInfo(items); }

std::vector<ui::Column> SystemInfoView::DefineColumns() const {
    return {
        {L"类别", 90}, {L"项目", 195}, {L"内容", 420}, {L"说明", 245},
    };
}

std::wstring SystemInfoView::CountText(size_t count) const { return Format(L"%u 项系统信息", static_cast<unsigned>(count)); }

bool SystemInfoView::OnActivate(sys::SystemInfoItem&, Model& model) {
    ui::ShowTextView(OwnerWindow(), L"系统信息摘要", SystemInfoReportText(CollectItems(model)), L"WinHunter-sysinfo.txt");
    return true;
}

std::wstring SystemInfoTraits::Key(const sys::SystemInfoItem& item) { return item.category + L"\\" + item.name; }

std::wstring SystemInfoTraits::Text(const sys::SystemInfoItem& item, int column, const Model&) {
    switch (column) {
    case SysColCategory: return item.category;
    case SysColName: return item.name;
    case SysColValue: return item.value;
    case SysColNote: return item.note;
    default: return std::wstring();
    }
}

ui::Risk SystemInfoTraits::RiskOf(const sys::SystemInfoItem& item) {
    return static_cast<ui::Risk>(static_cast<int>(item.level));
}

std::wstring SystemInfoTraits::Details(const sys::SystemInfoItem& item, const Model&) {
    DetailText text;
    text.Add(L"类别", item.category);
    text.Add(L"项目", item.name);
    text.Add(L"内容", item.value);
    text.Add(L"说明", item.note);
    for (const auto& field : item.details) {
        text.Add(field.first.c_str(), field.second);
    }
    return text.Build();
}

bool SystemInfoTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const sys::SystemInfoItem& left = model.Item(a);
    const sys::SystemInfoItem& right = model.Item(b);
    if (column == SysColCategory) {
        return SysCategoryIndex(left.category) < SysCategoryIndex(right.category);
    }
    return ui::NaturalCellLess(model, a, b, column);
}

void SystemInfoTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::SystemInfoItem& item = model.Item(rows[0]);
    menu.Add(CmdShowSysSummary, L"查看完整系统信息摘要…");
    if (!item.path.empty()) {
        menu.Separator();
        menu.AddOpenLocation(item.path, true);
    }
    menu.Separator();
    menu.AddCopy(L"项目", item.name);
    menu.AddCopy(L"内容", item.value);
}

bool SystemInfoTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>&) {
    if (command == CmdShowSysSummary) {
        ui::ShowTextView(OwnerWindow(), L"系统信息摘要", SystemInfoReportText(CollectItems(model)), L"WinHunter-sysinfo.txt");
        return true;
    }
    return false;
}

// ---- InstalledAppsView ---------------------------------------------------------------------

void InstalledAppsView::Load(std::vector<sys::InstalledApp>& items, CancellationToken&) {
    sys::QueryInstalledApps(items, false);
    // Most recently installed first: immediately surfaces newly dropped software during IR.
    std::stable_sort(items.begin(), items.end(), [](const sys::InstalledApp& a, const sys::InstalledApp& b) {
        if (a.sortTime != b.sortTime) {
            return a.sortTime > b.sortTime;
        }
        return NaturalLess(a.name, b.name);
    });
}

std::vector<ui::Column> InstalledAppsView::DefineColumns() const {
    return {
        {L"程序名称", 220}, {L"版本", 95}, {L"发布者", 155}, {L"安装日期", 90}, {L"范围", 85},
        {L"大小", 75, LVCFMT_RIGHT}, {L"安装路径", 230},
    };
}

std::wstring InstalledAppsView::CountText(size_t count) const { return Format(L"%u 个已安装程序", static_cast<unsigned>(count)); }

std::wstring InstalledAppTraits::Key(const sys::InstalledApp& item) { return item.regPath; }

std::wstring InstalledAppTraits::Text(const sys::InstalledApp& item, int column, const Model&) {
    switch (column) {
    case AppColName: return item.name;
    case AppColVersion: return item.version;
    case AppColPublisher: return item.publisher;
    case AppColDate: return item.installDate;
    case AppColScope: return item.scope;
    case AppColSize: return item.estimatedSizeKb != 0 ? FormatSize(item.estimatedSizeKb * 1024ULL) : std::wstring();
    case AppColLocation: return item.installLocation;
    default: return std::wstring();
    }
}

ui::Risk InstalledAppTraits::RiskOf(const sys::InstalledApp& item) {
    RiskAccumulator risk;
    EvaluateAppRisk(item, risk);
    return risk.Level();
}

std::wstring InstalledAppTraits::Details(const sys::InstalledApp& item, const Model&) {
    RiskAccumulator risk;
    EvaluateAppRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"程序名称", item.name);
    text.Add(L"版本", item.version);
    text.Add(L"发布者", item.publisher);
    text.Add(L"安装日期", item.installDate.empty()
                              ? std::wstring()
                              : item.installDate + (item.dateFromRegistry ? L"（取自注册表修改时间）" : L""));
    text.Add(L"安装范围", item.scope);
    if (item.estimatedSizeKb != 0) {
        text.Add(L"估计大小", FormatSize(item.estimatedSizeKb * 1024ULL));
    }
    text.Add(L"安装路径", item.installLocation);
    text.Add(L"卸载命令", item.uninstallString);
    text.Add(L"静默卸载命令", item.quietUninstallString);
    text.Add(L"注册表项", item.regPath);
    if (item.keyLastWrite != 0) {
        text.Add(L"注册表修改时间", FormatDateTime(item.keyLastWrite));
    }
    return text.Build();
}

bool InstalledAppTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const sys::InstalledApp& left = model.Item(a);
    const sys::InstalledApp& right = model.Item(b);
    switch (column) {
    case AppColDate: return left.sortTime < right.sortTime;
    case AppColSize: return left.estimatedSizeKb < right.estimatedSizeKb;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void InstalledAppTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::InstalledApp& item = model.Item(rows[0]);
    const std::wstring uninstaller = UninstallerPath(item);
    if (!item.installLocation.empty()) {
        menu.AddOpenLocation(item.installLocation, true);
    } else if (!uninstaller.empty()) {
        menu.AddOpenLocation(uninstaller);
    }
    if (!uninstaller.empty()) {
        menu.AddFileProperties(uninstaller);
    }
    if (!item.installLocation.empty() || !uninstaller.empty()) {
        menu.Separator();
    }
    menu.AddCopy(L"程序名称", item.name);
    menu.AddCopy(L"安装路径", item.installLocation);
    menu.AddCopy(L"卸载命令", item.uninstallString);
    menu.AddCopy(L"注册表路径", item.regPath);
}

bool InstalledAppTraits::InvokeCommand(int, Model&, const std::vector<size_t>&) { return false; }

// ---- Report text & self-test ---------------------------------------------------------------

std::wstring SystemInfoReportText(const std::vector<sys::SystemInfoItem>& items) {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    std::wstring text = Format(L"WinHunter 系统信息摘要  %04u-%02u-%02u %02u:%02u:%02u\r\n", now.wYear, now.wMonth, now.wDay, now.wHour,
                               now.wMinute, now.wSecond);
    std::wstring currentCategory;
    for (const auto& item : items) {
        if (item.category != currentCategory) {
            currentCategory = item.category;
            text += L"\r\n[" + currentCategory + L"]\r\n";
        }
        text += Format(L"  %ls：%ls\r\n", item.name.c_str(), item.value.c_str());
        if (!item.note.empty()) {
            text += Format(L"      [注意] %ls\r\n", item.note.c_str());
        }
        for (const auto& field : item.details) {
            text += L"      " + field.first + L"：" + field.second + L"\r\n";
        }
    }
    return text;
}

void SystemInfoSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::SystemInfoItem> info;
    sys::HostSummary summary;
    const Status infoStatus = sys::QuerySystemInfo(info, &summary);
    report += Format(L"[sysinfo] status=%ls count=%u time=%ums os=<%ls> host=<%ls> virt=<%ls>\n", infoStatus.Hex().c_str(),
                     static_cast<unsigned>(info.size()), static_cast<unsigned>(GetTickCount64() - start), summary.osName.c_str(),
                     summary.computerName.c_str(), summary.virtualization.c_str());
    for (const auto& item : info) {
        if (item.level != sys::InfoLevel::Ok) {
            report += Format(L"  RISK(%u) %ls / %ls | %ls | %ls\n", static_cast<unsigned>(item.level), item.category.c_str(),
                             item.name.c_str(), item.value.c_str(), item.note.c_str());
        }
    }

    const ULONGLONG appStart = GetTickCount64();
    std::vector<sys::InstalledApp> apps;
    const Status appStatus = sys::QueryInstalledApps(apps, false);
    unsigned flagged = 0;
    for (const auto& app : apps) {
        RiskAccumulator risk;
        EvaluateAppRisk(app, risk);
        if (risk.Flagged()) {
            ++flagged;
            report += Format(L"  APP-RISK(%u) %ls (%ls) | %ls\n", static_cast<unsigned>(risk.Level()), app.name.c_str(),
                             app.publisher.c_str(), risk.Text().c_str());
        }
    }
    report += Format(L"[installed-apps] status=%ls count=%u flagged=%u time=%ums\n", appStatus.Hex().c_str(),
                     static_cast<unsigned>(apps.size()), flagged, static_cast<unsigned>(GetTickCount64() - appStart));
}

}  // namespace wh::views
