#include "pch.h"
#include "views/artifacts_view.h"

#include "base/string_util.h"
#include "sys/path_util.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "views/common.h"

namespace wh::views {

namespace {

enum Column { ColTime = 0, ColSource, ColUser, ColCount, ColExists, ColTarget, ColExtra };
enum Command { CmdViewDetail = kCmdUser + 0 };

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

void EvaluateArtifactRisk(const sys::ExecutionArtifact& item, RiskAccumulator& risk) {
    static const wchar_t* const kHackTools[] = {
        L"mimikatz",   L"rubeus",      L"sharphound", L"bloodhound", L"cobalt",      L"chisel",      L"frpc",
        L"frps",       L"fscan",       L"ladon",      L"goby",       L"masscan",     L"hydra",       L"sqlmap",
        L"impacket",   L"wmiexec",     L"smbexec",    L"atexec",     L"secretsdump", L"lazagne",     L"seatbelt",
        L"winpeas",    L"printspoofer", L"godpotato", L"juicypotato", L"sweetpotato", L"efspotato",  L"procdump",
        L"psexec",     L"nmap",
    };
    static const wchar_t* const kRemoteTools[] = {
        L"teamviewer", L"anydesk", L"todesk", L"sunlogin", L"rustdesk", L"radmin", L"rserver", L"tightvnc", L"realvnc",
        L"ultravnc",   L"screenconnect", L"meshagent", L"向日葵",
    };

    const std::wstring lowerTarget = ToLower(item.target);
    const std::wstring fileName = ToLower(paths::FileName(item.target));

    if (item.source == sys::ArtifactSource::PowerShellHistory || item.source == sys::ArtifactSource::RunMru) {
        std::wstring reason;
        const ui::Risk cmdRisk = CommandLineRisk(item.target, reason);
        if (cmdRisk != ui::Risk::None) {
            risk.Add(cmdRisk, reason);
        }
        if (IContains(lowerTarget, L"amsiutils") || IContains(lowerTarget, L"amsiinitfailed") ||
            IContains(lowerTarget, L"add-mppreference") || IContains(lowerTarget, L"disablerealtimemonitoring") ||
            IContains(lowerTarget, L"downloadstring") || IContains(lowerTarget, L"mimikatz")) {
            risk.Add(ui::Risk::High, L"历史命令包含高危 PowerShell 攻击或免杀特征");
        } else if (IContains(lowerTarget, L"frombase64string") || IContains(lowerTarget, L"invoke-expression") ||
                   IContains(lowerTarget, L"iex(") || IContains(lowerTarget, L"iex ")) {
            risk.Add(ui::Risk::Medium, L"历史命令包含解码或动态执行特征");
        }
        return;
    }

    if (item.source == sys::ArtifactSource::PowerShellProfile) {
        const bool machineWide = IContains(item.extra, L"计算机级");
        risk.Add(machineWide ? ui::Risk::Medium : ui::Risk::Low,
                 machineWide ? L"计算机级 PowerShell 配置文件会在每次启动 PowerShell 时自动执行"
                             : L"存在非空 PowerShell 配置文件，启动 PowerShell 时会自动执行");
        std::wstring reason;
        const ui::Risk cmdRisk = CommandLineRisk(item.extra, reason);
        if (cmdRisk >= ui::Risk::Medium) {
            risk.Add(cmdRisk, L"配置文件内容可疑：" + reason);
        }
        return;
    }

    if (item.source == sys::ArtifactSource::RdpHistory) {
        risk.Add(ui::Risk::Low, L"存在向外发起的远程桌面 (RDP) 连接记录");
        return;
    }

    if (item.source == sys::ArtifactSource::TypedPaths) {
        if (IStartsWith(item.target, L"\\\\")) {
            risk.Add(ui::Risk::Low, L"资源管理器曾访问远程网络共享路径");
        }
        return;
    }

    // File-based execution traces (BAM / Prefetch / UserAssist / MuiCache / ShimCache).
    for (const wchar_t* kw : kHackTools) {
        if (MatchesWordStart(fileName, kw)) {
            risk.Add(ui::Risk::High, Format(L"命中常见渗透/后渗透工具名称 (%ls)", kw));
            break;
        }
    }
    for (const wchar_t* kw : kRemoteTools) {
        if (MatchesWordStart(fileName, kw)) {
            risk.Add(ui::Risk::Medium, L"远程控制软件执行痕迹，请确认是否为本人使用");
            break;
        }
    }
    if (item.fileMissing && item.hasLocalFile) {
        if (IContains(lowerTarget, L"\\users\\public\\") || IContains(lowerTarget, L"\\perflogs\\") ||
            IContains(lowerTarget, L"\\temp\\") || IContains(lowerTarget, L"\\tmp\\")) {
            // Skip routine Windows Defender / Windows Update self-deleting installers in SoftwareDistribution.
            if (!IContains(lowerTarget, L"\\softwaredistribution\\")) {
                risk.Add(ui::Risk::Low, L"曾从临时或公共目录运行，对应文件现已删除");
            }
        }
    }
}

}  // namespace

void ArtifactsView::Load(std::vector<sys::ExecutionArtifact>& items, CancellationToken&) {
    std::wstring note;
    sys::QueryExecutionArtifacts(items, note);
    if (!note.empty()) {
        SetLoadNote(std::move(note));
    }
}

std::vector<ui::Column> ArtifactsView::DefineColumns() const {
    return {
        {L"时间", 138},     {L"来源", 104}, {L"用户", 108}, {L"次数", 46, LVCFMT_RIGHT},
        {L"存在", 42},      {L"目标 / 命令", 386}, {L"备注", 126},
    };
}

std::wstring ArtifactsView::CountText(size_t count) const { return Format(L"%u 条执行痕迹", static_cast<unsigned>(count)); }

bool ArtifactsView::OnActivate(sys::ExecutionArtifact& item, Model&) {
    DetailText text;
    RiskAccumulator risk;
    EvaluateArtifactRisk(item, risk);
    risk.Describe(text);
    text.Add(L"来源", item.sourceName);
    text.Add(L"时间", item.timestamp != 0 ? FormatDateTime(item.timestamp) : L"—");
    text.Add(L"用户", item.user);
    if (item.runCount != 0) {
        text.Add(L"运行次数", std::to_wstring(item.runCount));
    }
    if (item.hasLocalFile) {
        text.Add(L"文件状态", item.fileMissing ? L"已删除 / 不存在" : L"存在");
    }
    text.Add(L"目标 / 命令", item.target);
    text.Add(L"备注", item.extra);
    ui::ShowTextView(OwnerWindow(), L"执行痕迹详情 — " + item.sourceName, text.Build(), L"WinHunter-artifact.txt");
    return true;
}

std::wstring ArtifactTraits::Key(const sys::ExecutionArtifact& item) {
    return Format(L"%u|%ls|%ls", static_cast<unsigned>(item.source), item.target.c_str(), item.extra.c_str());
}

std::wstring ArtifactTraits::Text(const sys::ExecutionArtifact& item, int column, const Model&) {
    switch (column) {
    case ColTime: return item.timestamp != 0 ? FormatDateTime(item.timestamp) : std::wstring(L"—");
    case ColSource: return item.sourceName;
    case ColUser: return item.user;
    case ColCount: return item.runCount != 0 ? std::to_wstring(item.runCount) : std::wstring();
    case ColExists: return !item.hasLocalFile ? std::wstring() : item.fileMissing ? L"已删" : L"存在";
    case ColTarget: return item.target;
    case ColExtra: return item.extra;
    default: return std::wstring();
    }
}

ui::Risk ArtifactTraits::RiskOf(const sys::ExecutionArtifact& item) {
    RiskAccumulator risk;
    EvaluateArtifactRisk(item, risk);
    return risk.Level();
}

std::wstring ArtifactRiskText(const sys::ExecutionArtifact& item) {
    RiskAccumulator risk;
    EvaluateArtifactRisk(item, risk);
    return risk.Text();
}

std::wstring ArtifactTraits::Details(const sys::ExecutionArtifact& item, const Model&) {
    RiskAccumulator risk;
    EvaluateArtifactRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"来源", item.sourceName);
    text.Add(L"时间", item.timestamp != 0 ? FormatDateTime(item.timestamp) : L"—");
    text.Add(L"用户", item.user);
    if (item.runCount != 0) {
        text.Add(L"运行次数", std::to_wstring(item.runCount));
    }
    if (item.hasLocalFile) {
        text.Add(L"文件状态", item.fileMissing ? L"已删除或无法访问" : L"存在");
    }
    text.Add(L"目标 / 命令", item.target);
    text.Add(L"备注", item.extra);
    return text.Build();
}

bool ArtifactTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const sys::ExecutionArtifact& left = model.Item(a);
    const sys::ExecutionArtifact& right = model.Item(b);
    switch (column) {
    case ColTime: return left.timestamp < right.timestamp;
    case ColCount: return left.runCount < right.runCount;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void ArtifactTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::ExecutionArtifact& item = model.Item(rows[0]);
    menu.Add(CmdViewDetail, L"查看完整内容…");
    if (!item.filePath.empty() && !item.fileMissing) {
        menu.Separator();
        menu.AddOpenLocation(item.filePath);
        menu.AddFileProperties(item.filePath);
    }
    menu.Separator();
    menu.AddCopy(L"目标 / 命令", item.target);
    menu.AddCopy(L"备注", item.extra);
}

bool ArtifactTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    if (command == CmdViewDetail) {
        const sys::ExecutionArtifact& item = model.Item(rows[0]);
        ui::ShowTextView(OwnerWindow(), L"执行痕迹 — " + item.sourceName, Details(item, model), L"WinHunter-artifact.txt");
        return true;
    }
    return false;
}

void ArtifactsSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::ExecutionArtifact> items;
    std::wstring note;
    const Status status = sys::QueryExecutionArtifacts(items, note);
    std::unordered_map<std::wstring, unsigned> bySource;
    unsigned high = 0, medium = 0, low = 0;
    for (const auto& item : items) {
        ++bySource[item.sourceName];
        RiskAccumulator risk;
        EvaluateArtifactRisk(item, risk);
        switch (risk.Level()) {
        case ui::Risk::High: ++high; break;
        case ui::Risk::Medium: ++medium; break;
        case ui::Risk::Low: ++low; break;
        default: break;
        }
    }
    report += Format(L"[artifacts] status=%ls count=%u high=%u medium=%u low=%u time=%ums note=<%ls>\n", status.Hex().c_str(),
                     static_cast<unsigned>(items.size()), high, medium, low, static_cast<unsigned>(GetTickCount64() - start),
                     note.c_str());
    for (const auto& kv : bySource) {
        report += Format(L"  source %ls: %u\n", kv.first.c_str(), kv.second);
    }
    unsigned printed = 0;
    for (const auto& item : items) {
        RiskAccumulator risk;
        EvaluateArtifactRisk(item, risk);
        if (risk.Level() >= ui::Risk::Medium && printed < 10) {
            ++printed;
            report += Format(L"  RISK(%u) [%ls] %ls | %ls\n", static_cast<unsigned>(risk.Level()), item.sourceName.c_str(),
                             item.target.c_str(), risk.Text().c_str());
        }
    }
}

}  // namespace wh::views
