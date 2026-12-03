#include "pch.h"
#include "views/eventlog_view.h"

#include <atomic>

#include "app.h"
#include "base/string_util.h"
#include "ui/main_window.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "views/common.h"

namespace wh::views {

namespace {

enum Column {
    ColTime = 0,
    ColCategory,
    ColEventId,
    ColEventName,
    ColChannel,
    ColUser,
    ColIp,
    ColSummary
};

enum Command {
    CmdShowXml = kCmdUser + 0,
    CmdRange1Day,
    CmdRange7Days,
    CmdRange30Days,
    CmdRangeAll,
};

std::atomic<uint32_t> g_days{30};

std::wstring RangeLabel(uint32_t days) {
    switch (days) {
    case 1: return L"最近 24 小时";
    case 7: return L"最近 7 天";
    case 30: return L"最近 30 天";
    default: return L"全部记录";
    }
}

// Light pretty-printer for single-line event XML, keeping leaf text untouched.
std::wstring PrettyXml(const std::wstring& xml) {
    std::wstring out;
    out.reserve(xml.size() + 256);
    int depth = 0;
    bool inData = false;
    for (size_t i = 0; i < xml.size(); ++i) {
        if (xml[i] == L'<') {
            const size_t gt = xml.find(L'>', i);
            if (gt == std::wstring::npos) {
                out.append(xml.substr(i));
                break;
            }
            const std::wstring_view tag(xml.data() + i, gt - i + 1);
            const bool closing = tag.size() > 1 && tag[1] == L'/';
            const bool selfClosing = tag.size() > 2 && tag[tag.size() - 2] == L'/';
            if (closing && depth > 0) {
                --depth;
            }
            if (!inData && !out.empty() && out.back() != L'\n') {
                out += L"\r\n";
                out.append(static_cast<size_t>(depth * 2), L' ');
            }
            out.append(tag);
            if (closing) {
                inData = false;
            } else if (!selfClosing) {
                ++depth;
                // Keep text inside leaf elements on the same line until the closing tag.
                const size_t nextLt = xml.find(L'<', gt + 1);
                inData = nextLt != std::wstring::npos && nextLt > gt + 1 && nextLt + 1 < xml.size() && xml[nextLt + 1] == L'/';
            }
            i = gt;
        } else {
            out.push_back(xml[i]);
        }
    }
    return out;
}

void ShowEventXml(const sys::EventRecord& item) {
    const std::wstring title = Format(L"事件 #%u — %ls (%ls)", item.eventId, item.eventName.c_str(), item.channel.c_str());
    const std::wstring fileName = Format(L"WinHunter-event-%u-%llu.xml", item.eventId, item.recordId);
    ui::ShowTextView(OwnerWindow(), title, PrettyXml(item.xml), fileName);
}

void EvaluateExtraRisk(const sys::EventRecord& item, RiskAccumulator& risk) {
    if (item.level != sys::EventLevel::Ok) {
        risk.Add(static_cast<ui::Risk>(static_cast<int>(item.level)), item.riskReason);
    }
    // Re-use the shared command-line scanner for PowerShell / process / service events.
    if (item.eventId == 4688 || item.eventId == 7045 || item.eventId == 4697 || item.eventId == 4104 || item.eventId == 400) {
        std::wstring reason;
        const ui::Risk cmdRisk = CommandLineRisk(item.summary, reason);
        if (cmdRisk != ui::Risk::None) {
            risk.Add(cmdRisk, reason);
        }
    }
}

}  // namespace

void EventLogView::Load(std::vector<sys::EventRecord>& items, CancellationToken& token) {
    sys::EventQueryOptions options;
    options.days = g_days.load();
    options.maxPerChannel = 300;
    sys::EventQueryStats stats;
    sys::QueryTriageEvents(items, options, stats, token);
    if (!stats.deniedChannels.empty()) {
        std::wstring joined;
        for (size_t i = 0; i < stats.deniedChannels.size(); ++i) {
            if (i != 0) {
                joined += L"、";
            }
            joined += stats.deniedChannels[i];
        }
        SetLoadNote(Format(L"%ls 日志需要管理员权限才能读取", joined.c_str()));
    }
}

std::vector<ui::Column> EventLogView::DefineColumns() const {
    return {
        {L"时间", 138}, {L"类别", 88}, {L"ID", 48, LVCFMT_RIGHT}, {L"事件", 142},
        {L"渠道", 92},  {L"用户", 108}, {L"来源 IP", 78},         {L"摘要", 256},
    };
}

std::wstring EventLogView::CountText(size_t count) const { return Format(L"%u 条日志事件", static_cast<unsigned>(count)); }

std::wstring EventLogView::StatusText() const {
    return L"范围：" + RangeLabel(g_days.load()) + L"；" + ListPage::StatusText();
}

bool EventLogView::OnActivate(sys::EventRecord& item, Model&) {
    ShowEventXml(item);
    return true;
}

std::wstring EventLogTraits::Key(const sys::EventRecord& item) {
    return Format(L"%ls#%llu", item.fullChannel.c_str(), item.recordId);
}

std::wstring EventLogTraits::Text(const sys::EventRecord& item, int column, const Model&) {
    switch (column) {
    case ColTime: return FormatDateTime(item.timestamp);
    case ColCategory: return item.category;
    case ColEventId: return std::to_wstring(item.eventId);
    case ColEventName: return item.eventName;
    case ColChannel: return item.channel;
    case ColUser: return item.user;
    case ColIp: return item.sourceIp;
    case ColSummary: return item.summary;
    default: return std::wstring();
    }
}

ui::Risk EventLogTraits::RiskOf(const sys::EventRecord& item) {
    RiskAccumulator risk;
    EvaluateExtraRisk(item, risk);
    return risk.Level();
}

std::wstring EventLogTraits::Details(const sys::EventRecord& item, const Model&) {
    RiskAccumulator risk;
    EvaluateExtraRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"时间", FormatDateTime(item.timestamp));
    text.Add(L"事件", Format(L"%u — %ls（%ls）", item.eventId, item.eventName.c_str(), item.category.c_str()));
    text.Add(L"日志渠道", item.fullChannel);
    text.Add(L"提供程序", item.provider);
    text.Add(L"记录号", std::to_wstring(item.recordId));
    if (item.processId != 0) {
        text.Add(L"来源进程 PID", std::to_wstring(item.processId));
    }
    text.Add(L"用户", item.user);
    text.Add(L"来源 IP", item.sourceIp);
    for (const auto& field : item.fields) {
        std::wstring val = field.second;
        if (val.size() > 600) {
            val.resize(600);
            val += L"…（双击查看完整 XML）";
        }
        text.Add(field.first.c_str(), val);
    }
    return text.Build();
}

bool EventLogTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const sys::EventRecord& left = model.Item(a);
    const sys::EventRecord& right = model.Item(b);
    switch (column) {
    case ColTime: return left.timestamp < right.timestamp;
    case ColEventId: return left.eventId < right.eventId;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void EventLogTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::EventRecord& item = model.Item(rows[0]);
    menu.Add(CmdShowXml, L"查看事件原始 XML…");
    if (!item.targetPath.empty()) {
        menu.AddOpenLocation(item.targetPath);
    }
    menu.Separator();
    const uint32_t days = g_days.load();
    menu.Add(CmdRange1Day, days == 1 ? L"● 排查范围：最近 24 小时" : L"   排查范围：最近 24 小时");
    menu.Add(CmdRange7Days, days == 7 ? L"● 排查范围：最近 7 天" : L"   排查范围：最近 7 天");
    menu.Add(CmdRange30Days, days == 30 ? L"● 排查范围：最近 30 天" : L"   排查范围：最近 30 天");
    menu.Add(CmdRangeAll, days == 0 ? L"● 排查范围：全部记录" : L"   排查范围：全部记录");
    menu.Separator();
    menu.AddCopy(L"摘要", item.summary);
    menu.AddCopy(L"用户", item.user);
    if (!item.sourceIp.empty()) {
        menu.AddCopy(L"来源 IP", item.sourceIp);
    }
    menu.AddCopy(L"原始 XML", item.xml);
}

bool EventLogTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    switch (command) {
    case CmdShowXml:
        ShowEventXml(model.Item(rows[0]));
        return true;
    case CmdRange1Day:
    case CmdRange7Days:
    case CmdRange30Days:
    case CmdRangeAll: {
        const uint32_t next = command == CmdRange1Day ? 1 : command == CmdRange7Days ? 7 : command == CmdRange30Days ? 30 : 0;
        g_days.store(next);
        if (ui::MainWindow* main = App::Get().main()) {
            main->RefreshActiveView();
        }
        return true;
    }
    default: return false;
    }
}

void EventLogSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::EventRecord> items;
    sys::EventQueryOptions options;
    options.days = 30;
    options.maxPerChannel = 300;
    sys::EventQueryStats stats;
    CancellationToken token;
    const Status status = sys::QueryTriageEvents(items, options, stats, token);

    std::unordered_map<std::wstring, unsigned> byChannel;
    unsigned high = 0, medium = 0, low = 0;
    for (const auto& item : items) {
        ++byChannel[item.channel];
        RiskAccumulator risk;
        EvaluateExtraRisk(item, risk);
        switch (risk.Level()) {
        case ui::Risk::High: ++high; break;
        case ui::Risk::Medium: ++medium; break;
        case ui::Risk::Low: ++low; break;
        default: break;
        }
    }
    report += Format(L"[eventlog] status=%ls count=%u queried=%u denied=%u missing=%u high=%u medium=%u low=%u time=%ums\n",
                     status.Hex().c_str(), static_cast<unsigned>(items.size()), stats.channelsQueried, stats.channelsAccessDenied,
                     stats.channelsMissing, high, medium, low, static_cast<unsigned>(GetTickCount64() - start));
    for (const auto& kv : byChannel) {
        report += Format(L"  channel %ls: %u\n", kv.first.c_str(), kv.second);
    }
    if (!stats.deniedChannels.empty()) {
        report += L"  denied:";
        for (const auto& ch : stats.deniedChannels) {
            report += L" " + ch;
        }
        report += L"\n";
    }
    unsigned printed = 0;
    for (const auto& item : items) {
        RiskAccumulator risk;
        EvaluateExtraRisk(item, risk);
        if (risk.Level() >= ui::Risk::Medium && printed < 15) {
            ++printed;
            report += Format(L"  RISK(%u) [%ls #%u] %ls | %ls | %ls\n", static_cast<unsigned>(risk.Level()), item.channel.c_str(),
                             item.eventId, item.eventName.c_str(), item.summary.c_str(), risk.Text().c_str());
        }
    }
}

}  // namespace wh::views
