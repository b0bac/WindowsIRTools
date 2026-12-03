#include "pch.h"
#include "views/baseline_view.h"

#include "app.h"
#include "base/string_util.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "views/common.h"
#include "views/views.h"

namespace wh::views {

namespace {

enum Column {
    ColCategory = 0,
    ColName,
    ColValue,
    ColVerdict,
    ColAdvice
};

enum Command {
    CmdShowAll = kCmdUser + 0,
    CmdGoto,
};

std::wstring VerdictText(const sys::CheckItem& item) {
    if (item.unverified) {
        return L"未检查";
    }
    switch (item.level) {
    case sys::CheckLevel::High: return L"高风险";
    case sys::CheckLevel::Medium: return L"需关注";
    case sys::CheckLevel::Low: return L"提示";
    default: return L"正常";
    }
}

// Worst first, unchecked last.
int VerdictRank(const sys::CheckItem& item) {
    return item.unverified ? -1 : static_cast<int>(item.level);
}

size_t CategoryIndex(const std::wstring& category) {
    const auto& categories = sys::CheckCategories();
    for (size_t index = 0; index < categories.size(); ++index) {
        if (categories[index] == category) {
            return index;
        }
    }
    return categories.size();
}

std::vector<sys::CheckItem> ItemsOf(const ui::TListModel<sys::CheckItem, BaselineTraits>& model) {
    std::vector<sys::CheckItem> items;
    items.reserve(model.RowCount());
    for (size_t row = 0; row < model.RowCount(); ++row) {
        items.push_back(model.Item(row));
    }
    return items;
}

}  // namespace

void BaselineView::Load(std::vector<sys::CheckItem>& items, CancellationToken&) {
    std::wstring note;
    if (sys::QueryBaseline(items, note).Failed() && items.empty()) {
        return;
    }
    if (!note.empty()) {
        SetLoadNote(std::move(note));
    }
}

std::vector<ui::Column> BaselineView::DefineColumns() const {
    return {
        {L"类别", 85}, {L"检查项", 185}, {L"当前值", 265}, {L"结论", 62}, {L"说明", 355},
    };
}

std::wstring BaselineView::CountText(size_t count) const { return Format(L"%u 项检查", static_cast<unsigned>(count)); }

std::wstring BaselineView::StatusText() const {
    unsigned high = 0, medium = 0, low = 0, unverified = 0;
    if (model_ != nullptr) {
        for (size_t row = 0; row < model_->RowCount(); ++row) {
            const sys::CheckItem& item = model_->Item(row);
            if (item.unverified) {
                ++unverified;
            } else {
                switch (item.level) {
                case sys::CheckLevel::High: ++high; break;
                case sys::CheckLevel::Medium: ++medium; break;
                case sys::CheckLevel::Low: ++low; break;
                default: break;
                }
            }
        }
    }
    std::wstring text;
    if (high + medium + low != 0) {
        text = Format(L"%u 项高风险、%u 项需关注、%u 项提示", high, medium, low);
    }
    if (unverified != 0) {
        text += text.empty() ? L"" : L"；";
        text += Format(L"%u 项未检查（需要管理员权限）", unverified);
    }
    if (!loadNote_.empty()) {
        text += text.empty() ? L"" : L"；";
        text += loadNote_;
    }
    return text.empty() ? L"所有检查项均正常" : text;
}

bool BaselineView::OnActivate(sys::CheckItem&, Model& model) {
    ui::ShowTextView(OwnerWindow(), L"主机基线检查结果", BaselineReportText(ItemsOf(model)), L"WinHunter-baseline.txt");
    return true;
}

std::wstring BaselineTraits::Key(const sys::CheckItem& item) { return item.category + L"\\" + item.name; }

std::wstring BaselineTraits::Text(const sys::CheckItem& item, int column, const Model&) {
    switch (column) {
    case ColCategory: return item.category;
    case ColName: return item.name;
    case ColValue: return item.value;
    case ColVerdict: return VerdictText(item);
    case ColAdvice: return item.advice;
    default: return std::wstring();
    }
}

ui::Risk BaselineTraits::RiskOf(const sys::CheckItem& item) {
    if (item.unverified) {
        return ui::Risk::None;
    }
    return static_cast<ui::Risk>(static_cast<int>(item.level));  // the levels are ordered alike
}

std::wstring BaselineTraits::Details(const sys::CheckItem& item, const Model&) {
    DetailText text;
    text.Add(L"检查项", item.category + L"：" + item.name);
    text.Add(L"结论", VerdictText(item));
    text.Add(L"当前值", item.value);
    text.Add(L"说明", item.advice);
    for (const auto& field : item.details) {
        text.Add(field.first.c_str(), field.second);
    }
    return text.Build();
}

bool BaselineTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const sys::CheckItem& left = model.Item(a);
    const sys::CheckItem& right = model.Item(b);
    switch (column) {
    // The order the checks were made in, grouped by category.
    case ColCategory: return CategoryIndex(left.category) < CategoryIndex(right.category);
    case ColVerdict: return VerdictRank(left) > VerdictRank(right);
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void BaselineTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::CheckItem& item = model.Item(rows[0]);
    menu.Add(CmdShowAll, L"查看全部检查结果…");
    const bool hasGoto = item.target != sys::CheckTarget::None &&
                         (item.target != sys::CheckTarget::Processes || !item.targetArgument.empty());
    if (hasGoto || !item.file.empty()) {
        menu.Separator();
        switch (item.target) {
        case sys::CheckTarget::Processes:
            if (!item.targetArgument.empty()) {
                menu.Add(CmdGoto, Format(L"转到进程 (PID %ls)…", item.targetArgument.c_str()));
            }
            break;
        case sys::CheckTarget::Services: menu.Add(CmdGoto, Format(L"查看服务 %ls…", item.targetArgument.c_str())); break;
        case sys::CheckTarget::FirewallRules: menu.Add(CmdGoto, L"查看防火墙规则…"); break;
        case sys::CheckTarget::Connections: menu.Add(CmdGoto, L"查看网络连接…"); break;
        case sys::CheckTarget::Adapters: menu.Add(CmdGoto, L"查看网络适配器…"); break;
        case sys::CheckTarget::Accounts: menu.Add(CmdGoto, L"查看账户…"); break;
        case sys::CheckTarget::Autostarts: menu.Add(CmdGoto, L"查看启动项…"); break;
        default: break;
        }
        if (!item.file.empty()) {
            menu.AddOpenLocation(item.file);
        }
    }
    menu.Separator();
    menu.AddCopy(L"检查项", item.category + L"：" + item.name);
    menu.AddCopy(L"当前值", item.value);
    menu.AddCopy(L"说明", item.advice);
}

bool BaselineTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    switch (command) {
    case CmdShowAll:
        ui::ShowTextView(OwnerWindow(), L"主机基线检查结果", BaselineReportText(ItemsOf(model)), L"WinHunter-baseline.txt");
        return true;
    case CmdGoto: {
        ui::MainWindow* main = App::Get().main();
        if (main == nullptr) {
            return true;
        }
        const sys::CheckItem& item = model.Item(rows[0]);
        NodeId node = NodeId::None;
        std::wstring argument;
        switch (item.target) {
        case sys::CheckTarget::Processes: node = NodeId::Processes; argument = item.targetArgument; break;
        case sys::CheckTarget::Services: node = NodeId::Services; argument = item.targetArgument; break;
        case sys::CheckTarget::FirewallRules: node = NodeId::FirewallRules; break;
        case sys::CheckTarget::Connections: node = NodeId::Connections; break;
        case sys::CheckTarget::Adapters: node = NodeId::Adapters; break;
        case sys::CheckTarget::Accounts: node = NodeId::Accounts; argument = item.targetArgument; break;
        case sys::CheckTarget::Autostarts: node = NodeId::Autostarts; break;
        default: return true;
        }
        main->NavigateTo(node, argument);
        return true;
    }
    default: return false;
    }
}

// ---- report text ---------------------------------------------------------------------------

std::wstring BaselineReportText(const std::vector<sys::CheckItem>& items) {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    std::wstring text = Format(L"WinHunter 主机基线检查  %04u-%02u-%02u %02u:%02u:%02u\r\n\r\n", now.wYear, now.wMonth, now.wDay,
                               now.wHour, now.wMinute, now.wSecond);
    unsigned high = 0, medium = 0, low = 0, unverified = 0;
    for (const auto& item : items) {
        if (item.unverified) {
            ++unverified;
        } else {
            switch (item.level) {
            case sys::CheckLevel::High: ++high; break;
            case sys::CheckLevel::Medium: ++medium; break;
            case sys::CheckLevel::Low: ++low; break;
            default: break;
            }
        }
    }
    text += Format(L"共 %u 项：%u 项高风险，%u 项需关注，%u 项提示，%u 项未检查\r\n", static_cast<unsigned>(items.size()), high, medium,
                   low, unverified);

    const auto group = [&](const wchar_t* title, unsigned count, auto accept) {
        if (count == 0) {
            return;
        }
        text += L"\r\n" + std::wstring(title) + L"\r\n";
        for (const auto& item : items) {
            if (!accept(item)) {
                continue;
            }
            const std::wstring name = item.category + L"／" + item.name;
            text += Format(L"  [%ls] %ls：%ls\r\n", VerdictText(item).c_str(), name.c_str(), item.value.c_str());
            if (!item.advice.empty()) {
                text += Format(L"      %ls\r\n", item.advice.c_str());
            }
        }
    };
    group(L"需要处理", high + medium,
          [](const sys::CheckItem& item) { return !item.unverified && item.level >= sys::CheckLevel::Medium; });
    group(L"提示", low, [](const sys::CheckItem& item) { return !item.unverified && item.level == sys::CheckLevel::Low; });
    group(L"未能检查", unverified, [](const sys::CheckItem& item) { return item.unverified; });

    text += L"\r\n全部检查项\r\n";
    for (const auto& item : items) {
        text += Format(L"  %ls | %ls | %ls | %ls\r\n", item.category.c_str(), item.name.c_str(), item.value.c_str(),
                       VerdictText(item).c_str());
        for (const auto& field : item.details) {
            text += L"      " + field.first + L"：" + field.second + L"\r\n";
        }
    }
    return text;
}

void BaselineSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::CheckItem> items;
    std::wstring note;
    const Status status = sys::QueryBaseline(items, note);
    report += Format(L"[baseline] status=%ls count=%u time=%ums%ls%ls\n", status.Hex().c_str(), static_cast<unsigned>(items.size()),
                     static_cast<unsigned>(GetTickCount64() - start), note.empty() ? L"" : L" note=", note.c_str());
    for (const auto& category : sys::CheckCategories()) {
        unsigned count = 0;
        for (const auto& item : items) {
            count += (item.category == category);
        }
        report += Format(L"  category %ls: %u\n", category.c_str(), count);
    }
    unsigned high = 0, medium = 0, low = 0, unverified = 0;
    for (const auto& item : items) {
        if (item.unverified) {
            ++unverified;
            report += Format(L"  UNVERIFIED %ls / %ls | %ls | %ls\n", item.category.c_str(), item.name.c_str(), item.value.c_str(),
                             item.advice.c_str());
        } else if (item.level != sys::CheckLevel::Ok) {
            switch (item.level) {
            case sys::CheckLevel::High: ++high; break;
            case sys::CheckLevel::Medium: ++medium; break;
            case sys::CheckLevel::Low: ++low; break;
            default: break;
            }
            report += Format(L"  RISK(%u) %ls / %ls | %ls | %ls\n", static_cast<unsigned>(item.level), item.category.c_str(),
                             item.name.c_str(), item.value.c_str(), item.advice.c_str());
        }
    }
    const std::wstring text = BaselineReportText(items);
    report += Format(L"  high=%u medium=%u low=%u unverified=%u reportChars=%u\n", high, medium, low, unverified,
                     static_cast<unsigned>(text.size()));
}

}  // namespace wh::views
