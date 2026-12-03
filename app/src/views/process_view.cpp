#include "pch.h"
#include "views/process_view.h"

#include "app.h"
#include "base/string_util.h"
#include "views/process_detail.h"

namespace wh::views {

namespace {
constexpr int kListId = 1;
constexpr UINT_PTR kRedrawTimer = 2;
}  // namespace

void ProcessView::OnCreated() {
    list_.Create(this, kListId);
    list_.SetColumns(ProcessColumns());
    list_.SetSelectionHandler([this](const std::vector<size_t>& rows) { OnSelection(rows); });
    list_.SetActivateHandler([this](size_t row) {
        if (model_ == nullptr || row >= model_->RowCount()) {
            return false;
        }
        const ProcessItem& item = model_->Item(row);
        ShowProcessDetail(hwnd_, static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(item.snap.pid)), item.snap.imageName, item.path,
                          item.commandLine);
        return true;
    });
    SetFocusTarget(list_.hwnd());
}

void ProcessView::OnLayout(int width, int height) { Move(list_.hwnd(), 0, 0, width, height); }

void ProcessView::Refresh() {
    App::Get().ShowDetails(std::wstring());
    App::Get().SetStatus(L"正在枚举进程…");
    App::Get().SetCount(std::wstring());
    list_.SetEmptyText(L"正在枚举进程…");

    // Keep the user's selection across refreshes.
    auto selected = std::make_shared<std::vector<ULONG_PTR>>();
    if (model_ != nullptr) {
        for (size_t row : list_.SelectedRows()) {
            selected->push_back(reinterpret_cast<ULONG_PTR>(model_->Item(row).snap.pid));
        }
    }

    // Step 1: one system call gives every process and thread; the list shows immediately.
    auto snapshot = std::make_shared<std::vector<sys::ProcessSnapshot>>();
    RunAsync(
        [snapshot](CancellationToken&) {
            if (sys::QueryProcessSnapshot(*snapshot).Failed()) {
                snapshot->clear();
            }
        },
        [this, snapshot, selected] { ApplySnapshot(*snapshot, *selected); });
}

void ProcessView::ApplySnapshot(const std::vector<sys::ProcessSnapshot>& snapshot,
                                const std::vector<ULONG_PTR>& selectedPids) {
    std::unordered_map<ULONG_PTR, const std::wstring*> names;
    names.reserve(snapshot.size() * 2);
    for (const auto& process : snapshot) {
        names[reinterpret_cast<ULONG_PTR>(process.pid)] = &process.imageName;
    }

    std::vector<ProcessItem> items;
    items.reserve(snapshot.size());
    std::unordered_map<ULONG_PTR, size_t> rows;
    rows.reserve(snapshot.size() * 2);
    for (const auto& process : snapshot) {
        ProcessItem item;
        item.snap = process;
        const auto parent = names.find(reinterpret_cast<ULONG_PTR>(process.parentPid));
        if (parent != names.end()) {
            item.parentName = *parent->second;
        }
        rows[reinterpret_cast<ULONG_PTR>(process.pid)] = items.size();
        items.push_back(std::move(item));
    }
    model_ = std::make_shared<ProcModel>(std::move(items));
    list_.SetModel(model_);
    list_.SetEmptyText(L"没有进程");
    App::Get().SetCount(Format(L"%u 个进程", static_cast<unsigned>(snapshot.size())));

    std::vector<size_t> selectedRows;
    const std::vector<ULONG_PTR>& wanted = pendingPid_ != 0 ? std::vector<ULONG_PTR>{pendingPid_} : selectedPids;
    for (ULONG_PTR pid : wanted) {
        const auto row = rows.find(pid);
        if (row != rows.end()) {
            selectedRows.push_back(row->second);
        }
    }
    list_.SelectModelRows(selectedRows);
    if (pendingPid_ != 0) {
        list_.EnsureSelectionVisible();
        pendingPid_ = 0;
    }

    if (snapshot.empty()) {
        App::Get().SetStatus(L"枚举进程失败");
        return;
    }
    App::Get().SetStatus(L"正在读取进程信息…");

    // Step 2: path, command line and token for each process, on a worker thread.
    auto pids = std::make_shared<std::vector<HANDLE>>();
    auto basics = std::make_shared<std::vector<sys::ProcessBasic>>(snapshot.size());
    pids->reserve(snapshot.size());
    for (const auto& process : snapshot) {
        pids->push_back(process.pid);
    }
    RunAsync(
        [pids, basics](CancellationToken& token) {
            for (size_t i = 0; i < pids->size(); ++i) {
                if (token.Cancelled()) {
                    return;
                }
                sys::QueryProcessBasic((*pids)[i], (*basics)[i]);
            }
        },
        [this, basics] { ApplyEnrichment(*basics); });
}

void ProcessView::ApplyEnrichment(const std::vector<sys::ProcessBasic>& basics) {
    if (model_ == nullptr || basics.size() != model_->RowCount()) {
        return;
    }
    for (size_t row = 0; row < basics.size(); ++row) {
        ProcessItem& item = model_->MutableItem(row);
        item.path = basics[row].path;
        item.commandLine = basics[row].commandLine;
        item.user = basics[row].user;
        item.integrity = basics[row].integrity;
        item.protection = basics[row].protection;
        item.enriched = true;
        item.noFile = basics[row].path.empty();
    }
    if (list_.IsFilteredOrSorted()) {
        list_.Refilter();
    }
    list_.RedrawVisible();

    // Step 3: signatures arrive one by one from the file verification service.
    if (verToken_) {
        verToken_->Cancel();
    }
    verToken_ = std::make_shared<CancellationToken>();
    unsigned pending = 0;
    for (size_t row = 0; row < model_->RowCount(); ++row) {
        const ProcessItem& item = model_->Item(row);
        if (item.noFile || item.path.empty()) {
            continue;
        }
        ++pending;
        App::Get().RequestFileVer(item.path, verToken_, [this, row](std::shared_ptr<const sys::FileInfo> info) {
            if (model_ == nullptr || row >= model_->RowCount()) {
                return;
            }
            model_->MutableItem(row).file = info;
            Debounce(kRedrawTimer, 150, [this] { OnVerificationBatch(); });
        });
    }
    App::Get().SetStatus(pending != 0 ? Format(L"正在校验 %u 个文件的数字签名…", pending) : L"就绪");
}

void ProcessView::OnVerificationBatch() {
    if (model_ == nullptr) {
        return;
    }
    if (list_.IsFilteredOrSorted()) {
        list_.Refilter();  // new company/signer text can change filter matches and sort order
    }
    list_.RedrawVisible();

    unsigned flagged = 0;
    for (size_t row = 0; row < model_->RowCount(); ++row) {
        if (model_->RowRisk(row) != ui::Risk::None) {
            ++flagged;
        }
    }
    App::Get().SetStatus(flagged != 0 ? Format(L"发现 %u 个需要关注的进程", flagged) : L"就绪");
    OnSelection(list_.SelectedRows());
}

void ProcessView::Navigate(const std::wstring& argument) {
    uint64_t pid = 0;
    if (ParseUint(argument, pid)) {
        pendingPid_ = static_cast<ULONG_PTR>(pid);
    }
}

void ProcessView::OnSelection(const std::vector<size_t>& rows) {
    if (model_ == nullptr || rows.empty()) {
        App::Get().ShowDetails(std::wstring());
        return;
    }
    App::Get().ShowDetails(model_->Details(rows.back()));
}

}  // namespace wh::views
