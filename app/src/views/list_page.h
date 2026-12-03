#pragma once
#include <memory>
#include <string>
#include <vector>

#include "app.h"
#include "base/string_util.h"
#include "sys/file_ver.h"
#include "ui/list_view.h"
#include "ui/list_model.h"
#include "ui/ui.h"

namespace wh::views {

// A page that shows one virtual list. Refresh() calls Derived::Load on a worker thread and
// shows the result; everything else (filter, sorting, details pane, export, context menu)
// comes from the base classes.
//
// Derived must declare (public, or befriend ListPage):
//   static void Load(std::vector<T>& items, CancellationToken& token);   // worker thread, no UI access
// Derived may override the virtual hooks below.
template <typename Derived, typename T, typename Traits>
class ListPage : public ui::View {
public:
    using Item = T;
    using Model = ui::TListModel<T, Traits>;
    using PathSelector = std::function<std::wstring(const T&)>;

    ~ListPage() override {
        if (fileToken_) {
            fileToken_->Cancel();  // pending signature results must not reach a destroyed page
        }
        Destroy();
    }

    void Refresh() override {
        selectedKeys_ = SelectedKeys();
        CancelFileRequests();
        App::Get().SetStatus(LoadingText());
        list_.SetEmptyText(LoadingText().c_str());
        // The worker only touches shared state, never the page: it may go away meanwhile.
        auto items = std::make_shared<std::vector<T>>();
        auto note = std::make_shared<std::wstring>();
        RunAsync(
            [items, note](CancellationToken& token) {
                Derived::Load(*items, token);
                *note = std::move(TakeLoadNote());  // still on the worker thread
            },
            [this, items, note] {
                loadNote_ = std::move(*note);
                ApplyItems(std::move(*items));
            });
    }

    void SetFilter(const std::wstring& text) override {
        list_.SetFilterText(text);
        list_.Refilter();
        UpdateChrome();
    }
    void SetFlaggedOnly(bool enabled) override { list_.SetFlaggedOnly(enabled); }
    bool FlaggedOnly() const override { return list_.FlaggedOnly(); }
    bool HandleCommand(int id) override { return list_.HandleCommand(id); }
    void Navigate(const std::wstring& argument) override {
        if (argument.empty()) {
            return;
        }
        if (model_ != nullptr && SelectTarget(argument)) {
            return;
        }
        pendingTarget_ = argument;
    }
    std::wstring ExportText() override { return list_.ExportVisibleTsv(); }
    void OnDpiChanged() override { list_.ApplyColumnWidths(); }

    const std::shared_ptr<Model>& model() const noexcept { return model_; }
    ui::ListView& list() noexcept { return list_; }

    // Requests the version resource and signature of every item's file (Traits::Path) and
    // stores the result in '*file'; rows are re-evaluated as the results arrive.
    void VerifyFileSignatures(std::shared_ptr<const sys::FileInfo> T::* file) {
        RequestSignatures(file, [](const T& item) { return Traits::Path(item); });
    }
    // Same for a file reached through 'select' (a script or DLL behind an interpreter, for
    // instance). Calls in a row share one cancellation token.
    void RequestSignatures(std::shared_ptr<const sys::FileInfo> T::* file, const PathSelector& select) {
        if (model_ == nullptr) {
            return;
        }
        if (fileToken_ == nullptr) {
            fileToken_ = std::make_shared<CancellationToken>();
        }
        const CancellationToken::Ptr token = fileToken_;
        // Many rows usually share one file: group them so each file is requested once.
        std::unordered_map<std::wstring, std::vector<size_t>> rowsByPath;
        for (size_t row = 0; row < model_->RowCount(); ++row) {
            const std::wstring path = select(model_->Item(row));
            if (!path.empty()) {
                rowsByPath[path].push_back(row);
            }
        }
        for (auto& entry : rowsByPath) {
            auto rows = std::make_shared<std::vector<size_t>>(std::move(entry.second));
            App::Get().RequestFileVer(entry.first, token, [this, file, rows](std::shared_ptr<const sys::FileInfo> info) {
                if (model_ == nullptr) {
                    return;
                }
                for (size_t row : *rows) {
                    if (row < model_->RowCount()) {
                        model_->MutableItem(row).*file = info;
                    }
                }
                Debounce(kRedrawTimer, 150, [this] { RefreshAppearance(); });
            });
        }
        if (!rowsByPath.empty()) {
            App::Get().SetStatus(Format(L"正在校验 %u 个文件的数字签名…", static_cast<unsigned>(rowsByPath.size())));
        }
    }

    // Worker side: a remark about incomplete data ("部分信息需要管理员权限") that the status
    // bar shows after the load. Called from Derived::Load.
    static void SetLoadNote(std::wstring text) { WorkerLoadNote() = std::move(text); }

    // Loads this page's rows for a caller outside a page (the AI tools, on their worker
    // thread) and returns the remark about incomplete data, when there is one.
    static std::wstring LoadWithNote(std::vector<T>& items, CancellationToken& token) {
        Derived::Load(items, token);
        return std::move(TakeLoadNote());
    }

    void CancelFileRequests() {
        if (fileToken_) {
            fileToken_->Cancel();
            fileToken_.reset();
        }
        CancelDebounce(kRedrawTimer);
    }

    // Redraws and refreshes the status bar after items changed in place.
    void RefreshAppearance() {
        if (model_ == nullptr) {
            return;
        }
        if (list_.IsFilteredOrSorted()) {
            list_.Refilter();  // new text can change filter matches and sort order
        }
        UpdateChrome();
    }

    // Count, status bar and details pane for the current state of the list.
    void UpdateChrome() {
        if (model_ == nullptr) {
            return;
        }
        list_.RedrawVisible();
        const size_t total = model_->RowCount();
        const size_t visible = list_.VisibleCount();
        App::Get().SetCount(visible == total ? CountText(total)
                                             : Format(L"%s（显示 %u / %u）", CountText(total).c_str(), static_cast<unsigned>(visible),
                                                      static_cast<unsigned>(total)));
        App::Get().SetStatus(StatusText());
        const std::vector<size_t> selection = list_.SelectedRows();
        if (!selection.empty()) {
            App::Get().ShowDetails(model_->Details(selection.back()));
        }
    }

protected:
    // Hooks ----------------------------------------------------------------------------------
    virtual std::vector<ui::Column> DefineColumns() const = 0;
    virtual std::wstring CountText(size_t count) const { return Format(L"%u 项", static_cast<unsigned>(count)); }
    // Default: number of highlighted rows, preceded by the load note when there is one.
    virtual std::wstring StatusText() const {
        const std::wstring flagged = FlaggedText(model_.get());
        return loadNote_.empty() ? flagged : loadNote_ + L"；" + flagged;
    }
    virtual std::wstring LoadingText() const { return L"正在加载…"; }
    virtual std::wstring EmptyText() const { return L"没有数据"; }
    // UI thread, after every load: start enrichment or signature checks here.
    virtual void OnItemsSet() {}
    virtual bool OnActivate(T& item, Model& model) {
        (void)item;
        (void)model;
        return false;
    }
    // Remark collected from the last load (see SetLoadNote).
    std::wstring loadNote_;

    // Replaces the items outside Refresh() (a second loading stage). Signature requests
    // made before are dropped; OnItemsSet starts fresh ones.
    void ApplyItems(std::vector<T>&& items) {
        CancelFileRequests();
        model_ = std::make_shared<Model>(std::move(items));
        list_.SetModel(model_);
        list_.SetEmptyText(EmptyText().c_str());
        if (!pendingTarget_.empty()) {
            if (!SelectTarget(pendingTarget_)) {
                RestoreSelection();
            }
            pendingTarget_.clear();
        } else {
            RestoreSelection();
        }
        RefreshAppearance();
        OnItemsSet();
    }

    static std::wstring FlaggedText(const Model* model) {
        unsigned flagged = 0;
        if (model != nullptr) {
            for (size_t row = 0; row < model->RowCount(); ++row) {
                if (model->RowRisk(row) != ui::Risk::None) {
                    ++flagged;
                }
            }
        }
        return flagged != 0 ? Format(L"发现 %u 个需要关注的项", flagged) : L"就绪";
    }

    void OnCreated() override {
        list_.Create(this, 1);
        list_.SetColumns(DefineColumns());
        list_.SetSelectionHandler([this](const std::vector<size_t>& rows) { OnSelection(rows); });
        list_.SetActivateHandler([this](size_t row) {
            return model_ != nullptr && OnActivate(model_->MutableItem(row), *model_);
        });
        list_.SetFilterChangedHandler([this] { UpdateChrome(); });  // the "flagged only" switch
        SetFocusTarget(list_.hwnd());
    }
    void OnLayout(int width, int height) override { Move(list_.hwnd(), 0, 0, width, height); }

    ui::ListView list_;
    std::shared_ptr<Model> model_;
    CancellationToken::Ptr fileToken_;

private:
    static constexpr UINT_PTR kRedrawTimer = 2;

    static std::wstring& WorkerLoadNote() {
        static thread_local std::wstring note;
        return note;
    }
    static std::wstring TakeLoadNote() {
        std::wstring note = std::move(WorkerLoadNote());
        WorkerLoadNote().clear();
        return note;
    }

    std::vector<std::wstring> SelectedKeys() const {
        std::vector<std::wstring> keys;
        if (model_ != nullptr) {
            for (size_t row : list_.SelectedRows()) {
                keys.push_back(model_->Key(row));
            }
        }
        return keys;
    }

    void RestoreSelection() {
        if (selectedKeys_.empty()) {
            return;
        }
        std::vector<size_t> rows;
        for (size_t row = 0; row < model_->RowCount(); ++row) {
            if (std::find(selectedKeys_.begin(), selectedKeys_.end(), model_->Key(row)) != selectedKeys_.end()) {
                rows.push_back(row);
            }
        }
        list_.SelectModelRows(rows);
    }

    bool SelectTarget(const std::wstring& argument) {
        if (model_ == nullptr) {
            return false;
        }
        for (size_t row = 0; row < model_->RowCount(); ++row) {
            if (IEquals(model_->Key(row), argument) || IEquals(model_->CellText(row, 0), argument)) {
                list_.SelectRow(row, true);
                OnSelection({row});
                return true;
            }
        }
        return false;
    }

    void OnSelection(const std::vector<size_t>& rows) {
        if (model_ == nullptr || rows.empty()) {
            App::Get().ShowDetails(std::wstring());
            return;
        }
        App::Get().ShowDetails(model_->Details(rows.back()));
    }

    std::vector<std::wstring> selectedKeys_;
    std::wstring pendingTarget_;
};

}  // namespace wh::views
