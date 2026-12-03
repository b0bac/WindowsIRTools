#pragma once
#include <functional>

#include "ui/list_model.h"
#include "ui/ui.h"

namespace wh::ui {

// Virtual (owner-data) report list: filtering, natural sorting, risk coloring, context
// menus and clipboard export. The model is queried only for visible rows.
class ListView final : public NotifyHandler {
public:
    static constexpr size_t kNoRow = static_cast<size_t>(-1);

    ListView() = default;
    ~ListView() override;
    ListView(const ListView&) = delete;
    ListView& operator=(const ListView&) = delete;

    bool Create(View* owner, int id, bool multiSelect = true);
    HWND hwnd() const noexcept { return hwnd_; }
    void Destroy() noexcept;

    void SetColumns(std::vector<Column> columns);
    const std::vector<Column>& Columns() const noexcept { return columns_; }
    void ApplyColumnWidths() const;

    void SetModel(std::shared_ptr<ListModel> model);
    const std::shared_ptr<ListModel>& Model() const noexcept { return model_; }
    template <typename Model>
    Model* ModelAs() const noexcept {
        return dynamic_cast<Model*>(model_.get());
    }
    void Refilter();  // re-applies filter and sort (call after the model changed)
    void SetFilterText(const std::wstring& text);
    bool HasFilter() const noexcept { return !tokens_.empty(); }
    bool IsFilteredOrSorted() const noexcept { return !tokens_.empty() || sortColumn_ >= 0 || flaggedOnly_; }

    // Shows only rows with a risk highlight (toggled from the context menu).
    void SetFlaggedOnly(bool enabled);
    bool FlaggedOnly() const noexcept { return flaggedOnly_; }
    // Called after the flagged-only mode or the text filter changed the visible rows.
    void SetFilterChangedHandler(std::function<void()> handler);

    size_t VisibleCount() const noexcept { return rows_.size(); }
    size_t ModelRow(size_t displayRow) const noexcept { return displayRow < rows_.size() ? rows_[displayRow] : kNoRow; }
    std::vector<size_t> SelectedRows() const;  // model row indexes in display order
    size_t FocusedRow() const noexcept;        // model row or kNoRow
    void SelectRow(size_t modelRow, bool ensureVisible = true);
    void SelectModelRows(const std::vector<size_t>& modelRows, bool focusLast = true);
    void ClearSelection() const noexcept;
    void EnsureSelectionVisible() const noexcept;
    void RedrawVisible() const noexcept {
        if (hwnd_ != nullptr) {
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
    }
    void CopySelectedToClipboard() const;
    std::wstring ExportVisibleTsv() const;  // header row + every visible row, hidden columns excluded
    void SetEmptyText(const wchar_t* text);

    void SetSelectionHandler(std::function<void(const std::vector<size_t>&)> handler);
    void SetActivateHandler(std::function<bool(size_t)> handler);
    void SetCommandHandler(std::function<bool(int, const std::vector<size_t>&)> handler);
    void SetMenuExtender(std::function<void(HMENU, const std::vector<size_t>&)> extender);
    // Accepts files dropped onto the list (the handler receives full paths).
    void SetDropHandler(std::function<void(const std::vector<std::wstring>&)> handler);
    bool HandleCommand(int id);  // returns true when the command belongs to this list
    void ShowContextMenu(POINT position);

    LRESULT OnNotify(NMHDR* header, bool& handled) override;
    void OnContextMenu(POINT position, HWND control) override;

private:
    static LRESULT CALLBACK SubclassProc(HWND list, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR id, DWORD_PTR reference);
    void PaintEmptyText(HWND list) const;
    void DrawRow(NMLVCUSTOMDRAW& draw);
    void OnColumnClick(int column);
    void UpdateSortArrow();
    void ToggleColumn(size_t column);
    void ScheduleSelectionNotification();

    View* owner_ = nullptr;
    HWND hwnd_ = nullptr;
    std::vector<Column> columns_;
    std::vector<bool> hidden_;
    std::wstring emptyText_;
    std::shared_ptr<ListModel> model_;
    std::vector<size_t> rows_;
    std::wstring filterText_;
    std::vector<std::wstring> tokens_;
    int sortColumn_ = -1;
    bool sortAscending_ = true;
    bool flaggedOnly_ = false;
    bool filtering_ = false;
    std::function<void()> onFilterChanged_;
    std::function<void(const std::vector<size_t>&)> onSelection_;
    std::function<bool(size_t)> onActivate_;
    std::function<bool(int, const std::vector<size_t>&)> onCommand_;
    std::function<void(HMENU, const std::vector<size_t>&)> menuExtender_;
    std::function<void(const std::vector<std::wstring>&)> onDrop_;
};

}  // namespace wh::ui
