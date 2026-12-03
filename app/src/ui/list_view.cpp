#include "pch.h"
#include "ui/list_view.h"

#include "resource.h"
#include "ui/util.h"

namespace wh::ui {

namespace {
constexpr int kCmdCopy = 9001;
constexpr int kCmdSelectAll = 9002;
constexpr int kCmdFlaggedOnly = 9003;
constexpr int kCmdColumnBase = 9100;  // + column index
constexpr UINT_PTR kSelectionTimerBase = 100;
const wchar_t kNoMatchText[] = L"没有匹配的项";
const wchar_t kFlaggedOnlyText[] = L"仅显示有风险的项";
}  // namespace

// ---- ListModel defaults
bool ListModel::Accepts(size_t row, const std::vector<std::wstring>& lowerCaseTokens) const {
    const std::wstring& text = SearchText(row);
    for (const auto& token : lowerCaseTokens) {
        if (!IContains(text, token)) {
            return false;
        }
    }
    return true;
}

bool ListModel::LessThan(size_t a, size_t b, int column) const {
    return NaturalCompare(CellText(a, column), CellText(b, column)) < 0;
}

// ---- ListView
ListView::~ListView() {
    Destroy();
}

void ListView::Destroy() noexcept {
    if (owner_ != nullptr && hwnd_ != nullptr) {
        owner_->Untrack(hwnd_);
    }
    if (hwnd_ != nullptr) {
        HWND hwnd = hwnd_;
        hwnd_ = nullptr;
        if (IsWindow(hwnd)) {  // already gone when the parent window was destroyed first
            RemoveWindowSubclass(hwnd, &ListView::SubclassProc, 1);
            DestroyWindow(hwnd);
        }
    }
    owner_ = nullptr;
}

bool ListView::Create(View* owner, int id, bool multiSelect) {
    owner_ = owner;
    DWORD style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS;
    if (!multiSelect) {
        style |= LVS_SINGLESEL;
    }
    hwnd_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", style, 0, 0, 100, 100, owner->hwnd(),
                            reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), Instance(), nullptr);
    if (hwnd_ == nullptr) {
        return false;
    }
    StyleListView(hwnd_);
    SetWindowSubclass(hwnd_, &ListView::SubclassProc, 1, reinterpret_cast<DWORD_PTR>(this));
    owner->Track(this, hwnd_);
    return true;
}

void ListView::SetColumns(std::vector<Column> columns) {
    columns_ = std::move(columns);
    hidden_.assign(columns_.size(), false);
    while (ListView_DeleteColumn(hwnd_, 0)) {
    }
    for (size_t i = 0; i < columns_.size(); ++i) {
        LVCOLUMNW column;
        ZeroMemory(&column, sizeof(column));
        column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT | LVCF_SUBITEM;
        column.pszText = columns_[i].title.data();
        column.cx = owner_->Scale(columns_[i].width);
        column.fmt = static_cast<int>(columns_[i].format);
        column.iSubItem = static_cast<int>(i);
        ListView_InsertColumn(hwnd_, static_cast<int>(i), &column);
    }
    sortColumn_ = -1;
    UpdateSortArrow();
    if (model_ != nullptr) {
        model_->SetColumnCount(columns_.size());
    }
}

void ListView::ApplyColumnWidths() const {
    for (size_t i = 0; i < columns_.size(); ++i) {
        ListView_SetColumnWidth(hwnd_, static_cast<int>(i), hidden_[i] ? 0 : owner_->Scale(columns_[i].width));
    }
}

void ListView::SetModel(std::shared_ptr<ListModel> model) {
    model_ = std::move(model);
    if (model_ != nullptr) {
        model_->SetColumnCount(columns_.size());
    }
    Refilter();
}

void ListView::SetFilterText(const std::wstring& text) {
    filterText_ = text;
    tokens_.clear();
    for (const auto& token : Split(text, L' ', false)) {
        tokens_.push_back(ToLower(token));
    }
}

void ListView::SetFlaggedOnly(bool enabled) {
    if (flaggedOnly_ == enabled) {
        return;
    }
    flaggedOnly_ = enabled;
    Refilter();
    if (onFilterChanged_ != nullptr) {
        onFilterChanged_();
    }
}

void ListView::SetFilterChangedHandler(std::function<void()> handler) {
    onFilterChanged_ = std::move(handler);
}

void ListView::Refilter() {
    filtering_ = true;
    rows_.clear();
    if (model_ != nullptr) {
        const size_t count = model_->RowCount();
        // Without a filter every row shows; RowRisk would otherwise be evaluated for all rows.
        if (tokens_.empty() && !flaggedOnly_) {
            rows_.resize(count);
            for (size_t row = 0; row < count; ++row) {
                rows_[row] = row;
            }
        } else {
            rows_.reserve(count / 2);
            for (size_t row = 0; row < count; ++row) {
                if ((!flaggedOnly_ || model_->RowRisk(row) != Risk::None) && model_->Accepts(row, tokens_)) {
                    rows_.push_back(row);
                }
            }
        }
        if (sortColumn_ >= 0 && sortColumn_ < static_cast<int>(columns_.size())) {
            const int column = sortColumn_;
            if (sortAscending_) {
                std::stable_sort(rows_.begin(), rows_.end(), [this, column](size_t a, size_t b) { return model_->LessThan(a, b, column); });
            } else {
                std::stable_sort(rows_.begin(), rows_.end(), [this, column](size_t a, size_t b) { return model_->LessThan(b, a, column); });
            }
        }
    }
    ListView_SetItemCountEx(hwnd_, static_cast<int>(rows_.size()), LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
    InvalidateRect(hwnd_, nullptr, FALSE);
    filtering_ = false;
    if (onSelection_ != nullptr) {
        onSelection_(SelectedRows());
    }
}

void ListView::SetEmptyText(const wchar_t* text) {
    emptyText_ = text != nullptr ? text : L"";
    if (hwnd_ != nullptr && rows_.empty()) {
        InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

// The common control has no public way to show a hint in an empty list, so the text is
// drawn on top of it after each paint.
void ListView::PaintEmptyText(HWND list) const {
    // While a filter is active an empty list means "no match", not "no data".
    const std::wstring& text = tokens_.empty() && !flaggedOnly_ ? emptyText_ : kNoMatchText;
    if (rows_.empty() && !text.empty()) {
        HDC dc = GetDC(list);
        RECT rect;
        GetClientRect(list, &rect);
        HGDIOBJ oldFont = SelectObject(dc, UiFont());
        SetTextColor(dc, GetSysColor(COLOR_GRAYTEXT));
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, text.c_str(), -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(dc, oldFont);
        ReleaseDC(list, dc);
    }
}

void ListView::SetDropHandler(std::function<void(const std::vector<std::wstring>&)> handler) {
    onDrop_ = std::move(handler);
    if (hwnd_ != nullptr) {
        DragAcceptFiles(hwnd_, onDrop_ != nullptr ? TRUE : FALSE);
    }
}

LRESULT CALLBACK ListView::SubclassProc(HWND list, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR reference) {
    if (message == WM_PAINT) {
        const LRESULT result = DefSubclassProc(list, message, wParam, lParam);
        reinterpret_cast<const ListView*>(reference)->PaintEmptyText(list);
        return result;
    }
    if (message == WM_DROPFILES) {
        const HDROP drop = reinterpret_cast<HDROP>(wParam);
        std::vector<std::wstring> files;
        const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
        for (UINT i = 0; i < count; ++i) {
            const UINT length = DragQueryFileW(drop, i, nullptr, 0);
            std::wstring path(static_cast<size_t>(length) + 1, L'\0');
            DragQueryFileW(drop, i, path.data(), length + 1);
            path.resize(length);
            files.push_back(std::move(path));
        }
        DragFinish(drop);
        ListView* self = reinterpret_cast<ListView*>(reference);
        if (self->onDrop_ != nullptr) {
            self->onDrop_(files);
        }
        return 0;
    }
    if (message == WM_NCDESTROY) {
        RemoveWindowSubclass(list, &ListView::SubclassProc, 1);
    }
    return DefSubclassProc(list, message, wParam, lParam);
}

std::vector<size_t> ListView::SelectedRows() const {
    std::vector<size_t> rows;
    if (hwnd_ == nullptr || model_ == nullptr) {
        return rows;
    }
    int item = -1;
    while ((item = ListView_GetNextItem(hwnd_, item, LVNI_SELECTED)) >= 0) {
        if (static_cast<size_t>(item) < rows_.size()) {
            rows.push_back(rows_[static_cast<size_t>(item)]);
        }
    }
    return rows;
}

size_t ListView::FocusedRow() const noexcept {
    const int item = ListView_GetNextItem(hwnd_, -1, LVNI_FOCUSED);
    return item >= 0 && static_cast<size_t>(item) < rows_.size() ? rows_[static_cast<size_t>(item)] : kNoRow;
}

void ListView::SelectRow(size_t modelRow, bool ensureVisible) {
    for (size_t display = 0; display < rows_.size(); ++display) {
        if (rows_[display] == modelRow) {
            ClearSelection();
            ListView_SetItemState(hwnd_, static_cast<int>(display), LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            if (ensureVisible) {
                ListView_EnsureVisible(hwnd_, static_cast<int>(display), FALSE);
            }
            return;
        }
    }
}

void ListView::EnsureSelectionVisible() const noexcept {
    const int item = ListView_GetNextItem(hwnd_, -1, LVNI_FOCUSED);
    if (item >= 0) {
        ListView_EnsureVisible(hwnd_, item, FALSE);
    }
}

void ListView::ClearSelection() const noexcept {
    ListView_SetItemState(hwnd_, -1, 0, LVIS_SELECTED);
}

void ListView::SelectModelRows(const std::vector<size_t>& modelRows, bool focusLast) {
    ClearSelection();
    int last = -1;
    for (size_t row : modelRows) {
        for (size_t display = 0; display < rows_.size(); ++display) {
            if (rows_[display] == row) {
                ListView_SetItemState(hwnd_, static_cast<int>(display), LVIS_SELECTED, LVIS_SELECTED);
                last = static_cast<int>(display);
                break;
            }
        }
    }
    if (focusLast && last >= 0) {
        ListView_SetItemState(hwnd_, last, LVIS_FOCUSED, LVIS_FOCUSED);
    }
}

void ListView::CopySelectedToClipboard() const {
    if (model_ == nullptr) {
        return;
    }
    std::wstring text;
    int item = -1;
    while ((item = ListView_GetNextItem(hwnd_, item, LVNI_SELECTED)) >= 0) {
        if (static_cast<size_t>(item) >= rows_.size()) {
            break;
        }
        const size_t row = rows_[static_cast<size_t>(item)];
        for (size_t column = 0; column < columns_.size(); ++column) {
            if (hidden_[column]) {
                continue;
            }
            std::wstring cell = model_->CellText(row, static_cast<int>(column));
            for (auto& c : cell) {
                if (c == L'\t' || c == L'\n' || c == L'\r') {
                    c = L' ';
                }
            }
            if (column != 0) {
                text.push_back(L'\t');
            }
            text += cell;
        }
        text += L"\r\n";
    }
    if (!text.empty()) {
        CopyTextToClipboard(owner_->hwnd(), text);
    }
}

std::wstring ListView::ExportVisibleTsv() const {
    std::wstring text;
    if (model_ == nullptr) {
        return text;
    }
    bool firstHeader = true;
    for (size_t column = 0; column < columns_.size(); ++column) {
        if (hidden_[column]) {
            continue;
        }
        if (!firstHeader) {
            text.push_back(L'\t');
        }
        firstHeader = false;
        text += columns_[column].title;
    }
    text += L"\r\n";
    for (size_t display = 0; display < rows_.size(); ++display) {
        const size_t row = rows_[display];
        bool firstCell = true;
        for (size_t column = 0; column < columns_.size(); ++column) {
            if (hidden_[column]) {
                continue;
            }
            if (!firstCell) {
                text.push_back(L'\t');
            }
            firstCell = false;
            std::wstring cell = model_->CellText(row, static_cast<int>(column));
            for (auto& c : cell) {
                if (c == L'\t' || c == L'\n' || c == L'\r') {
                    c = L' ';
                }
            }
            text += cell;
        }
        text += L"\r\n";
    }
    return text;
}

void ListView::SetSelectionHandler(std::function<void(const std::vector<size_t>&)> handler) {
    onSelection_ = std::move(handler);
}

void ListView::SetActivateHandler(std::function<bool(size_t)> handler) {
    onActivate_ = std::move(handler);
}

void ListView::SetCommandHandler(std::function<bool(int, const std::vector<size_t>&)> handler) {
    onCommand_ = std::move(handler);
}

void ListView::SetMenuExtender(std::function<void(HMENU, const std::vector<size_t>&)> extender) {
    menuExtender_ = std::move(extender);
}

bool ListView::HandleCommand(int id) {
    if (id == kCmdCopy) {
        CopySelectedToClipboard();
        return true;
    }
    if (id == kCmdSelectAll) {
        ListView_SetItemState(hwnd_, -1, LVIS_SELECTED, LVIS_SELECTED);
        return true;
    }
    if (id == kCmdFlaggedOnly) {
        SetFlaggedOnly(!flaggedOnly_);
        return true;
    }
    if (id >= kCmdColumnBase && id < kCmdColumnBase + static_cast<int>(columns_.size())) {
        ToggleColumn(static_cast<size_t>(id - kCmdColumnBase));
        return true;
    }
    const std::vector<size_t> rows = SelectedRows();
    if (model_ != nullptr && id >= ID_CONTEXT_FIRST && id < ID_CONTEXT_LAST) {
        if (model_->HandleCommonCommand(id, owner_->hwnd())) {
            return true;
        }
        if (!rows.empty() && model_->InvokeCommand(id, rows)) {
            return true;
        }
    }
    return onCommand_ != nullptr && onCommand_(id, rows);
}

void ListView::ToggleColumn(size_t column) {
    hidden_[column] = !hidden_[column];
    ListView_SetColumnWidth(hwnd_, static_cast<int>(column), hidden_[column] ? 0 : owner_->Scale(columns_[column].width));
}

void ListView::OnColumnClick(int column) {
    if (sortColumn_ == column) {
        sortAscending_ = !sortAscending_;
    } else {
        sortColumn_ = column;
        sortAscending_ = true;
    }
    UpdateSortArrow();
    Refilter();
}

void ListView::UpdateSortArrow() {
    const HWND header = ListView_GetHeader(hwnd_);
    for (size_t i = 0; i < columns_.size(); ++i) {
        HDITEMW item;
        ZeroMemory(&item, sizeof(item));
        item.mask = HDI_FORMAT;
        Header_GetItem(header, static_cast<int>(i), &item);
        item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (static_cast<int>(i) == sortColumn_) {
            item.fmt |= sortAscending_ ? HDF_SORTUP : HDF_SORTDOWN;
        }
        Header_SetItem(header, static_cast<int>(i), &item);
    }
}

void ListView::ScheduleSelectionNotification() {
    if (onSelection_ == nullptr) {
        return;
    }
    const int id = GetDlgCtrlID(hwnd_);
    owner_->Debounce(kSelectionTimerBase + static_cast<UINT_PTR>(id), 40, [this] { onSelection_(SelectedRows()); });
}

void ListView::ShowContextMenu(POINT position) {
    if (position.x == -1 && position.y == -1) {
        // Keyboard invocation: show next to the focused item.
        const int item = ListView_GetNextItem(hwnd_, -1, LVNI_FOCUSED);
        RECT rect;
        if (item >= 0 && ListView_GetItemRect(hwnd_, item, &rect, LVIR_LABEL)) {
            position.x = rect.left;
            position.y = rect.bottom;
            MapWindowPoints(hwnd_, nullptr, &position, 1);
        } else {
            GetCursorPos(&position);
        }
    } else {
        // Left/right click selects the item under the pointer first.
        POINT client = position;
        ScreenToClient(hwnd_, &client);
        LVHITTESTINFO hit;
        ZeroMemory(&hit, sizeof(hit));
        hit.pt = client;
        const int item = ListView_HitTest(hwnd_, &hit);
        if (item >= 0 && !(hit.flags & LVHT_ABOVE) && item < static_cast<int>(rows_.size())) {
            if (!(ListView_GetItemState(hwnd_, item, LVIS_SELECTED) & LVIS_SELECTED)) {
                ClearSelection();
                ListView_SetItemState(hwnd_, item, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                ScheduleSelectionNotification();
            }
        }
    }

    const std::vector<size_t> rows = SelectedRows();
    HMENU menu = CreatePopupMenu();
    if (model_ != nullptr && !rows.empty()) {
        model_->FillContextMenu(menu, rows);
    }
    if (GetMenuItemCount(menu) > 0) {
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    }
    AppendMenuW(menu, MF_STRING, kCmdCopy, L"复制选中行\tCtrl+C");
    AppendMenuW(menu, MF_STRING, kCmdSelectAll, L"全选\tCtrl+A");
    AppendMenuW(menu, MF_STRING | (flaggedOnly_ ? MF_CHECKED : MF_UNCHECKED), kCmdFlaggedOnly, kFlaggedOnlyText);
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    HMENU columnsMenu = CreatePopupMenu();
    for (size_t i = 0; i < columns_.size(); ++i) {
        AppendMenuW(columnsMenu, MF_STRING | (hidden_[i] ? MF_UNCHECKED : MF_CHECKED), kCmdColumnBase + static_cast<int>(i),
                    columns_[i].title.c_str());
    }
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(columnsMenu), L"选择列");
    if (menuExtender_ != nullptr) {
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        menuExtender_(menu, rows);
    }
    SetForegroundWindow(owner_->hwnd());
    TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | TPM_LEFTALIGN, position.x, position.y, owner_->hwnd(), nullptr);
    DestroyMenu(menu);
}

LRESULT ListView::OnNotify(NMHDR* header, bool& handled) {
    switch (header->code) {
    case LVN_GETDISPINFO: {
        auto* display = reinterpret_cast<NMLVDISPINFOW*>(header);
        handled = true;
        if (model_ == nullptr || display->item.iItem < 0 || static_cast<size_t>(display->item.iItem) >= rows_.size()) {
            return 0;
        }
        if ((display->item.mask & LVIF_TEXT) != 0 && display->item.pszText != nullptr && display->item.cchTextMax > 0) {
            display->item.pszText[0] = 0;
            const std::wstring& text = model_->CellText(rows_[static_cast<size_t>(display->item.iItem)], display->item.iSubItem);
            wcsncpy_s(display->item.pszText, static_cast<size_t>(display->item.cchTextMax), text.c_str(), _TRUNCATE);
        }
        return 0;
    }
    case LVN_COLUMNCLICK:
        handled = true;
        OnColumnClick(reinterpret_cast<NMLISTVIEW*>(header)->iSubItem);
        return 0;
    case NM_CUSTOMDRAW: {
        auto* draw = reinterpret_cast<NMLVCUSTOMDRAW*>(header);
        switch (draw->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            handled = true;
            return CDRF_NOTIFYITEMDRAW;
        case CDDS_ITEMPREPAINT:
            handled = true;
            if (model_ == nullptr || draw->nmcd.dwItemSpec >= rows_.size()) {
                return CDRF_DODEFAULT;
            }
            DrawRow(*draw);
            return CDRF_SKIPDEFAULT;
        default:
            handled = true;
            return CDRF_DODEFAULT;
        }
    }
    case LVN_ITEMCHANGED: {
        auto* change = reinterpret_cast<NMLISTVIEW*>(header);
        if ((change->uChanged & LVIF_STATE) != 0 && ((change->uNewState ^ change->uOldState) & LVIS_SELECTED) != 0) {
            handled = true;
            if (!filtering_) {
                ScheduleSelectionNotification();
            }
        }
        return 0;
    }
    case LVN_ITEMACTIVATE: {
        handled = true;
        const size_t row = FocusedRow();
        if (model_ != nullptr && row != kNoRow) {
            if (!model_->Activate(row) && onActivate_ != nullptr) {
                onActivate_(row);
            }
        }
        return 0;
    }
    case LVN_KEYDOWN: {
        auto* key = reinterpret_cast<NMLVKEYDOWN*>(header);
        const bool control = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
        if (control && !shift && key->wVKey == 'C') {
            handled = true;
            CopySelectedToClipboard();
        } else if (control && !shift && key->wVKey == 'A') {
            handled = true;
            ListView_SetItemState(hwnd_, -1, LVIS_SELECTED, LVIS_SELECTED);
        } else if (key->wVKey == VK_APPS) {
            handled = true;
            POINT position = {-1, -1};
            ShowContextMenu(position);
        }
        return 0;
    }
    default:
        return 0;
    }
}

// The themed list view wraps overlong cell text onto the next line (drawing over the
// following row), so every row is painted here instead: single line, ellipsis, clipped.
void ListView::DrawRow(NMLVCUSTOMDRAW& draw) {
    const int displayRow = static_cast<int>(draw.nmcd.dwItemSpec);
    const size_t row = rows_[static_cast<size_t>(displayRow)];
    const HDC dc = draw.nmcd.hdc;
    const HWND header = ListView_GetHeader(hwnd_);
    if (header == nullptr) {
        return;
    }
    const bool focusedList = GetFocus() == hwnd_;
    const UINT state = ListView_GetItemState(hwnd_, displayRow, LVIS_SELECTED | LVIS_FOCUSED);
    const bool selected = (state & LVIS_SELECTED) != 0;
    const COLORREF background = selected ? GetSysColor(focusedList ? COLOR_HIGHLIGHT : COLOR_BTNFACE) : GetSysColor(COLOR_WINDOW);
    const COLORREF textColor = selected ? GetSysColor(focusedList ? COLOR_HIGHLIGHTTEXT : COLOR_BTNTEXT)
                                        : RiskColor(model_->RowRisk(row));
    RECT bounds{};
    ListView_GetItemRect(hwnd_, displayRow, &bounds, LVIR_BOUNDS);
    RECT client{};
    GetClientRect(hwnd_, &client);
    bounds.left = client.left;
    bounds.right = client.right;
    HBRUSH brush = CreateSolidBrush(background);
    FillRect(dc, &bounds, brush);
    DeleteObject(brush);

    const int saved = SaveDC(dc);
    SelectObject(dc, reinterpret_cast<HFONT>(SendMessageW(hwnd_, WM_GETFONT, 0, 0)));
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, textColor);
    const int padding = ScaleForWindow(hwnd_, 7);
    for (size_t column = 0; column < columns_.size(); ++column) {
        if (hidden_[column]) {
            continue;
        }
        RECT cell{};
        if (!Header_GetItemRect(header, static_cast<int>(column), &cell)) {
            continue;
        }
        MapWindowPoints(header, hwnd_, reinterpret_cast<POINT*>(&cell), 2);
        if (cell.right < client.left) {
            continue;  // scrolled out to the left
        }
        if (cell.left >= client.right) {
            break;
        }
        cell.top = bounds.top;
        cell.bottom = bounds.bottom;
        RECT text = cell;
        text.left += padding;
        text.right -= ScaleForWindow(hwnd_, 4);
        const UINT alignment = (columns_[column].format & LVCFMT_RIGHT) != 0 ? DT_RIGHT : (columns_[column].format & LVCFMT_CENTER) != 0 ? DT_CENTER : DT_LEFT;
        const int cellState = SaveDC(dc);
        IntersectClipRect(dc, cell.left, cell.top, cell.right, cell.bottom);
        const std::wstring& value = model_->CellText(row, static_cast<int>(column));
        DrawTextW(dc, value.c_str(), -1, &text, alignment | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX);
        RestoreDC(dc, cellState);
    }
    if ((state & LVIS_FOCUSED) != 0 && focusedList) {
        DrawFocusRect(dc, &bounds);
    }
    RestoreDC(dc, saved);
}

void ListView::OnContextMenu(POINT position, HWND) {
    ShowContextMenu(position);
}

}  // namespace wh::ui
