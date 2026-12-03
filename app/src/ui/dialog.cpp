#include "pch.h"
#include "ui/dialog.h"

#include "base/string_util.h"
#include "ui/util.h"

#include <thread>

namespace wh::ui {

namespace {

constexpr int kMargin = 12;
constexpr int kRowGap = 8;         // between two rows that both have a height
constexpr int kColumnGap = 8;      // between the cells of a row
constexpr int kComboHeight = 240;  // combo box window height including its drop-down list
constexpr int kMinimumFill = 60;   // smallest height of a filling cell

HBRUSH WhiteBrush() {
    static const HBRUSH brush = CreateSolidBrush(GetSysColor(COLOR_WINDOW));
    return brush;
}

bool IsClass(HWND control, const wchar_t* name) {
    wchar_t className[32] = {};
    RealGetWindowClassW(control, className, static_cast<int>(std::size(className)));
    return IEquals(className, name);
}

std::wstring ControlText(HWND control) {
    const int length = GetWindowTextLengthW(control);
    std::wstring text(static_cast<size_t>(length) + 1, L'\0');
    text.resize(static_cast<size_t>(GetWindowTextW(control, text.data(), length + 1)));
    return text;
}

bool IsCheckBox(HWND control) {
    const LONG_PTR type = GetWindowLongPtrW(control, GWL_STYLE) & BS_TYPEMASK;
    return type == BS_AUTOCHECKBOX || type == BS_CHECKBOX || type == BS_AUTORADIOBUTTON || type == BS_RADIOBUTTON ||
           type == BS_3STATE || type == BS_AUTO3STATE;
}

}  // namespace

DialogWindow::~DialogWindow() = default;

HWND DialogWindow::MakeLabel(const wchar_t* text) const {
    const HWND control = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hwnd_, nullptr, Instance(), nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
    return control;
}

HWND DialogWindow::MakeEdit(const wchar_t* text, int id, bool multiline, bool password, bool readOnly) const {
    DWORD style = WS_CHILD | WS_VISIBLE | (readOnly ? 0 : WS_TABSTOP) | (password ? ES_PASSWORD : 0);
    if (multiline) {
        // Notes (read-only) get no scroll bar: the rows give them all the height they need.
        style |= ES_MULTILINE | ES_NOHIDESEL | (readOnly ? 0 : ES_AUTOVSCROLL | WS_VSCROLL | ES_WANTRETURN);
    } else {
        style |= ES_AUTOHSCROLL;
    }
    const HWND control = CreateWindowExW(readOnly ? 0 : WS_EX_CLIENTEDGE, L"EDIT", text, style, 0, 0, 10, 10, hwnd_,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), Instance(), nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
    SendMessageW(control, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(2, 2));
    if (readOnly) {
        SendMessageW(control, EM_SETREADONLY, TRUE, 0);
    }
    SendMessageW(control, EM_SETLIMITTEXT, 0x7FFFFFFE, 0);
    return control;
}

HWND DialogWindow::MakeCombo(const wchar_t* text, int id, bool editable) const {
    const HWND control = CreateWindowExW(WS_EX_CLIENTEDGE, WC_COMBOBOXW, text,
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_AUTOHSCROLL |
                                             (editable ? CBS_DROPDOWN : CBS_DROPDOWNLIST),
                                         0, 0, 10, Scale(kComboHeight), hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), Instance(),
                                         nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
    return control;
}

HWND DialogWindow::MakeButton(const wchar_t* text, int id, bool defaultButton) const {
    const HWND control = CreateWindowExW(0, L"BUTTON", text,
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | (defaultButton ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON), 0, 0, 10, 10,
                                         hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), Instance(), nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
    return control;
}

HWND DialogWindow::MakeCheck(const wchar_t* text, int id) const {
    const HWND control = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 10, 10, hwnd_,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), Instance(), nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
    return control;
}

void DialogWindow::AddRow(std::vector<Cell> cells) {
    rows_.push_back(Row{std::move(cells), 0});
}

void DialogWindow::AddGap(int height96) {
    rows_.push_back(Row{{}, height96});
}

void DialogWindow::ShowControl(HWND control, bool show) {
    ShowWindow(control, show ? SW_SHOWNA : SW_HIDE);
    if (IsWindowVisible(hwnd_)) {
        Layout();
    }
}

void DialogWindow::Relayout() {
    if (hwnd_ != nullptr && IsWindowVisible(hwnd_)) {
        Layout();
    }
}

void DialogWindow::End(INT_PTR result) {
    result_ = result;
    running_ = false;
}

int DialogWindow::TextHeight(const std::wstring& text, int width) const {
    if (text.empty() || width <= 0) {
        return 0;
    }
    const HDC dc = GetDC(hwnd_);
    if (dc == nullptr) {
        return Scale(16);
    }
    const HGDIOBJ old = SelectObject(dc, UiFont());
    RECT bounds = {0, 0, width, 0};
    DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, old);
    ReleaseDC(hwnd_, dc);
    return bounds.bottom;
}

int DialogWindow::CellHeight(const Cell& cell, int width) const {
    if (cell.height96 > 0) {
        return Scale(cell.height96);
    }
    if (IsClass(cell.control, WC_COMBOBOXW)) {
        return Scale(23);  // the closed part; the window itself is taller for the list
    }
    if (IsClass(cell.control, L"BUTTON")) {
        // The text starts behind the box of a check box, inside the edge of a push button.
        const int indent = IsCheckBox(cell.control) ? 20 : 16;
        return (std::max)(Scale(IsCheckBox(cell.control) ? 20 : 24),
                          TextHeight(ControlText(cell.control), (std::max)(0, width - Scale(indent))) + Scale(6));
    }
    if (IsClass(cell.control, L"STATIC")) {
        return TextHeight(ControlText(cell.control), width) + Scale(2);
    }
    if ((GetWindowLongPtrW(cell.control, GWL_STYLE) & ES_MULTILINE) != 0) {
        return Scale(kMinimumFill);
    }
    return Scale(23);
}

void DialogWindow::ColumnWidths(const Row& row, int contentWidth, std::vector<int>& widths) const {
    widths.assign(row.cells.size(), 0);
    int fixed = 0;
    int visible = 0;
    int sharers = 0;
    int lastSharer = -1;
    for (size_t i = 0; i < row.cells.size(); ++i) {
        if (!Shown(row.cells[i])) {
            continue;
        }
        ++visible;
        if (row.cells[i].width96 > 0) {
            widths[i] = Scale(row.cells[i].width96);
            fixed += widths[i];
        } else {
            ++sharers;
            lastSharer = static_cast<int>(i);
        }
    }
    int remaining = (std::max)(0, contentWidth - fixed - (std::max)(0, visible - 1) * Scale(kColumnGap));
    for (size_t i = 0; i < row.cells.size(); ++i) {
        if (!Shown(row.cells[i]) || row.cells[i].width96 > 0) {
            continue;
        }
        if (static_cast<int>(i) == lastSharer) {
            widths[i] = remaining;  // the last one takes what the rounding left
        } else {
            widths[i] = remaining / sharers;
            remaining -= widths[i];
        }
    }
}

int DialogWindow::FlexRowIndex() const {
    for (size_t i = 0; i < rows_.size(); ++i) {
        for (const Cell& cell : rows_[i].cells) {
            if (cell.height96 < 0 && Shown(cell)) {
                return static_cast<int>(i);
            }
        }
    }
    return -1;
}

void DialogWindow::RowHeights(int clientWidth, std::vector<int>& heights) const {
    heights.clear();
    const int contentWidth = (std::max)(0, clientWidth - 2 * Scale(kMargin));
    std::vector<int> widths;
    for (const Row& row : rows_) {
        if (row.gap96 > 0) {
            heights.push_back(Scale(row.gap96));
            continue;
        }
        bool filling = false;
        int height = 0;
        ColumnWidths(row, contentWidth, widths);
        for (size_t i = 0; i < row.cells.size(); ++i) {
            if (!Shown(row.cells[i])) {
                continue;
            }
            if (row.cells[i].height96 < 0) {
                filling = true;
            } else {
                height = (std::max)(height, CellHeight(row.cells[i], widths[i]));
            }
        }
        heights.push_back(filling ? -1 : height);
    }
}

void DialogWindow::Layout() {
    RECT client{};
    GetClientRect(hwnd_, &client);
    const int margin = Scale(kMargin);
    const int rowGap = Scale(kRowGap);
    const int colGap = Scale(kColumnGap);
    std::vector<int> heights;
    RowHeights(client.right, heights);
    const int flexIndex = FlexRowIndex();
    int needed = 2 * margin;
    for (size_t i = 0; i < heights.size(); ++i) {
        needed += (heights[i] > 0 ? heights[i] : Scale(kMinimumFill)) + (heights[i] > 0 && i + 1 < heights.size() ? rowGap : 0);
    }
    const int leftover = (std::max)(Scale(kMinimumFill), static_cast<int>(client.bottom) - needed);
    std::vector<int> widths;
    int y = margin;
    for (size_t i = 0; i < rows_.size(); ++i) {
        const int height = heights[i] < 0 ? (static_cast<int>(i) == flexIndex ? leftover : Scale(kMinimumFill)) : heights[i];
        if (height > 0) {
            ColumnWidths(rows_[i], (std::max)(0, static_cast<int>(client.right) - 2 * margin), widths);
            int x = margin;
            for (size_t c = 0; c < rows_[i].cells.size(); ++c) {
                const Cell& cell = rows_[i].cells[c];
                if (cell.control != nullptr && Shown(cell)) {
                    // A combo box keeps the height of its drop-down list; only its position changes.
                    const bool isCombo = IsClass(cell.control, WC_COMBOBOXW) != FALSE;
                    // Filling cells take the row; short ones (a label beside an edit) sit in its middle.
                    const int cellHeight =
                        isCombo || cell.height96 < 0 ? height : (std::min)(height, CellHeight(cell, widths[c]));
                    SetWindowPos(cell.control, nullptr, x, y + (height - cellHeight) / 2, widths[c], isCombo ? Scale(kComboHeight) : cellHeight,
                                 SWP_NOZORDER | SWP_NOACTIVATE);
                }
                x += widths[c] + colGap;
            }
        }
        y += height;
        if (height > 0 && i + 1 < rows_.size()) {
            y += rowGap;
        }
    }
}

INT_PTR DialogWindow::Run(HWND owner, const wchar_t* title, int width96, int height96) {
    if (running_ || hwnd_ != nullptr) {
        return result_;
    }
    result_ = IDCANCEL;
    RECT bounds{};
    GetWindowRect(owner != nullptr ? owner : GetDesktopWindow(), &bounds);
    const int clientWidth = ScaleForWindow(owner, width96);
    // Created with a nominal size: the rows exist only after OnCreated(), so the real size follows.
    if (Create(owner, WS_POPUP | WS_CAPTION | WS_SYSMENU, 0, 0, 0, clientWidth, 10, nullptr) == nullptr) {
        return result_;
    }
    SetWindowTextW(hwnd_, title);
    RECT frame{0, 0, 0, 0};
    AdjustWindowRectEx(&frame, WS_POPUP | WS_CAPTION | WS_SYSMENU, FALSE, 0);
    const int frameWidth = frame.right - frame.left;
    const int frameHeight = frame.bottom - frame.top;
    std::vector<int> heights;
    RowHeights(clientWidth, heights);
    int clientHeight = height96 > 0 ? Scale(height96) : 2 * Scale(kMargin);
    if (height96 <= 0) {
        for (size_t i = 0; i < heights.size(); ++i) {
            const int rowHeight = heights[i] > 0 ? heights[i] : Scale(kMinimumFill);
            clientHeight += rowHeight + (i + 1 < heights.size() ? Scale(kRowGap) : 0);
        }
    }
    const int windowWidth = clientWidth + frameWidth;
    const int windowHeight = clientHeight + frameHeight;
    SetWindowPos(hwnd_, nullptr, bounds.left + ((bounds.right - bounds.left) - windowWidth) / 2,
                 bounds.top + ((bounds.bottom - bounds.top) - windowHeight) / 2, windowWidth, windowHeight, SWP_NOZORDER | SWP_NOACTIVATE);
    Layout();
    SendMessageW(hwnd_, DM_SETDEFID, IDOK, 0);
    running_ = true;
    ShowWindow(hwnd_, SW_SHOW);
    UpdateWindow(hwnd_);
    if (const HWND first = GetNextDlgTabItem(hwnd_, nullptr, FALSE)) {
        SetFocus(first);
    }

    // Modal until End(): the keyboard behaves as in a dialog (Tab, Enter, Esc).
    EnableWindow(owner, FALSE);
    while (running_) {
        MSG message;
        const int got = GetMessageW(&message, nullptr, 0, 0);
        if (got == 0) {
            PostQuitMessage(static_cast<int>(message.wParam));  // the application is ending: let it
            break;
        }
        if (got == -1) {
            break;
        }
        if (!IsDialogMessageW(hwnd_, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    running_ = false;
    EnableWindow(owner, TRUE);
    if (owner != nullptr && IsWindow(owner)) {
        SetActiveWindow(owner);
    }
    Destroy();
    return result_;
}

void DialogWindow::PostPicture(HWND dialog, const std::wstring& path) {
    PostMessageW(dialog, kPictureMessage, 0, reinterpret_cast<LPARAM>(new std::wstring(path)));
}

LRESULT DialogWindow::HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) {
    switch (message) {
    case kPictureMessage: {
        const auto* path = reinterpret_cast<const std::wstring*>(lParam);
        SaveWindowImagePng(hwnd_, *path);
        delete path;
        handled = true;
        return 0;
    }
    case WM_SIZE:
        if (!rows_.empty()) {
            Layout();
        }
        handled = true;
        return 0;
    case WM_COMMAND: {
        const WORD id = LOWORD(wParam);
        const WORD notification = HIWORD(wParam);
        if (notification == BN_CLICKED || notification == EN_CHANGE || notification == CBN_SELCHANGE || notification == CBN_EDITCHANGE) {
            OnCommand(id, notification);
            // Buttons nobody claimed act as the dialog's OK and Cancel.
            if (running_ && notification == BN_CLICKED && (id == IDOK || id == IDCANCEL)) {
                End(id);
            }
        }
        handled = true;
        return 0;
    }
    case WM_CLOSE:
        End(IDCANCEL);
        handled = true;
        return 0;
    case WM_DPICHANGED: {
        const auto* suggested = reinterpret_cast<const RECT*>(lParam);
        SetWindowPos(hwnd_, nullptr, suggested->left, suggested->top, suggested->right - suggested->left, suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        Layout();
        handled = true;
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        // A read-only edit shows notes: white like an edit, with the normal text colour.
        const HWND control = reinterpret_cast<HWND>(lParam);
        if ((GetWindowLongPtrW(control, GWL_STYLE) & ES_READONLY) != 0) {
            const HDC dc = reinterpret_cast<HDC>(wParam);
            SetBkColor(dc, GetSysColor(COLOR_WINDOW));
            SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
            handled = true;
            return reinterpret_cast<LRESULT>(WhiteBrush());
        }
        break;
    }
    default:
        break;
    }
    return 0;
}

namespace {

constexpr UINT kMeasureDialog = WM_APP + 0x77;

// Exercises every kind of control: labels, single-line, fixed-height and filling edits, a
// combo box, a check box with wrapping text and the two standard buttons.
class SampleDialog final : public DialogWindow {
public:
    unsigned inside = 0;    // controls that lie within the client area
    unsigned ordered = 0;   // controls that start below everything laid out before them
    std::wstring layout;

protected:
    void OnCreated() override {
        name_ = MakeEdit(L"WinHunter", 201, false, false, false);
        AddRow({{MakeLabel(L"名称(&N)："), 110}, {name_, 0}});
        secret_ = MakeEdit(L"", 202, false, true, false);
        AddRow({{MakeLabel(L"密钥(&K)："), 110}, {secret_, 0}});
        AddGap(6);
        combo_ = MakeCombo(L"", 203, true);
        AddRow({{MakeLabel(L"类型(&T)："), 110}, {combo_, 0}, {MakeButton(L"浏览…", 204, false), 96}});
        check_ = MakeCheck(L"这是一个足够长的复选框标题，用来确认换行的文字会把行撑高而不是被裁掉（自检样例）", 205);
        AddRow({{check_, 0}});
        AddGap(6);
        note_ = MakeEdit(L"第一行说明文字。\r\n第二行说明文字。", 206, true, false, true);
        AddRow({{note_, 0, 72}});
        memo_ = MakeEdit(L"填充剩余高度的只读文本。", 207, true, false, true);
        AddRow({{memo_, 0, -1}});
        ok_ = MakeButton(L"确定", IDOK, true);
        cancel_ = MakeButton(L"取消", IDCANCEL, false);
        AddRow({{nullptr, 0}, {ok_, 88}, {cancel_, 88}});
    }

    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override {
        if (message == kMeasureDialog) {
            Measure();
            End(IDOK);
            handled = true;
            return 0;
        }
        return DialogWindow::HandleMessage(message, wParam, lParam, handled);
    }

private:
    void Measure() {
        const RECT client = ClientRect();
        layout = Format(L"client=%ldx%ld ", client.right, client.bottom);
        struct Item {
            const wchar_t* name;
            HWND control;
        };
        const Item items[] = {{L"name", name_},   {L"secret", secret_}, {L"combo", combo_}, {L"check", check_},
                              {L"note", note_},   {L"memo", memo_},     {L"ok", ok_},       {L"cancel", cancel_}};
        int previousBottom = 0;
        for (const Item& item : items) {
            RECT rect{};
            GetWindowRect(item.control, &rect);
            MapWindowPoints(nullptr, hwnd_, reinterpret_cast<POINT*>(&rect), 2);
            const int bottom = IEquals(item.name, L"combo") ? rect.top + Scale(23) : rect.bottom;
            inside += rect.left >= 0 && rect.top >= 0 && rect.right <= client.right && bottom <= client.bottom ? 1u : 0u;
            ordered += rect.top >= previousBottom ? 1u : 0u;
            previousBottom = bottom;
            layout += Format(L"%ls=%ld,%ld,%ldx%ld ", item.name, rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top);
        }
    }

    HWND name_ = nullptr;
    HWND secret_ = nullptr;
    HWND combo_ = nullptr;
    HWND check_ = nullptr;
    HWND note_ = nullptr;
    HWND memo_ = nullptr;
    HWND ok_ = nullptr;
    HWND cancel_ = nullptr;
};

}  // namespace

bool DialogSelfTest(const std::wstring& shotPath, std::wstring& report) {
    const wchar_t* title = L"WinHunter 自检：对话框";
    // The dialog is modal: another thread takes its picture and asks it to measure itself.
    std::thread([shotPath, title]() mutable {
        HWND window = nullptr;
        for (int attempt = 0; attempt < 100 && window == nullptr; ++attempt) {
            Sleep(50);
            window = FindWindowW(nullptr, title);
        }
        if (window == nullptr) {
            return;
        }
        Sleep(150);  // shown and laid out
        if (!shotPath.empty()) {
            DialogWindow::PostPicture(window, shotPath);
        }
        PostMessageW(window, kMeasureDialog, 0, 0);
    }).detach();
    SampleDialog dialog;
    const INT_PTR result = dialog.Run(nullptr, title, 560, 0);  // the height follows from the rows
    const bool gone = FindWindowW(nullptr, title) == nullptr;
    const bool ok = result == IDOK && gone && dialog.inside == 8 && dialog.ordered == 7;  // OK and Cancel share a row
    report += Format(L"[dialog] result=%lld inside=%u ordered=%u gone=%u %ls\r\n", static_cast<long long>(result), dialog.inside, dialog.ordered,
                     gone ? 1u : 0u, dialog.layout.c_str());
    return ok;
}

}  // namespace wh::ui
