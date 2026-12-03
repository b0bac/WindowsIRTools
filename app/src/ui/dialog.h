#pragma once
#include <windows.h>

#include <initializer_list>
#include <string>
#include <vector>

#include "ui/ui.h"

namespace wh::ui {

// A code-built modal dialog: rows of controls stacked top to bottom. Derived classes add
// their controls in OnCreated() and react in OnCommand(). Run() blocks until End() is
// called and returns its argument. Esc, the close button and a button with id IDCANCEL
// end the dialog with IDCANCEL; a button with id IDOK ends it with IDOK unless
// OnCommand() ended it first.
class DialogWindow : public Window {
public:
    // The message PostPicture() sends.
    static constexpr UINT kPictureMessage = WM_APP + 0x7B;

    ~DialogWindow() override;

    // For the self-test: the dialog saves a picture of itself once it is shown. May be called
    // from any thread. Taken by the dialog's own thread, it shows everything: a picture taken
    // from another thread is what the window manager composed by then, with parts missing.
    static void PostPicture(HWND dialog, const std::wstring& path);

    // Centres on 'owner' and blocks until End() is called. A height of 0 sizes the dialog
    // to the natural height of its rows.
    INT_PTR Run(HWND owner, const wchar_t* title, int width96, int height96 = 0);
    void End(INT_PTR result);
    bool Running() const noexcept { return running_; }

    // Lays the rows out again after a control was shown, hidden or resized by its text.
    void Relayout();

protected:
    struct Cell {
        HWND control = nullptr;
        int width96 = 0;   // fixed width; 0 = shares the remaining width of the row equally
        int height96 = 0;  // fixed height; 0 = the height the control needs; negative = fills what is left over
    };

    void AddRow(std::initializer_list<Cell> cells) { AddRow(std::vector<Cell>(cells)); }
    void AddRow(std::vector<Cell> cells);
    // Blank space between rows.
    void AddGap(int height96);
    // Shows or hides a control and lays the rows out again; hidden controls take no space.
    void ShowControl(HWND control, bool show);

    HWND MakeLabel(const wchar_t* text) const;
    HWND MakeEdit(const wchar_t* text, int id, bool multiline, bool password, bool readOnly) const;
    HWND MakeCombo(const wchar_t* text, int id, bool editable) const;
    HWND MakeButton(const wchar_t* text, int id, bool defaultButton) const;
    HWND MakeCheck(const wchar_t* text, int id) const;

    // Button clicks, edit changes and combo selections of the dialog's controls.
    virtual void OnCommand(WORD id, WORD notification) {
        (void)id;
        (void)notification;
    }

protected:
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override;

private:
    struct Row {
        std::vector<Cell> cells;
        int gap96 = 0;  // a spacing row without controls
    };

    void Layout();
    // Heights of the rows for a client width; a row with a filling cell reports -1.
    void RowHeights(int clientWidth, std::vector<int>& heights) const;
    void ColumnWidths(const Row& row, int contentWidth, std::vector<int>& widths) const;
    int CellHeight(const Cell& cell, int width) const;
    int TextHeight(const std::wstring& text, int width) const;
    int FlexRowIndex() const;
    // Takes part in the layout: a spacer without a control, or a control that was not hidden
    // through ShowControl(). Checked before the dialog itself is shown, so IsWindowVisible()
    // (which looks at the whole parent chain) cannot be used.
    static bool Shown(const Cell& cell) noexcept {
        return cell.control == nullptr || (GetWindowLongPtrW(cell.control, GWL_STYLE) & WS_VISIBLE) != 0;
    }

    std::vector<Row> rows_;
    INT_PTR result_ = IDCANCEL;
    bool running_ = false;
};

// Builds a dialog with every kind of control, saves a picture and reports the layout.
bool DialogSelfTest(const std::wstring& shotPath, std::wstring& report);

}  // namespace wh::ui
