#include "pch.h"
#include "ui/prompt.h"

#include "base/string_util.h"
#include "ui/ui.h"
#include "ui/util.h"

#include <thread>

namespace wh::ui {

namespace {

constexpr int kIdLabel = 100;
constexpr int kIdEdit = 101;

// A one-line input box: a label, an edit field, OK and Cancel. Run() is modal.
class PromptWindow final : public Window {
public:
    // Returns false when cancelled; 'value' receives the text when accepted.
    static bool Ask(HWND owner, const std::wstring& title, const std::wstring& label, bool password, const std::wstring& initial,
                    std::wstring& value) {
        PromptWindow prompt;
        return prompt.Run(owner, title, label, password, initial, value);
    }

protected:
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override {
        switch (message) {
        case WM_SIZE:
            Layout(LOWORD(lParam), HIWORD(lParam));
            handled = true;
            return 0;
        case WM_COMMAND:
            if (HIWORD(wParam) == BN_CLICKED) {
                // The dialog keyboard handling reports Enter as the default button and Esc as Cancel.
                accepted_ = LOWORD(wParam) == IDOK;
                finished_ = true;
                handled = true;
                return 0;
            }
            break;
        case WM_CLOSE:
            accepted_ = false;
            finished_ = true;
            handled = true;
            return 0;
        default:
            break;
        }
        return 0;
    }

    void OnCreated() override {
        const HFONT font = UiFont();
        const HINSTANCE instance = Instance();
        label_ = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdLabel)), instance, nullptr);
        edit_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | (password_ ? ES_PASSWORD : 0), 0, 0, 10, 10, hwnd_,
                                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdEdit)), instance, nullptr);
        ok_ = CreateWindowExW(0, L"BUTTON", L"确定", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 0, 10, 10, hwnd_,
                              reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDOK)), instance, nullptr);
        cancel_ = CreateWindowExW(0, L"BUTTON", L"取消", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 10, 10, hwnd_,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDCANCEL)), instance, nullptr);
        for (const HWND control : {label_, edit_, ok_, cancel_}) {
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        }
    }

private:
    bool Run(HWND owner, const std::wstring& title, const std::wstring& label, bool password, const std::wstring& initial,
             std::wstring& value) {
        password_ = password;
        RECT bounds{};
        GetWindowRect(owner != nullptr ? owner : GetDesktopWindow(), &bounds);
        const int width = ScaleForWindow(owner, 440);
        const int height = ScaleForWindow(owner, 148);
        const int x = bounds.left + ((bounds.right - bounds.left) - width) / 2;
        const int y = bounds.top + ((bounds.bottom - bounds.top) - height) / 2;
        if (!Create(owner, WS_POPUP | WS_CAPTION | WS_SYSMENU, 0, x, y, width, height, nullptr)) {
            return false;
        }
        SetWindowTextW(hwnd_, title.c_str());
        SetWindowTextW(label_, label.c_str());
        SetWindowTextW(edit_, initial.c_str());
        SendMessageW(hwnd_, DM_SETDEFID, IDOK, 0);
        ShowWindow(hwnd_, SW_SHOW);
        UpdateWindow(hwnd_);
        SetFocus(edit_);
        SendMessageW(edit_, EM_SETSEL, 0, -1);

        // Modal until a button or the close command; the keyboard behaves as in a dialog.
        EnableWindow(owner, FALSE);
        while (!finished_) {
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
        EnableWindow(owner, TRUE);
        if (accepted_) {
            const int length = GetWindowTextLengthW(edit_);
            value.resize(static_cast<size_t>(length) + 1);
            value.resize(static_cast<size_t>(GetWindowTextW(edit_, &value[0], length + 1)));
        }
        DestroyWindow(hwnd_);
        return accepted_;
    }

    void Layout(int width, int height) {
        const int margin = Scale(12);
        const int buttonHeight = Scale(24);
        const int buttonWidth = Scale(82);
        Move(label_, margin, margin, (std::max)(0, width - 2 * margin), Scale(16));
        Move(edit_, margin, margin + Scale(22), (std::max)(0, width - 2 * margin), Scale(23));
        Move(ok_, (std::max)(0, width - 2 * margin - 2 * buttonWidth - Scale(8)), (std::max)(0, height - margin - buttonHeight), buttonWidth,
             buttonHeight);
        Move(cancel_, (std::max)(0, width - margin - buttonWidth), (std::max)(0, height - margin - buttonHeight), buttonWidth, buttonHeight);
    }

    static void Move(HWND control, int x, int y, int width, int height) {
        SetWindowPos(control, nullptr, x, y, width, height, SWP_NOZORDER | SWP_NOACTIVATE);
    }

    bool password_ = false;
    bool accepted_ = false;
    bool finished_ = false;
    HWND label_ = nullptr;
    HWND edit_ = nullptr;
    HWND ok_ = nullptr;
    HWND cancel_ = nullptr;
};

}  // namespace

bool PromptText(HWND owner, const std::wstring& title, const std::wstring& label, bool password, const std::wstring& initial,
                std::wstring& value) {
    return PromptWindow::Ask(owner, title, label, password, initial, value);
}

bool PromptSelfTest(const std::wstring& shotPath, std::wstring& report) {
    const std::wstring title = L"WinHunter 自检：输入框";
    // The box is modal: another thread takes its picture and presses OK.
    std::thread([shotPath, title]() mutable {
        HWND window = nullptr;
        for (int attempt = 0; attempt < 100 && window == nullptr; ++attempt) {
            Sleep(50);
            window = FindWindowW(nullptr, title.c_str());
        }
        if (window == nullptr) {
            return;
        }
        Sleep(400);  // let it paint
        if (!shotPath.empty()) {
            SaveWindowImagePng(window, shotPath);
        }
        PostMessageW(window, WM_COMMAND, IDOK, 0);
    }).detach();
    std::wstring value;
    const bool accepted = PromptText(nullptr, title, L"请输入新密码：", true, L"sample", value);
    const bool gone = FindWindowW(nullptr, title.c_str()) == nullptr;
    report += Format(L"[prompt] accepted=%u value=%u gone=%u\r\n", accepted ? 1 : 0, IEquals(value, L"sample") ? 1 : 0, gone ? 1 : 0);
    return accepted && IEquals(value, L"sample") && gone;
}

}  // namespace wh::ui
