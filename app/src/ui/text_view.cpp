#include "pch.h"
#include "ui/text_view.h"

#include <memory>
#include <vector>

#include "base/error.h"
#include "base/string_util.h"
#include "ui/ui.h"
#include "ui/util.h"

namespace wh::ui {

namespace {

constexpr int kIdCopy = 100;
constexpr int kIdSelectAll = 101;
constexpr int kIdSave = 102;
constexpr int kIdWrap = 103;

// Open windows; a window removes itself when it is closed (see TextView::HandleMessage).
std::vector<std::unique_ptr<Window>>& OpenViews() {
    static std::vector<std::unique_ptr<Window>> views;
    return views;
}

class TextView final : public Window {
public:
    TextView(std::wstring text, std::wstring fileName) : text_(std::move(text)), fileName_(std::move(fileName)) {}

    bool Open(HWND owner, const std::wstring& title) {
        int x = CW_USEDEFAULT;
        int y = CW_USEDEFAULT;
        int width = Scale(860);
        int height = Scale(580);
        RECT bounds{};
        if (owner != nullptr && GetWindowRect(owner, &bounds)) {
            width = ScaleForWindow(owner, 860);
            height = ScaleForWindow(owner, 580);
            x = bounds.left + ((bounds.right - bounds.left) - width) / 2;
            y = bounds.top + ((bounds.bottom - bounds.top) - height) / 2;
        }
        if (!Create(nullptr, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, x, y, width, height, nullptr)) {
            return false;
        }
        SetWindowTextW(hwnd_, title.c_str());
        SetWindowLongPtrW(hwnd_, GWLP_HWNDPARENT, reinterpret_cast<LONG_PTR>(owner));  // stays above its owner
        ShowWindow(hwnd_, SW_SHOW);
        UpdateWindow(hwnd_);
        return true;
    }

protected:
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override {
        switch (message) {
        case WM_SIZE:
            if (edit_ != nullptr) {
                MoveWindow(edit_, 0, 0, LOWORD(lParam), HIWORD(lParam), TRUE);
            }
            handled = true;
            return 0;
        case WM_GETMINMAXINFO: {
            auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
            info->ptMinTrackSize.x = Scale(360);
            info->ptMinTrackSize.y = Scale(200);
            handled = true;
            return 0;
        }
        case WM_SETFOCUS:
            if (edit_ != nullptr) {
                SetFocus(edit_);
            }
            handled = true;
            return 0;
        case WM_CONTEXTMENU:
            ShowMenu({GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)});
            handled = true;
            return 0;
        case WM_COMMAND:
            switch (LOWORD(wParam)) {
            case kIdCopy: CopyTextToClipboard(hwnd_, text_); break;
            case kIdSelectAll:
                if (edit_ != nullptr) {
                    SendMessageW(edit_, EM_SETSEL, 0, -1);
                }
                break;
            case kIdSave: Save(); break;
            case kIdWrap: SetWrap(!wrap_); break;
            default: return 0;
            }
            handled = true;
            return 0;
        case WM_CLOSE:
            handled = true;
            {
                // Deleting 'this' inside its own window procedure is unsafe: a posted task reclaims it.
                TextView* self = this;
                TaskHost::Get().Post([self] {
                    auto& views = OpenViews();
                    views.erase(std::remove_if(views.begin(), views.end(),
                                               [self](const auto& view) { return view.get() == self; }),
                                views.end());
                });
                DestroyWindow(hwnd_);
            }
            return 0;
        default:
            return 0;
        }
    }

    void OnCreated() override {
        edit_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL |
                                    ES_AUTOHSCROLL | ES_NOHIDESEL,
                                0, 0, 10, 10, hwnd_, reinterpret_cast<HMENU>(1), Instance(), nullptr);
        if (edit_ == nullptr) {
            return;
        }
        SendMessageW(edit_, EM_SETLIMITTEXT, 0x7FFFFFFE, 0);  // the default is far below the size of a big log
        SetWindowTextW(edit_, text_.c_str());
        SetWindowLongPtrW(edit_, GWLP_HWNDPARENT, reinterpret_cast<LONG_PTR>(hwnd_));
        // Consolas exists since Vista; the fixed-pitch fallback covers everything else.
        font_ = CreateFontW(-Scale(14), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                            CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
        SendMessageW(edit_, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        SendMessageW(edit_, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(static_cast<WORD>(Scale(6)), static_cast<WORD>(Scale(6))));
        SetWindowSubclass(edit_, &TextView::EditProc, 1, reinterpret_cast<DWORD_PTR>(this));
    }

    void OnDestroyed() override {
        if (edit_ != nullptr) {
            RemoveWindowSubclass(edit_, &TextView::EditProc, 1);
            edit_ = nullptr;
        }
        if (font_ != nullptr) {
            DeleteObject(font_);
            font_ = nullptr;
        }
    }

private:
    void ShowMenu(POINT position) {
        if (position.x == -1 && position.y == -1) {
            GetCursorPos(&position);
        }
        HMENU menu = CreatePopupMenu();
        AppendMenuW(menu, MF_STRING, kIdCopy, L"复制全部\tCtrl+Shift+C");
        AppendMenuW(menu, MF_STRING, kIdSelectAll, L"全选\tCtrl+A");
        AppendMenuW(menu, MF_STRING | (wrap_ ? MF_CHECKED : MF_UNCHECKED), kIdWrap, L"自动换行");
        if (!fileName_.empty()) {
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(menu, MF_STRING, kIdSave, L"保存到文件…");
        }
        SetForegroundWindow(hwnd_);
        TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | TPM_LEFTALIGN, position.x, position.y, hwnd_, nullptr);
        DestroyMenu(menu);
    }

    void SetWrap(bool wrap) {
        wrap_ = wrap;
        const LONG_PTR style = GetWindowLongPtrW(edit_, GWL_STYLE);
        SetWindowLongPtrW(edit_, GWL_STYLE, wrap ? style & ~ES_AUTOHSCROLL : style | ES_AUTOHSCROLL);
        SetWindowPos(edit_, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED);
        InvalidateRect(edit_, nullptr, TRUE);
    }

    void Save() {
        // Task XML declares UTF-16; everything else is written as UTF-8.
        const bool utf16 = IContains(text_.substr(0, 120), L"encoding=\"UTF-16\"") || IContains(text_.substr(0, 120), L"encoding='UTF-16'");
        const wchar_t* filter = utf16 ? L"Unicode 文本文件 (*.xml;*.txt)\0*.xml;*.txt\0" : L"文本文件 (*.txt;*.xml;*.log)\0*.txt;*.xml;*.log\0";
        const std::wstring path = SaveFileDialog(hwnd_, filter, utf16 ? nullptr : L"txt", fileName_);
        if (path.empty()) {
            return;
        }
        const bool saved = utf16 ? WriteUtf16File(path, text_) : WriteUtf8File(path, text_);
        if (!saved) {
            MessageBoxW(hwnd_, Format(L"无法写入文件：%ls", Win32ErrorMessage(GetLastError()).c_str()).c_str(), L"保存", MB_ICONERROR);
        }
    }

    static LRESULT CALLBACK EditProc(HWND edit, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR reference) {
        auto* self = reinterpret_cast<TextView*>(reference);
        if (message == WM_KEYDOWN) {
            const bool control = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
            if (wParam == VK_ESCAPE) {
                SendMessageW(self->hwnd_, WM_CLOSE, 0, 0);
                return 0;
            }
            if (control && wParam == 'A') {
                SendMessageW(edit, EM_SETSEL, 0, -1);  // the edit control only does this itself since Windows 8.1
                return 0;
            }
            if (control && shift && wParam == 'C') {
                SendMessageW(self->hwnd_, WM_COMMAND, kIdCopy, 0);
                return 0;
            }
        } else if (message == WM_CHAR && wParam == 1) {
            return 0;  // Ctrl+A would otherwise insert a control character
        } else if (message == WM_CONTEXTMENU) {
            SendMessageW(self->hwnd_, WM_CONTEXTMENU, wParam, lParam);
            return 0;
        }
        return DefSubclassProc(edit, message, wParam, lParam);
    }

    std::wstring text_;
    std::wstring fileName_;
    HWND edit_ = nullptr;
    HFONT font_ = nullptr;
    bool wrap_ = false;
};

}  // namespace

void ShowTextView(HWND owner, const std::wstring& title, const std::wstring& text, const std::wstring& fileName) {
    auto view = std::make_unique<TextView>(text, fileName);
    TextView* pointer = view.get();
    OpenViews().push_back(std::move(view));  // the window removes itself when it is closed
    if (!pointer->Open(owner, title)) {
        OpenViews().pop_back();
    }
}

namespace {

// Lets windows create themselves, paint and process what was posted to them.
void PumpFor(DWORD milliseconds) {
    const ULONGLONG until = GetTickCount64() + milliseconds;
    MSG message;
    while (GetTickCount64() < until) {
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(15);
    }
}

}  // namespace

bool TextViewSelfTest(const std::wstring& shotPath, std::wstring& report) {
    const std::wstring title = L"WinHunter 自检：文本查看器";
    const std::wstring text =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <RegistrationInfo><Description>sample</Description></RegistrationInfo>\r\n"
        L"  <Triggers><TimeTrigger><StartBoundary>2030-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers>\r\n"
        L"  <Actions Context=\"Author\"><Exec><Command>C:\\Windows\\System32\\whoami.exe</Command></Exec></Actions>\r\n"
        L"</Task>";
    ShowTextView(nullptr, title, text, L"sample.xml");
    PumpFor(500);
    const HWND window = FindWindowW(nullptr, title.c_str());
    bool shown = false;
    if (window != nullptr) {
        const HWND edit = FindWindowExW(window, nullptr, L"Edit", nullptr);
        shown = edit != nullptr && GetWindowTextLengthW(edit) == static_cast<int>(text.size());
        if (!shotPath.empty()) {
            SaveWindowImagePng(window, shotPath);
        }
        SendMessageW(window, WM_CLOSE, 0, 0);
    }
    PumpFor(200);
    const bool closed = FindWindowW(nullptr, title.c_str()) == nullptr && OpenViews().empty();
    report += Format(L"[textview] shown=%u closed=%u\n", shown ? 1 : 0, closed ? 1 : 0);
    return shown && closed;
}

}  // namespace wh::ui
