#include "pch.h"
#include "ui/ui.h"

namespace wh::ui {

namespace {

constexpr wchar_t kWindowClass[] = L"WinHunterWindow";
constexpr wchar_t kTaskClass[] = L"WinHunterTaskWindow";
constexpr UINT kTaskMessage = WM_APP + 0x101;

struct UiState {
    HINSTANCE instance = nullptr;
    HFONT font = nullptr;
    UINT systemDpi = 96;
    std::unordered_map<HWND, Window*> windows;
};

UiState& State() noexcept {
    static UiState state;
    return state;
}

}  // namespace

COLORREF RiskColor(Risk risk) noexcept {
    switch (risk) {
    case Risk::High: return RGB(200, 0, 0);
    case Risk::Medium: return RGB(196, 96, 0);
    case Risk::Low: return RGB(140, 100, 0);
    default: return GetSysColor(COLOR_WINDOWTEXT);
    }
}

void Init(HINSTANCE instance) noexcept {
    UiState& state = State();
    state.instance = instance;

    INITCOMMONCONTROLSEX controls;
    controls.dwSize = sizeof(controls);
    controls.dwICC = ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES | ICC_PROGRESS_CLASS | ICC_BAR_CLASSES |
                    ICC_STANDARD_CLASSES | ICC_DATE_CLASSES | ICC_LINK_CLASS;
    InitCommonControlsEx(&controls);

    Window::RegisterWindowClass(instance);

    NONCLIENTMETRICSW metrics;
    ZeroMemory(&metrics, sizeof(metrics));
    metrics.cbSize = sizeof(metrics);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0)) {
        state.font = CreateFontIndirectW(&metrics.lfMessageFont);
    }
    if (state.font == nullptr) {
        state.font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
    }

    HDC screen = GetDC(nullptr);
    if (screen != nullptr) {
        state.systemDpi = static_cast<UINT>(GetDeviceCaps(screen, LOGPIXELSX));
        ReleaseDC(nullptr, screen);
    }
}

HINSTANCE Instance() noexcept { return State().instance; }

int ScaleForWindow(HWND hwnd, int value96) noexcept {
    static const auto getDpiForWindow = reinterpret_cast<UINT(WINAPI*)(HWND)>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow"));
    UINT dpi = 0;
    if (hwnd != nullptr && getDpiForWindow != nullptr) {
        dpi = getDpiForWindow(hwnd);
    }
    if (dpi == 0) {
        dpi = State().systemDpi;
    }
    return MulDiv(value96, dpi == 0 ? 96 : dpi, 96);
}

HFONT UiFont() noexcept { return State().font; }

// ---- TaskHost
TaskHost& TaskHost::Get() noexcept {
    static TaskHost host;
    return host;
}

bool TaskHost::Create() {
    WNDCLASSW windowClass;
    ZeroMemory(&windowClass, sizeof(windowClass));
    windowClass.lpfnWndProc = WindowProc;
    windowClass.hInstance = Instance();
    windowClass.lpszClassName = kTaskClass;
    RegisterClassW(&windowClass);
    hwnd_ = CreateWindowExW(0, kTaskClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, Instance(), nullptr);
    return hwnd_ != nullptr;
}

void TaskHost::Post(std::function<void()> task) {
    if (hwnd_ == nullptr) {
        return;
    }
    auto* heap = new std::function<void()>(std::move(task));
    if (!PostMessageW(hwnd_, kTaskMessage, 0, reinterpret_cast<LPARAM>(heap))) {
        delete heap;
    }
}

LRESULT CALLBACK TaskHost::WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    if (message == kTaskMessage) {
        auto* task = reinterpret_cast<std::function<void()>*>(lParam);
        if (task != nullptr) {
            try {
                (*task)();
            } catch (...) {
                // Exceptions must never escape a window procedure.
            }
            delete task;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

// ---- Window
void Window::RegisterWindowClass(HINSTANCE instance) noexcept {
    WNDCLASSEXW windowClass;
    ZeroMemory(&windowClass, sizeof(windowClass));
    windowClass.cbSize = sizeof(windowClass);
    windowClass.style = CS_DBLCLKS;
    windowClass.lpfnWndProc = Window::WindowProc;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    windowClass.lpszClassName = kWindowClass;
    RegisterClassExW(&windowClass);
}
Window::~Window() {
    Destroy();
}

void Window::Destroy() noexcept {
    if (hwnd_ != nullptr) {
        HWND hwnd = hwnd_;
        hwnd_ = nullptr;
        if (IsWindow(hwnd)) {
            DestroyWindow(hwnd);  // WM_NCDESTROY finds no registration and only calls DefWindowProc
        }
        State().windows.erase(hwnd);
    }
}

HWND Window::Create(HWND parent, DWORD style, DWORD exStyle, int x, int y, int width, int height, HMENU id) {
    HWND hwnd = CreateWindowExW(exStyle, kWindowClass, L"", style, x, y, width, height, parent, id, Instance(), this);
    if (hwnd == nullptr) {
        return nullptr;
    }
    if (hwnd_ != hwnd) {
        hwnd_ = nullptr;  // creation failed after WM_NCCREATE; WM_NCDESTROY already unregistered the window
        return nullptr;
    }
    return hwnd;
}

RECT Window::ClientRect() const noexcept {
    RECT rect{};
    if (hwnd_ != nullptr) {
        GetClientRect(hwnd_, &rect);
    }
    return rect;
}

LRESULT CALLBACK Window::WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    UiState& state = State();
    if (message == WM_NCCREATE) {
        auto* self = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(lParam)->lpCreateParams);
        if (self == nullptr) {
            return FALSE;
        }
        state.windows[hwnd] = self;
        self->hwnd_ = hwnd;
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }
    auto it = state.windows.find(hwnd);
    if (it == state.windows.end()) {
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }
    Window* self = it->second;
    if (message == WM_CREATE) {
        self->OnCreated();  // may create child windows; failures leave a half-built window that Create() reports
        return 0;
    }
    if (message == WM_NCDESTROY) {
        state.windows.erase(it);
        self->OnDestroyed();  // still runs with a valid hwnd_
        self->hwnd_ = nullptr;
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }
    bool handled = false;
    LRESULT result = 0;
    try {
        result = self->HandleMessage(message, wParam, lParam, handled);
    } catch (...) {
        handled = true;
    }
    return handled ? result : DefWindowProcW(hwnd, message, wParam, lParam);
}

// ---- View
View::~View() {
    CancelWork();
    Destroy();
}

bool View::CreatePage(HWND parent) {
    // OnCreated() is invoked from WM_CREATE, before this returns.
    return Window::Create(parent, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN, 0, 0, 0, 10, 10);
}

void View::Track(NotifyHandler* handler, HWND control) noexcept {
    handlers_[control] = handler;
}

void View::Untrack(HWND control) noexcept {
    handlers_.erase(control);
}

NotifyHandler* View::HandlerFor(HWND control) const noexcept {
    auto it = handlers_.find(control);
    return it == handlers_.end() ? nullptr : it->second;
}

LRESULT View::HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) {
    switch (message) {
    case WM_SIZE:
        OnLayout(LOWORD(lParam), HIWORD(lParam));
        handled = true;
        return 0;
    case WM_DPICHANGED:
        OnDpiChanged();
        handled = true;
        return 0;
    case WM_ERASEBKGND:
        handled = true;
        return 1;
    case WM_NOTIFY: {
        if (lParam == 0) {
            break;
        }
        auto* header = reinterpret_cast<NMHDR*>(lParam);
        NotifyHandler* handler = HandlerFor(header->hwndFrom);
        if (handler != nullptr) {
            return handler->OnNotify(header, handled);
        }
        break;
    }
    case WM_COMMAND:
        if (lParam != 0) {
            NotifyHandler* handler = HandlerFor(reinterpret_cast<HWND>(lParam));
            if (handler != nullptr && handler->OnCommand(LOWORD(wParam), HIWORD(wParam), reinterpret_cast<HWND>(lParam))) {
                handled = true;
                return 0;
            }
        } else if (HandleCommand(static_cast<int>(LOWORD(wParam)))) {
            handled = true;
            return 0;
        }
        break;
    case WM_CONTEXTMENU:
        if (wParam != 0) {
            if (NotifyHandler* handler = HandlerFor(reinterpret_cast<HWND>(wParam))) {
                POINT position;
                position.x = GET_X_LPARAM(lParam);
                position.y = GET_Y_LPARAM(lParam);
                handler->OnContextMenu(position, reinterpret_cast<HWND>(wParam));
                handled = true;
                return 0;
            }
        }
        break;
    case WM_TIMER: {
        auto it = debounced_.find(wParam);
        if (it == debounced_.end()) {
            break;
        }
        std::function<void()> action = std::move(it->second);
        debounced_.erase(it);
        KillTimer(hwnd_, static_cast<UINT_PTR>(wParam));
        if (action) {
            action();
        }
        handled = true;
        return 0;
    }
    case WM_SETFOCUS:
        if (focusTarget_ != nullptr && IsWindow(focusTarget_)) {
            SetFocus(focusTarget_);
            handled = true;
            return 0;
        }
        break;
    default:
        break;
    }
    return 0;
}

void View::OnDestroyed() {
    for (const auto& timer : debounced_) {
        KillTimer(hwnd_, timer.first);
    }
    debounced_.clear();
    handlers_.clear();
}

void View::RunAsync(std::function<void(CancellationToken&)> work, std::function<void()> done) {
    CancelWork();
    token_ = std::make_shared<CancellationToken>();
    busy_ = true;
    CancellationToken::Ptr token = token_;
    std::thread([this, token, work = std::move(work), done = std::move(done)]() mutable {
        if (token->Cancelled()) {
            return;
        }
        try {
            work(*token);
        } catch (...) {
            // Background failures are surfaced by the view's 'done' handler (empty result).
        }
        if (token->Cancelled()) {
            return;
        }
        TaskHost::Get().Post([this, token, done = std::move(done)]() mutable {
            if (!token->Cancelled()) {
                busy_ = false;
                done();
            }
        });
    }).detach();
}

void View::CancelWork() noexcept {
    if (token_) {
        token_->Cancel();
        token_.reset();
    }
    busy_ = false;
}

void View::Debounce(UINT_PTR timerId, UINT milliseconds, std::function<void()> action) {
    debounced_[timerId] = std::move(action);
    SetTimer(hwnd_, timerId, milliseconds, nullptr);
}

void View::CancelDebounce(UINT_PTR timerId) noexcept {
    if (debounced_.erase(timerId) > 0) {
        KillTimer(hwnd_, timerId);
    }
}

void View::Move(HWND child, int x, int y, int width, int height) const noexcept {
    if (child != nullptr) {
        SetWindowPos(child, nullptr, x, y, (std::max)(width, 0), (std::max)(height, 0), SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

void StyleListView(HWND list) noexcept {
    if (list == nullptr) {
        return;
    }
    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
    SetWindowTheme(list, L"Explorer", nullptr);  // rows are painted by ListView::DrawRow
    SendMessageW(list, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
}

void StyleEdit(HWND edit) noexcept {
    if (edit != nullptr) {
        SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
    }
}

void StyleButton(HWND button) noexcept {
    if (button != nullptr) {
        SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);
    }
}

}  // namespace wh::ui
