#pragma once
#include <functional>
#include <string>
#include <unordered_map>

#include "base/cancel.h"

namespace wh::ui {

// Highlight level of a row.
enum class Risk : uint8_t { None = 0, Low = 1, Medium = 2, High = 3 };
COLORREF RiskColor(Risk risk) noexcept;

void Init(HINSTANCE instance) noexcept;
HINSTANCE Instance() noexcept;
int ScaleForWindow(HWND hwnd, int value96) noexcept;
HFONT UiFont() noexcept;

// Marshals lambdas onto the UI thread (the main message loop).
class TaskHost {
public:
    static TaskHost& Get() noexcept;
    bool Create();
    void Post(std::function<void()> task);  // thread-safe

private:
    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);
    HWND hwnd_ = nullptr;
};

// Base of every custom window. Derived classes handle messages in HandleMessage and set
// 'handled'; anything else goes to DefWindowProc.
class Window {
public:
    virtual ~Window();
    Window(const Window&) = delete;
    Window& operator=(const Window&) = delete;

    HWND hwnd() const noexcept { return hwnd_; }
    explicit operator bool() const noexcept { return hwnd_ != nullptr; }
    void Destroy() noexcept;
    int Scale(int value96) const noexcept { return ScaleForWindow(hwnd_, value96); }
    RECT ClientRect() const noexcept;
    void Invalidate(bool erase = false) const noexcept {
        if (hwnd_ != nullptr) {
            InvalidateRect(hwnd_, nullptr, erase);
        }
    }
    static void RegisterWindowClass(HINSTANCE instance) noexcept;

    // Creates the window; WM_CREATE runs OnCreated() before this returns.
    HWND Create(HWND parent, DWORD style, DWORD exStyle, int x, int y, int width, int height, HMENU id = nullptr);
    HWND Create(HWND parent, DWORD style, DWORD exStyle, const RECT& bounds, HMENU id = nullptr) {
        return Create(parent, style, exStyle, bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
                      id);
    }

protected:
    Window() = default;
    virtual LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) = 0;
    virtual void OnCreated() {}
    virtual void OnDestroyed() {}

    HWND hwnd_ = nullptr;

private:
    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);
};

// Receives WM_NOTIFY / WM_COMMAND / WM_CONTEXTMENU on behalf of one child control.
class NotifyHandler {
public:
    virtual ~NotifyHandler() = default;
    virtual LRESULT OnNotify(NMHDR* header, bool& handled) = 0;
    virtual void OnContextMenu(POINT position, HWND control) { (void)position; (void)control; }
    virtual bool OnCommand(WORD id, WORD notification, HWND control) {
        (void)id;
        (void)notification;
        (void)control;
        return false;
    }
};

// A page shown in the main window's view area. Routes child-control notifications and
// provides background work that is cancelled automatically when the page goes away.
class View : public Window {
public:
    View() = default;
    ~View() override;
    View(const View&) = delete;
    View& operator=(View&) = delete;

    virtual void Refresh() = 0;
    virtual void SetFilter(const std::wstring& text) { (void)text; }
    virtual bool HandleCommand(int id) { (void)id; return false; }
    virtual std::wstring ExportText() { return std::wstring(); }
    // Restricts a list to the rows that carry a risk highlight; a page without a list ignores it.
    virtual void SetFlaggedOnly(bool enabled) { (void)enabled; }
    virtual bool FlaggedOnly() const { return false; }
    // Brings a specific entry of the page into view (a PID, a registry key, ...).
    virtual void Navigate(const std::wstring& argument) { (void)argument; }
    // Lets a page keep a keystroke that the main window would otherwise take as one of its
    // commands (Esc, Ctrl+F, ...): return true for the ones that belong to the page.
    virtual bool KeepKey(const MSG& message) {
        (void)message;
        return false;
    }
    bool IsBusy() const noexcept { return busy_; }

    // Creates the page inside 'parent' and runs OnCreated().
    bool CreatePage(HWND parent);

    // Child-control plumbing, public for helper objects such as ListView.
    void Track(NotifyHandler* handler, HWND control) noexcept;
    void Untrack(HWND control) noexcept;
    // Coalesces rapid events: 'action' runs on the UI thread after 'milliseconds' of quiet time.
    void Debounce(UINT_PTR timerId, UINT milliseconds, std::function<void()> action);
    void CancelDebounce(UINT_PTR timerId) noexcept;
    void Move(HWND child, int x, int y, int width, int height) const noexcept;

protected:
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override;
    void OnDestroyed() override;
    virtual void OnLayout(int width, int height) { (void)width; (void)height; }
    virtual void OnDpiChanged() {}

    // Runs 'work' on a background thread, then 'done' on the UI thread. Starting a new
    // task cancels the previous one; a cancelled 'done' never runs.
    void RunAsync(std::function<void(CancellationToken&)> work, std::function<void()> done);
    void CancelWork() noexcept;
    void SetFocusTarget(HWND target) noexcept { focusTarget_ = target; }

private:
    NotifyHandler* HandlerFor(HWND control) const noexcept;

    std::unordered_map<HWND, NotifyHandler*> handlers_;
    std::unordered_map<UINT_PTR, std::function<void()>> debounced_;
    CancellationToken::Ptr token_;
    HWND focusTarget_ = nullptr;
    bool busy_ = false;
};

// Applies the common list-view look (theme, font, full row select, double buffering).
void StyleListView(HWND list) noexcept;
void StyleEdit(HWND edit) noexcept;
void StyleButton(HWND button) noexcept;

}  // namespace wh::ui
