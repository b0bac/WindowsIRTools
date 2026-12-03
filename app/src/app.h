#pragma once
#include <functional>
#include <memory>
#include <string>

#include "base/cancel.h"
#include "sys/file_ver.h"
#include "ui/main_window.h"

namespace wh {

// Process-wide services: the main window and shell helpers shared by every view.
// All members must be called on the UI thread; logging lives in base/log.h.
class App {
public:
    static App& Get();

    // Initializes COM, the UI framework and background services, then runs the main window
    // until it closes. Returns the process exit code.
    int Run(PWSTR commandLine, int showCommand);

    ui::MainWindow* main() const noexcept { return main_.get(); }

    void ShowDetails(const std::wstring& text);
    void SetStatus(const std::wstring& text);
    void SetCount(const std::wstring& text);
    void SetDriverStatus(const std::wstring& text);
    void RefreshActiveView();
    void RefreshActiveViewLater(UINT delayMilliseconds);

    // Version resource and signature of 'path', computed on a worker thread. 'done' runs on
    // the UI thread unless 'token' was cancelled in the meantime.
    void RequestFileVer(const std::wstring& path, const CancellationToken::Ptr& token,
                        std::function<void(std::shared_ptr<const sys::FileInfo>)> done);

    static void ShowError(HWND owner, const wchar_t* title, const std::wstring& message);
    static bool Confirm(HWND owner, const std::wstring& message, const wchar_t* title);
    // Explorer: opens the folder or selects the file in its folder.
    static void OpenInExplorer(const std::wstring& path);
    static void ShowFileProperties(HWND owner, const std::wstring& path);

private:
    App() = default;
    int RunSelfTest(const std::wstring& reportPath);

    std::unique_ptr<ui::MainWindow> main_;
};

}  // namespace wh
