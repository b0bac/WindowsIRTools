#include "pch.h"
#include "app.h"

#include "base/log.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/driver_client.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "sys/process.h"
#include "sys/testsign.h"
#include "ui/main_window.h"
#include "ui/util.h"
#include "views/ai_assistant.h"
#include "views/html_report.h"
#include "views/views.h"
#include "whioctl.h"

namespace wh {

namespace {

// True when 'argument' is the given option ("/name" or "-name").
bool IsOption(PCWSTR argument, const wchar_t* name) {
    return (argument[0] == L'/' || argument[0] == L'-') && IEquals(argument + 1, name);
}

int SaveCommandReport(const std::wstring& path, const std::wstring& report) {
    if (path.empty()) {
        Log(L"%s", report.c_str());
        return 0;
    }
    if (!ui::WriteUtf8File(path, report)) {
        Log(L"result could not be written to %s (error %u)", path.c_str(), GetLastError());
        return 1;
    }
    return 0;
}

// "/testsign status|on|off|removecert [file]": 0 = report, 1 = enable, 2 = disable, 3 = remove certificate.
int RunTestSignCommand(int action, const std::wstring& resultPath) {
    std::wstring report = L"WinHunter test-signing\r\n\r\n---- before ----\r\n" + sys::DescribeTestSignState(sys::QueryTestSignState());
    Status status = Status::None();
    if (action == 1) {
        std::wstring log;
        status = sys::EnableTestSigning(sys::QueryTestSignState(), log);
        report += L"\r\n---- enable ----\r\n" + log;
    } else if (action == 2) {
        std::wstring output;
        status = sys::RunBcdEditTestSigning(false, output);
        report += L"\r\n---- disable ----\r\n" + output;
        if (status.Ok()) {
            report += L"\r\ntest signing disabled: takes effect after a reboot";
        }
    } else if (action == 3) {
        std::wstring log;
        status = sys::RemoveTestCertificate(log);
        report += L"\r\n---- remove certificate ----\r\n" + log;
    }
    report += L"\r\n\r\n---- after ----\r\n" + sys::DescribeTestSignState(sys::QueryTestSignState());
    const int saved = SaveCommandReport(resultPath, report);
    return status.Failed() ? 1 : saved;
}

// "/drvtest [file]": loads the embedded kernel driver, exercises its three queries and
// unloads it again. The exit code is non-zero when any step fails.
int RunDriverTest(const std::wstring& resultPath) {
    std::wstring report = L"WinHunter kernel driver test\r\n\r\n" + sys::DescribeTestSignState(sys::QueryTestSignState()) + L"\r\n";
    sys::DriverClient& driver = sys::DriverClient::Get();
    std::wstring detail;
    const ULONGLONG loadStart = GetTickCount64();
    const Status load = driver.Load(detail);
    report += Format(L"[load] status=%ls time=%ums\r\n  %ls\r\n", load.Hex().c_str(),
                     static_cast<unsigned>(GetTickCount64() - loadStart), detail.c_str());
    bool ok = load.Ok();
    if (ok) {
        const sys::DriverInfo info = driver.Info();
        report += Format(L"[version] %u.%u build=%u features=0x%X loaded=%d path=%ls\r\n", (info.driverVersion >> 16) & 0xFFu,
                         (info.driverVersion >> 8) & 0xFFu, info.buildNumber, info.features, info.loaded ? 1 : 0, info.sysPath.c_str());

        std::vector<sys::KernelProcessInfo> processes;
        const ULONGLONG processStart = GetTickCount64();
        const Status processStatus = driver.QueryKernelProcesses(processes);
        unsigned hidden = 0;
        unsigned exiting = 0;
        for (const auto& process : processes) {
            hidden += process.hiddenFromUserMode ? 1u : 0u;
            exiting += process.exiting ? 1u : 0u;
        }
        report += Format(L"[processes] status=%ls count=%u hiddenFromUserMode=%u exiting=%u time=%ums\r\n", processStatus.Hex().c_str(),
                         static_cast<unsigned>(processes.size()), hidden, exiting, static_cast<unsigned>(GetTickCount64() - processStart));
        // The other way round: a process user mode lists that the kernel sweep does not know.
        std::vector<sys::ProcessSnapshot> userMode;
        sys::QueryProcessSnapshot(userMode);
        unsigned kernelOnly = 0;
        for (const auto& process : userMode) {
            const uint32_t pid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(process.pid));
            const bool known = std::any_of(processes.begin(), processes.end(), [pid](const sys::KernelProcessInfo& item) { return item.pid == pid; });
            kernelOnly += known ? 0u : 1u;
        }
        report += Format(L"  user-mode processes missing from the kernel list: %u\r\n", kernelOnly);
        unsigned shown = 0;
        for (const auto& process : processes) {
            if (process.hiddenFromUserMode && !process.exiting && shown < 20) {
                report += Format(L"  hidden pid=%lu name=%ls path=%ls\r\n", process.pid, process.name.c_str(), process.path.c_str());
                ++shown;
            }
        }
        ok = ok && processStatus.Ok();

        sys::SsdtSnapshot ssdt;
        const ULONGLONG ssdtStart = GetTickCount64();
        const Status ssdtStatus = driver.QuerySsdt(ssdt);
        unsigned hooked = 0;
        unsigned unbacked = 0;
        for (const auto& entry : ssdt.entries) {
            hooked += entry.hooked ? 1u : 0u;
            unbacked += entry.unbacked ? 1u : 0u;
        }
        report += Format(L"[ssdt] status=%ls count=%u nt=%u win32k=%u hooked=%u unbacked=%u table=0x%llX shadow=0x%llX time=%ums\r\n",
                         ssdtStatus.Hex().c_str(), static_cast<unsigned>(ssdt.entries.size()), ssdt.ntCount, ssdt.win32kCount, hooked, unbacked,
                         static_cast<unsigned long long>(ssdt.tableAddress), static_cast<unsigned long long>(ssdt.shadowTableAddress),
                         static_cast<unsigned>(GetTickCount64() - ssdtStart));
        shown = 0;
        for (const auto& entry : ssdt.entries) {
            if (entry.hooked && shown < 20) {
                report += Format(L"  hooked %ls address=0x%llX module=%ls+%llu\r\n", entry.syscallName.c_str(),
                                 static_cast<unsigned long long>(entry.address), entry.moduleName.c_str(),
                                 static_cast<unsigned long long>(entry.moduleOffset));
                ++shown;
            }
        }
        ok = ok && ssdtStatus.Ok();

        std::vector<sys::KernelCallbackInfo> callbacks;
        uint32_t probeMask = 0;
        const ULONGLONG callbackStart = GetTickCount64();
        const Status callbackStatus = driver.QueryCallbacks(callbacks, probeMask);
        unsigned byType[5] = {};
        unsigned callbackUnbacked = 0;
        for (const auto& callback : callbacks) {
            if (callback.type >= 1 && callback.type <= 4) {
                ++byType[callback.type];
            }
            callbackUnbacked += callback.unbacked ? 1u : 0u;
        }
        report += Format(L"[callbacks] status=%ls count=%u process=%u thread=%u image=%u registry=%u unbacked=%u probeMask=0x%X time=%ums\r\n",
                         callbackStatus.Hex().c_str(), static_cast<unsigned>(callbacks.size()), byType[1], byType[2], byType[3], byType[4],
                         callbackUnbacked, probeMask, static_cast<unsigned>(GetTickCount64() - callbackStart));
        shown = 0;
        for (const auto& callback : callbacks) {
            if ((callback.unbacked || callback.type == WH_CALLBACK_REGISTRY) && shown < 24) {
                report += Format(L"  %ls address=0x%llX module=%ls+%llu\r\n", callback.typeName.c_str(),
                                 static_cast<unsigned long long>(callback.address), callback.moduleName.c_str(),
                                 static_cast<unsigned long long>(callback.moduleOffset));
                ++shown;
            }
        }
        ok = ok && callbackStatus.Ok() && (probeMask & 0xF) == 0xF;

        // Repeated queries: a wrong size calculation would show up as an error or a leak.
        const ULONGLONG stressStart = GetTickCount64();
        unsigned failures = 0;
        for (int round = 0; round < 100; ++round) {
            sys::SsdtSnapshot again;
            if (driver.QuerySsdt(again).Failed()) {
                ++failures;
            }
            std::vector<sys::KernelCallbackInfo> againCallbacks;
            uint32_t mask = 0;
            if (driver.QueryCallbacks(againCallbacks, mask).Failed()) {
                ++failures;
            }
        }
        report += Format(L"[stress] 100 rounds failures=%u time=%ums\r\n", failures, static_cast<unsigned>(GetTickCount64() - stressStart));
        ok = ok && failures == 0;
    }

    const ULONGLONG unloadStart = GetTickCount64();
    const Status unload = driver.Unload();
    const bool stillThere = driver.IsLoaded();
    report += Format(L"[unload] status=%ls loadedAfterUnload=%d time=%ums\r\n", unload.Hex().c_str(), stillThere ? 1 : 0,
                     static_cast<unsigned>(GetTickCount64() - unloadStart));
    ok = ok && unload.Ok() && !stillThere;
    report += Format(L"[result] %ls\r\n", ok ? L"OK" : L"FAILED");
    const int saved = SaveCommandReport(resultPath, report);
    return ok ? saved : 1;
}

}  // namespace

App& App::Get() {
    static App app;
    return app;
}

void App::ShowError(HWND owner, const wchar_t* title, const std::wstring& message) {
    Log(L"error: %s: %s", title, message.c_str());
    MessageBoxW(owner, message.c_str(), title, MB_ICONERROR | MB_OK | MB_SETFOREGROUND);
}

bool App::Confirm(HWND owner, const std::wstring& message, const wchar_t* title) {
    return MessageBoxW(owner, message.c_str(), title, MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2 | MB_SETFOREGROUND) == IDYES;
}

void App::OpenInExplorer(const std::wstring& path) {
    if (path.empty()) {
        return;
    }
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        ShellExecuteW(nullptr, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        return;
    }
    const std::wstring directory = paths::Directory(path);
    PIDLIST_ABSOLUTE folder = ILCreateFromPathW(directory.c_str());
    if (folder == nullptr) {
        return;
    }
    PIDLIST_ABSOLUTE item = ILCreateFromPathW(path.c_str());
    LPCITEMIDLIST children[1] = {item};
    const HRESULT result = SHOpenFolderAndSelectItems(folder, item != nullptr ? 1 : 0, children, 0);
    if (FAILED(result)) {
        ShellExecuteW(nullptr, L"open", directory.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
    if (item != nullptr) {
        ILFree(item);
    }
    ILFree(folder);
}

void App::ShowFileProperties(HWND owner, const std::wstring& path) {
    SHELLEXECUTEINFOW info;
    ZeroMemory(&info, sizeof(info));
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_INVOKEIDLIST;
    info.hwnd = owner;
    info.lpVerb = L"properties";
    info.lpFile = path.c_str();
    info.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&info)) {
        Log(L"ShellExecuteEx(properties) failed for %s: %u", path.c_str(), GetLastError());
    }
}

void App::ShowDetails(const std::wstring& text) {
    if (main_ != nullptr) {
        main_->ShowDetails(text);
    }
}

void App::SetStatus(const std::wstring& text) {
    if (main_ != nullptr) {
        main_->SetStatus(text);
    }
}

void App::SetCount(const std::wstring& text) {
    if (main_ != nullptr) {
        main_->SetCount(text);
    }
}

void App::SetDriverStatus(const std::wstring& text) {
    if (main_ != nullptr) {
        main_->SetDriverStatus(text);
    }
}

void App::RefreshActiveView() {
    if (main_ != nullptr) {
        main_->RefreshActiveView();
    }
}

void App::RefreshActiveViewLater(UINT delayMilliseconds) {
    if (main_ != nullptr) {
        main_->RefreshActiveViewLater(delayMilliseconds);
    }
}

void App::RequestFileVer(const std::wstring& path, const CancellationToken::Ptr& token,
                         std::function<void(std::shared_ptr<const sys::FileInfo>)> done) {
    sys::FileVerService::Get().Request(path, [token, done = std::move(done)](std::shared_ptr<const sys::FileInfo> info) {
        ui::TaskHost::Get().Post([token, done = std::move(done), info = std::move(info)]() mutable {
            if (!token->Cancelled()) {
                done(info);
            }
        });
    });
}

int App::RunSelfTest(const std::wstring& reportPath) {
    std::wstring report;
    OSVERSIONINFOEXW version;
    ZeroMemory(&version, sizeof(version));
    version.dwOSVersionInfoSize = sizeof(version);
    nt::Nt().RtlGetVersion(&version);
    report += Format(L"WinHunter self-test\r\nOS: %u.%u build %u, elevation: %s\r\n\r\n", version.dwMajorVersion, version.dwMinorVersion,
                     version.dwBuildNumber, sys::IsElevated() ? L"administrator" : L"standard user");
    // The window smoke test puts its picture next to the report.
    views::SelfTest(report, reportPath.empty() ? std::wstring() : paths::Directory(reportPath));
    // Modules end their lines with either newline; a report is read in Notepad, which on
    // Windows 7 shows bare line feeds as boxes.
    std::wstring normalized;
    normalized.reserve(report.size() + 256);
    for (const wchar_t character : report) {
        if (character == L'\n' && (normalized.empty() || normalized.back() != L'\r')) {
            normalized += L'\r';
        }
        normalized += character;
    }
    report.swap(normalized);
    if (reportPath.empty()) {
        Log(L"self-test:\r\n%s", report.c_str());
        return 0;
    }
    if (!ui::WriteUtf8File(reportPath, report)) {
        Log(L"self-test report could not be written to %s (error %u)", reportPath.c_str(), GetLastError());
        return 1;
    }
    return 0;
}

int App::Run(PWSTR commandLine, int showCommand) {
    // Commands run in the order given, so that one elevation (the exe asks for the
    // administrator's consent once) can carry several of them.
    struct Command {
        int kind;                // 1 = /selftest, 2 = /report, 3 = /drvtest, 4 = /testsign
        std::wstring path;       // where the result goes; empty = the default place
        int action = 0;          // /testsign: 0 report, 1 enable, 2 disable, 3 remove certificate
    };
    std::vector<Command> commands;
    std::wstring tourDirectory;
    bool tourRiskOnly = false;
    bool tourDriver = false;         // "/shot <dir> [risk] drvload": load the kernel driver first
    int count = 0;
    LPWSTR* arguments = CommandLineToArgvW(commandLine, &count);
    if (arguments != nullptr) {
        for (int i = 0; i < count; ++i) {
            // What follows a command and is not an option is its result path.
            const auto takePath = [&]() -> std::wstring {
                if (i + 1 < count && arguments[i + 1][0] != L'/') {
                    return arguments[++i];
                }
                return std::wstring();
            };
            if (IsOption(arguments[i], L"selftest")) {
                commands.push_back({1, takePath(), 0});
            } else if (IsOption(arguments[i], L"report")) {
                commands.push_back({2, takePath(), 0});
            } else if (IsOption(arguments[i], L"shot")) {
                if (i + 1 < count) {
                    tourDirectory = arguments[++i];
                }
                // "/shot <dir> risk": every page is shown with its flagged rows only.
                if (i + 1 < count && IsOption(arguments[i + 1], L"risk")) {
                    tourRiskOnly = true;
                    ++i;
                }
                // "... drvload": the kernel driver is loaded for the whole tour.
                if (i + 1 < count && IsOption(arguments[i + 1], L"drvload")) {
                    tourDriver = true;
                    ++i;
                }
            } else if (IsOption(arguments[i], L"drvtest")) {
                commands.push_back({3, takePath(), 0});
            } else if (IsOption(arguments[i], L"testsign")) {
                int action = 0;
                if (i + 1 < count && IEquals(arguments[i + 1], L"on")) {
                    action = 1;
                } else if (i + 1 < count && IEquals(arguments[i + 1], L"off")) {
                    action = 2;
                } else if (i + 1 < count && IEquals(arguments[i + 1], L"removecert")) {
                    action = 3;
                } else if (i + 1 < count && IEquals(arguments[i + 1], L"status")) {
                    action = 0;
                } else {
                    commands.push_back({4, takePath(), 0});
                    continue;
                }
                ++i;  // the action word
                commands.push_back({4, takePath(), action});
            }
        }
        LocalFree(arguments);
    }

    const HMODULE module = GetModuleHandleW(nullptr);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    ui::Init(module);
    ui::TaskHost::Get().Create();
    sys::EnableToolPrivileges();

    // Each command reports for itself; the first failure is the exit code.
    int exitCode = 0;
    for (const Command& command : commands) {
        int code = 0;
        switch (command.kind) {
        case 1: code = RunSelfTest(command.path); break;
        case 2: {
            const std::wstring target = command.path.empty() ? views::DefaultReportFileName() : command.path;
            code = views::SaveHtmlReport(target) ? 0 : 1;
            break;
        }
        case 3: code = RunDriverTest(command.path); break;
        default: code = RunTestSignCommand(command.action, command.path); break;
        }
        if (exitCode == 0) {
            exitCode = code;
        }
    }
    if (commands.empty()) {
        main_ = std::make_unique<ui::MainWindow>();
        if (!main_->Create(showCommand)) {
            Log(L"main window creation failed");
            exitCode = 1;
        } else {
            if (tourDriver) {
                std::wstring detail;
                const Status status = sys::DriverClient::Get().Load(detail);
                main_->SetDriverStatus(sys::DriverClient::Get().StatusBadge());
                Log(L"tour driver load: %ls %ls", status.Hex().c_str(), detail.c_str());
            }
            if (!tourDirectory.empty()) {
                main_->StartScreenshotTour(tourDirectory, tourRiskOnly);
            }
            HACCEL accelerators = LoadAcceleratorsW(module, MAKEINTRESOURCEW(IDR_WH_ACCEL));
            MSG message;
            while (true) {
                const BOOL result = GetMessageW(&message, nullptr, 0, 0);
                if (result == 0) {
                    exitCode = static_cast<int>(message.wParam);
                    break;
                }
                if (result == -1) {
                    exitCode = 1;
                    break;
                }
                // Accelerators drive the main window; auxiliary windows (text viewer, dialogs) keep their keys.
                if (accelerators != nullptr && message.hwnd != nullptr &&
                    (message.hwnd == main_->hwnd() || IsChild(main_->hwnd(), message.hwnd)) &&
                    !(main_->ActiveView() != nullptr && main_->ActiveView()->KeepKey(message)) &&
                    TranslateAcceleratorW(main_->hwnd(), accelerators, &message) != 0) {
                    continue;
                }
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        // Pages own child windows; they are torn down while their parent still exists.
        main_.reset();
    }
    // The assistant's worker thread uses the network and COM-bound services: end it first.
    views::AiAssistant::Get().Shutdown();
    CoUninitialize();
    return exitCode;
}

}  // namespace wh
