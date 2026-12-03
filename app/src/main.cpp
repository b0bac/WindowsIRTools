#include "pch.h"
#include "app.h"

#include "base/log.h"
#include "base/string_util.h"

int APIENTRY wWinMain(HINSTANCE, HINSTANCE, PWSTR commandLine, int showCommand) {
    wh::InitLogging();
    int exitCode;
    try {
        exitCode = wh::App::Get().Run(commandLine, showCommand);
    } catch (const std::exception& error) {
        wh::Log(L"fatal: %hs", error.what());
        MessageBoxW(nullptr, wh::Utf8ToWide(error.what()).c_str(), L"WinHunter - 致命错误", MB_ICONERROR | MB_SETFOREGROUND);
        exitCode = 1;
    } catch (...) {
        wh::Log(L"fatal: unknown exception");
        MessageBoxW(nullptr, L"发生未知错误，程序即将退出。", L"WinHunter - 致命错误", MB_ICONERROR | MB_SETFOREGROUND);
        exitCode = 1;
    }
    return exitCode;
}
