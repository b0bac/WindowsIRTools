#pragma once
#include <string>

namespace wh {

// %TEMP%\WinHunter.log (UTF-16, one "time [thread] message" entry per line).
std::wstring LogPath();

// Must be called once, early in the process: prepares the log and installs the crash reporter.
void InitLogging() noexcept;

// Thread-safe, never throws. Any thread may log at any time.
void Log(_Printf_format_string_ const wchar_t* format, ...);

}
