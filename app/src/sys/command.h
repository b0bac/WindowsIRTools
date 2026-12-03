#pragma once
#include <string>

#include "base/cancel.h"
#include "base/error.h"

namespace wh::sys {

// Splits a command line into the program and everything behind it. Environment variables
// are expanded and a bare name (notepad.exe) is resolved against the system directories
// and %PATH%, so 'program' is a full path whenever the executable can be located.
bool SplitCommandLine(const std::wstring& command, std::wstring& program, std::wstring& arguments);

// Searches %SystemRoot%\System32, %SystemRoot% and %PATH% for an executable by name.
std::wstring FindExecutableOnPath(const std::wstring& name);

// For interpreter command lines (rundll32, regsvr32, mshta, wscript, powershell, cmd, ...)
// returns what the interpreter was told to run: a file path, a URL or a command text.
// Empty when 'program' is not a known interpreter.
std::wstring ScriptPayload(const std::wstring& program, const std::wstring& arguments);

// Expands %variables% and maps a relative name to the system directories.
std::wstring NormalizeExecutablePath(const std::wstring& text);

bool FileExists(const std::wstring& path);

// Runs a program without a window and collects what it writes to its standard output and
// error streams (raw bytes, the code page is left to the caller). A program that does not
// finish within 'timeoutMs' is terminated and ERROR_TIMEOUT is reported.
Status RunAndCapture(const std::wstring& program, const std::wstring& arguments, std::string& output, DWORD timeoutMs,
                     DWORD* exitCode);

struct RunOptions {
    DWORD timeoutMs = 60000;             // limit for the whole run, however much the child writes
    const CancellationToken* cancel = nullptr;
    size_t maxBytes = 8 * 1024 * 1024;   // output kept; whatever the child writes beyond is discarded
};

// Like RunAndCapture(), but the limit holds while the child is still running: the child gets no
// standard input and a command that waits for one, or never ends, is stopped together with the
// processes it started. ERROR_TIMEOUT (or ERROR_OPERATION_ABORTED after cancellation) is then
// reported together with the output written so far.
Status RunAndCaptureTimed(const std::wstring& program, const std::wstring& arguments, std::string& output,
                          const RunOptions& options, DWORD* exitCode);

}  // namespace wh::sys
