#include "pch.h"
#include "sys/command.h"

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/indirect.h"
#include "sys/path_util.h"
#include "sys/registry.h"

namespace wh::sys {

namespace {

constexpr std::wstring_view kExtensions[] = {L".exe", L".com", L".bat", L".cmd", L".vbs", L".vbe", L".js", L".jse",
                                             L".wsf", L".wsh", L".ps1", L".scr", L".dll", L".msi", L".cpl", L".lnk"};

bool HasExecutableExtension(const std::wstring& text) {
    for (const auto extension : kExtensions) {
        if (IEndsWith(text, extension)) {
            return true;
        }
    }
    return false;
}

// First non-option token: options start with '/', '-' or '//'.
std::wstring FirstOperand(const std::wstring& arguments) {
    const std::vector<std::wstring> parts = Split(arguments, L' ');
    for (const auto& part : parts) {
        if (!part.empty() && part[0] != L'/' && part[0] != L'-') {
            return part;
        }
    }
    return std::wstring();
}

std::wstring Unquote(std::wstring text) {
    text = Trim(text);
    if (!text.empty() && text[0] == L'"') {
        const size_t close = text.find(L'"', 1);
        return close == std::wstring::npos ? text.substr(1) : text.substr(1, close - 1);
    }
    return text;
}

// "shell32.dll,Control_RunDLL" -> "shell32.dll"
std::wstring BeforeComma(const std::wstring& text) {
    const size_t comma = text.find(L',');
    return comma == std::wstring::npos ? text : text.substr(0, comma);
}

}  // namespace

bool FileExists(const std::wstring& path) {
    return !path.empty() && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::wstring FindExecutableOnPath(const std::wstring& name) {
    if (name.empty() || name.find(L'\\') != std::wstring::npos) {
        return name;
    }
    const std::wstring candidate = paths::SystemDirectory() + L"\\" + name;
    if (FileExists(candidate)) {
        return candidate;
    }
    const std::wstring windows = paths::WindowsDirectory() + L"\\" + name;
    if (FileExists(windows)) {
        return windows;
    }
    // The shell resolves bare names through the App Paths keys as well.
    const std::wstring appPaths = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + name;
    const HKEY roots[] = {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    for (HKEY root : roots) {
        RegKey key;
        if (key.Open(root, appPaths.c_str()).Ok()) {
            if (const auto registered = key.ReadExpandedString(L"")) {
                return *registered;
            }
        }
    }
    // PathFindOnPathW searches the application directory, the current directory, system
    // directories and %PATH%, in that order.
    wchar_t buffer[MAX_PATH] = {};
    if (name.size() < _countof(buffer)) {
        wcscpy_s(buffer, name.c_str());
        if (PathFindOnPathW(buffer, nullptr)) {
            return buffer;
        }
    }
    return name;
}

std::wstring NormalizeExecutablePath(const std::wstring& text) {
    std::wstring path = ExpandEnvironment(text);
    if (path.empty()) {
        return path;
    }
    if (path[0] == L'\\') {
        if (path.size() > 1 && path[1] != L'\\') {
            return paths::NtToWin32(path);  // \SystemRoot\... or \Device\HarddiskVolume...
        }
        return path;  // UNC
    }
    if (path.size() >= 2 && path[1] == L':') {
        return path;
    }
    return FindExecutableOnPath(path);
}

bool SplitCommandLine(const std::wstring& command, std::wstring& program, std::wstring& arguments) {
    program.clear();
    arguments.clear();
    const std::wstring text = Trim(command);
    if (text.empty()) {
        return false;
    }
    if (text[0] == L'"') {
        const size_t close = text.find(L'"', 1);
        if (close == std::wstring::npos) {
            program = text.substr(1);
        } else {
            program = text.substr(1, close - 1);
            arguments = Trim(text.substr(close + 1));
        }
    } else {
        // Unquoted: the longest prefix ending at a blank that names an existing file wins, so
        // "C:\Program Files\App\tool.exe -x" is split correctly.
        std::wstring best;
        size_t bestEnd = 0;
        size_t start = 0;
        for (;;) {
            const size_t blank = text.find_first_of(L" \t", start);
            const size_t end = blank == std::wstring::npos ? text.size() : blank;
            const std::wstring candidate = text.substr(0, end);
            if (HasExecutableExtension(candidate) && FileExists(ExpandEnvironment(candidate))) {
                best = candidate;
                bestEnd = end;
            }
            if (blank == std::wstring::npos) {
                break;
            }
            start = blank + 1;
        }
        if (!best.empty()) {
            program = best;
            arguments = Trim(text.substr(bestEnd));
        } else {
            // Fall back to the first token ("userinit.exe," / "rundll32.exe dll,f" included).
            size_t end = text.find_first_of(L" \t");
            if (end == std::wstring::npos) {
                end = text.size();
            }
            program = text.substr(0, end);
            // An unquoted path with spaces that is not on disk ("C:\Program Files\Gone\App.exe -x"):
            // the shortest prefix ending in an executable extension is the program.
            if (program.find(L"\\") != std::wstring::npos && !HasExecutableExtension(program)) {
                size_t cursor = 0;
                for (;;) {
                    const size_t blank = text.find_first_of(L" \t", cursor);
                    const size_t candidateEnd = blank == std::wstring::npos ? text.size() : blank;
                    if (HasExecutableExtension(text.substr(0, candidateEnd))) {
                        end = candidateEnd;
                        program = text.substr(0, end);
                        break;
                    }
                    if (blank == std::wstring::npos) {
                        break;
                    }
                    cursor = blank + 1;
                }
            }
            arguments = Trim(text.substr(end));
            // "a.exe,b.exe" lists several programs: the part behind the comma is not an argument.
            const size_t comma = program.rfind(L',');
            if (comma != std::wstring::npos && HasExecutableExtension(program.substr(0, comma))) {
                program.resize(comma);
            }
        }
    }
    program = NormalizeExecutablePath(program);
    return !program.empty();
}

std::wstring ScriptPayload(const std::wstring& program, const std::wstring& arguments) {
    const std::wstring name = ToLower(paths::FileName(program));
    const std::vector<std::wstring> parts = Split(arguments, L' ');
    // Token following an option ("-File script.ps1").
    const auto operandAfter = [&parts](const std::wstring& option) {
        for (size_t i = 0; i + 1 < parts.size(); ++i) {
            if (IEquals(parts[i], option)) {
                return Unquote(parts[i + 1]);
            }
        }
        return std::wstring();
    };
    // Value glued to an option ("/i:http://host/a.sct").
    const auto attached = [&parts](std::wstring_view option) {
        for (const auto& part : parts) {
            if (part.size() > option.size() && IStartsWith(part, option) && part[option.size()] == L':') {
                return Trim(part.substr(option.size() + 1));
            }
        }
        return std::wstring();
    };
    // Everything behind parts[index].
    const auto restAfter = [&parts, &arguments](size_t index) {
        const size_t position = IFind(arguments, parts[index]);
        return position == std::wstring::npos ? std::wstring() : Trim(arguments.substr(position + parts[index].size()));
    };

    if (name == L"rundll32.exe") {
        return NormalizeExecutablePath(BeforeComma(Unquote(FirstOperand(arguments))));
    }
    if (name == L"mshta.exe") {
        return Unquote(FirstOperand(arguments));
    }
    if (name == L"wscript.exe" || name == L"cscript.exe") {
        return NormalizeExecutablePath(Unquote(FirstOperand(arguments)));
    }
    if (name == L"regsvr32.exe") {
        // /i:<URL> (Squiblydoo) registers a script hosted on a server; otherwise a DLL follows the options.
        const std::wstring url = attached(L"/i");
        return !url.empty() ? url : NormalizeExecutablePath(Unquote(FirstOperand(arguments)));
    }
    if (name == L"powershell.exe" || name == L"pwsh.exe") {
        std::wstring file = operandAfter(L"-file");
        if (file.empty()) {
            file = operandAfter(L"-f");
        }
        if (!file.empty()) {
            return NormalizeExecutablePath(file);
        }
        for (size_t i = 0; i < parts.size(); ++i) {
            if (IEquals(parts[i], L"-command") || IEquals(parts[i], L"-c")) {
                return restAfter(i);
            }
        }
        return std::wstring();
    }
    if (name == L"cmd.exe") {
        for (size_t i = 0; i < parts.size(); ++i) {
            if (IEquals(parts[i], L"/c") || IEquals(parts[i], L"/k")) {
                return restAfter(i);
            }
        }
        return std::wstring();
    }
    if (name == L"msiexec.exe") {
        std::wstring package = operandAfter(L"/i");
        if (package.empty()) {
            package = operandAfter(L"/package");
        }
        if (!package.empty()) {
            return NormalizeExecutablePath(package);
        }
        return attached(L"/i");
    }
    return std::wstring();
}

Status RunAndCapture(const std::wstring& program, const std::wstring& arguments, std::string& output, DWORD timeoutMs,
                     DWORD* exitCode) {
    output.clear();
    if (exitCode != nullptr) {
        *exitCode = static_cast<DWORD>(-1);
    }
    SECURITY_ATTRIBUTES inheritable = {sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE readRaw = nullptr;
    HANDLE writeRaw = nullptr;
    if (!CreatePipe(&readRaw, &writeRaw, &inheritable, 0)) {
        return Status::FromWin32(GetLastError());
    }
    UniqueHandle readEnd(readRaw);
    UniqueHandle writeEnd(writeRaw);
    SetHandleInformation(readRaw, HANDLE_FLAG_INHERIT, 0);  // only the child's end is inherited

    std::wstring commandLine = L"\"" + program + L"\"";
    if (!arguments.empty()) {
        commandLine += L" " + arguments;
    }
    STARTUPINFOW startup = {sizeof(startup)};
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = writeRaw;
    startup.hStdError = writeRaw;
    PROCESS_INFORMATION process = {};
    if (!CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                        &process)) {
        return Status::FromWin32(GetLastError());
    }
    UniqueHandle processHandle(process.hProcess);
    UniqueHandle threadHandle(process.hThread);
    writeEnd.Reset();  // ReadFile reports EOF once the child has exited and closed its end
    char buffer[8192];
    DWORD got = 0;
    for (;;) {
        if (!ReadFile(readRaw, buffer, sizeof(buffer), &got, nullptr) || got == 0) {
            break;
        }
        output.append(buffer, got);
    }
    if (WaitForSingleObject(process.hProcess, timeoutMs) != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, static_cast<UINT>(ERROR_TIMEOUT));
        WaitForSingleObject(process.hProcess, 5000);
        return Status::FromWin32(ERROR_TIMEOUT);
    }
    DWORD code = 0;
    GetExitCodeProcess(process.hProcess, &code);
    if (exitCode != nullptr) {
        *exitCode = code;
    }
    return Status::None();
}

namespace {

// Collects the child's output while the caller waits for the child. Reading from a separate
// thread keeps a talkative child from blocking on a full pipe and gives the caller what was
// written so far when the child has to be stopped.
struct PipeDrain {
    HANDLE readEnd = nullptr;
    size_t maxBytes = 0;
    std::mutex mutex;
    std::string data;
};

DWORD WINAPI DrainPipe(void* parameter) {
    auto* drain = static_cast<PipeDrain*>(parameter);
    std::string collected;
    char buffer[8192];
    DWORD got = 0;
    for (;;) {
        if (!ReadFile(drain->readEnd, buffer, sizeof(buffer), &got, nullptr) || got == 0) {
            break;  // every writer has gone
        }
        if (collected.size() < drain->maxBytes) {
            collected.append(buffer, got);
        }
    }
    {
        const std::lock_guard<std::mutex> lock(drain->mutex);
        drain->data = std::move(collected);
    }
    return 0;
}

}  // namespace

Status RunAndCaptureTimed(const std::wstring& program, const std::wstring& arguments, std::string& output,
                          const RunOptions& options, DWORD* exitCode) {
    output.clear();
    if (exitCode != nullptr) {
        *exitCode = static_cast<DWORD>(-1);
    }
    SECURITY_ATTRIBUTES inheritable = {sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE readRaw = nullptr;
    HANDLE writeRaw = nullptr;
    if (!CreatePipe(&readRaw, &writeRaw, &inheritable, 0)) {
        return Status::FromWin32(GetLastError());
    }
    UniqueHandle readEnd(readRaw);
    UniqueHandle writeEnd(writeRaw);
    SetHandleInformation(readRaw, HANDLE_FLAG_INHERIT, 0);  // only the child's end is inherited

    std::wstring commandLine = L"\"" + program + L"\"";
    if (!arguments.empty()) {
        commandLine += L" " + arguments;
    }
    STARTUPINFOW startup = {sizeof(startup)};
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = writeRaw;
    startup.hStdError = writeRaw;  // no standard input: waiting for one fails right away
    PROCESS_INFORMATION process = {};
    if (!CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr,
                        &startup, &process)) {
        return Status::FromWin32(GetLastError());
    }
    UniqueHandle processHandle(process.hProcess);
    UniqueHandle threadHandle(process.hThread);

    // Everything the child starts is stopped together with it when the command has to be cut
    // short. The job carries no limits, so a process the command leaves running on purpose is
    // not touched when the command itself ends. (A process that is already inside a job of its
    // own may refuse the assignment on Windows 7; its children then stay behind.)
    UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
    if (job && !AssignProcessToJobObject(job.Get(), process.hProcess)) {
        job.Reset();
    }
    ResumeThread(process.hThread);
    threadHandle.Reset();
    writeEnd.Reset();  // the pipe reports the end of the output once the writers are gone

    PipeDrain drain;
    drain.readEnd = readRaw;
    drain.maxBytes = options.maxBytes == 0 ? static_cast<size_t>(-1) : options.maxBytes;
    const HANDLE drainRaw = CreateThread(nullptr, 0, &DrainPipe, &drain, 0, nullptr);
    UniqueHandle drainThread(drainRaw);

    bool timedOut = false;
    bool aborted = false;
    const ULONGLONG deadline = GetTickCount64() + (std::max)(1000ul, options.timeoutMs);
    for (;;) {
        if (WaitForSingleObject(process.hProcess, 100) == WAIT_OBJECT_0) {
            break;
        }
        if (options.cancel != nullptr && options.cancel->Cancelled()) {
            aborted = true;
            break;
        }
        if (GetTickCount64() >= deadline) {
            timedOut = true;
            break;
        }
    }
    if (timedOut || aborted) {
        if (job) {
            TerminateJobObject(job.Get(), static_cast<UINT>(ERROR_TIMEOUT));
        } else {
            TerminateProcess(process.hProcess, static_cast<UINT>(ERROR_TIMEOUT));
        }
        WaitForSingleObject(process.hProcess, 5000);
    }

    DWORD code = static_cast<DWORD>(-1);
    GetExitCodeProcess(process.hProcess, &code);
    if (exitCode != nullptr) {
        *exitCode = code;
    }
    // A child that the command left running (and that keeps the pipe open) must not hold up
    // the caller: its output is of no interest without the command's own.
    if (drainThread) {
        if (WaitForSingleObject(drainRaw, 1500) != WAIT_OBJECT_0) {
            CancelSynchronousIo(drainRaw);
            WaitForSingleObject(drainRaw, 3000);
        }
    }
    {
        const std::lock_guard<std::mutex> lock(drain.mutex);
        output = std::move(drain.data);
    }
    if (aborted) {
        return Status::FromWin32(ERROR_OPERATION_ABORTED);
    }
    return timedOut ? Status::FromWin32(ERROR_TIMEOUT) : Status::None();
}

}  // namespace wh::sys
