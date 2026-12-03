#include "pch.h"
#include <dbghelp.h>

#include "base/log.h"
#include "base/string_util.h"

namespace wh {

namespace {

constexpr wchar_t kLogFileName[] = L"WinHunter.log";
constexpr wchar_t kDumpFileName[] = L"WinHunter-crash.dmp";
constexpr DWORD kLogRotateBytes = 4 * 1024 * 1024;  // a bigger log is started over on the next launch
constexpr size_t kMaxLogPath = MAX_PATH + 32;

// Initialized without help from the heap or the CRT so that the crash handler can use it too.
CRITICAL_SECTION g_logLock;
INIT_ONCE g_logLockInit = INIT_ONCE_STATIC_INIT;
wchar_t g_logPath[kMaxLogPath];
wchar_t g_dumpPath[kMaxLogPath];
bool g_symbolsReady = false;

BOOL CALLBACK InitLogLock(PINIT_ONCE, PVOID, PVOID*) {
    InitializeCriticalSection(&g_logLock);
    return TRUE;
}

CRITICAL_SECTION& LogLock() noexcept {
    InitOnceExecuteOnce(&g_logLockInit, InitLogLock, nullptr, nullptr);
    return g_logLock;
}

void BuildTempPath(const wchar_t* fileName, _Out_writes_(kMaxLogPath) wchar_t* path) noexcept {
    wchar_t directory[MAX_PATH];
    const DWORD length = GetTempPathW(_countof(directory), directory);
    if (length == 0 || length >= _countof(directory)) {
        wchar_t current[MAX_PATH];
        GetCurrentDirectoryW(_countof(current), current);
        _snwprintf_s(path, kMaxLogPath, _TRUNCATE, L"%s\\%s", current, fileName);
    } else {
        _snwprintf_s(path, kMaxLogPath, _TRUNCATE, L"%s%s", directory, fileName);
    }
}

void EnsureLogPaths() noexcept {
    if (g_logPath[0] == 0) {
        BuildTempPath(kLogFileName, g_logPath);
        BuildTempPath(kDumpFileName, g_dumpPath);
    }
}

// Appends one timestamped line. Allocates nothing, so it is safe after a crash.
void WriteLogLine(_In_reads_(characters) const wchar_t* text, size_t characters) noexcept {
    CRITICAL_SECTION& lock = LogLock();
    EnterCriticalSection(&lock);
    EnsureLogPaths();
    HANDLE file = CreateFileW(g_logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        SYSTEMTIME now;
        GetLocalTime(&now);
        wchar_t prefix[48];
        const int prefixLength = _snwprintf_s(prefix, _countof(prefix), _TRUNCATE, L"%02u:%02u:%02u.%03u [%04X] ", now.wHour,
                                              now.wMinute, now.wSecond, now.wMilliseconds,
                                              static_cast<unsigned>(GetCurrentThreadId()));
        LARGE_INTEGER size;
        size.QuadPart = 1;
        GetFileSizeEx(file, &size);
        DWORD written = 0;
        // A BOM makes Notepad on every supported Windows version read the UTF-16 text correctly.
        if (size.QuadPart == 0) {
            WriteFile(file, L"\xFEFF", sizeof(wchar_t), &written, nullptr);
        }
        if (prefixLength > 0) {
            WriteFile(file, prefix, static_cast<DWORD>(prefixLength * sizeof(wchar_t)), &written, nullptr);
        }
        WriteFile(file, text, static_cast<DWORD>(characters * sizeof(wchar_t)), &written, nullptr);
        WriteFile(file, L"\r\n", 2 * sizeof(wchar_t), &written, nullptr);
        CloseHandle(file);
    }
    LeaveCriticalSection(&lock);
}

// Formats with the CRT only (stack buffers, no heap): usable from the crash handler.
void LogLineNoHeap(const wchar_t* format, ...) noexcept {
    wchar_t text[1024];
    va_list args;
    va_start(args, format);
    const int written = _vsnwprintf_s(text, _countof(text), _TRUNCATE, format, args);
    va_end(args);
    if (written > 0) {
        WriteLogLine(text, static_cast<size_t>(written));
    }
}

// Symbol and source line of 'address', or "module+offset" when symbols are unavailable.
void LogAddress(DWORD64 address) noexcept {
    HANDLE process = GetCurrentProcess();
    if (g_symbolsReady) {
        BYTE buffer[sizeof(SYMBOL_INFOW) + 256 * sizeof(wchar_t)];
        ZeroMemory(buffer, sizeof(buffer));
        SYMBOL_INFOW* symbol = reinterpret_cast<SYMBOL_INFOW*>(buffer);
        symbol->SizeOfStruct = sizeof(SYMBOL_INFOW);
        symbol->MaxNameLen = 255;
        DWORD64 displacement = 0;
        if (SymFromAddrW(process, address, &displacement, symbol)) {
            IMAGEHLP_LINEW64 source;
            ZeroMemory(&source, sizeof(source));
            source.SizeOfStruct = sizeof(source);
            DWORD lineOffset = 0;
            if (SymGetLineFromAddrW64(process, address, &lineOffset, &source)) {
                // IMAGEHLP_LINEW64 keeps the file name as a narrow string.
                LogLineNoHeap(L"    %ls + 0x%llX   [%hs:%lu]", symbol->Name, displacement, source.FileName,
                              static_cast<unsigned long>(source.LineNumber));
            } else {
                LogLineNoHeap(L"    %ls + 0x%llX", symbol->Name, displacement);
            }
            return;
        }
    }
    HMODULE module = nullptr;
    wchar_t name[MAX_PATH] = L"<unknown>";
    DWORD64 base = 0;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<PCWSTR>(static_cast<uintptr_t>(address)), &module) &&
        module != nullptr) {
        GetModuleFileNameW(module, name, _countof(name));
        base = reinterpret_cast<DWORD64>(module);
    }
    LogLineNoHeap(L"    0x%016llX  (%ls + 0x%llX)", address, name, base != 0 ? address - base : 0);
}

// True when 'address' lies inside a function that has unwind information, i.e. is code.
bool LooksLikeCode(DWORD64 address) noexcept {
    DWORD64 imageBase = 0;
    return RtlLookupFunctionEntry(address, &imageBase, nullptr) != nullptr;
}

// The faulting stack, unwound from the exception context with the native x64 unwind data.
// (Capturing the stack from inside the handler would stop at the exception dispatcher and
// never reach the crash site; UNW_FLAG_NHANDLER keeps exception handlers from running.)
void LogFaultingStack(const CONTEXT* context) noexcept {
    CONTEXT frame = *context;
    HANDLE process = GetCurrentProcess();
    // Raw stack words as a fallback: return addresses of frames the unwinder cannot cross.
    LogLineNoHeap(L"  stack @ 0x%016llX, rcx 0x%016llX, rax 0x%016llX, rdx 0x%016llX, r8 0x%016llX, r9 0x%016llX", frame.Rsp,
                  frame.Rcx, frame.Rax, frame.Rdx, frame.R8, frame.R9);
    for (int i = 0; i < 32; ++i) {
        DWORD64 value = 0;
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(frame.Rsp + 8 * i)), &value,
                               sizeof(value), &read) ||
            read != sizeof(value)) {
            break;
        }
        if (LooksLikeCode(value)) {
            LogAddress(value);  // raw stack scan, not a real frame
        }
    }
    for (int depth = 0; depth < 64 && frame.Rip != 0; ++depth) {
        LogAddress(frame.Rip);
        DWORD64 imageBase = 0;
        const PRUNTIME_FUNCTION function = RtlLookupFunctionEntry(frame.Rip, &imageBase, nullptr);
        if (function == nullptr) {
            // Leaf function without unwind information: the return address sits on the stack.
            DWORD64 returnAddress = 0;
            SIZE_T read = 0;
            if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(frame.Rsp)), &returnAddress,
                                   sizeof(returnAddress), &read) ||
                read != sizeof(returnAddress)) {
                break;
            }
            frame.Rip = returnAddress;
            frame.Rsp += sizeof(DWORD64);
            continue;
        }
        PVOID handlerData = nullptr;
        DWORD64 establisherFrame = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, imageBase, frame.Rip, function, &frame, &handlerData, &establisherFrame, nullptr);
    }
}

LONG WINAPI CrashHandler(EXCEPTION_POINTERS* info) {
    const EXCEPTION_RECORD* record = info->ExceptionRecord;
    LogLineNoHeap(L"CRASH: exception 0x%08lX at 0x%016llX, thread %04X", record->ExceptionCode,
                  reinterpret_cast<DWORD64>(record->ExceptionAddress), static_cast<unsigned>(GetCurrentThreadId()));
    if (record->NumberParameters > 0) {
        wchar_t parameters[160] = L"";
        for (DWORD i = 0; i < record->NumberParameters && i < EXCEPTION_MAXIMUM_PARAMETERS; ++i) {
            wchar_t one[24];
            _snwprintf_s(one, _countof(one), _TRUNCATE, L" 0x%016llX", static_cast<DWORD64>(record->ExceptionInformation[i]));
            wcscat_s(parameters, one);
        }
        LogLineNoHeap(L"  parameters:%ls", parameters);
    }
    LogAddress(reinterpret_cast<DWORD64>(record->ExceptionAddress));
    LogFaultingStack(info->ContextRecord);

    // A minidump (thread stacks and module list, no heap) for offline analysis.
    EnterCriticalSection(&LogLock());
    EnsureLogPaths();
    HANDLE dump = CreateFileW(g_dumpPath, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    LeaveCriticalSection(&LogLock());
    if (dump != INVALID_HANDLE_VALUE) {
        MINIDUMP_EXCEPTION_INFORMATION exception;
        exception.ThreadId = GetCurrentThreadId();
        exception.ExceptionPointers = info;
        exception.ClientPointers = FALSE;
        // The trailing callback parameter is ignored by older versions of DbgHelp.
        MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), dump, MiniDumpNormal, &exception, nullptr, nullptr);
        CloseHandle(dump);
        LogLineNoHeap(L"  minidump: %ls", g_dumpPath);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

}  // namespace

std::wstring LogPath() {
    EnterCriticalSection(&LogLock());
    EnsureLogPaths();
    std::wstring path(g_logPath);
    LeaveCriticalSection(&LogLock());
    return path;
}

void Log(_Printf_format_string_ const wchar_t* format, ...) {
    va_list args;
    va_start(args, format);
    std::wstring text;
    try {
        text = VFormat(format, args);
    } catch (...) {
        text = L"<log message could not be formatted>";
    }
    va_end(args);
    WriteLogLine(text.data(), text.size());
}

void InitLogging() noexcept {
    EnterCriticalSection(&LogLock());
    EnsureLogPaths();
    // Start a fresh log once the old one grew too large.
    HANDLE file = CreateFileW(g_logPath, GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER size;
        if (GetFileSizeEx(file, &size) && size.QuadPart > kLogRotateBytes) {
            SetEndOfFile(file);
        }
        CloseHandle(file);
    }
    LeaveCriticalSection(&LogLock());

    SetUnhandledExceptionFilter(CrashHandler);

    // Load this executable's symbols now: after a crash the heap may be unusable.
    HANDLE process = GetCurrentProcess();
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_LOAD_LINES | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_DEFERRED_LOADS);
    wchar_t executable[MAX_PATH];
    DWORD length = GetModuleFileNameW(nullptr, executable, _countof(executable));
    while (length > 0 && executable[length - 1] != L'\\') {
        executable[--length] = 0;  // keep the directory: the .pdb sits next to the .exe
    }
    if (SymInitializeW(process, length > 0 ? executable : nullptr, TRUE)) {
        BYTE buffer[sizeof(SYMBOL_INFOW) + 256 * sizeof(wchar_t)];
        ZeroMemory(buffer, sizeof(buffer));
        SYMBOL_INFOW* symbol = reinterpret_cast<SYMBOL_INFOW*>(buffer);
        symbol->SizeOfStruct = sizeof(SYMBOL_INFOW);
        symbol->MaxNameLen = 255;
        DWORD64 displacement = 0;
        g_symbolsReady = SymFromAddrW(process, reinterpret_cast<DWORD64>(&InitLogging), &displacement, symbol) != FALSE;
    }
    if (g_symbolsReady) {
        Log(L"---- start ---- (crash stacks will be symbolized)");
    } else {
        Log(L"---- start ---- (symbols unavailable, error %u)", GetLastError());
    }
}

}  // namespace wh
