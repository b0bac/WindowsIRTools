#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "base/error.h"
#include "sys/registry.h"

namespace wh::sys {

// ---- Autostart (持久化) ----------------------------------------------------------------

enum class AutostartKind : uint8_t {
    Run,                 // Run / RunOnce values
    StartupFolder,       // files in the Startup folders
    LogonScript,         // group policy scripts
    AppInit,             // AppInit_DLLs
    ImageHijack,         // IFEO Debugger
    EnvironmentInject,   // IFEO Environment (.NET profiler injection)
    SilentProcessExit,   // SilentProcessExit monitor
    Winlogon,            // Shell, Userinit, Notify, ...
    LsaPackage,          // authentication / notification / security packages
    ActiveSetup,
    AppCertDll,
    BootExecute,
    ComClass,            // per-user COM servers (hijack candidates)
    ShellObject,         // BHO, SharedTaskScheduler, ShellServiceObjectDelayLoad, ShellExecuteHooks
    AppPaths,
    PrintMonitor,
    NetshHelper,
    NetworkProvider,
    Screensaver,
    CommandProcessor,    // cmd.exe AutoRun
    SafeBoot,
    CredentialProvider,
};

struct AutostartEntry {
    AutostartKind kind = AutostartKind::Run;
    const wchar_t* category = L"";
    std::wstring name;          // value name, file name or object name
    std::wstring command;       // raw value data or command line
    std::wstring imagePath;     // program file; empty when the target is not a file
    std::wstring arguments;
    std::wstring payload;       // script, DLL or URL an interpreter was told to run
    std::wstring extra;         // additional detail (machine-wide DLL of a shadowed CLSID, ...)
    std::wstring user;          // account the entry belongs to; empty for machine-wide entries

    // Registry location, or the file path of a Startup folder item (fileEntry).
    std::wstring root;          // "HKLM", "HKU\\S-1-5-21-..."
    std::wstring keyPath;
    std::wstring valueName;
    bool fileEntry = false;
    bool wholeKey = false;      // the key itself is the entry (delete the key, not a value)
    bool perUser = false;
    bool disabled = false;      // disabled through StartupApproved
    bool active = true;         // governing switch is on (LoadAppInit_DLLs, UseAlternateShell, ...)
    bool shadowsMachine = false;  // COM: a machine-wide registration with the same CLSID exists
    uint64_t lastWriteTime = 0;   // FILETIME of the registry key

    // StartupApproved key and value that enable/disable the entry; empty when not applicable.
    std::wstring approvedKey;
    std::wstring approvedName;
};

// Collects every known autostart location. 'note' receives a remark when some locations
// could not be read (other users' hives without elevation).
Status QueryAutostarts(std::vector<AutostartEntry>& out, std::wstring& note);

// Removes a Run value, registry entry or Startup folder file.
Status DeleteAutostart(const AutostartEntry& entry);
// Enables or disables a Run / Startup folder entry the way Task Manager does.
Status SetAutostartDisabled(const AutostartEntry& entry, bool disabled);

// "HKLM\\SOFTWARE\\..." or "HKU\\S-1-5-...\\SOFTWARE\\..." -> root handle and sub key path.
bool SplitRegPath(const std::wstring& path, HKEY& root, std::wstring& subKey);
// Root + key path of an entry as one string ("HKLM\\SOFTWARE\\...", "HKU\\S-1-5-...\\SOFTWARE\\...").
std::wstring FullRegPath(const AutostartEntry& entry);

// A COM class as far as the registry tells.
struct ComClassInfo {
    std::wstring name;      // display name of the class
    std::wstring server;    // EXE/DLL that serves the class; empty when the host is not visible
    std::wstring arguments;
    std::wstring host;      // "服务 X" or "应用包 Y" when the class runs inside one
    std::wstring package;   // full name of the Windows app package behind a packaged class
};

// Machine-wide registration of a COM class: its display name and the program that serves it
// (64-bit view first, or the 32-bit one for wow64). A class without a server key is traced
// to the service or app package that hosts it. False when the CLSID is not registered.
bool ResolveComClass(const std::wstring& clsid, bool wow64, ComClassInfo& info);

}  // namespace wh::sys
