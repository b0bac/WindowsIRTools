#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// SERVICE_* type flags that the SCM manages.
constexpr uint32_t kServiceKernelDriver = 0x00000001;
constexpr uint32_t kServiceFileSystemDriver = 0x00000002;
constexpr uint32_t kServiceWin32OwnProcess = 0x00000010;
constexpr uint32_t kServiceWin32ShareProcess = 0x00000020;
constexpr uint32_t kServiceUserOwnProcess = 0x00000040;   // Windows 10 and later
constexpr uint32_t kServiceUserShareProcess = 0x00000080;  // Windows 10 and later
constexpr uint32_t kServicePackageProcess = 0x00000200;    // Windows 10 and later

struct ServiceEntry {
    std::wstring name;          // service key name
    std::wstring displayName;
    std::wstring description;
    uint32_t type = 0;          // kService* flags
    uint32_t startType = 0;     // SERVICE_BOOT_START ... SERVICE_DISABLED
    uint32_t errorControl = 0;
    uint32_t state = 0;         // SERVICE_STOPPED ... as reported by the SCM
    uint32_t processId = 0;
    uint32_t exitCode = 0;
    std::wstring imagePathRaw;  // ImagePath value as stored
    std::wstring imagePath;     // executable part of ImagePath as a Win32 path ("" when unknown)
    std::wstring arguments;     // command line after the executable
    std::wstring serviceDll;    // Parameters\ServiceDll (shared processes hosted by svchost)
    std::wstring account;       // ObjectName
    std::wstring group;
    std::vector<std::wstring> dependencies;
    uint32_t tag = 0;
    uint32_t triggers = 0;      // start triggers (TriggerInfo subkeys)
    uint64_t lastWriteTime = 0; // of the service key
    bool delayedAutoStart = false;
    bool launchProtected = false;
    bool listedByScm = false;   // EnumServicesStatusEx returned the service
};

// Every service registered under HKLM\SYSTEM\CurrentControlSet\Services, merged with the
// live state from the service control manager. Readable without elevation.
Status QueryServices(std::vector<ServiceEntry>& out);

// Splits an ImagePath such as `system32\drivers\x.sys` or `"C:\p\a.exe" -k svc` into a
// full Win32 path of the executable and the remaining arguments.
void NormalizeServicePath(const std::wstring& raw, std::wstring& executable, std::wstring& arguments);

// Groups under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost:
// group name -> service names hosted together in one svchost.exe.
std::unordered_map<std::wstring, std::vector<std::wstring>> QuerySvchostGroups();

// The "-k <group>" of a service command line, "" when absent.
std::wstring SvchostGroupOf(const std::wstring& arguments);

// Service control; these need an elevated process.
Status StartServiceByName(const wchar_t* name);
Status ControlServiceByName(const wchar_t* name, uint32_t control);  // SERVICE_CONTROL_STOP, _PAUSE, _CONTINUE
Status SetServiceStartType(const wchar_t* name, uint32_t startType);  // SERVICE_AUTO_START, _DEMAND_START, _DISABLED
Status DeleteServiceByName(const wchar_t* name);

bool IsDriverService(uint32_t type) noexcept;
const wchar_t* ServiceTypeName(uint32_t type);
const wchar_t* ServiceStateName(uint32_t state);
const wchar_t* ServiceStartName(uint32_t startType);

}  // namespace wh::sys
