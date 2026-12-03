#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- System information & installed software -----------------------------------------------

enum class InfoLevel : uint8_t { Ok = 0, Low, Medium, High };

// One fact about the machine (OS, boot, hardware, volume, environment variable).
struct SystemInfoItem {
    std::wstring category;
    std::wstring name;
    std::wstring value;
    InfoLevel level = InfoLevel::Ok;
    std::wstring note;  // risk reason or extra remark
    std::vector<std::pair<std::wstring, std::wstring>> details;
    std::wstring path;  // optional file or folder for "打开位置"
};

// Compact host summary reused by both the System Info view and the HTML report header.
struct HostSummary {
    std::wstring computerName;
    std::wstring domainOrWorkgroup;
    bool domainJoined = false;
    std::wstring osName;
    uint32_t build = 0;
    uint32_t ubr = 0;
    std::wstring architecture;
    std::wstring currentUser;
    bool elevated = false;
    uint64_t bootTime = 0;  // FILETIME
    uint64_t uptimeSeconds = 0;
    std::wstring cpuName;
    uint32_t physicalCores = 0;
    uint32_t logicalProcessors = 0;
    uint64_t totalMemoryBytes = 0;
    uint64_t usedMemoryBytes = 0;
    std::wstring virtualization;
    std::wstring timeZone;
};

struct InstalledApp {
    std::wstring name;
    std::wstring version;
    std::wstring publisher;
    std::wstring installDate;           // "YYYY-MM-DD" when recorded
    uint64_t sortTime = 0;              // FILETIME (InstallDate or registry key last write)
    bool dateFromRegistry = false;      // true when InstallDate was absent and key time was used
    std::wstring installLocation;
    std::wstring uninstallString;
    std::wstring quietUninstallString;
    std::wstring scope;                 // "系统 (64 位)", "系统 (32 位)", "当前用户", ...
    uint64_t estimatedSizeKb = 0;
    std::wstring regPath;               // "HKLM\\SOFTWARE\\..."
    uint64_t keyLastWrite = 0;          // FILETIME
    bool systemComponent = false;
};

const std::vector<std::wstring>& SystemInfoCategories();
Status QuerySystemInfo(std::vector<SystemInfoItem>& out, HostSummary* summary = nullptr);
Status QueryInstalledApps(std::vector<InstalledApp>& out, bool includeSystemComponents = false);

}  // namespace wh::sys
