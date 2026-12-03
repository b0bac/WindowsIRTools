#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- Execution & PowerShell forensic artifacts (执行痕迹) ----------------------------------

enum class ArtifactSource : uint8_t {
    PowerShellHistory,
    PowerShellProfile,
    Bam,
    Prefetch,
    UserAssist,
    RunMru,
    TypedPaths,
    RdpHistory,
    MuiCache,
    ShimCache,
};

struct ExecutionArtifact {
    ArtifactSource source = ArtifactSource::UserAssist;
    std::wstring sourceName;  // Chinese source label
    uint64_t timestamp = 0;   // FILETIME (UTC), 0 when source records no timestamp
    std::wstring target;      // executable path, PowerShell command, UNC path or RDP host
    std::wstring user;        // user account name or SID
    uint32_t runCount = 0;    // execution count when recorded (UserAssist / Prefetch)
    bool hasLocalFile = false;
    bool fileMissing = false; // true when target is a local file that no longer exists on disk
    std::wstring extra;       // friendly name, username hint, line number, etc.
    std::wstring filePath;    // resolved local file path for Explorer / properties
};

// Collects execution and PowerShell forensic artifacts. 'note' reports sources that require
// elevation (BAM, Prefetch) when the process is not elevated.
Status QueryExecutionArtifacts(std::vector<ExecutionArtifact>& out, std::wstring& note);

}  // namespace wh::sys
