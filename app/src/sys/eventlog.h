#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "base/cancel.h"
#include "base/error.h"

namespace wh::sys {

// ---- Windows Event Log triage (安全日志排查) -----------------------------------------------

enum class EventLevel : uint8_t { Ok = 0, Low, Medium, High };

struct EventRecord {
    uint64_t timestamp = 0;  // FILETIME (UTC)
    uint64_t recordId = 0;
    uint32_t eventId = 0;
    uint32_t processId = 0;
    std::wstring category;    // 登录与远程, 账户与权限, 服务与持久化, PowerShell, 防护与告警, 日志与系统, 进程与下载, USB 设备
    std::wstring channel;     // short display name ("Security", "System", "Defender", ...)
    std::wstring fullChannel; // full Windows channel path
    std::wstring provider;
    std::wstring eventName;   // Chinese description of the event ID
    std::wstring user;        // account or SID
    std::wstring sourceIp;    // remote IP when applicable
    std::wstring summary;     // one-line concise summary for the list view
    EventLevel level = EventLevel::Ok;
    std::wstring riskReason;
    std::vector<std::pair<std::wstring, std::wstring>> fields;
    std::wstring xml;         // raw rendered XML
    std::wstring targetPath;  // optional file path for Explorer navigation
};

struct EventQueryOptions {
    uint32_t days = 30;           // 0 = all available records
    uint32_t maxPerChannel = 300; // cap per channel after noise filtering
};

struct EventQueryStats {
    unsigned channelsQueried = 0;
    unsigned channelsAccessDenied = 0;
    unsigned channelsMissing = 0;
    std::vector<std::wstring> deniedChannels;
};

// Queries security-relevant Windows Event Log channels, filters routine OS noise, runs basic
// IR heuristics (log clearing, brute-force, suspicious services/PowerShell/Defender/WMI/RDP),
// and returns records sorted newest first.
Status QueryTriageEvents(std::vector<EventRecord>& out, const EventQueryOptions& options, EventQueryStats& stats,
                         CancellationToken& token);

}  // namespace wh::sys
