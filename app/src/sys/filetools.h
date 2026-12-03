#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "base/cancel.h"
#include "base/error.h"
#include "sys/file_ver.h"

namespace wh::sys {

struct FileLocker {
    uint32_t pid = 0;
    std::wstring processName;
    std::wstring processPath;
    uint64_t handleValue = 0;  // 0 when reported only by Restart Manager or mapped module
    uint32_t access = 0;
    std::wstring source;       // L"Restart Manager" / L"文件句柄" / L"映射模块"
    std::wstring objectName;
};

struct FileAnalysis {
    std::wstring path;
    std::wstring name;
    bool exists = false;
    bool isDirectory = false;
    uint32_t attributes = 0;
    std::wstring attributesText;
    uint64_t sizeBytes = 0;
    uint64_t createTime = 0;
    uint64_t writeTime = 0;
    uint64_t accessTime = 0;
    std::wstring md5;
    std::wstring sha1;
    std::wstring sha256;
    std::wstring hashNote;
    std::shared_ptr<const FileInfo> fileInfo;
    std::vector<std::pair<std::wstring, uint64_t>> adsStreams;  // non-default NTFS streams
    std::vector<FileLocker> lockers;
    bool deepScanned = false;
    bool scheduledRebootDelete = false;
    std::wstring lockNote;
};

// Fast occupancy query via Windows Restart Manager (safe, no cross-process handle duplication).
Status QueryFileLockersFast(const std::wstring& path, std::vector<FileLocker>& out);

// Deep occupancy query: Restart Manager + system-wide File handle table + loaded modules.
Status QueryFileLockersDeep(const std::wstring& path, std::vector<FileLocker>& out, CancellationToken& cancel);

// Full single-file analysis: metadata, NTFS ADS, hashes (for files <= 128 MB), signature, lockers.
Status AnalyzeFile(const std::wstring& path, bool deepHandleScan, FileAnalysis& out, CancellationToken& cancel);

// Enumerates non-default NTFS Alternate Data Streams (e.g. ":Zone.Identifier:$DATA").
std::vector<std::pair<std::wstring, uint64_t>> EnumerateAlternateDataStreams(const std::wstring& path);

// Closes a handle inside another process via DuplicateHandle(DUPLICATE_CLOSE_SOURCE).
Status CloseRemoteHandle(uint32_t pid, uint64_t handleValue);

// Clears ReadOnly / Hidden / System attributes on 'path'.
Status ClearFileAttributes(const std::wstring& path);

// Escalating deletion: clear attributes -> DeleteFile -> POSIX disposition -> optional handle close + retry.
Status ForceDeleteFile(const std::wstring& path, bool closeHandlesFirst, std::wstring& methodUsed,
                       CancellationToken& cancel);

// Schedules removal at next reboot (requires elevation).
Status ScheduleDeleteOnReboot(const std::wstring& path);

// Lists paths currently queued for deletion in PendingFileRenameOperations.
std::vector<std::wstring> QueryPendingRebootDeletes();
bool IsScheduledForRebootDelete(const std::wstring& path);

std::wstring FileAttributesText(uint32_t attributes);

}  // namespace wh::sys
