#pragma once
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/error.h"
#include "sys/file_ver.h"

namespace wh::sys {

struct DriverInfo {
    bool loaded = false;
    uint32_t driverVersion = 0;
    uint32_t buildNumber = 0;
    uint32_t features = 0;
    std::wstring sysPath;
};

struct KernelProcessInfo {
    uint32_t pid = 0;
    uint32_t parentPid = 0;
    uint32_t sessionId = 0;
    uint32_t flags = 0;
    int32_t exitStatus = 0;
    uint64_t createTime = 0;
    uint64_t eprocess = 0;
    std::wstring name;
    std::wstring path;
    bool exiting = false;
    bool protectedProcess = false;
    bool wow64 = false;
    bool hiddenFromUserMode = false;
};

struct SsdtEntryInfo {
    uint32_t index = 0;
    uint16_t table = 0;     // 0 = ntoskrnl (SSDT), 1 = win32k (Shadow SSDT)
    uint16_t argCount = 0;
    uint64_t address = 0;
    std::wstring syscallName;
    std::wstring moduleName;
    std::wstring modulePath;
    uint64_t moduleOffset = 0;
    bool hooked = false;
    bool unbacked = false;
    std::shared_ptr<const FileInfo> file;
};

struct SsdtSnapshot {
    uint64_t tableAddress = 0;
    uint64_t shadowTableAddress = 0;
    uint64_t ntServiceBase = 0;
    uint64_t win32kServiceBase = 0;
    uint32_t ntCount = 0;
    uint32_t win32kCount = 0;
    std::vector<SsdtEntryInfo> entries;
};

struct KernelCallbackInfo {
    uint32_t type = 0;        // 1=Process, 2=Thread, 3=Image, 4=Registry
    std::wstring typeName;
    uint32_t index = 0;
    uint64_t address = 0;
    uint64_t context = 0;
    uint64_t cookie = 0;
    std::wstring moduleName;
    std::wstring modulePath;
    uint64_t moduleOffset = 0;
    bool unbacked = false;
    std::shared_ptr<const FileInfo> file;
};

// Manages the embedded WinHunterDrv.sys lifecycle and typed read-only kernel queries.
class DriverClient {
public:
    static DriverClient& Get();
    ~DriverClient();
    DriverClient(const DriverClient&) = delete;
    DriverClient& operator=(const DriverClient&) = delete;

    bool EmbeddedDriverPresent(size_t* sizeBytes = nullptr) const;
    bool IsLoaded();
    DriverInfo Info();
    std::wstring StatusBadge();

    // Extracts WinHunterDrv.sys, installs & starts the kernel service, and opens the device.
    // On failure, 'detail' holds a user-facing Chinese explanation (including error 577 guidance).
    Status Load(std::wstring& detail);
    // Closes the handle, stops & deletes the service, and deletes the temporary .sys file.
    Status Unload();

    Status QueryKernelProcesses(std::vector<KernelProcessInfo>& out);
    Status QuerySsdt(SsdtSnapshot& out);
    Status QueryCallbacks(std::vector<KernelCallbackInfo>& out, uint32_t& probeMask);

    // Parses ntdll.dll's syscall stubs in memory to map SSDT index -> "Nt*" name (Win7..Win11).
    static std::unordered_map<uint32_t, std::wstring> BuildNtSyscallTable();

private:
    DriverClient() = default;
    bool TryOpenExistingLocked();
    Status DeviceIoLocked(uint32_t ioctl, const void* inBuf, uint32_t inSize,
                          void* outBuf, uint32_t outSize, uint32_t& bytesReturned);
    void CloseHandleLocked() noexcept;

    std::mutex mutex_;
    HANDLE device_ = INVALID_HANDLE_VALUE;
    DriverInfo info_;
    bool ownedService_ = false;
    std::wstring extractedPath_;
};

}  // namespace wh::sys
