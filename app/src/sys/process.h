#pragma once
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/error.h"
#include "sys/native.h"

namespace wh::sys {

struct ThreadSnapshot {
    HANDLE pid{};
    HANDLE tid{};
    uint64_t kernelTime{};    // 100ns units
    uint64_t userTime{};      // 100ns units
    uint64_t createTime{};    // FILETIME (UTC)
    uint32_t waitTime{};
    void* startAddress{};
    int32_t priority{};
    int32_t basePriority{};
    uint32_t contextSwitches{};
    uint32_t state{};
    uint32_t waitReason{};
};

struct ProcessSnapshot {
    HANDLE pid{};
    HANDLE parentPid{};
    uint64_t createTime{};
    uint64_t kernelTime{};
    uint64_t userTime{};
    uint64_t cycleTime{};
    uint64_t workingSet{};      // bytes
    uint64_t peakWorkingSet{};
    uint64_t privateBytes{};
    uint64_t virtualBytes{};
    uint64_t pagefileBytes{};
    uint64_t readBytes{};
    uint64_t writeBytes{};
    uint64_t otherBytes{};
    uint32_t sessionId{};
    uint32_t threadCount{};
    uint32_t handleCount{};
    uint32_t pageFaults{};
    int32_t basePriority{};
    std::wstring imageName;
    std::vector<ThreadSnapshot> threads;
};

// One NtQuerySystemInformation(SystemProcessInformation) call for every process and thread.
Status QueryProcessSnapshot(std::vector<ProcessSnapshot>& out);

// Details that need the process to be opened (computed off the UI thread).
struct ProcessBasic {
    Status openStatus;
    std::wstring path;        // Win32-style image path
    std::wstring commandLine;
    std::wstring user;        // account of the primary token
    std::wstring integrity;   // "High", "System", ...
    std::wstring protection;  // "PPL (反恶意软件)" for protected processes
    bool wow64 = false;
    bool exited = false;      // has terminated; its object stays while other processes hold handles to it
};
Status QueryProcessBasic(HANDLE pid, ProcessBasic& out);

// Memory offset helpers for reading a WOW64 or native PEB.
bool ReadRemoteBytes(HANDLE process, uint64_t address, void* buffer, size_t size);
bool ReadRemoteUString(HANDLE process, uint64_t unicodeStringAddress, std::wstring& out);

std::wstring ThreadStateText(uint32_t state, uint32_t waitReason);

// Snapshot of all processes with lookup by PID and lazily cached per-process details.
// Used by pages that need to resolve owners (sockets, tasks, services, sessions).
class ProcessIndex {
public:
    ProcessIndex();
    const ProcessSnapshot* Find(uint32_t pid) const noexcept;
    // Path, command line and user of 'pid'; null when the process cannot be opened.
    const ProcessBasic* Basic(uint32_t pid);
    const std::vector<ProcessSnapshot>& All() const noexcept { return processes_; }

private:
    std::vector<ProcessSnapshot> processes_;
    std::unordered_map<uint32_t, size_t> index_;
    std::map<uint32_t, std::unique_ptr<ProcessBasic>> basics_;
};

}  // namespace wh::sys
