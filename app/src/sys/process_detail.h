#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- File hashing (CNG / BCrypt) -----------------------------------------------------------

struct FileHashes {
    std::wstring md5;
    std::wstring sha1;
    std::wstring sha256;
    uint64_t sizeBytes = 0;
};

Status ComputeFileHashes(const std::wstring& path, FileHashes& out);

// ---- Process inspection (threads, modules, handles, windows, memory, hooks, token) ---------

struct ProcessModule {
    uint64_t base = 0;
    uint32_t size = 0;
    std::wstring name;
    std::wstring path;
};

struct ProcessThread {
    uint32_t tid = 0;
    int32_t priority = 0;
    int32_t basePriority = 0;
    uint32_t state = 0;
    uint32_t waitReason = 0;
    uint64_t createTime = 0;
    uint64_t cpuTime = 0;         // 100ns units (kernel + user)
    uint64_t startAddress = 0;    // Win32StartAddress when readable, else snapshot StartAddress
    std::wstring startSymbol;     // "module.dll+0x1234" or raw hex
    std::wstring modulePath;
    bool unbacked = false;        // startAddress does not belong to any loaded module
    bool hideFromDebugger = false;
};

struct ProcessHandle {
    uint64_t value = 0;
    uint32_t access = 0;
    uint16_t typeIndex = 0;
    std::wstring typeName;
    std::wstring objectName;
};

struct ProcessWindow {
    uint64_t hwnd = 0;
    std::wstring title;
    std::wstring className;
    bool visible = false;
    bool enabled = false;
    int left = 0, top = 0, width = 0, height = 0;
};

struct MemoryRegion {
    uint64_t base = 0;
    uint64_t size = 0;
    uint32_t state = 0;     // MEM_COMMIT / ...
    uint32_t type = 0;      // MEM_IMAGE / MEM_MAPPED / MEM_PRIVATE
    uint32_t protect = 0;   // PAGE_*
    std::wstring mappedFile;
    bool isRwx = false;
    bool isPrivateExec = false;
};

struct InlineHook {
    std::wstring moduleName;
    std::wstring functionName;
    uint64_t address = 0;
    std::wstring diskBytes;
    std::wstring memoryBytes;
    std::wstring kind;  // "Inline JMP Hook", "RET / AMSI-ETW 补丁", "代码修改"
};

struct TokenPrivilege {
    std::wstring name;
    bool enabled = false;
    bool enabledByDefault = false;
};

struct ProcessTokenDetail {
    std::wstring user;
    std::wstring sid;
    std::wstring integrity;
    std::wstring elevation;
    std::wstring protection;
    std::vector<TokenPrivilege> privileges;
    std::vector<std::wstring> groups;
};

Status QueryProcessModules(uint32_t pid, std::vector<ProcessModule>& out);
Status QueryProcessThreads(uint32_t pid, const std::vector<ProcessModule>& modules, std::vector<ProcessThread>& out);
Status QueryProcessHandles(uint32_t pid, std::vector<ProcessHandle>& out, size_t maxCount = 600);
Status QueryProcessWindows(uint32_t pid, std::vector<ProcessWindow>& out);
Status QueryProcessMemory(uint32_t pid, std::vector<MemoryRegion>& out, size_t maxCount = 800);
Status ScanProcessHooks(uint32_t pid, const std::vector<ProcessModule>& modules, std::vector<InlineHook>& out);
Status QueryProcessTokenDetail(uint32_t pid, ProcessTokenDetail& out);

Status SuspendThreadById(uint32_t tid);
Status ResumeThreadById(uint32_t tid);
Status TerminateThreadById(uint32_t tid);

std::wstring MemoryProtectText(uint32_t protect);
std::wstring MemoryTypeText(uint32_t type);

}  // namespace wh::sys
