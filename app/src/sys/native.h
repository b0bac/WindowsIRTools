#pragma once
#include <cstdint>
#include <vector>

#include "base/error.h"

// Thin layer over the native (ntdll) API: structures and function pointers that are not
// exposed through the Windows SDK, resolved dynamically so a Win7 target never imports
// anything newer than Win7.
namespace wh::nt {

#pragma pack(push, 8)

struct UString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct ObjAttr {
    ULONG Length;
    HANDLE RootDirectory;
    UString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

struct ClientId {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};

struct IoStatusBlock {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};

// SYSTEM_THREAD_INFORMATION (x64)
struct SysThreadInfo {
    LARGE_INTEGER KernelTime;     // 0x00
    LARGE_INTEGER UserTime;       // 0x08
    LARGE_INTEGER CreateTime;     // 0x10
    ULONG WaitTime;               // 0x18
    ULONG Padding0;               // 0x1C
    PVOID StartAddress;           // 0x20
    ClientId ClientId;            // 0x28
    LONG Priority;                // 0x38
    LONG BasePriority;            // 0x3C
    ULONG ContextSwitchCount;     // 0x40
    ULONG ThreadState;            // 0x44
    ULONG WaitReason;             // 0x48
};

// SYSTEM_PROCESS_INFORMATION (x64) - unchanged from Vista through Windows 11
struct SysProcessInfo {
    ULONG NextEntryOffset;                 // 0x00
    ULONG NumberOfThreads;                 // 0x04
    LARGE_INTEGER WorkingSetPrivateSize;   // 0x08
    ULONG HardFaultCount;                  // 0x10
    ULONG NumberOfThreadsHighWatermark;    // 0x14
    ULONGLONG CycleTime;                   // 0x18
    LARGE_INTEGER CreateTime;              // 0x20
    LARGE_INTEGER UserTime;                // 0x28
    LARGE_INTEGER KernelTime;              // 0x30
    UString ImageName;                     // 0x38
    LONG BasePriority;                     // 0x48
    ULONG Padding0;                        // 0x4C
    HANDLE UniqueProcessId;                // 0x50
    HANDLE InheritedFromUniqueProcessId;   // 0x58
    ULONG HandleCount;                     // 0x60
    ULONG SessionId;                       // 0x64
    ULONG_PTR UniqueProcessKey;            // 0x68
    SIZE_T PeakVirtualSize;                // 0x70
    SIZE_T VirtualSize;                    // 0x78
    ULONG PageFaultCount;                  // 0x80
    ULONG Padding1;                        // 0x84
    SIZE_T PeakWorkingSetSize;             // 0x88
    SIZE_T WorkingSetSize;                 // 0x90
    SIZE_T QuotaPeakPagedPoolUsage;        // 0x98
    SIZE_T QuotaPagedPoolUsage;            // 0xA0
    SIZE_T QuotaPeakNonPagedPoolUsage;     // 0xA8
    SIZE_T QuotaNonPagedPoolUsage;         // 0xB0
    SIZE_T PagefileUsage;                  // 0xB8
    SIZE_T PeakPagefileUsage;              // 0xC0
    SIZE_T PrivatePageCount;               // 0xC8
    LARGE_INTEGER ReadOperationCount;      // 0xD0
    LARGE_INTEGER WriteOperationCount;     // 0xD8
    LARGE_INTEGER OtherOperationCount;     // 0xE0
    LARGE_INTEGER ReadTransferCount;       // 0xE8
    LARGE_INTEGER WriteTransferCount;      // 0xF0
    LARGE_INTEGER OtherTransferCount;      // 0xF8
    SysThreadInfo Threads[1];              // 0x100
};

// RTL_PROCESS_MODULE_INFORMATION: what NtQuerySystemInformation(SystemModuleInformation) reports for one
// loaded kernel module. The path follows the fixed fields, so entries are sizeof() apart.
struct SysModuleEntry {
    PVOID Section;                // 0x00
    PVOID MappedBase;             // 0x08
    PVOID ImageBase;              // 0x10: 0 when the system withholds kernel addresses from this process
    ULONG ImageSize;              // 0x18
    ULONG LoadOrderIndex;         // 0x1C
    ULONG InitOrderIndex;         // 0x20
    ULONG LoadCount;              // 0x24
    USHORT OffsetToFileName;      // 0x28
    CHAR FullPathName[256];       // 0x2A
};

// The same entry on Windows 11 build 26300: LoadCount is a USHORT, so the path starts two bytes earlier.
struct SysModuleEntryShort {
    PVOID Section;                // 0x00
    PVOID MappedBase;             // 0x08
    PVOID ImageBase;              // 0x10
    ULONG ImageSize;              // 0x18
    ULONG LoadOrderIndex;         // 0x1C: not the position in the list on that build; InitOrderIndex is
    ULONG InitOrderIndex;         // 0x20
    USHORT LoadCount;             // 0x24
    USHORT OffsetToFileName;      // 0x26
    CHAR FullPathName[256];       // 0x28
};

struct SysModuleInfo {
    ULONG NumberOfModules;
    ULONG Reserved;
    SysModuleEntry Modules[1];
};

// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX (SystemExtendedHandleInformation)
struct SysHandleEntry {
    PVOID Object;                   // 0x00
    ULONG_PTR UniqueProcessId;      // 0x08
    ULONG_PTR HandleValue;          // 0x10
    ULONG GrantedAccess;            // 0x18
    USHORT CreatorBackTraceIndex;   // 0x1C
    USHORT ObjectTypeIndex;         // 0x1E
    ULONG HandleAttributes;         // 0x20
    ULONG Reserved;                 // 0x24
};

struct SysHandleInfoEx {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SysHandleEntry Handles[1];
};

// OBJECT_DIRECTORY_INFORMATION (NtQueryDirectoryObject)
struct ObjDirEntry {
    UString Name;
    UString TypeName;
};

// SYSTEM_CODEINTEGRITY_INFORMATION
struct SysCodeIntegrityInfo {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

#pragma pack(pop)

static_assert(sizeof(UString) == 0x10, "UNICODE_STRING layout");
static_assert(offsetof(SysThreadInfo, ClientId) == 0x28 && sizeof(SysThreadInfo) == 0x50, "SYSTEM_THREAD_INFORMATION layout");
static_assert(offsetof(SysProcessInfo, ImageName) == 0x38 && offsetof(SysProcessInfo, UniqueProcessId) == 0x50 &&
              offsetof(SysProcessInfo, PrivatePageCount) == 0xC8 && offsetof(SysProcessInfo, Threads) == 0x100,
              "SYSTEM_PROCESS_INFORMATION layout");
static_assert(offsetof(SysModuleEntry, FullPathName) == 0x2A && sizeof(SysModuleEntry) == 0x130,
              "RTL_PROCESS_MODULE_INFORMATION layout");
static_assert(offsetof(SysModuleEntryShort, FullPathName) == 0x28 && sizeof(SysModuleEntryShort) == 0x128,
              "RTL_PROCESS_MODULE_INFORMATION layout, Windows 11 build 26300");
static_assert(offsetof(SysModuleInfo, Modules) == 8, "RTL_PROCESS_MODULES layout");
static_assert(sizeof(SysHandleEntry) == 0x28, "SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX layout");
static_assert(sizeof(SysCodeIntegrityInfo) == 8, "SYSTEM_CODEINTEGRITY_INFORMATION layout");

enum class SysInfoClass : ULONG {
    BasicInformation = 0,
    ProcessorInformation = 1,
    PerformanceInformation = 2,
    TimeOfDayInformation = 3,
    ProcessInformation = 5,
    ModuleInformation = 11,
    HandleInformation = 16,
    ObjectInformation = 17,
    PageFileInformation = 18,
    InterruptInformation = 23,
    KernelDebuggerInformation = 35,
    FirmwareTableInformation = 76,
    BootEnvironmentInformation = 90,
    CodeIntegrityInformation = 103,
    HandleInformationEx = 64,
};

enum class ObjectInfoClass : ULONG {
    BasicInformation = 0,
    NameInformation = 1,
    TypeInformation = 2,
};

enum class ProcessInfoClass : ULONG {
    BasicInformation = 0,
    DebugPort = 7,
    SessionInformation = 24,
    Wow64Information = 26,
    ImageFileName = 27,
    ImageFileNameWin32 = 43,
    CommandLineInformation = 60,
    ProtectionInformation = 61,
};

enum class ThreadInfoClass : ULONG {
    BasicInformation = 0,
    Win32StartAddress = 9,
    IsIoPending = 16,
    HideFromDebugger = 17,
};

enum class MemoryInfoClass : ULONG {
    BasicInformation = 0,
    RegionInformation = 1,
    MappedFilenameInformation = 2,
    SectionNameInformation = 3,
};

constexpr ULONG ObjCaseInsensitive = 0x40;
constexpr ULONG DirectoryQueryAccess = 0x0001;

struct NativeApi {
    LONG(NTAPI* NtQuerySystemInformation)(ULONG infoClass, PVOID buffer, ULONG length, PULONG returnLength);
    LONG(NTAPI* NtQueryObject)(HANDLE handle, ULONG infoClass, PVOID buffer, ULONG length, PULONG returnLength);
    LONG(NTAPI* NtOpenDirectoryObject)(PHANDLE handle, ULONG desiredAccess, ObjAttr* attributes);
    LONG(NTAPI* NtQueryDirectoryObject)(HANDLE directory, PVOID buffer, ULONG length, BOOLEAN returnSingleEntry,
                                        BOOLEAN restartScan, PULONG context, PULONG returnLength);
    LONG(NTAPI* NtQueryVirtualMemory)(HANDLE process, PVOID baseAddress, ULONG infoClass, PVOID buffer, SIZE_T length,
                                      SIZE_T* returnLength);
    LONG(NTAPI* NtQueryInformationProcess)(HANDLE process, ULONG infoClass, PVOID buffer, ULONG length, PULONG returnLength);
    LONG(NTAPI* NtQueryInformationThread)(HANDLE thread, ULONG infoClass, PVOID buffer, ULONG length, PULONG returnLength);
    LONG(NTAPI* NtDuplicateObject)(HANDLE sourceProcess, HANDLE sourceHandle, HANDLE targetProcess, PHANDLE targetHandle,
                                   ULONG desiredAccess, ULONG attributes, ULONG options);
    LONG(NTAPI* NtOpenProcess)(PHANDLE process, ULONG access, ObjAttr* attributes, ClientId* clientId);
    LONG(NTAPI* NtOpenThread)(PHANDLE thread, ULONG access, ObjAttr* attributes, ClientId* clientId);
    LONG(NTAPI* NtReadVirtualMemory)(HANDLE process, PVOID baseAddress, PVOID buffer, SIZE_T size, SIZE_T* bytesRead);
    LONG(NTAPI* NtSuspendProcess)(HANDLE process);
    LONG(NTAPI* NtResumeProcess)(HANDLE process);
    LONG(NTAPI* NtSuspendThread)(HANDLE thread, PULONG previousCount);
    LONG(NTAPI* NtResumeThread)(HANDLE thread, PULONG previousCount);
    LONG(NTAPI* NtUnloadDriver)(UString* driverServiceName);
    LONG(NTAPI* NtSetSystemInformation)(ULONG infoClass, PVOID information, ULONG length);
    VOID(NTAPI* RtlInitUnicodeString)(UString* destination, PCWSTR source);
    LONG(NTAPI* RtlGetVersion)(OSVERSIONINFOEXW* version);
    ULONG(NTAPI* RtlNtStatusToDosError)(LONG status);
    LONG(NTAPI* NtClose)(HANDLE handle);
};

const NativeApi& Nt() noexcept;

inline void InitString(UString& s, PCWSTR text) noexcept {
    s.Buffer = const_cast<PWSTR>(text);
    s.Length = static_cast<USHORT>(wcslen(text) * sizeof(wchar_t));
    s.MaximumLength = s.Length + static_cast<USHORT>(sizeof(wchar_t));
}

inline void InitAttributes(ObjAttr& attributes, UString* name, ULONG flags, HANDLE rootDirectory = nullptr) noexcept {
    attributes.Length = sizeof(ObjAttr);
    attributes.RootDirectory = rootDirectory;
    attributes.ObjectName = name;
    attributes.Attributes = flags;
    attributes.SecurityDescriptor = nullptr;
    attributes.SecurityQualityOfService = nullptr;
}

// Queries a variable-size system information class into 'buffer'. Handles the
// STATUS_INFO_LENGTH_MISMATCH race by retrying with a larger buffer.
Status QuerySystemInfo(SysInfoClass infoClass, std::vector<uint8_t>& buffer, size_t initialBytes = 256 * 1024);

// Kernel build number, e.g. 7601 / 19045 / 22631.
ULONG OsBuildNumber() noexcept;

}  // namespace wh::nt
