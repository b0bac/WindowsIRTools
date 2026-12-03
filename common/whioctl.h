// Shared contract between the WinHunter kernel driver and the user-mode application.
// Plain C so both sides include it directly. Every structure starts with a Size field:
// the driver accepts older (smaller) layouts and the application ignores extra fields,
// so the two halves can be versioned independently.
#pragma once

#ifdef _KERNEL_MODE
// CTL_CODE comes from the WDK headers (ntddk.h / ntifs.h must be included first).
#else
#ifndef CTL_CODE
#include <windows.h>
#include <winioctl.h>
#endif
#endif

#define WH_DRIVER_VERSION 0x00010100  // 1.1

#define WH_DEVICE_TYPE FILE_DEVICE_UNKNOWN
#define WH_USER_DEVICE_PATH L"\\\\.\\WinHunterDrv"

// ---- Feature flags reported by IOCTL_WH_GET_VERSION
#define WH_FEATURE_MEMORY_COPY  0x00000001u  // safe kernel reads through MmCopyMemory (Win8.1+)
#define WH_FEATURE_PROCESS_SCAN 0x00000002u  // kernel PID sweep via PsLookupProcessByProcessId
#define WH_FEATURE_SSDT         0x00000004u  // KeServiceDescriptorTable / Shadow dump
#define WH_FEATURE_CALLBACKS    0x00000008u  // Process / Thread / Image / Registry notify callbacks

// ---- Process flags (WH_KERNEL_PROCESS_ENTRY.Flags)
#define WH_PROC_FLAG_EXITING    0x00000001u
#define WH_PROC_FLAG_PROTECTED  0x00000002u
#define WH_PROC_FLAG_WOW64      0x00000004u

// ---- Callback types (WH_CALLBACK_ENTRY.Type)
#define WH_CALLBACK_PROCESS     1u
#define WH_CALLBACK_THREAD      2u
#define WH_CALLBACK_IMAGE       3u
#define WH_CALLBACK_REGISTRY    4u

#pragma pack(push, 8)

typedef struct _WH_DRIVER_VERSION_INFO {
    ULONG Size;           // sizeof(WH_DRIVER_VERSION_INFO)
    ULONG DriverVersion;  // WH_DRIVER_VERSION
    ULONG BuildNumber;    // kernel build number: 7601, 19045, 22631, ...
    ULONG Features;       // WH_FEATURE_*
} WH_DRIVER_VERSION_INFO;

typedef struct _WH_KERNEL_PROCESS_ENTRY {
    ULONG Pid;
    ULONG ParentPid;
    ULONG SessionId;
    ULONG Flags;          // WH_PROC_FLAG_*
    LONG ExitStatus;
    ULONG Reserved;
    ULONG64 CreateTime;   // FILETIME
    ULONG64 Eprocess;
    CHAR ShortName[32];   // 15-byte EPROCESS ImageFileName + NUL
    WCHAR ImagePath[260]; // NT path from SeLocateProcessImageName, empty if unavailable
} WH_KERNEL_PROCESS_ENTRY;

typedef struct _WH_PROCESS_LIST {
    ULONG Size;           // sizeof(WH_PROCESS_LIST)
    ULONG Count;          // entries written into Entries[]
    ULONG TotalFound;     // total active/found entries (may exceed Count if buffer was small)
    ULONG Reserved;
    WH_KERNEL_PROCESS_ENTRY Entries[1];
} WH_PROCESS_LIST;

typedef struct _WH_SSDT_ENTRY {
    ULONG Index;
    USHORT Table;         // 0 = ntoskrnl (SSDT), 1 = win32k (Shadow SSDT)
    USHORT ArgCount;      // stack argument count (low 4 bits on x64)
    ULONG64 Address;
} WH_SSDT_ENTRY;

typedef struct _WH_SSDT_INFO {
    ULONG Size;                 // sizeof(WH_SSDT_INFO)
    ULONG Count;                // entries written into Entries[]
    ULONG NtCount;              // total ntoskrnl SSDT entries discovered
    ULONG Win32kCount;          // total win32k Shadow SSDT entries discovered
    ULONG64 TableAddress;       // KeServiceDescriptorTable
    ULONG64 ShadowTableAddress; // KeServiceDescriptorTableShadow
    ULONG64 NtServiceBase;      // KiServiceTable
    ULONG64 Win32kServiceBase;  // W32pServiceTable (0 if unavailable)
    WH_SSDT_ENTRY Entries[1];
} WH_SSDT_INFO;

typedef struct _WH_CALLBACK_ENTRY {
    ULONG Type;           // WH_CALLBACK_*
    ULONG Index;          // slot index or list position
    ULONG64 CallbackAddress;
    ULONG64 ContextAddress;
    ULONG64 Cookie;       // registry callback cookie (0 for non-registry)
} WH_CALLBACK_ENTRY;

typedef struct _WH_CALLBACK_LIST {
    ULONG Size;           // sizeof(WH_CALLBACK_LIST)
    ULONG Count;          // entries written into Entries[]
    ULONG TotalFound;     // total callbacks discovered
    ULONG ProbeMask;      // bit (Type-1) set when that table was successfully located
    WH_CALLBACK_ENTRY Entries[1];
} WH_CALLBACK_LIST;

#pragma pack(pop)

// All requests use METHOD_BUFFERED and are rejected unless the caller is an administrator.
#define IOCTL_WH_GET_VERSION     CTL_CODE(WH_DEVICE_TYPE, 0x000, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_WH_SCAN_PROCESSES  CTL_CODE(WH_DEVICE_TYPE, 0x001, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_WH_QUERY_SSDT      CTL_CODE(WH_DEVICE_TYPE, 0x002, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_WH_QUERY_CALLBACKS CTL_CODE(WH_DEVICE_TYPE, 0x003, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
