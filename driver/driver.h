#pragma once

// Internal definitions shared by the WinHunter driver sources.

#include <ntifs.h>
#include <wdmsec.h>

#include "whioctl.h"

#define WH_POOL_TAG 'WtnH'

#define WH_DEVICE_NAME L"\\Device\\WinHunterDrv"
#define WH_SYMLINK_NAME L"\\??\\WinHunterDrv"

// Class GUID of the control device: lets an administrator tighten its security through
// HKLM\SYSTEM\CurrentControlSet\Control\DeviceClasses\{...}\Security.
// {7D3A4C2E-6B15-4E0A-9A57-2C1E0B8DF431}
#define WH_DEVICE_CLASS_GUID_INITIALIZER                                                                    \
    {0x7d3a4c2e, 0x6b15, 0x4e0a, {0x9a, 0x57, 0x2c, 0x1e, 0x0b, 0x8d, 0xf4, 0x31}}

typedef struct _WH_DEVICE_EXTENSION {
    ULONG Reserved;
} WH_DEVICE_EXTENSION;
typedef WH_DEVICE_EXTENSION* PWH_DEVICE_EXTENSION;

// An IOCTL handler. Buffers are the METHOD_BUFFERED system buffer, already validated
// for length. Runs at PASSIVE_LEVEL in the calling thread's context.
typedef NTSTATUS (*WH_IOCTL_HANDLER)(_In_reads_bytes_opt_(inputSize) PVOID inputBuffer, _In_ ULONG inputSize,
                                     _Out_writes_bytes_(outputSize) PVOID outputBuffer, _In_ ULONG outputSize,
                                     _Out_ PULONG_PTR information);

// ---- driver.c
PVOID WhAlloc(_In_ SIZE_T size);
VOID WhFree(_In_opt_ PVOID memory);
ULONG WhBuildNumber(VOID);  // 7601, 19045, 22631, ...
BOOLEAN WhFeatureSupported(_In_ ULONG feature);

// ---- memory.c
VOID WhInitMemory(VOID);
BOOLEAN WhHasSafeCopy(VOID);  // MmCopyMemory is available (Windows 8.1+)
BOOLEAN WhIsKernelAddress(_In_ ULONG64 address);
// Copies 'size' bytes from a kernel address into 'buffer'. Returns FALSE instead of
// bugchecking when the address is stale, paged out or bogus.
BOOLEAN WhReadKernel(_In_ ULONG64 address, _Out_writes_bytes_(size) PVOID buffer, _In_ SIZE_T size);
// Resolves ntoskrnl.exe image base and SizeOfImage.
BOOLEAN WhGetKernelRange(_Out_ PULONG64 baseAddress, _Out_ PULONG imageSize);

// ---- version.c
ULONG WhQueryFeatureFlags(VOID);
NTSTATUS WhQueryVersion(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize, PULONG_PTR information);

// ---- procscan.c
NTSTATUS WhScanProcesses(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize, PULONG_PTR information);

// ---- ssdt.c
NTSTATUS WhQuerySsdt(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize, PULONG_PTR information);

// ---- callbacks.c
NTSTATUS WhQueryCallbacks(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize, PULONG_PTR information);
