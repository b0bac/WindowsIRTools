// Read-only enumeration of KeServiceDescriptorTable (SSDT) and KeServiceDescriptorTableShadow.
// Locates the tables via MSR_LSTAR (with KVA-Shadow trampoline and .text fallback) and reads
// every kernel address exclusively through WhReadKernel.
#include "driver.h"
#include <intrin.h>

#define WH_MSR_LSTAR 0xC0000082u

typedef struct _WH_KSERVICE_TABLE {
    ULONG64 ServiceTableBase;
    ULONG64 ServiceCounterTableBase;
    ULONG64 NumberOfServices;
    ULONG64 ParamTableBase;
} WH_KSERVICE_TABLE;

static BOOLEAN InRange(_In_ ULONG64 addr, _In_ ULONG64 base, _In_ ULONG size) {
    return addr >= base && addr < base + size ? TRUE : FALSE;
}

static BOOLEAN ValidateNtKsdt(_In_ ULONG64 ksdtAddr, _In_ ULONG64 ntBase, _In_ ULONG ntSize,
                              _Out_ WH_KSERVICE_TABLE* outTable) {
    if (!InRange(ksdtAddr, ntBase, ntSize) || (ksdtAddr & 7ULL) != 0) {
        return FALSE;
    }
    WH_KSERVICE_TABLE t;
    if (!WhReadKernel(ksdtAddr, &t, sizeof(t))) {
        return FALSE;
    }
    if (!InRange(t.ServiceTableBase, ntBase, ntSize)) {
        return FALSE;
    }
    if (t.NumberOfServices < 200 || t.NumberOfServices > 1500) {
        return FALSE;
    }
    if (t.ServiceCounterTableBase != 0 && !WhIsKernelAddress(t.ServiceCounterTableBase)) {
        return FALSE;
    }
    if (t.ParamTableBase != 0 && !InRange(t.ParamTableBase, ntBase, ntSize)) {
        return FALSE;
    }
    // Verify the first few entries decode to canonical kernel addresses.
    LONG sample[4];
    if (!WhReadKernel(t.ServiceTableBase, sample, sizeof(sample))) {
        return FALSE;
    }
    for (ULONG i = 0; i < 4; ++i) {
        const ULONG64 fn = t.ServiceTableBase + (LONG64)(sample[i] >> 4);
        if (!WhIsKernelAddress(fn)) {
            return FALSE;
        }
    }
    *outTable = t;
    return TRUE;
}

static BOOLEAN ScanCodeForSsdt(_In_ ULONG64 startAddr, _In_ SIZE_T maxBytes, _In_ ULONG64 ntBase, _In_ ULONG ntSize,
                               _Out_ PULONG64 ssdtAddrOut, _Out_ PULONG64 shadowAddrOut,
                               _Out_ WH_KSERVICE_TABLE* ntTableOut) {
    if (maxBytes == 0 || maxBytes > 65536) {
        return FALSE;
    }
    PUCHAR code = (PUCHAR)WhAlloc(maxBytes);
    if (code == NULL) {
        return FALSE;
    }
    BOOLEAN found = FALSE;
    if (WhReadKernel(startAddr, code, maxBytes)) {
        // KiSystemServiceRepeat pattern across Win7..Win11 x64:
        //   4C 8D 15 xx xx xx xx   lea r10, [KeServiceDescriptorTable]
        //   4C 8D 1D xx xx xx xx   lea r11, [KeServiceDescriptorTableShadow]
        for (SIZE_T i = 0; i + 16 < maxBytes; ++i) {
            if (code[i] == 0x4C && code[i + 1] == 0x8D && code[i + 2] == 0x15) {
                for (SIZE_T delta = 7; delta <= 16 && i + delta + 7 <= maxBytes; ++delta) {
                    if (code[i + delta] == 0x4C && code[i + delta + 1] == 0x8D && code[i + delta + 2] == 0x1D) {
                        LONG disp1 = 0;
                        LONG disp2 = 0;
                        RtlCopyMemory(&disp1, code + i + 3, sizeof(disp1));
                        RtlCopyMemory(&disp2, code + i + delta + 3, sizeof(disp2));
                        const ULONG64 candSsdt = startAddr + i + 7 + (LONG64)disp1;
                        const ULONG64 candShadow = startAddr + i + delta + 7 + (LONG64)disp2;
                        WH_KSERVICE_TABLE t;
                        if (InRange(candShadow, ntBase, ntSize) &&
                            ValidateNtKsdt(candSsdt, ntBase, ntSize, &t)) {
                            *ssdtAddrOut = candSsdt;
                            *shadowAddrOut = candShadow;
                            *ntTableOut = t;
                            found = TRUE;
                            break;
                        }
                    }
                }
                if (found) {
                    break;
                }
            }
        }
    }
    WhFree(code);
    return found;
}

static BOOLEAN LocateServiceTables(_In_ ULONG64 ntBase, _In_ ULONG ntSize,
                                   _Out_ PULONG64 ssdtAddrOut, _Out_ PULONG64 shadowAddrOut,
                                   _Out_ WH_KSERVICE_TABLE* ntTableOut) {
    const ULONG64 lstar = __readmsr(WH_MSR_LSTAR);
    if (!WhIsKernelAddress(lstar)) {
        return FALSE;
    }

    // 1. Direct scan from KiSystemCall64 (Win7, Win8, or systems without KVA Shadow).
    if (ScanCodeForSsdt(lstar, 2048, ntBase, ntSize, ssdtAddrOut, shadowAddrOut, ntTableOut)) {
        return TRUE;
    }

    // 2. KVA Shadow (Win10 1803+ / Win11): MSR_LSTAR points to KiSystemCall64Shadow in KVASCODE,
    // which jumps via E9 rel32 to KiSystemServiceUser inside .text.
    UCHAR stub[1024];
    if (WhReadKernel(lstar, stub, sizeof(stub))) {
        for (SIZE_T i = 0; i + 5 <= sizeof(stub); ++i) {
            if (stub[i] == 0xE9) {
                LONG rel = 0;
                RtlCopyMemory(&rel, stub + i + 1, sizeof(rel));
                const ULONG64 target = lstar + i + 5 + (LONG64)rel;
                if (InRange(target, ntBase, ntSize) && target != lstar) {
                    if (ScanCodeForSsdt(target, 2048, ntBase, ntSize, ssdtAddrOut, shadowAddrOut, ntTableOut)) {
                        return TRUE;
                    }
                }
            }
        }
    }

    // 3. Fallback: scan ntoskrnl's .text section in 16 KB chunks.
    UCHAR dos[64];
    if (!WhReadKernel(ntBase, dos, sizeof(dos)) || dos[0] != 'M' || dos[1] != 'Z') {
        return FALSE;
    }
    ULONG eLfanew = 0;
    RtlCopyMemory(&eLfanew, dos + 0x3C, sizeof(eLfanew));
    if (eLfanew < 0x40 || eLfanew > 0x1000) {
        return FALSE;
    }
    UCHAR fileHdr[24];
    if (!WhReadKernel(ntBase + eLfanew, fileHdr, sizeof(fileHdr))) {
        return FALSE;
    }
    USHORT numSections = 0;
    USHORT optSize = 0;
    RtlCopyMemory(&numSections, fileHdr + 6, sizeof(numSections));
    RtlCopyMemory(&optSize, fileHdr + 20, sizeof(optSize));
    if (numSections > 64 || optSize > 0x400) {
        return FALSE;
    }
    const ULONG64 secTable = ntBase + eLfanew + 24 + optSize;
    for (USHORT s = 0; s < numSections; ++s) {
        UCHAR sec[40];
        if (!WhReadKernel(secTable + (ULONG64)s * 40, sec, sizeof(sec))) {
            break;
        }
        // Check exact ".text" section.
        if (sec[0] == '.' && sec[1] == 't' && sec[2] == 'e' && sec[3] == 'x' && sec[4] == 't' && sec[5] == '\0') {
            ULONG virtSize = 0;
            ULONG virtAddr = 0;
            RtlCopyMemory(&virtSize, sec + 8, sizeof(virtSize));
            RtlCopyMemory(&virtAddr, sec + 12, sizeof(virtAddr));
            if (virtSize > 0x800000) {
                virtSize = 0x800000;
            }
            const SIZE_T step = 16384;
            for (ULONG off = 0; off < virtSize; off += (ULONG)(step - 32)) {
                const SIZE_T chunk = (virtSize - off > step) ? step : (SIZE_T)(virtSize - off);
                if (ScanCodeForSsdt(ntBase + virtAddr + off, chunk, ntBase, ntSize,
                                    ssdtAddrOut, shadowAddrOut, ntTableOut)) {
                    return TRUE;
                }
            }
            break;
        }
    }
    return FALSE;
}

_Use_decl_annotations_
NTSTATUS WhQuerySsdt(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize, PULONG_PTR information) {
    UNREFERENCED_PARAMETER(inputBuffer);
    UNREFERENCED_PARAMETER(inputSize);
    PAGED_CODE();

    if (outputSize < sizeof(WH_SSDT_INFO)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    ULONG64 ntBase = 0;
    ULONG ntSize = 0;
    if (!WhGetKernelRange(&ntBase, &ntSize)) {
        return STATUS_NOT_FOUND;
    }

    ULONG64 ssdtAddr = 0;
    ULONG64 shadowAddr = 0;
    WH_KSERVICE_TABLE ntTable;
    RtlZeroMemory(&ntTable, sizeof(ntTable));
    if (!LocateServiceTables(ntBase, ntSize, &ssdtAddr, &shadowAddr, &ntTable)) {
        return STATUS_NOT_FOUND;
    }

    WH_SSDT_INFO* out = (WH_SSDT_INFO*)outputBuffer;
    RtlZeroMemory(out, sizeof(WH_SSDT_INFO));
    out->Size = sizeof(WH_SSDT_INFO);
    out->TableAddress = ssdtAddr;
    out->ShadowTableAddress = shadowAddr;
    out->NtServiceBase = ntTable.ServiceTableBase;
    out->NtCount = (ULONG)ntTable.NumberOfServices;

    const ULONG maxEntries = 1 + (outputSize - (ULONG)sizeof(WH_SSDT_INFO)) / (ULONG)sizeof(WH_SSDT_ENTRY);
    ULONG written = 0;

    // 1. Read ntoskrnl SSDT entries.
    const SIZE_T ntBytes = (SIZE_T)ntTable.NumberOfServices * sizeof(LONG);
    LONG* ntRaw = (LONG*)WhAlloc(ntBytes);
    if (ntRaw == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if (WhReadKernel(ntTable.ServiceTableBase, ntRaw, ntBytes)) {
        for (ULONG i = 0; i < (ULONG)ntTable.NumberOfServices && written < maxEntries; ++i) {
            out->Entries[written].Index = i;
            out->Entries[written].Table = 0;
            out->Entries[written].ArgCount = (USHORT)(ntRaw[i] & 0xF);
            out->Entries[written].Address = ntTable.ServiceTableBase + (LONG64)(ntRaw[i] >> 4);
            ++written;
        }
    }
    WhFree(ntRaw);

    // 2. Try reading Shadow SSDT win32k table (ServiceTable[1]). Only readable from a GUI session.
    WH_KSERVICE_TABLE win32kTable;
    RtlZeroMemory(&win32kTable, sizeof(win32kTable));
    if (WhReadKernel(shadowAddr + sizeof(WH_KSERVICE_TABLE), &win32kTable, sizeof(win32kTable)) &&
        WhIsKernelAddress(win32kTable.ServiceTableBase) &&
        win32kTable.NumberOfServices >= 100 && win32kTable.NumberOfServices <= 2000) {
        const SIZE_T w32Bytes = (SIZE_T)win32kTable.NumberOfServices * sizeof(LONG);
        LONG* w32Raw = (LONG*)WhAlloc(w32Bytes);
        if (w32Raw != NULL) {
            if (WhReadKernel(win32kTable.ServiceTableBase, w32Raw, w32Bytes)) {
                out->Win32kServiceBase = win32kTable.ServiceTableBase;
                out->Win32kCount = (ULONG)win32kTable.NumberOfServices;
                for (ULONG i = 0; i < (ULONG)win32kTable.NumberOfServices && written < maxEntries; ++i) {
                    out->Entries[written].Index = 0x1000u + i;
                    out->Entries[written].Table = 1;
                    out->Entries[written].ArgCount = (USHORT)(w32Raw[i] & 0xF);
                    out->Entries[written].Address = win32kTable.ServiceTableBase + (LONG64)(w32Raw[i] >> 4);
                    ++written;
                }
            }
            WhFree(w32Raw);
        }
    }

    out->Count = written;
    *information = FIELD_OFFSET(WH_SSDT_INFO, Entries) + (ULONG_PTR)written * sizeof(WH_SSDT_ENTRY);
    return STATUS_SUCCESS;
}
