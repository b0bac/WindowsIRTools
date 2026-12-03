// Safe reads of kernel memory. Nothing in this driver dereferences an address that came
// from kernel data directly: everything goes through WhReadKernel, which fails cleanly
// instead of bugchecking when an address is stale or bogus.
#include "driver.h"

#define WH_MM_COPY_MEMORY_VIRTUAL 0x2u

typedef NTSTATUS (*PFN_WH_MM_COPY_MEMORY)(PVOID targetAddress, ULONG64 sourceAddress, SIZE_T numberOfBytes, ULONG flags,
                                          PSIZE_T numberOfBytesTransferred);
typedef PVOID (*PFN_WH_RTL_PC_TO_FILE_HEADER)(PVOID pcValue, PVOID* baseOfImage);

static PFN_WH_MM_COPY_MEMORY g_mmCopyMemory;  // MmCopyMemory, Windows 8.1 and later
static ULONG64 g_ntosBase;
static ULONG g_ntosSize;

static BOOLEAN ReadPeImageSize(_In_ ULONG64 imageBase, _Out_ PULONG imageSize) {
    UCHAR dosHeader[64];
    if (!WhReadKernel(imageBase, dosHeader, sizeof(dosHeader))) {
        return FALSE;
    }
    if (dosHeader[0] != 'M' || dosHeader[1] != 'Z') {
        return FALSE;
    }
    ULONG eLfanew = 0;
    RtlCopyMemory(&eLfanew, dosHeader + 0x3C, sizeof(eLfanew));
    if (eLfanew < 0x40 || eLfanew > 0x1000) {
        return FALSE;
    }
    UCHAR ntHeader[0x60];
    if (!WhReadKernel(imageBase + eLfanew, ntHeader, sizeof(ntHeader))) {
        return FALSE;
    }
    if (ntHeader[0] != 'P' || ntHeader[1] != 'E' || ntHeader[2] != 0 || ntHeader[3] != 0) {
        return FALSE;
    }
    // OptionalHeader starts at +0x18; SizeOfImage is at OptionalHeader + 0x38 => ntHeader + 0x50.
    ULONG sizeOfImage = 0;
    RtlCopyMemory(&sizeOfImage, ntHeader + 0x50, sizeof(sizeOfImage));
    if (sizeOfImage < 0x10000 || sizeOfImage > 0x10000000) {
        return FALSE;
    }
    *imageSize = sizeOfImage;
    return TRUE;
}

VOID WhInitMemory(VOID) {
    g_mmCopyMemory = NULL;
    g_ntosBase = 0;
    g_ntosSize = 0;
    if (WhBuildNumber() >= 9600) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, L"MmCopyMemory");
        g_mmCopyMemory = (PFN_WH_MM_COPY_MEMORY)MmGetSystemRoutineAddress(&name);
    }
}

BOOLEAN WhHasSafeCopy(VOID) {
    return g_mmCopyMemory != NULL ? TRUE : FALSE;
}

BOOLEAN WhIsKernelAddress(_In_ ULONG64 address) {
    return address > (ULONG64)(ULONG_PTR)MmHighestUserAddress ? TRUE : FALSE;
}

static BOOLEAN CopyWithMdl(_In_ ULONG64 address, _Out_writes_bytes_(size) PVOID buffer, _In_ SIZE_T size) {
    PMDL mdl = IoAllocateMdl((PVOID)(ULONG_PTR)address, (ULONG)size, FALSE, FALSE, NULL);
    if (mdl == NULL) {
        return FALSE;
    }
    BOOLEAN copied = FALSE;
    __try {
        __try {
            MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
            const ULONG priority = NormalPagePriority | (WhBuildNumber() >= 9200 ? MdlMappingNoExecute : 0);
            const PVOID mapped = MmGetSystemAddressForMdlSafe(mdl, priority);
            if (mapped != NULL) {
                RtlCopyMemory(buffer, mapped, size);
                copied = TRUE;
            }
        } __finally {
            if (mdl->MdlFlags & MDL_PAGES_LOCKED) {
                MmUnlockPages(mdl);
            }
            IoFreeMdl(mdl);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        copied = FALSE;
    }
    return copied;
}

_Use_decl_annotations_
BOOLEAN WhReadKernel(ULONG64 address, PVOID buffer, SIZE_T size) {
    if (buffer == NULL || size == 0 || size > 0x7FFFFFFF) {
        return FALSE;
    }
    const ULONG64 end = address + size;
    if (address < (ULONG64)(ULONG_PTR)MmHighestUserAddress || end < address) {
        return FALSE;  // user addresses and overflow are never valid here
    }
    if (g_mmCopyMemory != NULL) {
        SIZE_T copied = 0;
        const NTSTATUS status = g_mmCopyMemory(buffer, address, size, WH_MM_COPY_MEMORY_VIRTUAL, &copied);
        return NT_SUCCESS(status) && copied == size ? TRUE : FALSE;
    }
    // Windows 7 and 8: map the pages through an MDL instead of touching them directly.
    return CopyWithMdl(address, buffer, size);
}

_Use_decl_annotations_
BOOLEAN WhGetKernelRange(PULONG64 baseAddress, PULONG imageSize) {
    if (g_ntosBase != 0 && g_ntosSize != 0) {
        *baseAddress = g_ntosBase;
        *imageSize = g_ntosSize;
        return TRUE;
    }

    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, L"NtClose");
    PVOID anchor = MmGetSystemRoutineAddress(&sym);
    if (anchor == NULL) {
        return FALSE;
    }

    PVOID foundBase = NULL;
    RtlInitUnicodeString(&sym, L"RtlPcToFileHeader");
    PFN_WH_RTL_PC_TO_FILE_HEADER pcToHeader = (PFN_WH_RTL_PC_TO_FILE_HEADER)MmGetSystemRoutineAddress(&sym);
    if (pcToHeader != NULL) {
        pcToHeader(anchor, &foundBase);
    }

    if (foundBase != NULL) {
        ULONG sz = 0;
        if (ReadPeImageSize((ULONG64)(ULONG_PTR)foundBase, &sz)) {
            g_ntosBase = (ULONG64)(ULONG_PTR)foundBase;
            g_ntosSize = sz;
            *baseAddress = g_ntosBase;
            *imageSize = g_ntosSize;
            return TRUE;
        }
    }

    // Fallback: walk downward page-by-page (up to 24 MB) from NtClose to find the MZ/PE header.
    ULONG64 page = ((ULONG64)(ULONG_PTR)anchor) & ~0xFFFULL;
    for (ULONG i = 0; i < 6144; ++i, page -= 0x1000ULL) {
        ULONG sz = 0;
        if (ReadPeImageSize(page, &sz) && (ULONG64)(ULONG_PTR)anchor < page + sz) {
            g_ntosBase = page;
            g_ntosSize = sz;
            *baseAddress = g_ntosBase;
            *imageSize = g_ntosSize;
            return TRUE;
        }
    }
    return FALSE;
}
