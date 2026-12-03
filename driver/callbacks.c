// Read-only enumeration of kernel notify callbacks:
//   - Process creation (PspCreateProcessNotifyRoutine)
//   - Thread creation  (PspCreateThreadNotifyRoutine)
//   - Image loading    (PspLoadImageNotifyRoutine)
//   - Registry         (CallbackListHead via CmUnRegisterCallback)
// Every kernel pointer is located from exported registration routines and verified via WhReadKernel.
#include "driver.h"

#define WH_MAX_EX_CALLBACK_SLOTS 64u
#define WH_MAX_REG_CALLBACKS     128u

static BOOLEAN InRange(_In_ ULONG64 addr, _In_ ULONG64 base, _In_ ULONG size) {
    return addr >= base && addr < base + size ? TRUE : FALSE;
}

static BOOLEAN IsCanonicalKernelPtr(_In_ ULONG64 addr) {
    return WhIsKernelAddress(addr) && ((addr & 0xFFFF000000000000ULL) == 0xFFFF000000000000ULL) ? TRUE : FALSE;
}

// Validates a candidate EX_CALLBACK[64] array. Returns TRUE when every non-null slot points to
// a readable EX_CALLBACK_ROUTINE_BLOCK with a readable kernel code pointer; '*nonNullCount'
// reports how many active callbacks exist.
static BOOLEAN ValidateExCallbackArray(_In_ ULONG64 arrayAddr, _In_ ULONG64 ntBase, _In_ ULONG ntSize,
                                       _Out_ PULONG nonNullCount) {
    *nonNullCount = 0;
    if (!InRange(arrayAddr, ntBase, ntSize) || (arrayAddr & 7ULL) != 0) {
        return FALSE;
    }
    ULONG64 slots[WH_MAX_EX_CALLBACK_SLOTS];
    if (!WhReadKernel(arrayAddr, slots, sizeof(slots))) {
        return FALSE;
    }
    ULONG valid = 0;
    for (ULONG i = 0; i < WH_MAX_EX_CALLBACK_SLOTS; ++i) {
        if (slots[i] == 0) {
            continue;
        }
        const ULONG64 blockAddr = slots[i] & ~0xFULL;
        if (!IsCanonicalKernelPtr(blockAddr)) {
            return FALSE;
        }
        // EX_CALLBACK_ROUTINE_BLOCK: { EX_RUNDOWN_REF RundownProtect; PVOID Function; PVOID Context; }
        ULONG64 block[3];
        if (!WhReadKernel(blockAddr, block, sizeof(block))) {
            return FALSE;
        }
        if (!IsCanonicalKernelPtr(block[1])) {
            return FALSE;
        }
        UCHAR probe = 0;
        if (!WhReadKernel(block[1], &probe, 1)) {
            return FALSE;
        }
        ++valid;
    }
    *nonNullCount = valid;
    return TRUE;
}

// Scans 'funcAddr' for LEA reg, [RIP+disp32] instructions referencing an EX_CALLBACK array.
static BOOLEAN ScanFuncForExArray(_In_ ULONG64 funcAddr, _In_ SIZE_T scanLen, _In_ ULONG64 ntBase, _In_ ULONG ntSize,
                                  _Out_ PULONG64 arrayOut, _Out_ PULONG bestNonNullOut) {
    UCHAR code[512];
    if (scanLen > sizeof(code)) {
        scanLen = sizeof(code);
    }
    if (!WhReadKernel(funcAddr, code, scanLen)) {
        return FALSE;
    }

    ULONG64 bestZeroCand = 0;
    for (SIZE_T i = 0; i + 7 <= scanLen; ++i) {
        if ((code[i] == 0x48 || code[i] == 0x4C) && code[i + 1] == 0x8D && ((code[i + 2] & 0xC7) == 0x05)) {
            LONG disp = 0;
            RtlCopyMemory(&disp, code + i + 3, sizeof(disp));
            const ULONG64 target = funcAddr + i + 7 + (LONG64)disp;
            ULONG nonNull = 0;
            if (ValidateExCallbackArray(target, ntBase, ntSize, &nonNull)) {
                if (nonNull > 0) {
                    *arrayOut = target;
                    *bestNonNullOut = nonNull;
                    return TRUE;
                }
                if (bestZeroCand == 0) {
                    bestZeroCand = target;
                }
            }
        }
    }
    if (bestZeroCand != 0) {
        *arrayOut = bestZeroCand;
        *bestNonNullOut = 0;
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN FindExCallbackArray(_In_ PCWSTR exportName, _In_ ULONG64 ntBase, _In_ ULONG ntSize,
                                   _Out_ PULONG64 arrayOut) {
    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, exportName);
    PVOID fn = MmGetSystemRoutineAddress(&sym);
    if (fn == NULL) {
        return FALSE;
    }
    const ULONG64 fnAddr = (ULONG64)(ULONG_PTR)fn;

    ULONG nonNull = 0;
    ULONG64 candidate = 0;
    ULONG64 zeroFallback = 0;

    // 1. Direct scan of the exported routine (some builds inline the helper).
    if (ScanFuncForExArray(fnAddr, 320, ntBase, ntSize, &candidate, &nonNull)) {
        if (nonNull > 0) {
            *arrayOut = candidate;
            return TRUE;
        }
        zeroFallback = candidate;
    }

    // 2. Follow CALL (E8) / JMP (E9) targets within the first 128 bytes (PsSet* -> PspSet*).
    UCHAR stub[128];
    if (WhReadKernel(fnAddr, stub, sizeof(stub))) {
        ULONG followed = 0;
        for (SIZE_T i = 0; i + 5 <= sizeof(stub) && followed < 6; ++i) {
            if (stub[i] == 0xE8 || stub[i] == 0xE9) {
                LONG rel = 0;
                RtlCopyMemory(&rel, stub + i + 1, sizeof(rel));
                const ULONG64 callee = fnAddr + i + 5 + (LONG64)rel;
                if (InRange(callee, ntBase, ntSize) && callee != fnAddr) {
                    ++followed;
                    if (ScanFuncForExArray(callee, 448, ntBase, ntSize, &candidate, &nonNull)) {
                        if (nonNull > 0) {
                            *arrayOut = candidate;
                            return TRUE;
                        }
                        if (zeroFallback == 0) {
                            zeroFallback = candidate;
                        }
                    }
                }
            }
        }
    }

    if (zeroFallback != 0) {
        *arrayOut = zeroFallback;
        return TRUE;
    }
    return FALSE;
}

static VOID DumpExCallbackArray(_In_ ULONG type, _In_ ULONG64 arrayAddr, _Inout_ WH_CALLBACK_LIST* list,
                                _In_ ULONG maxEntries) {
    ULONG64 slots[WH_MAX_EX_CALLBACK_SLOTS];
    if (!WhReadKernel(arrayAddr, slots, sizeof(slots))) {
        return;
    }
    for (ULONG i = 0; i < WH_MAX_EX_CALLBACK_SLOTS; ++i) {
        if (slots[i] == 0) {
            continue;
        }
        const ULONG64 blockAddr = slots[i] & ~0xFULL;
        ULONG64 block[3];
        if (!WhReadKernel(blockAddr, block, sizeof(block))) {
            continue;
        }
        if (!IsCanonicalKernelPtr(block[1])) {
            continue;
        }
        ++list->TotalFound;
        if (list->Count < maxEntries) {
            WH_CALLBACK_ENTRY* dst = &list->Entries[list->Count++];
            dst->Type = type;
            dst->Index = i;
            dst->CallbackAddress = block[1];
            dst->ContextAddress = block[2];
            dst->Cookie = 0;
        }
    }
}

// Validates a candidate CallbackListHead. Returns TRUE when it lies in ntoskrnl and its
// Flink/Blink are either self-referential (empty list) or form a consistent circular list.
static BOOLEAN ValidateRegListHead(_In_ ULONG64 headAddr, _In_ ULONG64 ntBase, _In_ ULONG ntSize,
                                   _Out_ PBOOLEAN nonEmptyOut) {
    *nonEmptyOut = FALSE;
    if (!InRange(headAddr, ntBase, ntSize) || (headAddr & 7ULL) != 0) {
        return FALSE;
    }
    ULONG64 head[2];  // { Flink, Blink }
    if (!WhReadKernel(headAddr, head, sizeof(head))) {
        return FALSE;
    }
    if (head[0] == headAddr && head[1] == headAddr) {
        return TRUE;  // valid empty LIST_ENTRY
    }
    if (!IsCanonicalKernelPtr(head[0]) || !IsCanonicalKernelPtr(head[1])) {
        return FALSE;
    }
    // The first node points back at the head through Blink, the last one through Flink.
    ULONG64 firstBlink = 0;
    ULONG64 lastFlink = 0;
    if (!WhReadKernel(head[0] + sizeof(ULONG64), &firstBlink, sizeof(firstBlink)) ||
        !WhReadKernel(head[1], &lastFlink, sizeof(lastFlink))) {
        return FALSE;
    }
    if (firstBlink != headAddr || lastFlink != headAddr) {
        return FALSE;
    }
    *nonEmptyOut = TRUE;
    return TRUE;
}

static BOOLEAN FindRegistryCallbackHead(_In_ ULONG64 ntBase, _In_ ULONG ntSize, _Out_ PULONG64 headOut) {
    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, L"CmUnRegisterCallback");
    PVOID fn = MmGetSystemRoutineAddress(&sym);
    if (fn == NULL) {
        return FALSE;
    }
    const ULONG64 fnAddr = (ULONG64)(ULONG_PTR)fn;
    UCHAR code[512];
    if (!WhReadKernel(fnAddr, code, sizeof(code))) {
        return FALSE;
    }

    ULONG64 emptyFallback = 0;
    for (SIZE_T i = 0; i + 7 <= sizeof(code); ++i) {
        if ((code[i] == 0x48 || code[i] == 0x4C) && code[i + 1] == 0x8D && ((code[i + 2] & 0xC7) == 0x05)) {
            LONG disp = 0;
            RtlCopyMemory(&disp, code + i + 3, sizeof(disp));
            const ULONG64 target = fnAddr + i + 7 + (LONG64)disp;
            BOOLEAN nonEmpty = FALSE;
            if (ValidateRegListHead(target, ntBase, ntSize, &nonEmpty)) {
                if (nonEmpty) {
                    *headOut = target;
                    return TRUE;
                }
                if (emptyFallback == 0) {
                    emptyFallback = target;
                }
            }
        }
    }
    if (emptyFallback != 0) {
        *headOut = emptyFallback;
        return TRUE;
    }
    return FALSE;
}

// Layout of CM_CALLBACK_CONTEXT_BLOCK (x64, Vista and later):
//   +0x00 LIST_ENTRY ListEntry   +0x10 UNICODE_STRING Altitude
//   +0x20 LARGE_INTEGER Cookie   +0x28 PVOID Context   +0x30 PEX_CALLBACK_FUNCTION Function
// The Altitude field is what tells this layout apart from anything else a stray LEA might
// point at: a short string length and a kernel pointer to the altitude text.
#define WH_REGCB_FUNCTION_NEW 0x30u
#define WH_REGCB_FUNCTION_OLD 0x28u  // pre-Vista block without Altitude

static BOOLEAN RegNodeLooksLikeAltitude(_In_reads_bytes_(0x40) const ULONG64* node) {
    const ULONG64 buffer = node[3];                       // +0x18 Altitude.Buffer
    const ULONG64 packedLengths = node[2] & 0xFFFFFFFFULL;  // +0x10 Length | MaximumLength<<16
    const USHORT length = (USHORT)(packedLengths & 0xFFFF);
    const USHORT maxLength = (USHORT)(packedLengths >> 16);
    if (length == 0 || length > 0x80 || (length & 1) != 0 || maxLength < length || maxLength > 0x82) {
        return FALSE;
    }
    if (!IsCanonicalKernelPtr(buffer) || (buffer & 1ULL) != 0) {
        return FALSE;
    }
    WCHAR sample[4];
    if (!WhReadKernel(buffer, sample, sizeof(sample))) {
        return FALSE;
    }
    return TRUE;
}

static VOID DumpRegistryCallbacks(_In_ ULONG64 headAddr, _Inout_ WH_CALLBACK_LIST* list, _In_ ULONG maxEntries) {
    ULONG64 head[2];
    if (!WhReadKernel(headAddr, head, sizeof(head))) {
        return;
    }
    ULONG64 cur = head[0];
    ULONG index = 0;
    while (cur != headAddr && IsCanonicalKernelPtr(cur) && index < WH_MAX_REG_CALLBACKS) {
        UCHAR raw[0x40];
        if (!WhReadKernel(cur, raw, sizeof(raw))) {
            break;
        }
        ULONG64 node[8];
        RtlCopyMemory(node, raw, sizeof(node));
        const ULONG64 next = node[0];
        if (next == cur) {
            break;
        }
        const ULONG functionOffset = RegNodeLooksLikeAltitude(node) ? WH_REGCB_FUNCTION_NEW : WH_REGCB_FUNCTION_OLD;
        const ULONG64 function = node[functionOffset / sizeof(ULONG64)];
        const ULONG64 context = node[(functionOffset / sizeof(ULONG64)) - 1];
        const ULONG64 cookie = node[(functionOffset / sizeof(ULONG64)) - 2];
        if (IsCanonicalKernelPtr(function)) {
            UCHAR probe[2];
            if (WhReadKernel(function, probe, sizeof(probe))) {
                ++list->TotalFound;
                if (list->Count < maxEntries) {
                    WH_CALLBACK_ENTRY* dst = &list->Entries[list->Count++];
                    dst->Type = WH_CALLBACK_REGISTRY;
                    dst->Index = index;
                    dst->CallbackAddress = function;
                    dst->ContextAddress = context;
                    dst->Cookie = cookie;
                }
            }
        }
        ++index;
        cur = next;
    }
}

_Use_decl_annotations_
NTSTATUS WhQueryCallbacks(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize,
                          PULONG_PTR information) {
    UNREFERENCED_PARAMETER(inputBuffer);
    UNREFERENCED_PARAMETER(inputSize);
    PAGED_CODE();

    if (outputSize < sizeof(WH_CALLBACK_LIST)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    ULONG64 ntBase = 0;
    ULONG ntSize = 0;
    if (!WhGetKernelRange(&ntBase, &ntSize)) {
        return STATUS_NOT_FOUND;
    }

    WH_CALLBACK_LIST* list = (WH_CALLBACK_LIST*)outputBuffer;
    RtlZeroMemory(list, sizeof(WH_CALLBACK_LIST));
    list->Size = sizeof(WH_CALLBACK_LIST);

    const ULONG maxEntries = 1 + (outputSize - (ULONG)sizeof(WH_CALLBACK_LIST)) / (ULONG)sizeof(WH_CALLBACK_ENTRY);

    ULONG64 arrayAddr = 0;
    if (FindExCallbackArray(L"PsSetCreateProcessNotifyRoutine", ntBase, ntSize, &arrayAddr)) {
        list->ProbeMask |= (1u << (WH_CALLBACK_PROCESS - 1));
        DumpExCallbackArray(WH_CALLBACK_PROCESS, arrayAddr, list, maxEntries);
    }

    arrayAddr = 0;
    if (FindExCallbackArray(L"PsSetCreateThreadNotifyRoutine", ntBase, ntSize, &arrayAddr)) {
        list->ProbeMask |= (1u << (WH_CALLBACK_THREAD - 1));
        DumpExCallbackArray(WH_CALLBACK_THREAD, arrayAddr, list, maxEntries);
    }

    arrayAddr = 0;
    if (FindExCallbackArray(L"PsSetLoadImageNotifyRoutine", ntBase, ntSize, &arrayAddr) ||
        FindExCallbackArray(L"PsSetLoadImageNotifyRoutineEx", ntBase, ntSize, &arrayAddr)) {
        list->ProbeMask |= (1u << (WH_CALLBACK_IMAGE - 1));
        DumpExCallbackArray(WH_CALLBACK_IMAGE, arrayAddr, list, maxEntries);
    }

    ULONG64 regHead = 0;
    if (FindRegistryCallbackHead(ntBase, ntSize, &regHead)) {
        list->ProbeMask |= (1u << (WH_CALLBACK_REGISTRY - 1));
        DumpRegistryCallbacks(regHead, list, maxEntries);
    }

    *information = FIELD_OFFSET(WH_CALLBACK_LIST, Entries) + (ULONG_PTR)list->Count * sizeof(WH_CALLBACK_ENTRY);
    return STATUS_SUCCESS;
}
