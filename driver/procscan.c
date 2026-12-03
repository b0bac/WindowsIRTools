// Kernel-side process enumeration by sweeping PspCidTable through the exported
// PsLookupProcessByProcessId API. Processes hidden via ActiveProcessLinks DKOM
// remain visible here because the scheduler and handle table still reference them.
#include "driver.h"

typedef NTSTATUS (*PFN_PS_GET_PROCESS_EXIT_STATUS)(PEPROCESS Process);
typedef PUCHAR (*PFN_PS_GET_PROCESS_IMAGE_FILE_NAME)(PEPROCESS Process);
typedef HANDLE (*PFN_PS_GET_PROCESS_INHERITED_PID)(PEPROCESS Process);
typedef LONGLONG (*PFN_PS_GET_PROCESS_CREATE_TIME)(PEPROCESS Process);
typedef ULONG (*PFN_PS_GET_PROCESS_SESSION_ID)(PEPROCESS Process);
typedef BOOLEAN (*PFN_PS_IS_PROTECTED_PROCESS)(PEPROCESS Process);
typedef PVOID (*PFN_PS_GET_PROCESS_WOW64)(PEPROCESS Process);

static BOOLEAN g_resolved;
static PFN_PS_GET_PROCESS_EXIT_STATUS g_getExitStatus;
static PFN_PS_GET_PROCESS_IMAGE_FILE_NAME g_getImageName;
static PFN_PS_GET_PROCESS_INHERITED_PID g_getParentPid;
static PFN_PS_GET_PROCESS_CREATE_TIME g_getCreateTime;
static PFN_PS_GET_PROCESS_SESSION_ID g_getSessionId;
static PFN_PS_IS_PROTECTED_PROCESS g_isProtected;
static PFN_PS_GET_PROCESS_WOW64 g_getWow64;

static PVOID ResolveExport(_In_ PCWSTR name) {
    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, name);
    return MmGetSystemRoutineAddress(&sym);
}

static VOID EnsureProcessApis(VOID) {
    if (g_resolved) {
        return;
    }
    g_getExitStatus = (PFN_PS_GET_PROCESS_EXIT_STATUS)ResolveExport(L"PsGetProcessExitStatus");
    g_getImageName = (PFN_PS_GET_PROCESS_IMAGE_FILE_NAME)ResolveExport(L"PsGetProcessImageFileName");
    g_getParentPid = (PFN_PS_GET_PROCESS_INHERITED_PID)ResolveExport(L"PsGetProcessInheritedFromUniqueProcessId");
    g_getCreateTime = (PFN_PS_GET_PROCESS_CREATE_TIME)ResolveExport(L"PsGetProcessCreateTimeQuadPart");
    g_getSessionId = (PFN_PS_GET_PROCESS_SESSION_ID)ResolveExport(L"PsGetProcessSessionId");
    g_isProtected = (PFN_PS_IS_PROTECTED_PROCESS)ResolveExport(L"PsIsProtectedProcess");
    g_getWow64 = (PFN_PS_GET_PROCESS_WOW64)ResolveExport(L"PsGetProcessWow64Process");
    g_resolved = TRUE;
}

#pragma warning(push)
#pragma warning(disable : 4996)
static VOID FreeLocatedName(_In_opt_ PUNICODE_STRING name) {
    if (name != NULL) {
        ExFreePool(name);
    }
}
#pragma warning(pop)

_Use_decl_annotations_
NTSTATUS WhScanProcesses(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize, PULONG_PTR information) {
    UNREFERENCED_PARAMETER(inputBuffer);
    UNREFERENCED_PARAMETER(inputSize);
    PAGED_CODE();

    if (outputSize < sizeof(WH_PROCESS_LIST)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    EnsureProcessApis();

    WH_PROCESS_LIST* list = (WH_PROCESS_LIST*)outputBuffer;
    RtlZeroMemory(list, sizeof(WH_PROCESS_LIST));
    list->Size = sizeof(WH_PROCESS_LIST);

    const ULONG maxEntries = 1 + (outputSize - (ULONG)sizeof(WH_PROCESS_LIST)) / (ULONG)sizeof(WH_KERNEL_PROCESS_ENTRY);
    ULONG count = 0;
    ULONG totalFound = 0;

    // PIDs are multiples of 4 in PspCidTable. Sweeping up to 131072 covers 32,768 slots in a few ms.
    for (ULONG pid = 4; pid <= 131072; pid += 4) {
        PEPROCESS process = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process)) || process == NULL) {
            continue;
        }

        const NTSTATUS exitStatus = g_getExitStatus != NULL ? g_getExitStatus(process) : STATUS_PENDING;
        const BOOLEAN exiting = (exitStatus != STATUS_PENDING) ? TRUE : FALSE;

        ++totalFound;
        if (count < maxEntries) {
            WH_KERNEL_PROCESS_ENTRY* dst = &list->Entries[count];
            RtlZeroMemory(dst, sizeof(*dst));
            dst->Pid = pid;
            dst->ExitStatus = (LONG)exitStatus;
            dst->Eprocess = (ULONG64)(ULONG_PTR)process;
            if (exiting) {
                dst->Flags |= WH_PROC_FLAG_EXITING;
            }
            if (g_getParentPid != NULL) {
                dst->ParentPid = (ULONG)(ULONG_PTR)g_getParentPid(process);
            }
            if (g_getSessionId != NULL) {
                dst->SessionId = g_getSessionId(process);
            }
            if (g_getCreateTime != NULL) {
                dst->CreateTime = (ULONG64)g_getCreateTime(process);
            }
            if (g_isProtected != NULL && g_isProtected(process)) {
                dst->Flags |= WH_PROC_FLAG_PROTECTED;
            }
            if (g_getWow64 != NULL && g_getWow64(process) != NULL) {
                dst->Flags |= WH_PROC_FLAG_WOW64;
            }
            if (g_getImageName != NULL) {
                PUCHAR shortName = g_getImageName(process);
                if (shortName != NULL) {
                    UCHAR buf[16];
                    if (WhReadKernel((ULONG64)(ULONG_PTR)shortName, buf, sizeof(buf))) {
                        buf[15] = '\0';
                        RtlCopyMemory(dst->ShortName, buf, sizeof(buf));
                    }
                }
            }
            if (!exiting) {
                PUNICODE_STRING fullName = NULL;
                if (NT_SUCCESS(SeLocateProcessImageName(process, &fullName)) && fullName != NULL) {
                    if (fullName->Buffer != NULL && fullName->Length > 0) {
                        ULONG chars = fullName->Length / sizeof(WCHAR);
                        if (chars >= RTL_NUMBER_OF(dst->ImagePath)) {
                            chars = RTL_NUMBER_OF(dst->ImagePath) - 1;
                        }
                        RtlCopyMemory(dst->ImagePath, fullName->Buffer, chars * sizeof(WCHAR));
                        dst->ImagePath[chars] = L'\0';
                    }
                    FreeLocatedName(fullName);
                }
            }
            ++count;
        }

        ObDereferenceObject(process);
    }

    list->Count = count;
    list->TotalFound = totalFound;
    *information = FIELD_OFFSET(WH_PROCESS_LIST, Entries) + (ULONG_PTR)count * sizeof(WH_KERNEL_PROCESS_ENTRY);
    return STATUS_SUCCESS;
}
