// WinHunter kernel driver: control device, dispatch and access control.
//
// The driver only *reads* kernel state (service tables, callback lists, driver objects)
// and performs a few explicitly requested operations. It never patches anything, so it
// stays compatible with PatchGuard and Hyper-V-protected code integrity.
#include "driver.h"

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD DriverUnload;

DRIVER_DISPATCH DispatchUnsupported;
DRIVER_DISPATCH DispatchCreate;
DRIVER_DISPATCH DispatchClose;
DRIVER_DISPATCH DispatchDeviceControl;

static PDEVICE_OBJECT g_deviceObject;

typedef struct _WH_IOCTL_ENTRY {
    ULONG Code;
    WH_IOCTL_HANDLER Handler;
} WH_IOCTL_ENTRY;

static const WH_IOCTL_ENTRY g_handlers[] = {
    {IOCTL_WH_GET_VERSION, WhQueryVersion},
    {IOCTL_WH_SCAN_PROCESSES, WhScanProcesses},
    {IOCTL_WH_QUERY_SSDT, WhQuerySsdt},
    {IOCTL_WH_QUERY_CALLBACKS, WhQueryCallbacks},
};

// The WDK marks ExAllocatePoolWithTag as deprecated in favour of ExAllocatePool2, which does
// not exist before Windows 10 version 2004; this driver has to run on Windows 7.
#pragma warning(push)
#pragma warning(disable : 4996)
PVOID WhAlloc(_In_ SIZE_T size) {
    POOL_TYPE poolType = WhBuildNumber() >= 9200 ? NonPagedPoolNx : NonPagedPool;  // NX on Windows 8+
    return ExAllocatePoolWithTag(poolType, size, WH_POOL_TAG);
}

VOID WhFree(_In_opt_ PVOID memory) {
    if (memory != NULL) {
        ExFreePoolWithTag(memory, WH_POOL_TAG);
    }
}
#pragma warning(pop)

static ULONG g_buildNumber;

ULONG WhBuildNumber(VOID) {
    if (g_buildNumber == 0) {
        RTL_OSVERSIONINFOW version;
        RtlZeroMemory(&version, sizeof(version));
        version.dwOSVersionInfoSize = sizeof(version);
        if (!NT_SUCCESS(RtlGetVersion(&version)) || version.dwBuildNumber == 0) {
            version.dwBuildNumber = 7601;  // assume the oldest supported system
        }
        g_buildNumber = version.dwBuildNumber;
    }
    return g_buildNumber;
}

BOOLEAN WhFeatureSupported(_In_ ULONG feature) {
    return (WhQueryFeatureFlags() & feature) != 0 ? TRUE : FALSE;
}

static NTSTATUS CompleteRequest(_In_ PIRP irp, _In_ NTSTATUS status, _In_ ULONG_PTR information) {
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

// Opens are limited to administrators. The device DACL already enforces this; the token
// check keeps it true even if the device inherited a different security descriptor.
static BOOLEAN IsCallerAdministrator(_In_ PIRP irp) {
    PACCESS_TOKEN token = NULL;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    const PIO_SECURITY_CONTEXT securityContext = stack->Parameters.Create.SecurityContext;
    if (securityContext != NULL && securityContext->AccessState != NULL) {
        // The token the I/O manager runs the access check against (impersonation or primary).
        token = SeQuerySubjectContextToken(&securityContext->AccessState->SubjectSecurityContext);
    }
    if (token != NULL) {
        return SeTokenIsAdmin(token) ? TRUE : FALSE;
    }
    token = PsReferencePrimaryToken(PsGetCurrentProcess());
    const BOOLEAN administrator = token != NULL && SeTokenIsAdmin(token) ? TRUE : FALSE;
    if (token != NULL) {
        PsDereferencePrimaryToken(token);
    }
    return administrator;
}

_Use_decl_annotations_
NTSTATUS DispatchCreate(PDEVICE_OBJECT deviceObject, PIRP irp) {
    UNREFERENCED_PARAMETER(deviceObject);
    NTSTATUS status = STATUS_SUCCESS;
    if (irp->RequestorMode != KernelMode && !IsCallerAdministrator(irp)) {
        status = STATUS_ACCESS_DENIED;
    }
    return CompleteRequest(irp, status, 0);
}

_Use_decl_annotations_
NTSTATUS DispatchClose(PDEVICE_OBJECT deviceObject, PIRP irp) {
    UNREFERENCED_PARAMETER(deviceObject);
    return CompleteRequest(irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT deviceObject, PIRP irp) {
    UNREFERENCED_PARAMETER(deviceObject);
    const PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    const ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG_PTR information = 0;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    for (SIZE_T i = 0; i < sizeof(g_handlers) / sizeof(g_handlers[0]); ++i) {
        if (g_handlers[i].Code == code) {
            // METHOD_BUFFERED: one system buffer holds the input and receives the output.
            PVOID buffer = irp->AssociatedIrp.SystemBuffer;
            const ULONG inputSize = stack->Parameters.DeviceIoControl.InputBufferLength;
            const ULONG outputSize = stack->Parameters.DeviceIoControl.OutputBufferLength;
            if ((inputSize != 0 && buffer == NULL) || (outputSize != 0 && buffer == NULL)) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                __try {
                    status = g_handlers[i].Handler(inputSize != 0 ? buffer : NULL, inputSize, outputSize != 0 ? buffer : NULL,
                                                   outputSize, &information);
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    // A handler tripping over inconsistent kernel data must not bugcheck the system.
                    status = GetExceptionCode();
                    information = 0;
                }
            }
            break;
        }
    }
    return CompleteRequest(irp, status, information);
}

_Use_decl_annotations_
NTSTATUS DispatchUnsupported(PDEVICE_OBJECT deviceObject, PIRP irp) {
    UNREFERENCED_PARAMETER(deviceObject);
    return CompleteRequest(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

_Use_decl_annotations_
VOID DriverUnload(PDRIVER_OBJECT driverObject) {
    PAGED_CODE();
    UNICODE_STRING symlink;
    RtlInitUnicodeString(&symlink, WH_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symlink);
    if (g_deviceObject != NULL) {
        IoDeleteDevice(g_deviceObject);
        g_deviceObject = NULL;
    }
    UNREFERENCED_PARAMETER(driverObject);
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath) {
    PAGED_CODE();
    UNREFERENCED_PARAMETER(registryPath);

    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i) {
        driverObject->MajorFunction[i] = DispatchUnsupported;
    }
    driverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
    driverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchClose;
    driverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    driverObject->DriverUnload = DriverUnload;

    WhInitMemory();

    UNICODE_STRING deviceName;
    RtlInitUnicodeString(&deviceName, WH_DEVICE_NAME);
    UNICODE_STRING sddl;
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");  // SYSTEM and Administrators only
    static const GUID deviceClassGuid = WH_DEVICE_CLASS_GUID_INITIALIZER;
    PDEVICE_OBJECT deviceObject = NULL;
    NTSTATUS status = IoCreateDeviceSecure(driverObject, sizeof(WH_DEVICE_EXTENSION), &deviceName, FILE_DEVICE_UNKNOWN,
                                           FILE_DEVICE_SECURE_OPEN, FALSE, &sddl, &deviceClassGuid, &deviceObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    UNICODE_STRING symlink;
    RtlInitUnicodeString(&symlink, WH_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&symlink, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(deviceObject);
        return status;
    }
    g_deviceObject = deviceObject;
    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
