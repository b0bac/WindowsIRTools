// Driver version and feature negotiation.
#include "driver.h"

ULONG WhQueryFeatureFlags(VOID) {
    ULONG flags = WH_FEATURE_PROCESS_SCAN | WH_FEATURE_SSDT | WH_FEATURE_CALLBACKS;
    if (WhHasSafeCopy()) {
        flags |= WH_FEATURE_MEMORY_COPY;
    }
    return flags;
}

_Use_decl_annotations_
NTSTATUS WhQueryVersion(PVOID inputBuffer, ULONG inputSize, PVOID outputBuffer, ULONG outputSize, PULONG_PTR information) {
    UNREFERENCED_PARAMETER(inputBuffer);
    UNREFERENCED_PARAMETER(inputSize);
    if (outputSize < sizeof(WH_DRIVER_VERSION_INFO)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    WH_DRIVER_VERSION_INFO* info = (WH_DRIVER_VERSION_INFO*)outputBuffer;
    info->Size = sizeof(WH_DRIVER_VERSION_INFO);
    info->DriverVersion = WH_DRIVER_VERSION;
    info->BuildNumber = WhBuildNumber();
    info->Features = WhQueryFeatureFlags();
    *information = sizeof(WH_DRIVER_VERSION_INFO);
    return STATUS_SUCCESS;
}
