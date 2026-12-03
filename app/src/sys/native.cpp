#include "pch.h"
#include "sys/native.h"

namespace wh::nt {

namespace {

void* NtProc(const char* name) noexcept {
    return GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
}

}  // namespace

const NativeApi& Nt() noexcept {
    static const NativeApi api = [] {
        NativeApi a{};
        a.NtQuerySystemInformation = reinterpret_cast<decltype(a.NtQuerySystemInformation)>(NtProc("NtQuerySystemInformation"));
        a.NtQueryObject = reinterpret_cast<decltype(a.NtQueryObject)>(NtProc("NtQueryObject"));
        a.NtOpenDirectoryObject = reinterpret_cast<decltype(a.NtOpenDirectoryObject)>(NtProc("NtOpenDirectoryObject"));
        a.NtQueryDirectoryObject = reinterpret_cast<decltype(a.NtQueryDirectoryObject)>(NtProc("NtQueryDirectoryObject"));
        a.NtQueryVirtualMemory = reinterpret_cast<decltype(a.NtQueryVirtualMemory)>(NtProc("NtQueryVirtualMemory"));
        a.NtQueryInformationProcess =
            reinterpret_cast<decltype(a.NtQueryInformationProcess)>(NtProc("NtQueryInformationProcess"));
        a.NtQueryInformationThread = reinterpret_cast<decltype(a.NtQueryInformationThread)>(NtProc("NtQueryInformationThread"));
        a.NtDuplicateObject = reinterpret_cast<decltype(a.NtDuplicateObject)>(NtProc("NtDuplicateObject"));
        a.NtOpenProcess = reinterpret_cast<decltype(a.NtOpenProcess)>(NtProc("NtOpenProcess"));
        a.NtOpenThread = reinterpret_cast<decltype(a.NtOpenThread)>(NtProc("NtOpenThread"));
        a.NtReadVirtualMemory = reinterpret_cast<decltype(a.NtReadVirtualMemory)>(NtProc("NtReadVirtualMemory"));
        a.NtSuspendProcess = reinterpret_cast<decltype(a.NtSuspendProcess)>(NtProc("NtSuspendProcess"));
        a.NtResumeProcess = reinterpret_cast<decltype(a.NtResumeProcess)>(NtProc("NtResumeProcess"));
        a.NtSuspendThread = reinterpret_cast<decltype(a.NtSuspendThread)>(NtProc("NtSuspendThread"));
        a.NtResumeThread = reinterpret_cast<decltype(a.NtResumeThread)>(NtProc("NtResumeThread"));
        a.NtUnloadDriver = reinterpret_cast<decltype(a.NtUnloadDriver)>(NtProc("NtUnloadDriver"));
        a.NtSetSystemInformation = reinterpret_cast<decltype(a.NtSetSystemInformation)>(NtProc("NtSetSystemInformation"));
        a.RtlInitUnicodeString = reinterpret_cast<decltype(a.RtlInitUnicodeString)>(NtProc("RtlInitUnicodeString"));
        a.RtlGetVersion = reinterpret_cast<decltype(a.RtlGetVersion)>(NtProc("RtlGetVersion"));
        a.RtlNtStatusToDosError = reinterpret_cast<decltype(a.RtlNtStatusToDosError)>(NtProc("RtlNtStatusToDosError"));
        a.NtClose = reinterpret_cast<decltype(a.NtClose)>(NtProc("NtClose"));
        return a;
    }();
    return api;
}

Status QuerySystemInfo(SysInfoClass infoClass, std::vector<uint8_t>& buffer, size_t initialBytes) {
    buffer.clear();
    const auto& api = Nt();
    if (api.NtQuerySystemInformation == nullptr) {
        return Status::FromNt(0xC0000002);  // STATUS_NOT_IMPLEMENTED
    }
    size_t size = initialBytes;
    for (int attempt = 0; attempt < 16; ++attempt) {
        buffer.resize(size);
        ULONG returned = 0;
        const LONG status = api.NtQuerySystemInformation(static_cast<ULONG>(infoClass), buffer.data(),
                                                         static_cast<ULONG>(size), &returned);
        if (status == 0) {
            if (returned > 0 && returned <= size) {
                buffer.resize(returned);
            }
            return Status::None();
        }
        if (status != 0xC0000004 /*STATUS_INFO_LENGTH_MISMATCH*/ && status != 0xC0000023 /*STATUS_BUFFER_TOO_SMALL*/) {
            return Status::FromNt(static_cast<uint32_t>(status));
        }
        size = size + size / 4 + 64 * 1024;
    }
    return Status::FromNt(0xC0000004);
}

ULONG OsBuildNumber() noexcept {
    static const ULONG build = []() -> ULONG {
        OSVERSIONINFOEXW version;
        ZeroMemory(&version, sizeof(version));
        version.dwOSVersionInfoSize = sizeof(version);
        if (Nt().RtlGetVersion != nullptr && Nt().RtlGetVersion(&version) == 0) {
            return static_cast<ULONG>(version.dwBuildNumber & 0xFFFF);
        }
        return 0u;
    }();
    return build;
}

}  // namespace wh::nt
