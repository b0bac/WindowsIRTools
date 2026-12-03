#include "pch.h"
#include "sys/services.h"

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/indirect.h"
#include "sys/path_util.h"
#include "sys/registry.h"

namespace wh::sys {

namespace {

constexpr uint32_t kManagedTypes = kServiceKernelDriver | kServiceFileSystemDriver | kServiceWin32OwnProcess |
                                   kServiceWin32ShareProcess | kServiceUserOwnProcess | kServiceUserShareProcess |
                                   kServicePackageProcess;

// Longest prefix of 'text' that ends in an executable extension, plus the rest.
bool SplitAtExecutable(const std::wstring& text, size_t& executableEnd) {
    static const wchar_t* const kExtensions[] = {L".exe", L".sys", L".dll", L".com", L".ocx", L".drv", L".cpl"};
    size_t best = 0;
    for (const wchar_t* extension : kExtensions) {
        const size_t position = IFind(text, extension);
        if (position == std::wstring::npos) {
            continue;
        }
        const size_t end = position + wcslen(extension);
        if (end > best && (end == text.size() || text[end] == L' ' || text[end] == L'\t')) {
            best = end;
        }
    }
    executableEnd = best;
    return best != 0;
}

}  // namespace

void NormalizeServicePath(const std::wstring& raw, std::wstring& executable, std::wstring& arguments) {
    executable.clear();
    arguments.clear();
    std::wstring text = Trim(raw);
    if (text.empty()) {
        return;
    }
    if (text[0] == L'"') {
        const size_t close = text.find(L'"', 1);
        if (close != std::wstring::npos) {
            executable = Trim(text.substr(1, close - 1));
            arguments = Trim(text.substr(close + 1));
        } else {
            executable = Trim(text.substr(1));
        }
    } else {
        size_t end = 0;
        if (SplitAtExecutable(text, end)) {
            executable = Trim(text.substr(0, end));
            arguments = Trim(text.substr(end));
        } else {
            executable = text;
        }
    }
    if (executable.empty()) {
        return;
    }
    // Environment variables and relative names: "system32\drivers\x.sys" is inside %SystemRoot%.
    wchar_t expanded[2048];
    const DWORD length = ExpandEnvironmentStringsW(executable.c_str(), expanded, _countof(expanded));
    if (length != 0 && length <= _countof(expanded)) {
        executable = expanded;
    }
    if (executable[0] == L'\\') {
        executable = paths::NtToWin32(executable);
    } else if (!(executable.size() >= 2 && executable[1] == L':')) {
        executable = paths::WindowsDirectory() + L"\\" + executable;
    }
}

bool IsDriverService(uint32_t type) noexcept {
    return (type & (kServiceKernelDriver | kServiceFileSystemDriver)) != 0;
}

const wchar_t* ServiceTypeName(uint32_t type) {
    switch (type) {
    case kServiceKernelDriver: return L"内核驱动";
    case kServiceFileSystemDriver: return L"文件系统驱动";
    case kServiceWin32OwnProcess: return L"独立进程服务";
    case kServiceWin32ShareProcess: return L"共享进程服务";
    case kServiceUserOwnProcess: return L"用户服务(独立进程)";
    case kServiceUserShareProcess: return L"用户服务(共享进程)";
    case kServicePackageProcess: return L"包服务";
    case kServiceUserOwnProcess | kServicePackageProcess: return L"用户包服务";
    case kServiceWin32OwnProcess | kServicePackageProcess: return L"包服务";
    case kServiceKernelDriver | kServiceFileSystemDriver: return L"内核/文件系统驱动";
    default: break;
    }
    static thread_local std::wstring text;
    text = Format(L"0x%X", type);
    return text.c_str();
}

const wchar_t* ServiceStateName(uint32_t state) {
    switch (state) {
    case SERVICE_STOPPED: return L"已停止";
    case SERVICE_START_PENDING: return L"正在启动";
    case SERVICE_STOP_PENDING: return L"正在停止";
    case SERVICE_RUNNING: return L"正在运行";
    case SERVICE_CONTINUE_PENDING: return L"正在继续";
    case SERVICE_PAUSE_PENDING: return L"正在暂停";
    case SERVICE_PAUSED: return L"已暂停";
    case 0: return L"SCM 未列出";
    default: return L"未知";
    }
}

const wchar_t* ServiceStartName(uint32_t startType) {
    switch (startType) {
    case SERVICE_BOOT_START: return L"启动(Boot)";
    case SERVICE_SYSTEM_START: return L"系统(System)";
    case SERVICE_AUTO_START: return L"自动";
    case SERVICE_DEMAND_START: return L"手动";
    case SERVICE_DISABLED: return L"已禁用";
    default: return L"未知";
    }
}

Status QueryServices(std::vector<ServiceEntry>& out) {
    out.clear();
    RegKey servicesKey;
    const Status openStatus = servicesKey.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services");
    if (openStatus.Failed()) {
        return openStatus;
    }

    std::unordered_map<std::wstring, size_t> index;
    index.reserve(1024);
    for (const auto& name : servicesKey.SubKeyNames()) {
        RegKey key;
        if (key.Open(servicesKey.Get(), name.c_str()).Failed()) {
            continue;
        }
        ServiceEntry entry;
        if (!key.ReadDword(L"Type", entry.type) || (entry.type & kManagedTypes) == 0) {
            continue;  // adapters, recognizers and plain subkeys are not services
        }
        entry.name = name;
        key.ReadDword(L"Start", entry.startType);
        key.ReadDword(L"ErrorControl", entry.errorControl);
        key.ReadDword(L"Tag", entry.tag);
        if (const auto value = key.ReadString(L"ImagePath")) entry.imagePathRaw = *value;
        if (const auto value = key.ReadString(L"DisplayName")) entry.displayName = ResolveIndirectString(*value);
        if (const auto value = key.ReadString(L"ObjectName")) entry.account = *value;
        if (const auto value = key.ReadString(L"Group")) entry.group = *value;
        if (const auto value = key.ReadString(L"Description")) entry.description = *value;
        entry.dependencies = key.ReadMultiString(L"DependOnService");
        uint32_t number = 0;
        entry.delayedAutoStart = key.ReadDword(L"DelayedAutoStart", number) && number != 0;
        entry.launchProtected = key.ReadDword(L"LaunchProtected", number) && number != 0;

        RegKeyInfo info;
        if (key.QueryInfo(info)) {
            entry.lastWriteTime = info.lastWriteTime;
        }
        RegKey parameters;
        if (parameters.Open(key.Get(), L"Parameters").Ok()) {
            if (const auto dll = parameters.ReadExpandedString(L"ServiceDll")) {
                entry.serviceDll = paths::NtToWin32(*dll);
            }
        }
        RegKey triggers;
        if (triggers.Open(key.Get(), L"TriggerInfo").Ok()) {
            entry.triggers = static_cast<uint32_t>(triggers.SubKeyNames().size());
        }
        NormalizeServicePath(entry.imagePathRaw, entry.imagePath, entry.arguments);
        index[entry.name] = out.size();
        out.push_back(std::move(entry));
    }

    // Live state from the service control manager.
    UniqueHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT));
    if (!manager) {
        return out.empty() ? Status::FromWin32(GetLastError()) : Status::None();
    }
    std::vector<uint8_t> buffer(256 * 1024);
    DWORD needed = 0;
    DWORD returned = 0;
    DWORD resume = 0;
    for (int attempt = 0; attempt < 8; ++attempt) {
        resume = 0;
        if (EnumServicesStatusExW(static_cast<SC_HANDLE>(manager.Get()), SC_ENUM_PROCESS_INFO, kManagedTypes, SERVICE_STATE_ALL,
                                  buffer.data(), static_cast<DWORD>(buffer.size()), &needed, &returned, &resume, nullptr) != FALSE) {
            break;
        }
        if (GetLastError() != ERROR_MORE_DATA || needed + 4096 <= buffer.size()) {
            return out.empty() ? Status::FromWin32(GetLastError()) : Status::None();
        }
        buffer.resize(needed + 4096);
    }
    const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
    for (DWORD i = 0; i < returned; ++i) {
        const auto& source = entries[i];
        if (source.lpServiceName == nullptr) {
            continue;
        }
        const std::wstring name(source.lpServiceName);
        const auto found = index.find(name);
        ServiceEntry* entry = nullptr;
        if (found != index.end()) {
            entry = &out[found->second];
        } else {
            // Known to the SCM but not to the registry as we can read it.
            entry = &out.emplace_back();
            entry->name = name;
            index[name] = out.size() - 1;
        }
        entry->listedByScm = true;
        entry->type = source.ServiceStatusProcess.dwServiceType;
        entry->state = source.ServiceStatusProcess.dwCurrentState;
        entry->processId = source.ServiceStatusProcess.dwProcessId;
        entry->exitCode = source.ServiceStatusProcess.dwWin32ExitCode;
        if (source.lpDisplayName != nullptr && entry->displayName.empty()) {
            entry->displayName = source.lpDisplayName;
        }
    }
    return Status::None();
}

std::unordered_map<std::wstring, std::vector<std::wstring>> QuerySvchostGroups() {
    std::unordered_map<std::wstring, std::vector<std::wstring>> groups;
    RegKey key;
    if (key.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost").Failed()) {
        return groups;
    }
    for (const auto& value : key.Values()) {
        if (value.type == REG_MULTI_SZ) {
            std::vector<uint8_t> data = value.data;
            data.push_back(0);  // tolerate values that lack the final terminator
            data.push_back(0);
            std::vector<std::wstring> names;
            size_t position = 0;
            while (position + sizeof(wchar_t) <= data.size()) {
                const auto* first = reinterpret_cast<const wchar_t*>(data.data() + position);
                const size_t capacity = (data.size() - position) / sizeof(wchar_t);
                const size_t length = wcsnlen(first, capacity);
                if (length == 0) {
                    break;
                }
                names.emplace_back(first, length);
                position += (length + 1) * sizeof(wchar_t);
            }
            if (!names.empty()) {
                groups[ToLower(value.name)] = std::move(names);
            }
        }
    }
    return groups;
}

std::wstring SvchostGroupOf(const std::wstring& arguments) {
    std::vector<std::wstring> parts = Split(arguments, L' ');
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        if (IEquals(parts[i], L"-k")) {
            return parts[i + 1];
        }
    }
    return std::wstring();
}

namespace {

// Opens a service and hands it to 'action'; returns the first failure.
template <typename Action>
Status WithService(const wchar_t* name, uint32_t access, Action action) {
    UniqueHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) {
        return Status::FromWin32(GetLastError());
    }
    UniqueHandle service(OpenServiceW(static_cast<SC_HANDLE>(manager.Get()), name, access));
    if (!service) {
        return Status::FromWin32(GetLastError());
    }
    return action(static_cast<SC_HANDLE>(service.Get()));
}

}  // namespace

Status StartServiceByName(const wchar_t* name) {
    return WithService(name, SERVICE_START, [](SC_HANDLE service) {
        return StartServiceW(service, 0, nullptr) ? Status::None() : Status::FromWin32(GetLastError());
    });
}

Status ControlServiceByName(const wchar_t* name, uint32_t control) {
    return WithService(name, SERVICE_STOP | SERVICE_PAUSE_CONTINUE | SERVICE_QUERY_STATUS, [control](SC_HANDLE service) {
        SERVICE_STATUS status{};
        return ControlService(service, control, &status) ? Status::None() : Status::FromWin32(GetLastError());
    });
}

Status SetServiceStartType(const wchar_t* name, uint32_t startType) {
    return WithService(name, SERVICE_CHANGE_CONFIG, [startType](SC_HANDLE service) {
        return ChangeServiceConfigW(service, SERVICE_NO_CHANGE, startType, SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr,
                                    nullptr, nullptr, nullptr)
                   ? Status::None()
                   : Status::FromWin32(GetLastError());
    });
}

Status DeleteServiceByName(const wchar_t* name) {
    return WithService(name, DELETE, [](SC_HANDLE service) {
        return DeleteService(service) ? Status::None() : Status::FromWin32(GetLastError());
    });
}

}  // namespace wh::sys
