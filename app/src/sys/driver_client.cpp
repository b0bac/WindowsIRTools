#include "pch.h"
#include "sys/driver_client.h"

#include <winioctl.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/kernel.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "whioctl.h"

namespace wh::sys {

namespace {

constexpr const wchar_t* kDriverServiceName = L"WinHunterDrv";
constexpr const wchar_t* kDriverDisplayName = L"WinHunter Kernel Inspection Driver";

struct ScHandleDeleter {
    void operator()(SC_HANDLE h) const noexcept {
        if (h != nullptr) {
            CloseServiceHandle(h);
        }
    }
};
using UniqueScHandle = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, ScHandleDeleter>;

bool ResolveModuleForAddress(const std::vector<KernelModule>& modules, uint64_t address,
                             std::wstring& modName, std::wstring& modPath, uint64_t& offset) {
    for (const auto& m : modules) {
        if (m.base != 0 && m.size != 0 && address >= m.base && address < m.base + m.size) {
            modName = m.name;
            modPath = m.path;
            offset = address - m.base;
            return true;
        }
    }
    return false;
}

bool IsExpectedNtKernelModule(const std::wstring& name) {
    const std::wstring lower = ToLower(name);
    return lower == L"ntoskrnl.exe" || lower == L"ntkrnlpa.exe" || lower == L"ntkrnlmp.exe" ||
           lower == L"ntkrpamp.exe";
}

bool IsExpectedWin32kModule(const std::wstring& name) {
    const std::wstring lower = ToLower(name);
    return IStartsWith(lower, L"win32k");
}

std::wstring CallbackTypeLabel(uint32_t type) {
    switch (type) {
        case WH_CALLBACK_PROCESS: return L"进程创建回调";
        case WH_CALLBACK_THREAD: return L"线程创建回调";
        case WH_CALLBACK_IMAGE: return L"映像加载回调";
        case WH_CALLBACK_REGISTRY: return L"注册表回调";
        default: return Format(L"类型 %u", type);
    }
}

bool IsSignatureRejectionError(DWORD err) noexcept {
    return err == ERROR_INVALID_IMAGE_HASH || err == ERROR_DRIVER_BLOCKED ||
           err == ERROR_TRUST_FAILURE || err == CRYPT_E_NO_REVOCATION_CHECK ||
           err == static_cast<DWORD>(CERT_E_UNTRUSTEDROOT) ||
           err == static_cast<DWORD>(TRUST_E_NOSIGNATURE);
}

}  // namespace

DriverClient& DriverClient::Get() {
    static DriverClient instance;
    return instance;
}

DriverClient::~DriverClient() {
    std::lock_guard<std::mutex> lock(mutex_);
    CloseHandleLocked();
    if (ownedService_) {
        UniqueScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (scm) {
            UniqueScHandle svc(OpenServiceW(scm.get(), kDriverServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS));
            if (svc) {
                SERVICE_STATUS st{};
                ControlService(svc.get(), SERVICE_CONTROL_STOP, &st);
                DeleteService(svc.get());
            }
        }
        if (!extractedPath_.empty()) {
            DeleteFileW(extractedPath_.c_str());
            extractedPath_.clear();
        }
        ownedService_ = false;
    }
}

void DriverClient::CloseHandleLocked() noexcept {
    if (device_ != INVALID_HANDLE_VALUE) {
        CloseHandle(device_);
        device_ = INVALID_HANDLE_VALUE;
    }
    info_.loaded = false;
}

bool DriverClient::EmbeddedDriverPresent(size_t* sizeBytes) const {
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_WH_DRIVER), RT_RCDATA);
    if (res == nullptr) {
        return false;
    }
    const DWORD sz = SizeofResource(nullptr, res);
    if (sz < 512) {
        return false;
    }
    HGLOBAL loaded = LoadResource(nullptr, res);
    if (loaded == nullptr) {
        return false;
    }
    const auto* bytes = static_cast<const uint8_t*>(LockResource(loaded));
    if (bytes == nullptr || bytes[0] != 'M' || bytes[1] != 'Z') {
        return false;
    }
    if (sizeBytes != nullptr) {
        *sizeBytes = sz;
    }
    return true;
}

bool DriverClient::TryOpenExistingLocked() {
    if (device_ != INVALID_HANDLE_VALUE) {
        return true;
    }
    HANDLE h = CreateFileW(WH_USER_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    device_ = h;
    WH_DRIVER_VERSION_INFO ver{};
    uint32_t ret = 0;
    if (DeviceIoLocked(IOCTL_WH_GET_VERSION, nullptr, 0, &ver, sizeof(ver), ret).Ok() &&
        ret >= sizeof(WH_DRIVER_VERSION_INFO)) {
        info_.loaded = true;
        info_.driverVersion = ver.DriverVersion;
        info_.buildNumber = ver.BuildNumber;
        info_.features = ver.Features;
        info_.sysPath = extractedPath_;
        return true;
    }
    CloseHandleLocked();
    return false;
}

bool DriverClient::IsLoaded() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (device_ != INVALID_HANDLE_VALUE) {
        return true;
    }
    return TryOpenExistingLocked();
}

DriverInfo DriverClient::Info() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (device_ == INVALID_HANDLE_VALUE) {
        TryOpenExistingLocked();
    }
    return info_;
}

std::wstring DriverClient::StatusBadge() {
    const DriverInfo i = Info();
    if (!i.loaded) {
        return L"驱动：未加载";
    }
    return Format(L"驱动：已加载 (v%u.%u)", (i.driverVersion >> 16) & 0xFFu, (i.driverVersion >> 8) & 0xFFu);
}

Status DriverClient::DeviceIoLocked(uint32_t ioctl, const void* inBuf, uint32_t inSize,
                                    void* outBuf, uint32_t outSize, uint32_t& bytesReturned) {
    bytesReturned = 0;
    if (device_ == INVALID_HANDLE_VALUE) {
        return Status::FromWin32(ERROR_DEVICE_NOT_CONNECTED);
    }
    DWORD ret = 0;
    if (!DeviceIoControl(device_, ioctl, const_cast<void*>(inBuf), inSize, outBuf, outSize, &ret, nullptr)) {
        return Status::FromWin32(GetLastError());
    }
    bytesReturned = ret;
    return Status::None();
}

Status DriverClient::Load(std::wstring& detail) {
    detail.clear();
    std::lock_guard<std::mutex> lock(mutex_);

    if (TryOpenExistingLocked()) {
        detail = Format(L"内核驱动已处于加载状态（内核 Build %u）。", info_.buildNumber);
        return Status::None();
    }

    // 1. Extract embedded WinHunterDrv.sys from resource IDR_WH_DRIVER.
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_WH_DRIVER), RT_RCDATA);
    if (res == nullptr) {
        detail = L"可执行文件中未找到内嵌驱动资源 (IDR_WH_DRIVER)。";
        return Status::FromWin32(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    const DWORD sysSize = SizeofResource(nullptr, res);
    HGLOBAL resHandle = LoadResource(nullptr, res);
    const void* sysData = resHandle != nullptr ? LockResource(resHandle) : nullptr;
    if (sysData == nullptr || sysSize < 512) {
        detail = L"内嵌驱动资源无效。";
        return Status::FromWin32(ERROR_INVALID_DATA);
    }

    wchar_t tempDir[MAX_PATH];
    const DWORD dirLen = GetTempPathW(_countof(tempDir), tempDir);
    if (dirLen == 0 || dirLen >= _countof(tempDir)) {
        detail = L"无法获取临时目录以释放内核驱动。";
        return Status::FromWin32(GetLastError());
    }
    const std::wstring sysPath = Format(L"%lsWinHunterDrv_%u.sys", tempDir, GetCurrentProcessId());
    {
        HANDLE raw = CreateFileW(sysPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            detail = Format(L"无法释放驱动文件到 %ls：%ls", sysPath.c_str(), Status::FromWin32(err).Message().c_str());
            return Status::FromWin32(err);
        }
        const UniqueHandle f(raw);
        DWORD written = 0;
        if (!WriteFile(f.Get(), sysData, sysSize, &written, nullptr) || written != sysSize) {
            const DWORD err = GetLastError();
            detail = Format(L"写入驱动文件失败：%ls", Status::FromWin32(err).Message().c_str());
            return Status::FromWin32(err);
        }
    }

    // 2. Create / update the kernel driver service via SCM.
    UniqueScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE));
    if (!scm) {
        const DWORD err = GetLastError();
        DeleteFileW(sysPath.c_str());
        if (err == ERROR_ACCESS_DENIED) {
            detail = L"加载内核驱动需要管理员权限。请通过「文件 → 以管理员身份重启…」提权后再加载驱动。";
        } else {
            detail = Format(L"打开服务控制管理器失败：%ls", Status::FromWin32(err).Message().c_str());
        }
        return Status::FromWin32(err);
    }

    UniqueScHandle svc(CreateServiceW(scm.get(), kDriverServiceName, kDriverDisplayName,
                                      SERVICE_START | SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE | SERVICE_QUERY_STATUS,
                                      SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                      sysPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr));
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc.reset(OpenServiceW(scm.get(), kDriverServiceName,
                               SERVICE_START | SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE | SERVICE_QUERY_STATUS));
        if (svc) {
            ChangeServiceConfigW(svc.get(), SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                 sysPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, kDriverDisplayName);
        }
    }
    if (!svc) {
        const DWORD err = GetLastError();
        DeleteFileW(sysPath.c_str());
        detail = Format(L"创建驱动服务失败：%ls", Status::FromWin32(err).Message().c_str());
        return Status::FromWin32(err);
    }

    // 3. Start the driver service.
    if (!StartServiceW(svc.get(), 0, nullptr)) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            DeleteService(svc.get());
            DeleteFileW(sysPath.c_str());
            if (IsSignatureRejectionError(err)) {
                detail = Format(
                    L"系统拒绝加载内核驱动（错误 %lu：%ls）。\r\n\r\n"
                    L"原因：当前系统开启了驱动程序强制签名，而 WinHunterDrv.sys 使用测试证书签名。\r\n"
                    L"解决步骤：\r\n"
                    L"  1. 在 BIOS/UEFI 中关闭 Secure Boot；\r\n"
                    L"  2. 打开菜单「驱动 → 测试签名设置…」，导入测试证书并启用测试签名；\r\n"
                    L"  3. 重启电脑，再加载驱动。\r\n"
                    L"排查结束后，在同一对话框中关闭测试签名并删除测试证书。\r\n\r\n"
                    L"（注：未加载驱动时，除 SSDT / 内核回调 / DKOM 隐藏进程外，全部用户态应急功能均可正常使用。）",
                    err, Status::FromWin32(err).Message().c_str());
            } else {
                detail = Format(L"启动内核驱动服务失败（错误 %lu）：%ls", err, Status::FromWin32(err).Message().c_str());
            }
            return Status::FromWin32(err);
        }
    }

    extractedPath_ = sysPath;
    ownedService_ = true;

    if (!TryOpenExistingLocked()) {
        const DWORD err = GetLastError();
        detail = Format(L"驱动已启动但无法打开控制设备 %ls：%ls", WH_USER_DEVICE_PATH,
                        Status::FromWin32(err).Message().c_str());
        return Status::FromWin32(err);
    }

    detail = Format(L"内核驱动加载成功（版本 %u.%u，内核 Build %u）。",
                    (info_.driverVersion >> 16) & 0xFFu, (info_.driverVersion >> 8) & 0xFFu, info_.buildNumber);
    return Status::None();
}

Status DriverClient::Unload() {
    std::lock_guard<std::mutex> lock(mutex_);
    CloseHandleLocked();

    UniqueScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
        return Status::FromWin32(GetLastError());
    }
    UniqueScHandle svc(OpenServiceW(scm.get(), kDriverServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS));
    if (!svc) {
        const DWORD err = GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            if (!extractedPath_.empty()) {
                DeleteFileW(extractedPath_.c_str());
                extractedPath_.clear();
            }
            ownedService_ = false;
            return Status::None();
        }
        return Status::FromWin32(err);
    }

    SERVICE_STATUS st{};
    ControlService(svc.get(), SERVICE_CONTROL_STOP, &st);
    for (int i = 0; i < 30; ++i) {
        if (!QueryServiceStatus(svc.get(), &st) || st.dwCurrentState == SERVICE_STOPPED) {
            break;
        }
        Sleep(100);
    }
    const bool deleted = DeleteService(svc.get()) != FALSE || GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE;
    const DWORD delErr = deleted ? ERROR_SUCCESS : GetLastError();

    if (!extractedPath_.empty()) {
        DeleteFileW(extractedPath_.c_str());
        extractedPath_.clear();
    }
    ownedService_ = false;
    return delErr == ERROR_SUCCESS ? Status::None() : Status::FromWin32(delErr);
}

Status DriverClient::QueryKernelProcesses(std::vector<KernelProcessInfo>& out) {
    out.clear();
    std::vector<uint8_t> buf(sizeof(WH_PROCESS_LIST) + 2048 * sizeof(WH_KERNEL_PROCESS_ENTRY));
    uint32_t ret = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!TryOpenExistingLocked()) {
            return Status::FromWin32(ERROR_DEVICE_NOT_CONNECTED);
        }
        Status st = DeviceIoLocked(IOCTL_WH_SCAN_PROCESSES, nullptr, 0,
                                   buf.data(), static_cast<uint32_t>(buf.size()), ret);
        if (st.Failed()) {
            return st;
        }
    }
    if (ret < FIELD_OFFSET(WH_PROCESS_LIST, Entries)) {
        return Status::FromWin32(ERROR_INVALID_DATA);
    }

    // Collect user-mode process PIDs for DKOM hidden-process comparison.
    std::vector<ProcessSnapshot> umProcs;
    QueryProcessSnapshot(umProcs);
    std::unordered_map<uint32_t, bool> umPids;
    umPids.reserve(umProcs.size());
    for (const auto& p : umProcs) {
        umPids[static_cast<uint32_t>(reinterpret_cast<uintptr_t>(p.pid))] = true;
    }

    const auto* list = reinterpret_cast<const WH_PROCESS_LIST*>(buf.data());
    const uint32_t maxBySize =
        (ret - static_cast<uint32_t>(FIELD_OFFSET(WH_PROCESS_LIST, Entries))) / sizeof(WH_KERNEL_PROCESS_ENTRY);
    const uint32_t count = (std::min)(static_cast<uint32_t>(list->Count), maxBySize);
    out.reserve(count);

    for (uint32_t i = 0; i < count; ++i) {
        const auto& src = list->Entries[i];
        KernelProcessInfo info;
        info.pid = src.Pid;
        info.parentPid = src.ParentPid;
        info.sessionId = src.SessionId;
        info.flags = src.Flags;
        info.exitStatus = src.ExitStatus;
        info.createTime = src.CreateTime;
        info.eprocess = src.Eprocess;
        info.exiting = (src.Flags & WH_PROC_FLAG_EXITING) != 0;
        info.protectedProcess = (src.Flags & WH_PROC_FLAG_PROTECTED) != 0;
        info.wow64 = (src.Flags & WH_PROC_FLAG_WOW64) != 0;

        const size_t nameLen = strnlen(src.ShortName, sizeof(src.ShortName));
        info.name = Utf8ToWide(std::string(src.ShortName, nameLen));

        const size_t pathLen = wcsnlen(src.ImagePath, _countof(src.ImagePath));
        if (pathLen > 0) {
            info.path = paths::NtToWin32(std::wstring(src.ImagePath, pathLen));
            if (info.name.empty()) {
                info.name = paths::FileName(info.path);
            }
        }
        if (info.pid == 4 && info.name.empty()) {
            info.name = L"System";
        }
        info.hiddenFromUserMode = !info.exiting && (umPids.find(info.pid) == umPids.end());
        out.push_back(std::move(info));
    }
    return Status::None();
}

std::unordered_map<uint32_t, std::wstring> DriverClient::BuildNtSyscallTable() {
    std::unordered_map<uint32_t, std::wstring> table;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return table;
    }
    const auto* base = reinterpret_cast<const uint8_t*>(ntdll);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return table;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return table;
    }
    const auto& expDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir.VirtualAddress == 0 || expDir.Size == 0) {
        return table;
    }
    const auto* exports = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expDir.VirtualAddress);
    const auto* names = reinterpret_cast<const uint32_t*>(base + exports->AddressOfNames);
    const auto* ordinals = reinterpret_cast<const uint16_t*>(base + exports->AddressOfNameOrdinals);
    const auto* funcs = reinterpret_cast<const uint32_t*>(base + exports->AddressOfFunctions);

    for (uint32_t i = 0; i < exports->NumberOfNames; ++i) {
        const char* name = reinterpret_cast<const char*>(base + names[i]);
        if (name[0] != 'N' || name[1] != 't' || (name[2] == 'd' && name[3] == 'l')) {
            continue;
        }
        const uint32_t rva = funcs[ordinals[i]];
        if (rva == 0 || (rva >= expDir.VirtualAddress && rva < expDir.VirtualAddress + expDir.Size)) {
            continue;  // forwarded export
        }
        const uint8_t* stub = base + rva;
        // Standard x64 syscall stub:
        //   4C 8B D1           mov r10, rcx
        //   B8 xx xx 00 00     mov eax, <syscallNumber>
        if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8 &&
            stub[6] == 0x00 && stub[7] == 0x00) {
            const uint32_t ssn = static_cast<uint32_t>(stub[4]) | (static_cast<uint32_t>(stub[5]) << 8);
            if (ssn < 0x1000) {
                table[ssn] = Utf8ToWide(name);
            }
        }
    }
    return table;
}

Status DriverClient::QuerySsdt(SsdtSnapshot& out) {
    out = SsdtSnapshot{};
    std::vector<uint8_t> buf(sizeof(WH_SSDT_INFO) + 3200 * sizeof(WH_SSDT_ENTRY));
    uint32_t ret = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!TryOpenExistingLocked()) {
            return Status::FromWin32(ERROR_DEVICE_NOT_CONNECTED);
        }
        Status st = DeviceIoLocked(IOCTL_WH_QUERY_SSDT, nullptr, 0,
                                   buf.data(), static_cast<uint32_t>(buf.size()), ret);
        if (st.Failed()) {
            return st;
        }
    }
    if (ret < FIELD_OFFSET(WH_SSDT_INFO, Entries)) {
        return Status::FromWin32(ERROR_INVALID_DATA);
    }

    std::vector<KernelModule> modules;
    QueryKernelModules(modules);
    const auto ntNames = BuildNtSyscallTable();

    const auto* info = reinterpret_cast<const WH_SSDT_INFO*>(buf.data());
    out.tableAddress = info->TableAddress;
    out.shadowTableAddress = info->ShadowTableAddress;
    out.ntServiceBase = info->NtServiceBase;
    out.win32kServiceBase = info->Win32kServiceBase;
    out.ntCount = info->NtCount;
    out.win32kCount = info->Win32kCount;

    const uint32_t maxBySize =
        (ret - static_cast<uint32_t>(FIELD_OFFSET(WH_SSDT_INFO, Entries))) / sizeof(WH_SSDT_ENTRY);
    const uint32_t count = (std::min)(static_cast<uint32_t>(info->Count), maxBySize);
    out.entries.reserve(count);

    for (uint32_t i = 0; i < count; ++i) {
        const auto& src = info->Entries[i];
        SsdtEntryInfo e;
        e.index = src.Index;
        e.table = src.Table;
        e.argCount = src.ArgCount;
        e.address = src.Address;
        if (src.Table == 0) {
            const auto it = ntNames.find(src.Index);
            e.syscallName = (it != ntNames.end()) ? it->second : Format(L"NtService_0x%03X", src.Index);
        } else {
            e.syscallName = Format(L"Win32k_0x%04X", src.Index);
        }
        if (ResolveModuleForAddress(modules, e.address, e.moduleName, e.modulePath, e.moduleOffset)) {
            e.hooked = (src.Table == 0) ? !IsExpectedNtKernelModule(e.moduleName)
                                        : !IsExpectedWin32kModule(e.moduleName);
        } else {
            e.unbacked = true;
            e.hooked = true;
            e.moduleName = L"<未归属模块>";
        }
        out.entries.push_back(std::move(e));
    }
    return Status::None();
}

Status DriverClient::QueryCallbacks(std::vector<KernelCallbackInfo>& out, uint32_t& probeMask) {
    out.clear();
    probeMask = 0;
    std::vector<uint8_t> buf(sizeof(WH_CALLBACK_LIST) + 512 * sizeof(WH_CALLBACK_ENTRY));
    uint32_t ret = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!TryOpenExistingLocked()) {
            return Status::FromWin32(ERROR_DEVICE_NOT_CONNECTED);
        }
        Status st = DeviceIoLocked(IOCTL_WH_QUERY_CALLBACKS, nullptr, 0,
                                   buf.data(), static_cast<uint32_t>(buf.size()), ret);
        if (st.Failed()) {
            return st;
        }
    }
    if (ret < FIELD_OFFSET(WH_CALLBACK_LIST, Entries)) {
        return Status::FromWin32(ERROR_INVALID_DATA);
    }

    std::vector<KernelModule> modules;
    QueryKernelModules(modules);

    const auto* list = reinterpret_cast<const WH_CALLBACK_LIST*>(buf.data());
    probeMask = list->ProbeMask;
    const uint32_t maxBySize =
        (ret - static_cast<uint32_t>(FIELD_OFFSET(WH_CALLBACK_LIST, Entries))) / sizeof(WH_CALLBACK_ENTRY);
    const uint32_t count = (std::min)(static_cast<uint32_t>(list->Count), maxBySize);
    out.reserve(count);

    for (uint32_t i = 0; i < count; ++i) {
        const auto& src = list->Entries[i];
        KernelCallbackInfo e;
        e.type = src.Type;
        e.typeName = CallbackTypeLabel(src.Type);
        e.index = src.Index;
        e.address = src.CallbackAddress;
        e.context = src.ContextAddress;
        e.cookie = src.Cookie;
        if (!ResolveModuleForAddress(modules, e.address, e.moduleName, e.modulePath, e.moduleOffset)) {
            e.unbacked = true;
            e.moduleName = L"<未归属模块 / 隐藏驱动>";
        }
        out.push_back(std::move(e));
    }
    return Status::None();
}

}  // namespace wh::sys
