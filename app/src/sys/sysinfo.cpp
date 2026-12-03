#include "pch.h"
#include "sys/sysinfo.h"

#include <intrin.h>
#include <lm.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/indirect.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "sys/registry.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

enum Category { CatOs = 0, CatBoot, CatHardware, CatDisk, CatEnv };

class InfoBuilder {
public:
    explicit InfoBuilder(std::vector<SystemInfoItem>& out) : out_(out) {}
    SystemInfoItem& Add(int category, const wchar_t* name, const std::wstring& value = std::wstring()) {
        SystemInfoItem item;
        item.category = SystemInfoCategories()[static_cast<size_t>(category)];
        item.name = name;
        item.value = value;
        out_.push_back(std::move(item));
        return out_.back();
    }

private:
    std::vector<SystemInfoItem>& out_;
};

void Flag(SystemInfoItem& item, InfoLevel level, const std::wstring& reason) {
    if (level > item.level) {
        item.level = level;
    }
    if (!reason.empty()) {
        if (!item.note.empty()) {
            item.note += L"；";
        }
        item.note += reason;
    }
}

void AddDetail(SystemInfoItem& item, const std::wstring& label, const std::wstring& value) {
    if (!value.empty()) {
        item.details.emplace_back(label, value);
    }
}

uint64_t NowFileTime() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

uint64_t UnixSecondsToFileTime(uint64_t seconds) {
    return seconds == 0 ? 0 : (seconds + 11644473600ULL) * 10000000ULL;
}

std::wstring FormatUptime(uint64_t seconds) {
    const uint64_t days = seconds / 86400;
    const uint64_t hours = (seconds % 86400) / 3600;
    const uint64_t minutes = (seconds % 3600) / 60;
    if (days > 0) {
        return Format(L"%llu 天 %llu 小时 %llu 分钟", days, hours, minutes);
    }
    if (hours > 0) {
        return Format(L"%llu 小时 %llu 分钟", hours, minutes);
    }
    return Format(L"%llu 分钟 %llu 秒", minutes, seconds % 60);
}

std::wstring CurrentUserDetails(std::wstring& sidText, std::wstring& integrityText) {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return std::wstring();
    }
    const UniqueHandle token(rawToken);
    std::wstring account;
    DWORD size = 0;
    GetTokenInformation(token.Get(), TokenUser, nullptr, 0, &size);
    if (size != 0) {
        std::vector<uint8_t> buffer(size);
        if (GetTokenInformation(token.Get(), TokenUser, buffer.data(), size, &size)) {
            const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
            sidText = SidToString(user->User.Sid);
            account = AccountFromSid(user->User.Sid);
        }
    }
    size = 0;
    GetTokenInformation(token.Get(), TokenIntegrityLevel, nullptr, 0, &size);
    if (size != 0) {
        std::vector<uint8_t> buffer(size);
        if (GetTokenInformation(token.Get(), TokenIntegrityLevel, buffer.data(), size, &size)) {
            const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer.data());
            const UCHAR* count = GetSidSubAuthorityCount(label->Label.Sid);
            if (count != nullptr && *count > 0) {
                const DWORD rid = *GetSidSubAuthority(label->Label.Sid, static_cast<DWORD>(*count - 1));
                const wchar_t* name = rid >= SECURITY_MANDATORY_SYSTEM_RID   ? L"System"
                                      : rid >= SECURITY_MANDATORY_HIGH_RID   ? L"高（管理员）"
                                      : rid >= SECURITY_MANDATORY_MEDIUM_RID ? L"中（标准用户）"
                                      : rid >= SECURITY_MANDATORY_LOW_RID    ? L"低"
                                                                             : L"不受信任";
                integrityText = Format(L"%ls (0x%04lX)", name, rid);
            }
        }
    }
    return account;
}

std::wstring TimeZoneText() {
    TIME_ZONE_INFORMATION tz{};
    const DWORD state = GetTimeZoneInformation(&tz);
    const LONG offsetMinutes = -tz.Bias;  // Bias is minutes west of UTC
    const wchar_t sign = offsetMinutes >= 0 ? L'+' : L'-';
    const LONG absMinutes = offsetMinutes >= 0 ? offsetMinutes : -offsetMinutes;
    const wchar_t* zoneName = state == TIME_ZONE_ID_DAYLIGHT && tz.DaylightName[0] != 0 ? tz.DaylightName : tz.StandardName;
    if (zoneName[0] != 0) {
        return Format(L"UTC%lc%02ld:%02ld（%ls）", sign, absMinutes / 60, absMinutes % 60, zoneName);
    }
    return Format(L"UTC%lc%02ld:%02ld", sign, absMinutes / 60, absMinutes % 60);
}

std::wstring FirmwareText() {
    using GetFirmwareTypeFn = BOOL(WINAPI*)(PFIRMWARE_TYPE);
    const auto fn = reinterpret_cast<GetFirmwareTypeFn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetFirmwareType"));
    if (fn == nullptr) {
        return L"未知（Windows 7）";
    }
    FIRMWARE_TYPE type = FirmwareTypeUnknown;
    if (!fn(&type)) {
        return L"未知";
    }
    switch (type) {
    case FirmwareTypeUefi: return L"UEFI";
    case FirmwareTypeBios: return L"传统 BIOS (Legacy)";
    default: return L"未知";
    }
}

void QueryCpuCounts(uint32_t& physicalCores, uint32_t& logicalProcessors) {
    physicalCores = 0;
    logicalProcessors = 0;
    DWORD size = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &size);
    if (size == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        SYSTEM_INFO info{};
        GetNativeSystemInfo(&info);
        logicalProcessors = info.dwNumberOfProcessors;
        physicalCores = info.dwNumberOfProcessors;
        return;
    }
    std::vector<uint8_t> buffer(size);
    if (!GetLogicalProcessorInformationEx(RelationProcessorCore, reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buffer.data()),
                                          &size)) {
        return;
    }
    size_t offset = 0;
    while (offset < size) {
        const auto* entry = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(buffer.data() + offset);
        if (entry->Relationship == RelationProcessorCore) {
            ++physicalCores;
            for (WORD group = 0; group < entry->Processor.GroupCount; ++group) {
                KAFFINITY mask = entry->Processor.GroupMask[group].Mask;
                while (mask != 0) {
                    logicalProcessors += static_cast<uint32_t>(mask & 1);
                    mask >>= 1;
                }
            }
        }
        if (entry->Size == 0) {
            break;
        }
        offset += entry->Size;
    }
}

std::wstring StripNtPrefix(const std::wstring& raw) {
    std::wstring path = raw;
    if (!path.empty() && path[0] == L'!') {
        path.erase(0, 1);  // leading '!' tells Session Manager to overwrite an existing destination
    }
    if (IStartsWith(path, L"\\??\\")) {
        path.erase(0, 4);
    }
    return path;
}

// PendingFileRenameOperations stores pairs of NUL-terminated strings (src, dst) where an
// empty dst means "delete on next boot". Standard REG_MULTI_SZ parsers stop at the first
// empty string, so we walk the raw buffer directly.
void ParsePendingRenames(const std::vector<uint8_t>& raw, std::vector<std::pair<std::wstring, std::wstring>>& pairs) {
    const auto* chars = reinterpret_cast<const wchar_t*>(raw.data());
    const size_t total = raw.size() / sizeof(wchar_t);
    size_t pos = 0;
    while (pos < total) {
        const size_t srcLen = wcsnlen(chars + pos, total - pos);
        if (srcLen == 0) {
            break;
        }
        std::wstring src(chars + pos, srcLen);
        pos += srcLen + 1;
        std::wstring dst;
        if (pos < total) {
            const size_t dstLen = wcsnlen(chars + pos, total - pos);
            dst.assign(chars + pos, dstLen);
            pos += dstLen + 1;
        }
        pairs.emplace_back(std::move(src), std::move(dst));
    }
}

std::wstring DetectVirtualization(const std::wstring& biosVendor, const std::wstring& sysMfr, const std::wstring& sysProd,
                                  SystemInfoItem& item) {
    int regs[4] = {};
    __cpuid(regs, 1);
    const bool hvBit = (static_cast<uint32_t>(regs[2]) & (1U << 31)) != 0;
    std::wstring hvVendor;
    if (hvBit) {
        int hv[4] = {};
        __cpuid(hv, static_cast<int>(0x40000000));
        char vendor[13] = {};
        memcpy(vendor + 0, &hv[1], 4);
        memcpy(vendor + 4, &hv[2], 4);
        memcpy(vendor + 8, &hv[3], 4);
        hvVendor = Trim(Utf8ToWide(vendor));
    }
    AddDetail(item, L"CPUID Hypervisor 标志", hvBit ? L"已置位" : L"未置位");
    AddDetail(item, L"Hypervisor 厂商标识", hvVendor);

    const std::wstring combined = ToLower(biosVendor + L" " + sysMfr + L" " + sysProd);
    if (IContains(combined, L"vmware")) {
        return L"VMware 虚拟机";
    }
    if (IContains(combined, L"virtualbox") || IContains(combined, L"innotek") || IContains(combined, L"vbox")) {
        return L"VirtualBox 虚拟机";
    }
    if (IContains(combined, L"qemu") || IContains(combined, L"bochs") || IContains(combined, L"seabios") || IContains(combined, L"kvm")) {
        return L"QEMU / KVM 虚拟机";
    }
    if (IContains(combined, L"parallels")) {
        return L"Parallels 虚拟机";
    }
    if (IContains(combined, L"xen")) {
        return L"Xen 虚拟机";
    }
    if (IContains(combined, L"virtual machine") && IContains(combined, L"microsoft")) {
        return L"Hyper-V 虚拟机";
    }
    if (IContains(combined, L"amazon ec2") || IContains(combined, L"alibaba cloud") || IContains(combined, L"tencent cloud") ||
        IContains(combined, L"huawei cloud") || IContains(combined, L"google compute") || IContains(combined, L"openstack") ||
        IContains(combined, L"digitalocean") || IContains(combined, L"vultr")) {
        return sysProd.empty() ? L"云服务器" : L"云服务器（" + sysProd + L"）";
    }
    if (hvBit) {
        if (IEquals(hvVendor, L"Microsoft Hv")) {
            return L"物理机（已启用 Hyper-V / VBS 虚拟化）";
        }
        if (IContains(hvVendor, L"VMware")) {
            return L"VMware 虚拟机";
        }
        if (IContains(hvVendor, L"KVM")) {
            return L"KVM 虚拟机";
        }
        if (IContains(hvVendor, L"VBox")) {
            return L"VirtualBox 虚拟机";
        }
        if (IContains(hvVendor, L"Xen")) {
            return L"Xen 虚拟机";
        }
        return hvVendor.empty() ? L"虚拟化环境" : L"虚拟化环境（" + hvVendor + L"）";
    }
    return L"物理机";
}

void CollectOs(InfoBuilder& b, HostSummary& summary) {
    wchar_t buffer[256] = {};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, buffer, &size) ||
        (size = static_cast<DWORD>(std::size(buffer)), GetComputerNameW(buffer, &size))) {
        summary.computerName.assign(buffer, size);
    }
    b.Add(CatOs, L"计算机名", summary.computerName);

    LPWSTR joinName = nullptr;
    NETSETUP_JOIN_STATUS joinStatus = NetSetupUnknownStatus;
    if (NetGetJoinInformation(nullptr, &joinName, &joinStatus) == NERR_Success) {
        if (joinName != nullptr) {
            summary.domainOrWorkgroup = joinName;
            NetApiBufferFree(joinName);
        }
        summary.domainJoined = joinStatus == NetSetupDomainName;
    }
    const wchar_t* joinKind = joinStatus == NetSetupDomainName      ? L"域"
                              : joinStatus == NetSetupWorkgroupName ? L"工作组"
                                                                    : L"未加入";
    b.Add(CatOs, L"域 / 工作组",
          summary.domainOrWorkgroup.empty() ? std::wstring(joinKind) : Format(L"%ls：%ls", joinKind, summary.domainOrWorkgroup.c_str()));

    RegKey cv;
    cv.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
    std::wstring productName = cv.ReadString(L"ProductName").value_or(L"Windows");
    const std::wstring displayVersion = cv.ReadString(L"DisplayVersion").value_or(cv.ReadString(L"ReleaseId").value_or(L""));
    const std::wstring edition = cv.ReadString(L"EditionID").value_or(L"");
    const std::wstring buildLab = cv.ReadString(L"BuildLabEx").value_or(L"");
    const std::wstring productId = cv.ReadString(L"ProductId").value_or(L"");
    summary.build = nt::OsBuildNumber();
    cv.ReadDword(L"UBR", summary.ubr);
    // Registry ProductName still reports "Windows 10 ..." on Windows 11 builds (>= 22000).
    if (summary.build >= 22000 && IStartsWith(productName, L"Windows 10")) {
        productName.replace(0, 10, L"Windows 11");
    }
    summary.osName = productName;
    if (!displayVersion.empty()) {
        summary.osName += L" " + displayVersion;
    }
    summary.osName += summary.ubr != 0 ? Format(L" (Build %u.%u)", summary.build, summary.ubr) : Format(L" (Build %u)", summary.build);
    SystemInfoItem& osItem = b.Add(CatOs, L"操作系统", summary.osName);
    AddDetail(osItem, L"版本代号", edition);
    AddDetail(osItem, L"BuildLabEx", buildLab);
    AddDetail(osItem, L"产品 ID", productId);

    SYSTEM_INFO sysInfo{};
    GetNativeSystemInfo(&sysInfo);
    summary.architecture = sysInfo.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64   ? L"x64 (AMD64)"
                           : sysInfo.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64 ? L"ARM64"
                           : sysInfo.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL ? L"x86"
                                                                                            : L"其他";
    b.Add(CatOs, L"系统架构", summary.architecture);

    uint32_t installUnix = 0;
    if (cv.ReadDword(L"InstallDate", installUnix) && installUnix != 0) {
        b.Add(CatOs, L"系统安装时间", FormatDateTime(UnixSecondsToFileTime(installUnix)));
    }

    std::wstring sidText, integrityText;
    summary.currentUser = CurrentUserDetails(sidText, integrityText);
    summary.elevated = IsElevated();
    SystemInfoItem& userItem =
        b.Add(CatOs, L"当前用户与权限",
              Format(L"%ls（%ls）", summary.currentUser.c_str(), summary.elevated ? L"已提升管理员权限" : L"标准权限 / 未提升"));
    AddDetail(userItem, L"用户 SID", sidText);
    AddDetail(userItem, L"完整性级别", integrityText);

    SystemInfoItem& dirItem = b.Add(CatOs, L"Windows 目录", paths::WindowsDirectory());
    dirItem.path = paths::WindowsDirectory();
    AddDetail(dirItem, L"System32 目录", paths::SystemDirectory());

    summary.timeZone = TimeZoneText();
    wchar_t locale[LOCALE_NAME_MAX_LENGTH] = {};
    GetUserDefaultLocaleName(locale, LOCALE_NAME_MAX_LENGTH);
    SystemInfoItem& tzItem = b.Add(CatOs, L"时区与区域", summary.timeZone);
    AddDetail(tzItem, L"用户区域", locale);
}

void CollectBoot(InfoBuilder& b, HostSummary& summary) {
    const uint64_t now = NowFileTime();
    summary.uptimeSeconds = GetTickCount64() / 1000ULL;
    summary.bootTime = now > summary.uptimeSeconds * 10000000ULL ? now - summary.uptimeSeconds * 10000000ULL : 0;
    SystemInfoItem& bootItem = b.Add(CatBoot, L"系统启动时间", FormatDateTime(summary.bootTime));
    AddDetail(bootItem, L"已运行时长", FormatUptime(summary.uptimeSeconds));
    b.Add(CatBoot, L"已运行时长", FormatUptime(summary.uptimeSeconds));

    const int cleanBoot = GetSystemMetrics(SM_CLEANBOOT);
    const wchar_t* mode = cleanBoot == 0 ? L"正常启动" : cleanBoot == 1 ? L"安全模式" : L"带网络连接的安全模式";
    SystemInfoItem& modeItem = b.Add(CatBoot, L"启动模式", mode);
    if (cleanBoot != 0) {
        Flag(modeItem, InfoLevel::Low, L"当前处于安全模式");
    }

    b.Add(CatBoot, L"固件类型", FirmwareText());

    RegKey control;
    control.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control");
    const std::wstring startOptions = Trim(control.ReadString(L"SystemStartOptions").value_or(L""));
    SystemInfoItem& optItem = b.Add(CatBoot, L"内核启动选项", startOptions.empty() ? L"默认" : startOptions);
    if (IContains(startOptions, L"TESTSIGNING")) {
        Flag(optItem, InfoLevel::Medium, L"启用了测试签名模式 (TESTSIGNING)，允许加载测试签名驱动");
    }
    if (IContains(startOptions, L"DEBUG")) {
        Flag(optItem, InfoLevel::Medium, L"启用了内核调试 (DEBUG)");
    }
    if (IContains(startOptions, L"DISABLE_INTEGRITY_CHECKS") || IContains(startOptions, L"NOINTEGRITYCHECKS")) {
        Flag(optItem, InfoLevel::High, L"禁用了驱动签名强制校验 (DISABLE_INTEGRITY_CHECKS)");
    }

    // Pending reboot & queued file replacements at next boot.
    RegKey sessionManager;
    sessionManager.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager");
    std::vector<std::pair<std::wstring, std::wstring>> renames;
    for (const wchar_t* valueName : {L"PendingFileRenameOperations", L"PendingFileRenameOperations2"}) {
        if (const auto raw = sessionManager.ReadBinary(valueName); raw && !raw->empty()) {
            ParsePendingRenames(*raw, renames);
        }
    }
    RegKey cbsPending, wuPending;
    const bool cbsReboot =
        cbsPending.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending").Ok();
    const bool wuReboot =
        wuPending.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired").Ok();

    unsigned replaceCount = 0, deleteCount = 0, suspiciousReplace = 0;
    std::vector<std::wstring> suspiciousLines;
    for (const auto& entry : renames) {
        if (entry.second.empty()) {
            ++deleteCount;
        } else {
            ++replaceCount;
            const std::wstring src = StripNtPrefix(entry.first);
            const std::wstring dst = StripNtPrefix(entry.second);
            const bool dstSystem = paths::IsUnder(dst, paths::SystemDirectory()) ||
                                   paths::IsUnder(dst, paths::WindowsDirectory() + L"\\SysWOW64");
            if (dstSystem && (paths::IsUserWritableLocation(src) || IContains(src, L"\\temp\\"))) {
                ++suspiciousReplace;
                suspiciousLines.push_back(src + L" → " + dst);
            }
        }
    }
    std::wstring pendingText;
    if (cbsReboot || wuReboot) {
        pendingText = L"系统等待重启（更新挂起）";
    }
    if (!renames.empty()) {
        if (!pendingText.empty()) {
            pendingText += L"；";
        }
        pendingText += Format(L"待重启文件操作 %u 项（替换 %u、删除 %u）", static_cast<unsigned>(renames.size()), replaceCount, deleteCount);
    }
    SystemInfoItem& pendingItem = b.Add(CatBoot, L"待重启与开机文件替换", pendingText.empty() ? L"无" : pendingText);
    if (suspiciousReplace != 0) {
        Flag(pendingItem, InfoLevel::Medium,
             Format(L"%u 项开机替换计划把用户/临时目录文件写入系统目录，请核对是否为恶意替换", suspiciousReplace));
        for (const auto& line : suspiciousLines) {
            AddDetail(pendingItem, L"可疑替换", line);
        }
    }
    AddDetail(pendingItem, L"CBS RebootPending", cbsReboot ? L"是" : std::wstring());
    AddDetail(pendingItem, L"Windows Update RebootRequired", wuReboot ? L"是" : std::wstring());
    for (size_t i = 0; i < renames.size() && i < 25; ++i) {
        const std::wstring src = StripNtPrefix(renames[i].first);
        const std::wstring dst = StripNtPrefix(renames[i].second);
        AddDetail(pendingItem, dst.empty() ? L"重启后删除" : L"重启后替换", dst.empty() ? src : src + L" → " + dst);
    }
    if (renames.size() > 25) {
        AddDetail(pendingItem, L"其余条目", Format(L"另有 %u 项未展开", static_cast<unsigned>(renames.size() - 25)));
    }
}

void CollectHardware(InfoBuilder& b, HostSummary& summary) {
    RegKey cpuKey;
    cpuKey.Open(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0");
    summary.cpuName = Trim(cpuKey.ReadString(L"ProcessorNameString").value_or(L""));
    uint32_t mhz = 0;
    cpuKey.ReadDword(L"~MHz", mhz);
    QueryCpuCounts(summary.physicalCores, summary.logicalProcessors);
    SystemInfoItem& cpuItem =
        b.Add(CatHardware, L"处理器 (CPU)",
              Format(L"%ls（%u 核 / %u 逻辑处理器）", summary.cpuName.empty() ? L"未知" : summary.cpuName.c_str(), summary.physicalCores,
                     summary.logicalProcessors));
    if (mhz != 0) {
        AddDetail(cpuItem, L"基准频率", Format(L"%u MHz", mhz));
    }

    MEMORYSTATUSEX mem{};
    mem.dwLength = sizeof(mem);
    if (GlobalMemoryStatusEx(&mem)) {
        summary.totalMemoryBytes = mem.ullTotalPhys;
        summary.usedMemoryBytes = mem.ullTotalPhys - mem.ullAvailPhys;
        SystemInfoItem& memItem =
            b.Add(CatHardware, L"物理内存",
                  Format(L"已用 %ls / %ls（%lu%%）", FormatSize(summary.usedMemoryBytes).c_str(),
                         FormatSize(summary.totalMemoryBytes).c_str(), mem.dwMemoryLoad));
        AddDetail(memItem, L"可用物理内存", FormatSize(mem.ullAvailPhys));
        AddDetail(memItem, L"提交上限（含页面文件）", FormatSize(mem.ullTotalPageFile));
        AddDetail(memItem, L"可用提交内存", FormatSize(mem.ullAvailPageFile));
    }

    RegKey bios;
    bios.Open(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS");
    const std::wstring biosVendor = Trim(bios.ReadString(L"BIOSVendor").value_or(L""));
    const std::wstring biosVersion = Trim(bios.ReadString(L"BIOSVersion").value_or(L""));
    const std::wstring biosDate = Trim(bios.ReadString(L"BIOSReleaseDate").value_or(L""));
    const std::wstring sysMfr = Trim(bios.ReadString(L"SystemManufacturer").value_or(L""));
    const std::wstring sysProd = Trim(bios.ReadString(L"SystemProductName").value_or(L""));
    const std::wstring boardMfr = Trim(bios.ReadString(L"BaseBoardManufacturer").value_or(L""));
    const std::wstring boardProd = Trim(bios.ReadString(L"BaseBoardProduct").value_or(L""));

    SystemInfoItem& modelItem =
        b.Add(CatHardware, L"设备型号 / 主板",
              !sysProd.empty() ? (sysMfr.empty() ? sysProd : sysMfr + L" " + sysProd) : (boardMfr + L" " + boardProd));
    AddDetail(modelItem, L"主板", Trim(boardMfr + L" " + boardProd));
    AddDetail(modelItem, L"BIOS", Trim(biosVendor + L" " + biosVersion + (biosDate.empty() ? L"" : L" (" + biosDate + L")")));

    // Display adapters via GDI (instant, avoids WMI delay).
    std::vector<std::wstring> gpus;
    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    for (DWORD i = 0; EnumDisplayDevicesW(nullptr, i, &dd, 0); ++i) {
        if ((dd.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER) != 0 || dd.DeviceString[0] == 0) {
            continue;
        }
        const std::wstring name(dd.DeviceString);
        if (std::find(gpus.begin(), gpus.end(), name) == gpus.end()) {
            gpus.push_back(name);
        }
    }
    if (!gpus.empty()) {
        std::wstring joined;
        for (size_t i = 0; i < gpus.size(); ++i) {
            if (i != 0) {
                joined += L"；";
            }
            joined += gpus[i];
        }
        b.Add(CatHardware, L"显示适配器", joined);
    }

    SystemInfoItem& virtItem = b.Add(CatHardware, L"运行环境 / 虚拟化");
    summary.virtualization = DetectVirtualization(biosVendor, sysMfr, sysProd, virtItem);
    virtItem.value = summary.virtualization;
}

void CollectDisks(InfoBuilder& b) {
    DWORD oldMode = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &oldMode);

    wchar_t drives[512] = {};
    const DWORD length = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drives) - 1), drives);
    for (const wchar_t* root = drives; root < drives + length && *root != 0; root += wcslen(root) + 1) {
        const UINT type = GetDriveTypeW(root);
        const wchar_t* typeName = type == DRIVE_FIXED       ? L"本地磁盘"
                                  : type == DRIVE_REMOVABLE ? L"可移动磁盘"
                                  : type == DRIVE_REMOTE    ? L"网络驱动器"
                                  : type == DRIVE_CDROM     ? L"光驱"
                                  : type == DRIVE_RAMDISK   ? L"RAM 磁盘"
                                                            : L"其他";
        wchar_t label[MAX_PATH] = {};
        wchar_t fs[64] = {};
        DWORD serial = 0;
        const bool haveVol =
            GetVolumeInformationW(root, label, static_cast<DWORD>(std::size(label)), &serial, nullptr, nullptr, fs,
                                  static_cast<DWORD>(std::size(fs))) != FALSE;
        ULARGE_INTEGER avail{}, total{}, freeBytes{};
        const bool haveSpace = GetDiskFreeSpaceExW(root, &avail, &total, &freeBytes) != FALSE;

        std::wstring value = typeName;
        if (fs[0] != 0) {
            value += L" (" + std::wstring(fs) + L")";
        }
        if (haveSpace && total.QuadPart != 0) {
            const uint64_t used = total.QuadPart - freeBytes.QuadPart;
            const unsigned pct = static_cast<unsigned>((used * 100ULL) / total.QuadPart);
            value += Format(L"，已用 %ls / %ls（%u%%），可用 %ls", FormatSize(used).c_str(), FormatSize(total.QuadPart).c_str(), pct,
                            FormatSize(freeBytes.QuadPart).c_str());
        } else if (!haveVol) {
            value += L"（未就绪）";
        }

        const std::wstring name =
            label[0] != 0 ? Format(L"%ls [%ls]", root, label) : std::wstring(root);
        SystemInfoItem& disk = b.Add(CatDisk, name.c_str(), value);
        disk.path = root;
        if (haveVol) {
            AddDetail(disk, L"卷标", label);
            AddDetail(disk, L"文件系统", fs);
            AddDetail(disk, L"卷序列号", Format(L"%04X-%04X", serial >> 16, serial & 0xFFFF));
        }
    }

    SetThreadErrorMode(oldMode, nullptr);
}

bool HasSuspiciousPathDir(const std::wstring& pathList, std::wstring& hit) {
    for (const auto& raw : Split(pathList, L';')) {
        const std::wstring dir = ExpandEnvironment(Trim(raw));
        if (dir.empty()) {
            continue;
        }
        if (IContains(dir, L"\\temp") || IContains(dir, L"\\tmp") || IContains(dir, L"\\users\\public")) {
            hit = dir;
            return true;
        }
    }
    return false;
}

void CollectEnvironment(InfoBuilder& b) {
    const std::pair<HKEY, const wchar_t*> sources[] = {
        {HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"},
        {HKEY_CURRENT_USER, L"Environment"},
    };
    const std::wstring expectedCmd = paths::SystemDirectory() + L"\\cmd.exe";

    for (const auto& source : sources) {
        RegKey key;
        if (key.Open(source.first, source.second).Failed()) {
            continue;
        }
        const bool isUser = source.first == HKEY_CURRENT_USER;
        const wchar_t* prefix = isUser ? L"[用户] " : L"[系统] ";
        for (const auto& value : key.Values()) {
            if (value.name.empty()) {
                continue;
            }
            const std::wstring text = FormatRegValue(value.type, value.data.data(), value.data.size());
            const std::wstring rowName = std::wstring(prefix) + value.name;
            SystemInfoItem& item = b.Add(CatEnv, rowName.c_str(), text);
            AddDetail(item, L"作用域", isUser ? L"当前用户 (HKCU\\Environment)" : L"系统 (HKLM\\...\\Session Manager\\Environment)");
            AddDetail(item, L"变量名", value.name);
            const std::wstring expanded = ExpandEnvironment(text);
            if (!IEquals(expanded, text)) {
                AddDetail(item, L"展开值", expanded);
            }

            if (IStartsWith(value.name, L"COR_PROFILER") || IStartsWith(value.name, L"CORECLR_PROFILER") ||
                IEquals(value.name, L"COR_ENABLE_PROFILER") || IEquals(value.name, L"CORECLR_ENABLE_PROFILER") ||
                IEquals(value.name, L"DOTNET_STARTUP_HOOKS") || IEquals(value.name, L"APPDOMAIN_MANAGER_ASM")) {
                Flag(item, InfoLevel::High, L".NET 注入相关环境变量：可劫持所有 .NET 进程并绕过 AMSI");
            } else if (IEquals(value.name, L"ComSpec")) {
                if (!IEquals(expanded, expectedCmd)) {
                    Flag(item, InfoLevel::High, L"ComSpec 未指向系统 cmd.exe，命令解释器可能被劫持");
                }
            } else if (IEquals(value.name, L"PATHEXT")) {
                if (!IContains(text, L".exe")) {
                    Flag(item, InfoLevel::Medium, L"PATHEXT 异常（缺少 .EXE）");
                }
            } else if (IEquals(value.name, L"HTTP_PROXY") || IEquals(value.name, L"HTTPS_PROXY") || IEquals(value.name, L"ALL_PROXY") ||
                       IEquals(value.name, L"FTP_PROXY")) {
                Flag(item, InfoLevel::Low, L"设置了代理环境变量：命令行工具的网络请求会经由此代理");
            } else if (IEquals(value.name, L"PSModulePath")) {
                std::wstring hit;
                if (HasSuspiciousPathDir(text, hit)) {
                    Flag(item, InfoLevel::Medium, L"PowerShell 模块路径包含临时或公共目录：" + hit);
                }
            } else if (IEquals(value.name, L"PATH")) {
                std::wstring hit;
                if (HasSuspiciousPathDir(text, hit)) {
                    Flag(item, InfoLevel::Low, L"PATH 包含临时或公共目录：" + hit);
                }
            }
        }
    }
}

// ---- Installed software --------------------------------------------------------------------

uint64_t ParseInstallDate(const std::wstring& raw, std::wstring& formatted) {
    formatted.clear();
    const std::wstring text = Trim(raw);
    uint64_t year = 0, month = 0, day = 0;
    if (text.size() == 8 && ParseUint(std::wstring_view(text).substr(0, 4), year) &&
        ParseUint(std::wstring_view(text).substr(4, 2), month) && ParseUint(std::wstring_view(text).substr(6, 2), day)) {
        // YYYYMMDD
    } else if (text.size() == 10 && (text[4] == L'-' || text[4] == L'/') && text[7] == text[4] &&
               ParseUint(std::wstring_view(text).substr(0, 4), year) && ParseUint(std::wstring_view(text).substr(5, 2), month) &&
               ParseUint(std::wstring_view(text).substr(8, 2), day)) {
        // YYYY-MM-DD or YYYY/MM/DD
    } else {
        return 0;
    }
    if (year < 1990 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) {
        return 0;
    }
    formatted = Format(L"%04llu-%02llu-%02llu", year, month, day);
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(year);
    st.wMonth = static_cast<WORD>(month);
    st.wDay = static_cast<WORD>(day);
    FILETIME localFt{}, utcFt{};
    if (!SystemTimeToFileTime(&st, &localFt) || !LocalFileTimeToFileTime(&localFt, &utcFt)) {
        return 0;
    }
    return (static_cast<uint64_t>(utcFt.dwHighDateTime) << 32) | utcFt.dwLowDateTime;
}

std::wstring CurrentUserSidString() {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return std::wstring();
    }
    const UniqueHandle token(rawToken);
    DWORD size = 0;
    GetTokenInformation(token.Get(), TokenUser, nullptr, 0, &size);
    if (size == 0) {
        return std::wstring();
    }
    std::vector<uint8_t> buffer(size);
    if (!GetTokenInformation(token.Get(), TokenUser, buffer.data(), size, &size)) {
        return std::wstring();
    }
    return SidToString(reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid);
}

void ScanUninstallKey(HKEY root, const wchar_t* rootPrefix, const std::wstring& subPath, const std::wstring& scope,
                      bool includeSystemComponents, std::vector<InstalledApp>& out) {
    RegKey parent;
    if (parent.Open(root, subPath.c_str()).Failed()) {
        return;
    }
    for (const auto& subName : parent.SubKeyNames()) {
        RegKey key;
        if (key.Open(parent.Get(), subName.c_str()).Failed()) {
            continue;
        }
        const auto displayName = key.ReadString(L"DisplayName");
        if (!displayName || Trim(*displayName).empty()) {
            continue;
        }
        uint32_t sysComp = 0;
        key.ReadDword(L"SystemComponent", sysComp);
        const bool hasParent = key.ReadString(L"ParentKeyName").has_value();
        if (!includeSystemComponents && (sysComp != 0 || hasParent)) {
            continue;
        }

        InstalledApp app;
        app.name = Trim(*displayName);
        app.version = Trim(key.ReadString(L"DisplayVersion").value_or(L""));
        app.publisher = Trim(key.ReadString(L"Publisher").value_or(L""));
        app.installLocation = Trim(ExpandEnvironment(key.ReadString(L"InstallLocation").value_or(L"")));
        // Some installers record the path in quotes.
        if (app.installLocation.size() > 2 && app.installLocation.front() == L'"' && app.installLocation.back() == L'"') {
            app.installLocation = app.installLocation.substr(1, app.installLocation.size() - 2);
        }
        app.uninstallString = Trim(key.ReadExpandedString(L"UninstallString").value_or(L""));
        app.quietUninstallString = Trim(key.ReadExpandedString(L"QuietUninstallString").value_or(L""));
        app.scope = scope;
        app.systemComponent = sysComp != 0;
        app.regPath = std::wstring(rootPrefix) + L"\\" + subPath + L"\\" + subName;

        uint32_t sizeKb = 0;
        if (key.ReadDword(L"EstimatedSize", sizeKb)) {
            app.estimatedSizeKb = sizeKb;
        }
        RegKeyInfo info{};
        if (key.QueryInfo(info)) {
            app.keyLastWrite = info.lastWriteTime;
        }
        const std::wstring rawDate = key.ReadString(L"InstallDate").value_or(L"");
        const uint64_t parsedTime = ParseInstallDate(rawDate, app.installDate);
        if (parsedTime != 0) {
            app.sortTime = parsedTime;
        } else if (app.keyLastWrite != 0) {
            app.sortTime = app.keyLastWrite;
            app.dateFromRegistry = true;
            const std::wstring dt = FormatDateTime(app.keyLastWrite);
            app.installDate = dt.size() >= 10 ? dt.substr(0, 10) : dt;
        }
        out.push_back(std::move(app));
    }
}

}  // namespace

const std::vector<std::wstring>& SystemInfoCategories() {
    static const std::vector<std::wstring> categories = {L"操作系统", L"启动与运行", L"硬件与虚拟化", L"磁盘与卷", L"环境变量"};
    return categories;
}

Status QuerySystemInfo(std::vector<SystemInfoItem>& out, HostSummary* summary) {
    out.clear();
    HostSummary localSummary;
    HostSummary& target = summary != nullptr ? *summary : localSummary;
    InfoBuilder builder(out);
    CollectOs(builder, target);
    CollectBoot(builder, target);
    CollectHardware(builder, target);
    CollectDisks(builder);
    CollectEnvironment(builder);
    return Status::None();
}

Status QueryInstalledApps(std::vector<InstalledApp>& out, bool includeSystemComponents) {
    out.clear();
    ScanUninstallKey(HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", L"系统 (64 位)",
                     includeSystemComponents, out);
    ScanUninstallKey(HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", L"系统 (32 位)",
                     includeSystemComponents, out);
    ScanUninstallKey(HKEY_CURRENT_USER, L"HKCU", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", L"当前用户",
                     includeSystemComponents, out);

    // Other loaded user hives (HKU\<SID>).
    const std::wstring currentSid = CurrentUserSidString();
    RegKey users;
    if (users.Open(HKEY_USERS, L"").Ok()) {
        for (const auto& sid : users.SubKeyNames()) {
            if (!IStartsWith(sid, L"S-1-5-21-") || IEndsWith(sid, L"_Classes") || IEquals(sid, currentSid)) {
                continue;
            }
            const std::wstring account = AccountFromSidString(sid);
            const std::wstring label = L"用户 (" + (account.empty() ? sid : account) + L")";
            ScanUninstallKey(HKEY_USERS, L"HKU", sid + L"\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", label,
                             includeSystemComponents, out);
        }
    }
    return Status::None();
}

}  // namespace wh::sys
