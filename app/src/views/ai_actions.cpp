#include "pch.h"
#include "views/ai_tools_internal.h"

#include <lm.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/accounts.h"
#include "sys/autostart.h"
#include "sys/command.h"
#include "sys/driver_client.h"
#include "sys/file_ver.h"
#include "sys/filetools.h"
#include "sys/firewall.h"
#include "sys/indirect.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "sys/services.h"
#include "sys/sid.h"
#include "sys/tasks.h"
#include "sys/wmi.h"

namespace wh::views {

namespace aid {

namespace {

constexpr int64_t kAnyPid = 4294967295ll;

// ---- processes -----------------------------------------------------------------------------

// Lower-case image file name of a process, "" when it cannot be opened.
std::wstring ImageNameOf(uint32_t pid) {
    wchar_t path[1024] = {};
    DWORD size = static_cast<DWORD>(std::size(path));
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (process && QueryFullProcessImageNameW(process.Get(), 0, path, &size)) {
        return ToLower(paths::FileName(path));
    }
    return std::wstring();
}

// Why the assistant must not end or suspend this process; empty when it may. 'name' receives
// the image name for messages.
std::wstring ProcessGuard(uint32_t pid, std::wstring& name) {
    name = ImageNameOf(pid);
    if (pid == 0 || pid == 4) {
        name = pid == 0 ? L"System Idle Process" : L"System";
        return L"PID " + std::to_wstring(pid) + L" 是系统关键进程（" + name + L"），不能操作。";
    }
    if (pid == GetCurrentProcessId()) {
        name = L"WinHunter.exe";
        return L"这是 WinHunter 自己的进程，不能操作。";
    }
    if (name.empty()) {
        name = L"PID " + std::to_wstring(pid);
        return L"找不到进程 PID " + std::to_wstring(pid) + L"（可能已经退出，或受系统保护）。";
    }
    // Ending one of these stops Windows with a bug check, or leaves nobody able to log on.
    static const wchar_t* const kCritical[] = {L"smss.exe",        L"csrss.exe",   L"wininit.exe", L"winlogon.exe",
                                               L"services.exe",    L"lsass.exe",   L"svchost.exe", L"fontdrvhost.exe",
                                               L"dwm.exe",         L"lsm.exe"};
    for (const wchar_t* critical : kCritical) {
        if (name == critical) {
            return L"系统关键进程 " + name +
                   L"：结束或挂起它会导致系统崩溃或无法登录。若是 svchost.exe，请用 get_process_detail 查明它承载的服务，再用 "
                   L"stop_service / disable_service 处理那一个服务。";
        }
    }
    // WinHunter was started by this process: ending it takes the tool down as well.
    std::vector<sys::ProcessSnapshot> snapshot;
    sys::QueryProcessSnapshot(snapshot);
    uint32_t current = GetCurrentProcessId();
    for (int depth = 0; depth < 16; ++depth) {
        const auto found = std::find_if(snapshot.begin(), snapshot.end(),
                                        [current](const sys::ProcessSnapshot& process) { return PidOf(process.pid) == current; });
        if (found == snapshot.end()) {
            break;
        }
        current = PidOf(found->parentPid);
        if (current == 0) {
            break;
        }
        if (current == pid) {
            return L"WinHunter 是由该进程启动的，不能操作。";
        }
    }
    return std::wstring();
}

bool SetProcessSuspended(HANDLE process, bool suspend) {
    if (nt::Nt().NtSuspendProcess == nullptr || nt::Nt().NtResumeProcess == nullptr) {
        return false;
    }
    const LONG result = suspend ? nt::Nt().NtSuspendProcess(process) : nt::Nt().NtResumeProcess(process);
    return result == 0;
}

// ---- services ------------------------------------------------------------------------------

enum class ServiceAction { Stop, Disable, Delete };

// A file below %SystemRoot% that Windows ships and signs itself.
bool IsWindowsComponent(const std::wstring& path) {
    if (path.empty() || !paths::IsUnder(path, paths::WindowsDirectory())) {
        return false;
    }
    const auto file = sys::FileVerService::Get().Get(path);
    return file != nullptr && (file->fromCatalog || IEquals(file->signer, L"Microsoft Windows"));
}

const sys::ServiceEntry* FindService(std::vector<sys::ServiceEntry>& services, const std::wstring& name) {
    for (const auto& service : services) {
        if (IEquals(service.name, name)) {
            return &service;
        }
    }
    return nullptr;
}

// Why the assistant must not touch this service; empty when it may.
std::wstring ServiceGuard(const std::wstring& name, ServiceAction action) {
    if (Trim(name).empty()) {
        return L"服务名不能为空。";
    }
    static const std::pair<const wchar_t*, const wchar_t*> kKeep[] = {
        {L"windefend", L"Defender 防病毒"},         {L"wdnissvc", L"Defender 网络检查"},   {L"wdfilter", L"Defender 驱动"},
        {L"wdboot", L"Defender 启动驱动"},          {L"sense", L"Defender for Endpoint"},   {L"mpssvc", L"Windows 防火墙"},
        {L"wscsvc", L"安全中心"},                   {L"securityhealthservice", L"安全中心"}, {L"nsi", L"网络存储接口（网络栈）"},
        {L"rpcss", L"RPC（系统基础）"},             {L"dcomlaunch", L"DCOM（系统基础）"},   {L"plugplay", L"即插即用"},
        {L"power", L"电源管理"},                    {L"eventlog", L"事件日志"},
    };
    for (const auto& keep : kKeep) {
        if (IEquals(name, keep.first)) {
            return L"不能对 Windows 自身的防护或基础服务（" + name + L"，" + keep.second +
                   (action == ServiceAction::Stop ? L"）执行停止操作" : L"）执行此操作") + L"：应急排查不应削弱系统已有的防护或中断系统运行。";
        }
    }
    return std::wstring();
}

// ---- accounts ------------------------------------------------------------------------------

std::wstring CurrentUserLeaf() {
    wchar_t name[256] = {};
    DWORD size = static_cast<DWORD>(std::size(name));
    if (!GetUserNameW(name, &size)) {
        return std::wstring();
    }
    std::wstring text(name, size - 1);
    const size_t slash = text.find_first_of(L"\\/");
    return ToLower(slash == std::wstring::npos ? text : text.substr(slash + 1));
}

std::wstring CurrentUserSid() {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) {
        return std::wstring();
    }
    UniqueHandle token(raw);
    BYTE buffer[256] = {};
    DWORD size = sizeof(buffer);
    if (!GetTokenInformation(token.Get(), TokenUser, buffer, sizeof(buffer), &size)) {
        return std::wstring();
    }
    return sys::SidToString(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid);
}

// Why the assistant must not disable this account; empty when it may.
std::wstring AccountGuard(const std::wstring& name) {
    if (Trim(name).empty()) {
        return L"用户名不能为空。";
    }
    if (IEquals(name, CurrentUserLeaf())) {
        return L"不能禁用 WinHunter 当前登录所用的账户 " + name + L"。";
    }
    sys::AccountEntry account;
    const std::wstring ownSid = CurrentUserSid();
    if (sys::QueryAccount(name, account).Ok() && !ownSid.empty() && IEquals(account.sid, ownSid)) {
        return L"不能禁用 WinHunter 当前登录所用的账户 " + name + L"。";
    }
    return std::wstring();
}

// ---- console output ------------------------------------------------------------------------

// Console programs write the OEM code page, UTF-8 or (wmic, some system tools) UTF-16 when
// their output is redirected.
std::wstring DecodeConsoleOutput(const std::string& raw) {
    const auto byte = [&raw](size_t i) { return static_cast<unsigned char>(raw[i]); };
    bool utf16 = raw.size() >= 2 && ((byte(0) == 0xFF && byte(1) == 0xFE) || (byte(0) == 0xFE && byte(1) == 0xFF));
    size_t start = utf16 ? 2 : 0;
    if (!utf16 && raw.size() >= 8 && raw.size() % 2 == 0) {
        // Text written as UTF-16 without a byte order mark: every second byte is zero.
        utf16 = true;
        for (size_t i = 0; i < (std::min)(raw.size(), static_cast<size_t>(64)); i += 2) {
            if (byte(i + 1) != 0 || byte(i) == 0) {
                utf16 = false;
                break;
            }
        }
    }
    if (!utf16) {
        return ConsoleBytesToWide(raw);
    }
    const bool swapped = byte(0) == 0xFE;
    std::wstring out;
    out.reserve(raw.size() / 2);
    for (size_t i = start; i + 1 < raw.size(); i += 2) {
        unsigned value = static_cast<unsigned>(byte(i)) | (static_cast<unsigned>(byte(i + 1)) << 8);
        if (swapped) {
            value = (value >> 8) | (value << 8);
        }
        if (value != 0) {
            out += static_cast<wchar_t>(value);
        }
    }
    return out;
}

uint32_t ProtocolOf(const std::wstring& name) {
    const std::wstring lower = ToLower(name);
    return lower == L"tcp" ? 6 : lower == L"udp" ? 17 : 256;
}

const wchar_t* ProtocolName(uint32_t protocol) { return protocol == 6 ? L"TCP" : protocol == 17 ? L"UDP" : L"任意协议"; }

}  // namespace

// ---- processes -----------------------------------------------------------------------------

std::wstring DescribeEndProcess(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 1, kAnyPid));
    std::wstring name;
    const std::wstring refusal = ProcessGuard(pid, name);
    if (!refusal.empty()) {
        return refusal;
    }
    sys::ProcessBasic basic;
    sys::QueryProcessBasic(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid)), basic);
    request.title = Format(L"结束进程 %ls (PID %u)", name.c_str(), pid);
    request.arguments = {{L"映像路径", basic.path}, {L"用户", basic.user}, {L"命令行", basic.commandLine}};
    request.reason = args.Text(L"reason");
    if (paths::IsSystemOwned(basic.path)) {
        request.warning = L"该进程运行的是 Windows 或 Program Files 目录中的程序，请确认它确实在做恶意的事。";
    }
    return std::wstring();
}

std::wstring DescribeSuspendProcess(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 1, kAnyPid));
    std::wstring name;
    const std::wstring refusal = ProcessGuard(pid, name);
    if (!refusal.empty()) {
        return refusal;
    }
    sys::ProcessBasic basic;
    sys::QueryProcessBasic(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid)), basic);
    request.title = Format(L"挂起进程 %ls (PID %u)", name.c_str(), pid);
    request.arguments = {{L"映像路径", basic.path}, {L"用户", basic.user}};
    request.reason = args.Text(L"reason");
    return std::wstring();
}

std::wstring DescribeResumeProcess(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 1, kAnyPid));
    sys::ProcessBasic basic;
    sys::QueryProcessBasic(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid)), basic);
    if (basic.openStatus.Failed() && basic.path.empty()) {
        return L"找不到进程 PID " + std::to_wstring(pid) + L"（可能已经退出）。";
    }
    request.title = Format(L"恢复进程 %ls (PID %u)", paths::FileName(basic.path).c_str(), pid);
    request.arguments = {{L"映像路径", basic.path}};
    request.reason = args.Text(L"reason");
    return std::wstring();
}

ToolResult EndProcess(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 1, kAnyPid));
    std::wstring name;
    const std::wstring refusal = ProcessGuard(pid, name);
    if (!refusal.empty()) {
        return Failure(refusal);
    }
    UniqueHandle process(OpenProcess(PROCESS_TERMINATE, FALSE, pid));
    if (!process || !TerminateProcess(process.Get(), 1)) {
        return Failure(ActionFailure(L"结束进程", Status::FromWin32(GetLastError())));
    }
    return {L"已结束进程 " + name + L" (PID " + std::to_wstring(pid) + L")。"};
}

ToolResult SuspendProcess(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 1, kAnyPid));
    std::wstring name;
    const std::wstring refusal = ProcessGuard(pid, name);
    if (!refusal.empty()) {
        return Failure(refusal);
    }
    UniqueHandle process(OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid));
    if (!process || !SetProcessSuspended(process.Get(), true)) {
        return Failure(ActionFailure(L"挂起进程", Status::FromWin32(GetLastError())));
    }
    return {L"已挂起进程 " + name + L" (PID " + std::to_wstring(pid) + L")：它的线程都已暂停，直到 resume_process。"};
}

ToolResult ResumeProcess(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 1, kAnyPid));
    UniqueHandle process(OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid));
    if (!process || !SetProcessSuspended(process.Get(), false)) {
        return Failure(ActionFailure(L"恢复进程", Status::FromWin32(GetLastError())));
    }
    return {L"已恢复进程 PID " + std::to_wstring(pid) + L"。"};
}

// ---- autostarts ----------------------------------------------------------------------------

std::wstring DescribeAutostart(const Json& input, AiActionRequest& request, bool remove) {
    const Args args(input);
    const std::wstring location = args.Text(L"location");
    const std::wstring name = args.Text(L"name");
    std::vector<sys::AutostartEntry> entries;
    std::wstring note;
    sys::QueryAutostarts(entries, note);
    const sys::AutostartEntry* entry = FindAutostart(entries, location, name);
    if (entry == nullptr) {
        return L"找不到该启动项（列表可能已经变化），请重新调用 list_autostarts 获取最新的“位置”和“名称”。";
    }
    if (!remove && entry->approvedKey.empty()) {
        return L"该启动项没有启用/禁用开关，不能禁用；如需移除请改用 delete_autostart。";
    }
    request.title = Format(L"%ls启动项 %ls", remove ? L"删除" : L"禁用", entry->name.c_str());
    request.arguments = {{L"类别", entry->category},
                         {L"命令", entry->command.empty() ? entry->imagePath : entry->command},
                         {L"位置", AutostartLocation(*entry)},
                         {L"用户", entry->perUser ? entry->user : std::wstring(L"所有用户")}};
    request.reason = args.Text(L"reason");
    if (remove) {
        request.warning = entry->fileEntry    ? L"启动文件夹中的文件将移入回收站。"
                          : entry->wholeKey   ? L"整个注册表项将被删除。"
                                              : L"只删除这一个注册表值，程序文件保持不变。";
    }
    return std::wstring();
}

ToolResult ChangeAutostart(const Json& input, bool disable) {
    const Args args(input);
    const std::wstring location = args.Text(L"location");
    const std::wstring name = args.Text(L"name");
    std::vector<sys::AutostartEntry> entries;
    std::wstring note;
    sys::QueryAutostarts(entries, note);
    const sys::AutostartEntry* entry = FindAutostart(entries, location, name);
    if (entry == nullptr) {
        return Failure(L"找不到该启动项（列表可能已经变化），请重新调用 list_autostarts 获取最新的“位置”和“名称”。");
    }
    if (disable && entry->approvedKey.empty()) {
        return Failure(L"该启动项没有启用/禁用开关，不能禁用；如需移除请改用 delete_autostart。");
    }
    const Status status = disable ? sys::SetAutostartDisabled(*entry, true) : sys::DeleteAutostart(*entry);
    if (status.Failed()) {
        return Failure(ActionFailure(disable ? L"禁用启动项" : L"删除启动项", status));
    }
    return {disable ? L"已禁用启动项 " + entry->name + L"。可以用同样的参数重新启用。"
                    : L"已删除启动项 " + entry->name + L"。"};
}

std::wstring DescribeDisableAutostart(const Json& input, AiActionRequest& request) { return DescribeAutostart(input, request, false); }
std::wstring DescribeDeleteAutostart(const Json& input, AiActionRequest& request) { return DescribeAutostart(input, request, true); }
ToolResult DisableAutostart(const Json& input, CancellationToken& /*cancel*/) { return ChangeAutostart(input, true); }
ToolResult DeleteAutostart(const Json& input, CancellationToken& /*cancel*/) { return ChangeAutostart(input, false); }

// ---- scheduled tasks -----------------------------------------------------------------------

std::wstring DescribeTask(const Json& input, AiActionRequest& request, bool remove) {
    const Args args(input);
    const std::wstring path = args.Text(L"path");
    int state = 0;
    bool enabled = true;
    const Status status = sys::QueryTaskState(path, state, enabled);
    if (status.Failed()) {
        return L"找不到计划任务“" + path + L"”：" + status.Message();
    }
    request.title = Format(L"%ls计划任务 %ls", remove ? L"删除" : L"禁用", path.c_str());
    request.arguments = {{L"当前状态", std::wstring(sys::TaskStateName(state)) + (enabled ? L"" : L"，已禁用")}};
    request.reason = args.Text(L"reason");
    if (IStartsWith(path, L"\\Microsoft\\")) {
        request.warning = L"这是 Windows 自带的计划任务，禁用或删除可能影响系统功能。";
    }
    return std::wstring();
}

ToolResult ChangeTask(const Json& input, bool remove) {
    const Args args(input);
    const std::wstring path = args.Text(L"path");
    const Status status = remove ? sys::DeleteTask(path) : sys::SetTaskEnabled(path, false);
    if (status.Failed()) {
        return Failure(ActionFailure(remove ? L"删除计划任务" : L"禁用计划任务", status));
    }
    return {remove ? L"已删除计划任务 " + path + L"。" : L"已禁用计划任务 " + path + L"。"};
}

std::wstring DescribeDisableTask(const Json& input, AiActionRequest& request) { return DescribeTask(input, request, false); }
std::wstring DescribeDeleteTask(const Json& input, AiActionRequest& request) { return DescribeTask(input, request, true); }
ToolResult DisableTask(const Json& input, CancellationToken& /*cancel*/) { return ChangeTask(input, false); }
ToolResult DeleteTaskAction(const Json& input, CancellationToken& /*cancel*/) { return ChangeTask(input, true); }

// ---- services ------------------------------------------------------------------------------

std::wstring DescribeService(const Json& input, AiActionRequest& request, ServiceAction action) {
    const Args args(input);
    const std::wstring name = args.Text(L"name");
    const std::wstring refusal = ServiceGuard(name, action);
    if (!refusal.empty()) {
        return refusal;
    }
    std::vector<sys::ServiceEntry> services;
    sys::QueryServices(services);
    const sys::ServiceEntry* service = FindService(services, name);
    if (service == nullptr) {
        return L"找不到服务“" + name + L"”，请用 list_services 核对服务名。";
    }
    static const wchar_t* const kVerbs[] = {L"停止服务", L"禁用服务", L"删除服务"};
    request.title = Format(L"%ls %ls", kVerbs[static_cast<int>(action)], service->name.c_str());
    const std::wstring image = service->imagePathRaw.empty() ? service->serviceDll : service->imagePathRaw;
    request.arguments = {{L"显示名", service->displayName},
                         {L"映像", image},
                         {L"当前状态", sys::ServiceStateName(service->state)},
                         {L"启动类型", sys::ServiceStartName(service->startType)}};
    request.reason = args.Text(L"reason");
    if (IsWindowsComponent(service->imagePath.empty() ? service->serviceDll : service->imagePath)) {
        request.warning = L"这是 Windows 自带的服务，停止或禁用可能影响系统功能。";
    }
    if (action == ServiceAction::Delete && service->state != SERVICE_STOPPED) {
        request.warning += L"服务仍在运行：删除要等它停止之后才真正生效。";
    }
    return std::wstring();
}

ToolResult ChangeService(const Json& input, ServiceAction action) {
    const Args args(input);
    const std::wstring name = args.Text(L"name");
    const std::wstring refusal = ServiceGuard(name, action);
    if (!refusal.empty()) {
        return Failure(refusal);
    }
    Status status;
    const wchar_t* verb = L"";
    switch (action) {
    case ServiceAction::Stop:
        verb = L"停止服务";
        status = sys::ControlServiceByName(name.c_str(), SERVICE_CONTROL_STOP);
        break;
    case ServiceAction::Disable:
        verb = L"禁用服务";
        status = sys::SetServiceStartType(name.c_str(), SERVICE_DISABLED);
        break;
    case ServiceAction::Delete:
        verb = L"删除服务";
        status = sys::DeleteServiceByName(name.c_str());
        break;
    }
    if (status.Failed()) {
        return Failure(ActionFailure(verb, status));
    }
    return {std::wstring(verb) + L" " + name + L" 成功。"};
}

std::wstring DescribeStopService(const Json& input, AiActionRequest& request) { return DescribeService(input, request, ServiceAction::Stop); }
std::wstring DescribeDisableService(const Json& input, AiActionRequest& request) { return DescribeService(input, request, ServiceAction::Disable); }
std::wstring DescribeDeleteService(const Json& input, AiActionRequest& request) { return DescribeService(input, request, ServiceAction::Delete); }
ToolResult StopService(const Json& input, CancellationToken& /*cancel*/) { return ChangeService(input, ServiceAction::Stop); }
ToolResult DisableService(const Json& input, CancellationToken& /*cancel*/) { return ChangeService(input, ServiceAction::Disable); }
ToolResult DeleteServiceAction(const Json& input, CancellationToken& /*cancel*/) { return ChangeService(input, ServiceAction::Delete); }

// ---- accounts ------------------------------------------------------------------------------

std::wstring DescribeDisableAccount(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const std::wstring name = args.Text(L"name");
    const std::wstring refusal = AccountGuard(name);
    if (!refusal.empty()) {
        return refusal;
    }
    sys::AccountEntry account;
    const bool known = sys::QueryAccount(name, account).Ok();
    request.title = L"禁用账户 " + name;
    request.arguments = {{L"SID", known ? account.sid : std::wstring()}, {L"所属组", known ? Join(account.groups, L"、") : std::wstring()}};
    request.reason = args.Text(L"reason");
    request.warning = L"禁用后该账户无法登录，也无法再作为服务账户运行；可以在「账户」页面重新启用。";
    return std::wstring();
}

ToolResult DisableAccount(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const std::wstring name = args.Text(L"name");
    const std::wstring refusal = AccountGuard(name);
    if (!refusal.empty()) {
        return Failure(refusal);
    }
    const Status status = sys::SetAccountDisabled(name, true);
    if (status.Failed()) {
        return Failure(ActionFailure(L"禁用账户", status));
    }
    return {L"已禁用本地账户 " + name + L"。"};
}

// ---- WMI, files, firewall ------------------------------------------------------------------

std::wstring DescribeDeleteWmi(const Json& input, AiActionRequest& request) {
    const Args args(input);
    std::vector<std::wstring> paths;
    for (const Json& item : input.Get(L"paths").Items()) {
        paths.push_back(Trim(item.AsText()));
    }
    request.title = Format(L"删除 WMI 持久化对象（%u 个）", static_cast<unsigned>(paths.size()));
    request.arguments = {{L"对象路径", Join(paths, L"\n", 20)}};
    request.reason = args.Text(L"reason");
    return std::wstring();
}

ToolResult DeleteWmi(const Json& input, CancellationToken& /*cancel*/) {
    std::vector<std::wstring> paths;
    for (const Json& item : input.Get(L"paths").Items()) {
        const std::wstring path = Trim(item.AsText());
        if (!path.empty()) {
            paths.push_back(path);
        }
    }
    if (paths.empty()) {
        return Failure(L"paths 不能为空。");
    }
    std::wstring note;
    const Status status = sys::DeleteWmiObjects(paths, note);
    if (status.Failed()) {
        return Failure(ActionFailure(L"删除 WMI 对象", status) + (note.empty() ? std::wstring() : L"\n" + note));
    }
    return {Format(L"已删除 %u 个 WMI 对象。", static_cast<unsigned>(paths.size())) + (note.empty() ? std::wstring() : L"\n" + note)};
}

std::wstring DescribeDeleteFile(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const std::wstring path = sys::ExpandEnvironment(args.Text(L"path"));
    if (path.empty()) {
        return L"path 不能为空。";
    }
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return L"文件不存在：" + path;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return L"只能删除文件，不能删除目录：" + path;
    }
    request.title = L"删除文件 " + paths::FileName(path);
    std::wstring facts;
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        facts = Format(L"%ls，修改于 %ls", FormatSize((static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow).c_str(),
                       FormatDateTime((static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime).c_str());
    }
    request.arguments = {{L"路径", path},
                         {L"文件", facts},
                         {L"签名", SignatureOf(sys::FileVerService::Get().Get(path))}};
    request.reason = args.Text(L"reason");
    if (paths::IsUnder(path, paths::WindowsDirectory())) {
        request.warning = L"该文件位于 Windows 目录内：删除系统文件可能损坏系统，请确认它确实是恶意文件。";
    }
    return std::wstring();
}

ToolResult DeleteFile(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring path = sys::ExpandEnvironment(args.Text(L"path"));
    const DWORD attributes = path.empty() ? INVALID_FILE_ATTRIBUTES : GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return Failure(L"文件不存在：" + path);
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return Failure(L"只能删除文件，不能删除目录：" + path);
    }
    std::wstring method;
    const Status status = sys::ForceDeleteFile(path, false, method, cancel);
    if (status.Failed()) {
        return Failure(ActionFailure(L"删除文件", status) + L"\n" + path);
    }
    return {L"已删除文件 " + path + (method.empty() ? std::wstring() : L"（" + method + L"）") + L"。"};
}

std::wstring DescribeBlockAddress(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const std::wstring address = args.Text(L"remote_address");
    const std::wstring ports = args.Text(L"local_ports");
    const uint32_t protocol = ProtocolOf(args.Text(L"protocol"));
    request.title = L"封禁远程地址 " + address;
    request.arguments = {{L"远程地址", address},
                         {L"协议", ProtocolName(protocol)},
                         {L"本地端口", ports.empty() ? std::wstring(L"任意") : ports},
                         {L"方向", L"入站和出站（各一条阻止规则）"}};
    request.reason = args.Text(L"reason");
    return std::wstring();
}

ToolResult BlockAddress(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    sys::FirewallBlockRequest request;
    request.remoteAddress = args.Text(L"remote_address");
    request.protocol = ProtocolOf(args.Text(L"protocol"));
    request.localPorts = args.Text(L"local_ports");
    request.description = L"由 WinHunter AI 排查助手添加";
    std::wstring name;
    const Status status = sys::AddFirewallBlockRule(request, name);
    if (status.Failed()) {
        return Failure(status.code == ERROR_INVALID_PARAMETER
                           ? L"无法添加防火墙规则：请检查 remote_address（IP、CIDR 或地址范围）和 local_ports（TCP/UDP 端口列表）。"
                           : ActionFailure(L"添加防火墙阻止规则", status));
    }
    return {L"已添加防火墙阻止规则“" + name + L"”（入站和出站）。规则列在防火墙页面中，可用 remove_firewall_rule 删除。"};
}

std::wstring DescribeRemoveRule(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const std::wstring name = args.Text(L"name");
    std::vector<sys::FirewallRule> rules;
    sys::QueryFirewallRules(rules);
    unsigned count = 0;
    for (const auto& rule : rules) {
        count += IEquals(rule.name, name) ? 1u : 0u;
    }
    request.title = L"删除防火墙规则 “" + name + L"”";
    request.arguments = {{L"同名规则", Format(L"%u 条（全部删除）", count)}};
    request.reason = args.Text(L"reason");
    if (count == 0) {
        return L"找不到名为“" + name + L"”的防火墙规则。";
    }
    return std::wstring();
}

ToolResult RemoveRule(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const std::wstring name = args.Text(L"name");
    const Status status = sys::DeleteFirewallRuleByName(name);
    if (status.Failed()) {
        return Failure(ActionFailure(L"删除防火墙规则", status));
    }
    return {L"已删除名为“" + name + L"”的防火墙规则。"};
}

// ---- driver and shell ----------------------------------------------------------------------

std::wstring DescribeLoadDriver(const Json& input, AiActionRequest& request) {
    request.title = L"加载 WinHunter 内核驱动";
    request.arguments = {{L"驱动", L"WinHunterDrv.sys（程序内嵌，测试签名）"}};
    request.reason = Args(input).Text(L"reason");
    request.warning = L"加载内核驱动需要管理员权限和已生效的测试签名模式。";
    return std::wstring();
}

ToolResult LoadDriver(const Json& /*input*/, CancellationToken& /*cancel*/) {
    std::wstring detail;
    const Status status = sys::DriverClient::Get().Load(detail);
    return status.Ok() ? ToolResult{Trim(detail).empty() ? L"内核驱动已加载。" : Trim(detail)} : Failure(detail);
}

std::wstring DescribeUnloadDriver(const Json& input, AiActionRequest& request) {
    request.title = L"卸载 WinHunter 内核驱动";
    request.arguments = {{L"驱动", L"WinHunterDrv.sys"}};
    request.reason = Args(input).Text(L"reason");
    request.warning = L"卸载后 SSDT、内核回调、隐藏进程检测在重新加载前没有数据。";
    return std::wstring();
}

ToolResult UnloadDriver(const Json& /*input*/, CancellationToken& /*cancel*/) {
    sys::DriverClient& driver = sys::DriverClient::Get();
    if (!driver.IsLoaded()) {
        return {L"内核驱动当前没有加载。"};
    }
    const Status status = driver.Unload();
    return status.Ok() ? ToolResult{L"已卸载内核驱动 WinHunterDrv.sys。"} : Failure(ActionFailure(L"卸载内核驱动", status));
}

std::wstring DescribeShell(const Json& input, AiActionRequest& request) {
    const Args args(input);
    const std::wstring command = args.Text(L"command");
    if (command.empty()) {
        return L"command 不能为空。";
    }
    request.title = L"在本机执行命令";
    request.arguments = {{L"命令", command}, {L"超时", std::to_wstring(args.Int(L"timeout_seconds", 60, 5, 600)) + L" 秒"}};
    request.reason = args.Text(L"reason");
    request.alwaysAsk = true;
    request.warning = L"命令以当前用户身份通过 cmd.exe 执行，无法交互输入；输出会发送给模型。";
    return std::wstring();
}

ToolResult RunShell(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring command = args.Text(L"command");
    if (command.empty()) {
        return Failure(L"command 不能为空。");
    }
    sys::RunOptions options;
    options.timeoutMs = static_cast<DWORD>(args.Int(L"timeout_seconds", 60, 5, 600)) * 1000;
    options.cancel = &cancel;
    std::string raw;
    DWORD exitCode = static_cast<DWORD>(-1);
    const Status status = sys::RunAndCaptureTimed(paths::SystemDirectory() + L"\\cmd.exe", L"/d /s /c \"" + command + L"\"", raw, options, &exitCode);
    std::wstring out = Format(L"退出码: %ld\n", static_cast<long>(exitCode));
    const std::wstring text = DecodeConsoleOutput(raw);
    out += text.empty() ? L"（没有输出）\n" : text + (text.back() == L'\n' ? std::wstring() : std::wstring(L"\n"));
    if (!status.Ok()) {
        out += status.code == ERROR_TIMEOUT ? L"\n命令超时，已被终止；以上是它已输出的内容。\n" : L"\n命令已取消。\n";
        return {Finish(out), true};
    }
    return {Finish(out)};
}

std::vector<ToolDefinition> ResponseTools() {
    const Json reason = Text(L"Why, in one sentence: the user reads it before approving");
    const Json location = Text(L"'location' of the entry, exactly as list_autostarts returned it");
    const Json entryName = Text(L"'name' of the entry, exactly as list_autostarts returned it");
    const Json taskPath = Text(L"Task path, exactly as list_scheduled_tasks returned it");
    const Json serviceName = Text(L"Service name, exactly as list_services returned it");
    return {
        Make(L"terminate_process", L"Ends a process. Refuses the processes Windows needs to run; the user approves the call.",
             Schema({{L"pid", Number(L"Process ID", 1, kAnyPid)}, {L"reason", reason}}, {L"pid", L"reason"}), ToolClass::Confirm, EndProcess,
             DescribeEndProcess),
        Make(L"suspend_process", L"Freezes a process by suspending its threads, without ending it. Reversible with resume_process.",
             Schema({{L"pid", Number(L"Process ID", 1, kAnyPid)}, {L"reason", reason}}, {L"pid", L"reason"}), ToolClass::Confirm,
             SuspendProcess, DescribeSuspendProcess),
        Make(L"resume_process", L"Resumes a suspended process.",
             Schema({{L"pid", Number(L"Process ID", 1, kAnyPid)}, {L"reason", reason}}, {L"pid", L"reason"}), ToolClass::Confirm,
             ResumeProcess, DescribeResumeProcess),
        Make(L"disable_autostart", L"Disables an autostart entry the way Task Manager does (reversible).",
             Schema({{L"location", location}, {L"name", entryName}, {L"reason", reason}}, {L"location", L"name", L"reason"}), ToolClass::Confirm,
             DisableAutostart, DescribeDisableAutostart),
        Make(L"delete_autostart", L"Removes an autostart entry (registry value or key, or the startup file). The program file itself stays.",
             Schema({{L"location", location}, {L"name", entryName}, {L"reason", reason}}, {L"location", L"name", L"reason"}), ToolClass::Confirm,
             DeleteAutostart, DescribeDeleteAutostart),
        Make(L"disable_scheduled_task", L"Disables a scheduled task (reversible).",
             Schema({{L"path", taskPath}, {L"reason", reason}}, {L"path", L"reason"}), ToolClass::Confirm, DisableTask, DescribeDisableTask),
        Make(L"delete_scheduled_task", L"Deletes a scheduled task.",
             Schema({{L"path", taskPath}, {L"reason", reason}}, {L"path", L"reason"}), ToolClass::Confirm, DeleteTaskAction, DescribeDeleteTask),
        Make(L"stop_service", L"Stops a running service. Refuses the protection and infrastructure services Windows needs.",
             Schema({{L"name", serviceName}, {L"reason", reason}}, {L"name", L"reason"}), ToolClass::Confirm, StopService, DescribeStopService),
        Make(L"disable_service", L"Sets a service's start type to Disabled, so it no longer starts with Windows.",
             Schema({{L"name", serviceName}, {L"reason", reason}}, {L"name", L"reason"}), ToolClass::Confirm, DisableService, DescribeDisableService),
        Make(L"delete_service", L"Marks a service for deletion.",
             Schema({{L"name", serviceName}, {L"reason", reason}}, {L"name", L"reason"}), ToolClass::Confirm, DeleteServiceAction,
             DescribeDeleteService),
        Make(L"disable_account",
             L"Disables a local account (containment of a compromised account); it can be enabled again on the accounts page.",
             Schema({{L"name", Text(L"Local account name")}, {L"reason", reason}}, {L"name", L"reason"}), ToolClass::Confirm, DisableAccount,
             DescribeDisableAccount),
        Make(L"delete_wmi_persistence", L"Deletes WMI subscription objects (bindings, filters, consumers) by object path.",
             Schema({{L"paths", List(L"Object paths exactly as list_wmi_persistence returned them")}, {L"reason", reason}}, {L"paths", L"reason"}),
             ToolClass::Confirm, DeleteWmi, DescribeDeleteWmi),
        Make(L"delete_file", L"Deletes one file (refuses directories). Get its details with get_file_info first.",
             Schema({{L"path", Text(L"Full path of the file")}, {L"reason", reason}}, {L"path", L"reason"}), ToolClass::Confirm, DeleteFile,
             DescribeDeleteFile),
        Make(L"block_remote_address",
             L"Containment: adds Windows Firewall block rules for a remote IP address, CIDR prefix or range (inbound and outbound).",
             Schema({{L"remote_address", Text(L"An address, a CIDR prefix (\"10.0.0.0/8\") or a range; \"*\" for any")},
                     {L"protocol", Choice(L"Protocol (default any)", {L"any", L"tcp", L"udp"})},
                     {L"local_ports", Text(L"Only with tcp/udp: a port, a list or a range (\"445\", \"1024-2048\"); empty = any")},
                     {L"reason", reason}},
                   {L"remote_address", L"reason"}),
             ToolClass::Confirm, BlockAddress, DescribeBlockAddress),
        Make(L"remove_firewall_rule", L"Removes the firewall rules that carry a rule name, for instance one created by block_remote_address.",
             Schema({{L"name", Text(L"Rule name")}, {L"reason", reason}}, {L"name", L"reason"}), ToolClass::Confirm, RemoveRule,
             DescribeRemoveRule),
        Make(L"load_kernel_driver",
             L"Loads the embedded WinHunter kernel driver, which check_kernel_integrity needs: that tool does not load the driver by itself. "
             L"The user approves the call; the driver only reads kernel state.",
             Schema({{L"reason", reason}}, {L"reason"}), ToolClass::Confirm, LoadDriver, DescribeLoadDriver),
        Make(L"unload_kernel_driver",
             L"Unloads the WinHunter kernel driver. WinHunter unloads it when it closes; call this only when the user asks for it.",
             Schema({{L"reason", reason}}, {L"reason"}), ToolClass::Confirm, UnloadDriver, DescribeUnloadDriver),
        Make(L"run_shell_command",
             L"Runs one command line through cmd.exe on this machine and returns its output (no interactive input). The exact command is "
             L"shown to the user, who approves it every time.",
             Schema({{L"command", Text(L"The command line, as typed in cmd.exe")},
                     {L"timeout_seconds", Number(L"Limit for the whole run (default 60)", 5, 600)},
                     {L"reason", reason}},
                   {L"command", L"reason"}),
             ToolClass::AlwaysConfirm, RunShell, DescribeShell),
    };
}

}  // namespace aid

}  // namespace wh::views
