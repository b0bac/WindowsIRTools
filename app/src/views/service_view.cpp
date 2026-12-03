#include "pch.h"
#include "views/service_view.h"

#include "app.h"
#include "base/handle.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/path_util.h"
#include "ui/ui.h"
#include "views/common.h"
#include "views/views.h"

namespace wh::views {

namespace {

enum Column {
    ColName = 0,
    ColDisplayName,
    ColType,
    ColState,
    ColStart,
    ColPid,
    ColImage,
    ColArguments,
    ColServiceDll,
    ColAccount,
    ColSigner,
    ColCompany,
    ColDescription,
    ColModified
};

enum Command {
    CmdStart = kCmdUser + 0,
    CmdStop,
    CmdPause,
    CmdContinue,
    CmdRestart,
    CmdGotoProcess,
    CmdSetAutomatic,
    CmdSetManual,
    CmdSetDisabled,
    CmdDeleteService,
    CmdOpenServiceDllLocation,
};

// Keys changed within this period are pointed out: recently installed software stands out.
constexpr uint64_t kRecentInterval = 7ull * 24 * 60 * 60 * 10000000;  // FILETIME ticks (100 ns)

// True for the per-user services of Windows 10 and later (SERVICE_USER_*): a template plus one
// instance per signed-in user.
bool IsPerUserService(const sys::ServiceEntry& service) {
    return (service.type & (sys::kServiceUserOwnProcess | sys::kServiceUserShareProcess)) != 0;
}

void EvaluateServiceRisk(const ServiceItem& item, RiskAccumulator& risk) {
    const sys::ServiceEntry& service = item.service;
    // The SCM lists a per-user service only as the instances of the users signed in right now; its
    // template is never listed.
    if (!service.listedByScm && !IsPerUserService(service)) {
        risk.Add(ui::Risk::Medium, L"注册表中有该服务项，但服务控制管理器 (SCM) 未列出它（新安装待重启生效，或注册表被篡改）");
    }
    // Legacy file system drivers (Ntfs, Npfs, ...) are registered by the kernel and carry no image path.
    const bool win32Service = (service.type & (sys::kServiceWin32OwnProcess | sys::kServiceWin32ShareProcess)) != 0;
    if (service.imagePathRaw.empty()) {
        if (win32Service) {
            risk.Add(ui::Risk::Medium, L"服务项缺少 ImagePath（映像路径）");
        }
    } else if (service.imagePathRaw[0] != L'"' && !service.arguments.empty() &&
               service.imagePath.find(L' ') != std::wstring::npos) {
        risk.Add(ui::Risk::Medium, L"服务路径含空格但未加引号（存在被劫持的风险）");
    }
    if (!item.svchostRegistered) {
        risk.Add(ui::Risk::High, L"svchost 服务未登记在 Svchost 组中（伪装的系统服务）");
    }
    const std::wstring location = ServiceTraits::Path(item);
    AddSignatureRisk(risk, item.file.get(), location, item.fileMissing, false);
    if (!service.serviceDll.empty() && !paths::IsSystemOwned(service.serviceDll)) {
        risk.Add(paths::IsUserWritableLocation(service.serviceDll) ? ui::Risk::High : ui::Risk::Medium,
                 L"服务 DLL 不在系统目录中");
    }
    std::wstring reason;
    const ui::Risk commandRisk = CommandLineRisk(service.imagePathRaw, reason);
    risk.Add(commandRisk, reason);
    if (service.lastWriteTime != 0) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const uint64_t now64 = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        if (now64 > service.lastWriteTime && now64 - service.lastWriteTime < kRecentInterval) {
            risk.Add(ui::Risk::Low, L"服务项在最近 7 天内被修改");
        }
    }
}

const wchar_t* EnabledText(bool value) { return value ? L"是" : L"否"; }

}  // namespace

void ServiceView::Load(std::vector<ServiceItem>& items, CancellationToken&) {
    std::vector<sys::ServiceEntry> services;
    if (sys::QueryServices(services).Failed() && services.empty()) {
        return;
    }
    const auto groups = sys::QuerySvchostGroups();
    items.reserve(services.size());
    for (auto& service : services) {
        ServiceItem item;
        item.service = std::move(service);
        const std::wstring lowerName = ToLower(item.service.name);
        if (IEquals(paths::FileName(item.service.imagePath), L"svchost.exe")) {
            item.svchostGroup = sys::SvchostGroupOf(item.service.arguments);
            const auto group = groups.find(ToLower(item.svchostGroup));
            if (group == groups.end()) {
                item.svchostRegistered = false;
            } else {
                // The groups name each hosted service. A per-user instance is listed under its template
                // ("CaptureService" for CaptureService_d2e93b) or under a name of the group's own
                // (BcastDVRUserService hosts cbdhsvc).
                const bool perUser = IsPerUserService(item.service);
                std::wstring listedName = item.service.name;
                if (perUser) {
                    const size_t underscore = listedName.rfind(L'_');
                    if (underscore != std::wstring::npos) {
                        listedName.resize(underscore);
                    }
                }
                item.svchostRegistered = std::any_of(group->second.begin(), group->second.end(), [&](const std::wstring& listed) {
                    return IEquals(listed, item.service.name) || IEquals(listed, listedName) ||
                           (perUser && IEquals(listed, item.svchostGroup));
                });
            }
        }
        item.fileMissing = FileMissing(ServiceTraits::Path(item));
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> ServiceView::DefineColumns() const {
    return {
        {L"服务名", 190},      {L"显示名称", 210},      {L"类型", 130},          {L"状态", 80},            {L"启动类型", 100},
        {L"PID", 60, LVCFMT_RIGHT}, {L"映像路径", 300}, {L"参数", 150},          {L"服务 DLL", 300},      {L"账户", 110},
        {L"签名者", 180},      {L"公司", 160},          {L"描述", 230},          {L"修改时间", 140},
    };
}

std::wstring ServiceView::CountText(size_t count) const { return Format(L"%u 个服务", static_cast<unsigned>(count)); }

std::wstring ServiceTraits::Path(const ServiceItem& item) {
    return !item.service.serviceDll.empty() ? item.service.serviceDll : item.service.imagePath;
}

std::wstring ServiceTraits::Key(const ServiceItem& item) { return item.service.name; }

std::wstring ServiceTraits::Text(const ServiceItem& item, int column, const Model&) {
    const sys::ServiceEntry& service = item.service;
    switch (column) {
    case ColName: return service.name;
    case ColDisplayName: return service.displayName;
    case ColType: return sys::ServiceTypeName(service.type);
    case ColState: return sys::ServiceStateName(service.state);
    case ColStart: return sys::ServiceStartName(service.startType);
    case ColPid: return service.processId != 0 ? FormatNumber(service.processId) : std::wstring();
    case ColImage: return service.imagePathRaw;
    case ColArguments: return service.arguments;
    case ColServiceDll: return service.serviceDll;
    case ColAccount: return service.account;
    case ColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    case ColCompany: return item.file ? item.file->company : std::wstring();
    case ColDescription: return service.description;
    case ColModified: return FormatDateTime(service.lastWriteTime);
    default: return std::wstring();
    }
}

ui::Risk ServiceTraits::RiskOf(const ServiceItem& item) {
    RiskAccumulator risk;
    EvaluateServiceRisk(item, risk);
    return risk.Level();
}

std::wstring ServiceRiskText(const ServiceItem& item) {
    RiskAccumulator risk;
    EvaluateServiceRisk(item, risk);
    return risk.Text();
}

std::wstring ServiceTraits::Details(const ServiceItem& item, const Model&) {
    RiskAccumulator risk;
    EvaluateServiceRisk(item, risk);
    const sys::ServiceEntry& service = item.service;
    DetailText text;
    risk.Describe(text);
    text.Add(L"服务", service.name);
    text.Add(L"显示名称", service.displayName);
    text.Add(L"描述", service.description);
    text.Add(L"类型 / 状态", Format(L"%s / %s", sys::ServiceTypeName(service.type), sys::ServiceStateName(service.state)));
    text.Add(L"启动类型", Format(L"%s%s%s", sys::ServiceStartName(service.startType), service.delayedAutoStart ? L"（延迟启动）" : L"",
                                  service.launchProtected ? L"（受保护）" : L""));
    text.Add(L"映像路径", service.imagePathRaw);
    text.Add(L"参数", service.arguments);
    text.Add(L"服务 DLL", service.serviceDll);
    text.Add(L"账户", service.account);
    text.Add(L"服务组", service.group);
    text.AddList(L"依赖服务", service.dependencies);
    text.Add(L"触发器", service.triggers != 0 ? std::to_wstring(service.triggers) : std::wstring());
    text.Add(L"进程 ID", service.processId != 0 ? Format(L"%lu  (退出码 %lu)", service.processId, service.exitCode) : std::wstring());
    text.Add(L"Svchost 组", item.svchostGroup);
    text.Add(L"注册表项", L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + service.name);
    text.Add(L"修改时间", FormatDateTime(service.lastWriteTime));
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"文件版本", item.file->fileVersion);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    return text.Build();
}

bool ServiceTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& left = model.Item(a).service;
    const auto& right = model.Item(b).service;
    switch (column) {
    case ColState: return left.state < right.state;
    case ColStart: return left.startType < right.startType;
    case ColPid: return left.processId < right.processId;
    case ColModified: return left.lastWriteTime < right.lastWriteTime;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void ServiceTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::ServiceEntry& service = model.Item(rows[0]).service;
    const bool running = service.state == SERVICE_RUNNING;
    menu.Add(CmdStart, L"启动服务");
    menu.Add(CmdStop, L"停止服务");
    menu.Add(CmdRestart, L"重启服务");
    menu.Add(CmdPause, L"暂停服务");
    menu.Add(CmdContinue, L"继续服务");
    menu.Separator();
    menu.Add(CmdSetAutomatic, L"启动类型：自动");
    menu.Add(CmdSetManual, L"启动类型：手动");
    menu.Add(CmdSetDisabled, L"启动类型：禁用");
    menu.Separator();
    if (service.processId != 0 && running) {
        menu.Add(CmdGotoProcess, Format(L"转到进程 (PID %lu)", service.processId));
    }
    menu.AddOpenLocation(service.imagePath);
    if (!service.serviceDll.empty()) {
        menu.AddOpenLocation(service.serviceDll);
    }
    menu.AddFileProperties(ServiceTraits::Path(model.Item(rows[0])));
    menu.AddCopy(L"服务名", service.name);
    menu.AddCopy(L"映像路径", service.imagePathRaw);
    menu.AddOpenRegistryKey(L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + service.name);
    menu.AddCopy(L"注册表项", L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + service.name);
    menu.Separator();
    menu.Add(CmdDeleteService, L"删除服务…");
}

bool ServiceTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    const HWND window = OwnerWindow();
    const sys::ServiceEntry& service = model.Item(rows[0]).service;
    Status status;
    bool refresh = true;
    switch (command) {
    case CmdStart: status = sys::StartServiceByName(service.name.c_str()); break;
    case CmdStop: status = sys::ControlServiceByName(service.name.c_str(), SERVICE_CONTROL_STOP); break;
    case CmdContinue: status = sys::ControlServiceByName(service.name.c_str(), SERVICE_CONTROL_CONTINUE); break;
    case CmdPause: status = sys::ControlServiceByName(service.name.c_str(), SERVICE_CONTROL_PAUSE); break;
    case CmdRestart: {
        // Stop, then start again half a second later without blocking the UI thread.
        const std::wstring name = service.name;
        status = sys::ControlServiceByName(name.c_str(), SERVICE_CONTROL_STOP);
        if (status.Ok()) {
            std::thread([name] {
                Sleep(500);
                sys::StartServiceByName(name.c_str());
                ui::TaskHost::Get().Post([] { App::Get().RefreshActiveViewLater(400); });
            }).detach();
        }
        break;
    }
    case CmdSetAutomatic: status = sys::SetServiceStartType(service.name.c_str(), SERVICE_AUTO_START); break;
    case CmdSetManual: status = sys::SetServiceStartType(service.name.c_str(), SERVICE_DEMAND_START); break;
    case CmdSetDisabled: status = sys::SetServiceStartType(service.name.c_str(), SERVICE_DISABLED); break;
    case CmdDeleteService:
        if (!App::Confirm(window,
                          Format(L"确定要删除服务“%ls”吗？\n\n删除后该服务将无法启动，此操作需要重新创建服务才能恢复。",
                                 service.name.c_str()),
                          L"删除服务")) {
            return true;
        }
        status = sys::DeleteServiceByName(service.name.c_str());
        break;
    case CmdGotoProcess:
        if (service.processId != 0) {
            if (ui::MainWindow* main = App::Get().main()) {
                main->NavigateTo(NodeId::Processes, std::to_wstring(service.processId));
            }
        }
        return true;
    default: return false;
    }
    if (status.Failed()) {
        App::ShowError(window, L"服务操作失败",
                       Format(L"对服务“%ls”的操作失败：%ls\n\n提示：启动、停止和删除服务需要以管理员身份运行。",
                              service.name.c_str(), status.Message().c_str()));
    }
    if (refresh) {
        App::Get().RefreshActiveViewLater(700);
    }
    return true;
}

void ServiceSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::ServiceEntry> services;
    const Status status = sys::QueryServices(services);
    report += Format(L"[services] status=%ls count=%u time=%ums\n", status.Hex().c_str(),
                     static_cast<unsigned>(services.size()), static_cast<unsigned>(GetTickCount64() - start));
    size_t running = 0;
    size_t drivers = 0;
    size_t unlisted = 0;
    for (const auto& service : services) {
        running += service.state == SERVICE_RUNNING;
        drivers += sys::IsDriverService(service.type);
        unlisted += !service.listedByScm;
    }
    report += Format(L"  running=%u drivers=%u notListedByScm=%u\n", static_cast<unsigned>(running),
                     static_cast<unsigned>(drivers), static_cast<unsigned>(unlisted));
    for (const auto& service : services) {
        if (!service.listedByScm) {
            report += Format(L"  not listed: %ls type=0x%X start=%lu image=<%ls>\n", service.name.c_str(), service.type,
                             service.startType, service.imagePathRaw.c_str());
        }
    }
}

}  // namespace wh::views
