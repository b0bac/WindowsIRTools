#include "pch.h"
#include "views/views.h"

#include "base/string_util.h"
#include "sys/native.h"
#include "sys/privilege.h"
#include "ui/dialog.h"
#include "ui/prompt.h"
#include "ui/text_view.h"
#include "views/account_view.h"
#include "views/ai_selftest.h"
#include "views/ai_view.h"
#include "views/artifacts_view.h"
#include "views/autostart_view.h"
#include "views/baseline_view.h"
#include "views/driver_views.h"
#include "views/eventlog_view.h"
#include "views/filetool_view.h"
#include "views/firewall_view.h"
#include "views/html_report.h"
#include "views/kernel_views.h"
#include "views/network_views.h"
#include "views/process_detail.h"
#include "views/process_view.h"
#include "views/registry_view.h"
#include "views/service_view.h"
#include "views/sysinfo_view.h"
#include "views/task_view.h"
#include "views/wmi_view.h"

namespace wh::views {

namespace {

template <typename Page>
std::unique_ptr<ui::View> CreatePage(HWND parent) {
    auto page = std::make_unique<Page>();
    if (!page->CreatePage(parent)) {
        return nullptr;
    }
    return page;
}

}  // namespace

const std::vector<NodeDef>& Nodes() noexcept {
    static const std::vector<NodeDef> nodes = {
        {NodeId::AiAssistant, NodeId::None, L"AI 排查助手", CreatePage<AiAssistantView>},
        {NodeId::Processes, NodeId::None, L"进程", CreatePage<ProcessView>},
        {NodeId::Kernel, NodeId::None, L"内核", nullptr},
        {NodeId::KernelModules, NodeId::Kernel, L"驱动模块", CreatePage<KernelModuleView>},
        {NodeId::DriverObjects, NodeId::Kernel, L"驱动对象", CreatePage<DriverObjectView>},
        {NodeId::Minifilters, NodeId::Kernel, L"文件系统过滤器", CreatePage<MinifilterView>},
        {NodeId::Ssdt, NodeId::Kernel, L"SSDT / Shadow", CreatePage<SsdtView>},
        {NodeId::KernelCallbacks, NodeId::Kernel, L"内核回调", CreatePage<KernelCallbackView>},
        {NodeId::HiddenProcesses, NodeId::Kernel, L"隐藏进程检测", CreatePage<HiddenProcessView>},
        {NodeId::Network, NodeId::None, L"网络", nullptr},
        {NodeId::Connections, NodeId::Network, L"网络连接", CreatePage<ConnectionView>},
        {NodeId::DnsCache, NodeId::Network, L"DNS 缓存", CreatePage<DnsCacheView>},
        {NodeId::WinsockCatalog, NodeId::Network, L"Winsock 目录", CreatePage<WinsockView>},
        {NodeId::Adapters, NodeId::Network, L"网络适配器", CreatePage<AdapterView>},
        {NodeId::Shares, NodeId::Network, L"共享与会话", CreatePage<ShareView>},
        {NodeId::FirewallRules, NodeId::Network, L"防火墙规则", CreatePage<FirewallView>},
        {NodeId::Persistence, NodeId::None, L"持久化", nullptr},
        {NodeId::Autostarts, NodeId::Persistence, L"启动项", CreatePage<AutostartView>},
        {NodeId::ScheduledTasks, NodeId::Persistence, L"计划任务", CreatePage<TaskView>},
        {NodeId::Wmi, NodeId::Persistence, L"WMI 持久化", CreatePage<WmiView>},
        {NodeId::Services, NodeId::Persistence, L"服务", CreatePage<ServiceView>},
        {NodeId::Accounts, NodeId::Persistence, L"账户", CreatePage<AccountView>},
        {NodeId::Triage, NodeId::None, L"应急排查", nullptr},
        {NodeId::SystemInfo, NodeId::Triage, L"系统信息", CreatePage<SystemInfoView>},
        {NodeId::Baseline, NodeId::Triage, L"主机基线", CreatePage<BaselineView>},
        {NodeId::EventLogs, NodeId::Triage, L"安全日志", CreatePage<EventLogView>},
        {NodeId::Artifacts, NodeId::Triage, L"执行痕迹", CreatePage<ArtifactsView>},
        {NodeId::InstalledApps, NodeId::Triage, L"已安装程序", CreatePage<InstalledAppsView>},
        {NodeId::FileTools, NodeId::Triage, L"文件工具", CreatePage<FileToolView>},
        {NodeId::Registry, NodeId::Triage, L"注册表编辑器", CreatePage<RegistryView>},
    };
    return nodes;
}

void SelfTest(std::wstring& report, const std::wstring& shotDirectory) {
    ProcessSelfTest(report);
    ProcessDetailSelfTest(report, shotDirectory);
    KernelSelfTest(report);
    DriverClientSelfTest(report);
    NetworkSelfTest(report);
    AutostartSelfTest(report);
    TaskSelfTest(report);
    WmiSelfTest(report);
    ServiceSelfTest(report);
    AccountSelfTest(report);
    FirewallSelfTest(report);
    SystemInfoSelfTest(report);
    BaselineSelfTest(report);
    EventLogSelfTest(report);
    ArtifactsSelfTest(report);
    FileToolSelfTest(report);
    RegistrySelfTest(report);
    HtmlReportSelfTest(report, shotDirectory);
    AiAssistantSelfTest(report, shotDirectory);
    ui::TextViewSelfTest(shotDirectory.empty() ? std::wstring() : shotDirectory + L"\\textview.png", report);
    ui::PromptSelfTest(shotDirectory.empty() ? std::wstring() : shotDirectory + L"\\prompt.png", report);
    ui::DialogSelfTest(shotDirectory.empty() ? std::wstring() : shotDirectory + L"\\dialog.png", report);
}

}  // namespace wh::views
