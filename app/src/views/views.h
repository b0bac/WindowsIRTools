#pragma once
#include <memory>
#include <string>
#include <vector>

#include "ui/ui.h"

namespace wh::views {

// Nodes of the navigation tree. Values are persisted nowhere, so new ones can be appended.
enum class NodeId : int {
    None = 0,
    Processes,
    Kernel,  // group
    KernelModules,
    DriverObjects,
    Minifilters,
    Ssdt,
    KernelCallbacks,
    HiddenProcesses,
    Network,  // group
    Connections,
    DnsCache,
    WinsockCatalog,
    Adapters,
    Shares,
    FirewallRules,
    Persistence,  // group
    Autostarts,
    ScheduledTasks,
    Wmi,
    Services,
    Accounts,
    Triage,  // group
    SystemInfo,
    Baseline,
    EventLogs,
    Artifacts,
    InstalledApps,
    FileTools,
    Registry,
    AiAssistant,  // the conversation with a model that uses the tools of the other pages
};

struct NodeDef {
    NodeId id;
    NodeId parent;
    const wchar_t* title;
    // Creates the page; null for group nodes, which just open their first child.
    std::unique_ptr<ui::View> (*create)(HWND parent);
};

// Parents are listed before their children.
const std::vector<NodeDef>& Nodes() noexcept;

// Headless run of every module's enumeration; appends a human readable report. When
// 'shotDirectory' is given, the window smoke test saves a picture of its window there.
void SelfTest(std::wstring& report, const std::wstring& shotDirectory = std::wstring());

}  // namespace wh::views
