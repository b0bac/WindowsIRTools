#pragma once
#include <memory>
#include <string>

#include "sys/file_ver.h"
#include "sys/process.h"
#include "ui/list_model.h"

namespace wh::views {

struct ProcessItem {
    sys::ProcessSnapshot snap;
    // Filled in on the UI thread as background work completes.
    std::wstring parentName;
    std::wstring path;
    std::wstring commandLine;
    std::wstring user;
    std::wstring integrity;
    std::wstring protection;
    std::shared_ptr<const sys::FileInfo> file;
    bool enriched = false;  // QueryProcessBasic applied
    bool noFile = false;    // kernel-only process without an image path (System, Registry, ...)
};

using ProcModelBase = ui::TListModel<struct ProcessItem, struct ProcessTraits>;

struct ProcessTraits {
    static std::wstring Text(const ProcessItem& item, int column, const ProcModelBase& model);
    static ui::Risk RiskOf(const ProcessItem& item);
    static std::wstring Details(const ProcessItem& item, const ProcModelBase& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const ProcModelBase& model);
    static std::wstring Key(const ProcessItem& item) { return std::to_wstring(reinterpret_cast<ULONG_PTR>(item.snap.pid)); }
    static void FillContextMenu(HMENU menu, const ProcModelBase& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, ProcModelBase& model, const std::vector<size_t>& rows);
};

using ProcModel = ui::TListModel<ProcessItem, ProcessTraits>;

std::vector<ui::Column> ProcessColumns();
// Risk with a human readable reason; 'reason' stays empty for Risk::None.
ui::Risk EvaluateProcessRisk(const ProcessItem& item, std::wstring& reason);

void ProcessSelfTest(std::wstring& report);

}  // namespace wh::views
