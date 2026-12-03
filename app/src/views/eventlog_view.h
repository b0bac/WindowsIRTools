#pragma once
#include <string>
#include <vector>

#include "sys/eventlog.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

struct EventLogTraits {
    using Model = ui::TListModel<sys::EventRecord, EventLogTraits>;
    static std::wstring Text(const sys::EventRecord& item, int column, const Model& model);
    static ui::Risk RiskOf(const sys::EventRecord& item);
    static std::wstring Details(const sys::EventRecord& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const sys::EventRecord& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

// Security-relevant Windows Event Log triage across Security, System, Defender, PowerShell,
// WMI, Task Scheduler, RDP, BITS, MSI, USB and Sysmon (when installed).
class EventLogView final : public ListPage<EventLogView, sys::EventRecord, EventLogTraits> {
public:
    static void Load(std::vector<sys::EventRecord>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
    bool OnActivate(sys::EventRecord& item, Model& model) override;
};

void EventLogSelfTest(std::wstring& report);

}  // namespace wh::views
