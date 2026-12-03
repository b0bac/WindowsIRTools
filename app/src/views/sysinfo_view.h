#pragma once
#include <string>
#include <vector>

#include "sys/sysinfo.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

// ---- System information --------------------------------------------------------------------

struct SystemInfoTraits {
    using Model = ui::TListModel<sys::SystemInfoItem, SystemInfoTraits>;
    static std::wstring Text(const sys::SystemInfoItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const sys::SystemInfoItem& item);
    static std::wstring Details(const sys::SystemInfoItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const sys::SystemInfoItem& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class SystemInfoView final : public ListPage<SystemInfoView, sys::SystemInfoItem, SystemInfoTraits> {
public:
    static void Load(std::vector<sys::SystemInfoItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    bool OnActivate(sys::SystemInfoItem& item, Model& model) override;
};

// ---- Installed software --------------------------------------------------------------------

struct InstalledAppTraits {
    using Model = ui::TListModel<sys::InstalledApp, InstalledAppTraits>;
    static std::wstring Text(const sys::InstalledApp& item, int column, const Model& model);
    static ui::Risk RiskOf(const sys::InstalledApp& item);
    static std::wstring Details(const sys::InstalledApp& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const sys::InstalledApp& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class InstalledAppsView final : public ListPage<InstalledAppsView, sys::InstalledApp, InstalledAppTraits> {
public:
    static void Load(std::vector<sys::InstalledApp>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
};

std::wstring SystemInfoReportText(const std::vector<sys::SystemInfoItem>& items);
void SystemInfoSelfTest(std::wstring& report);

}  // namespace wh::views
