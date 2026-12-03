#pragma once
#include <memory>
#include <string>

#include "sys/kernel.h"
#include "sys/services.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

// ---- 驱动模块: every kernel module reported by NtQuerySystemInformation(SystemModuleInformation).
struct KernelModuleItem {
    sys::KernelModule module;
    std::wstring serviceName;
    std::wstring serviceState;
    std::shared_ptr<const sys::FileInfo> file;
    bool fileMissing = false;
};

struct KernelModuleTraits {
    using Model = ui::TListModel<KernelModuleItem, KernelModuleTraits>;
    static std::wstring Text(const KernelModuleItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const KernelModuleItem& item);
    static std::wstring Details(const KernelModuleItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const KernelModuleItem& item);
    static std::wstring Path(const KernelModuleItem& item) { return item.module.path; }
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
};

class KernelModuleView final : public ListPage<KernelModuleView, KernelModuleItem, KernelModuleTraits> {
public:
    static void Load(std::vector<KernelModuleItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
    void OnItemsSet() override { VerifyFileSignatures(&KernelModuleItem::file); }
};

// ---- 驱动对象: the DRIVER_OBJECTs named under \Driver and \FileSystem, matched with the
// service database and the loaded module list.
struct DriverObjectItem {
    std::wstring name;
    std::wstring directory;
    std::wstring serviceName;
    std::wstring imagePath;
    std::wstring arguments;
    std::wstring serviceState;
    std::wstring moduleName;   // loaded module matching the driver
    uint64_t moduleBase = 0;
    std::shared_ptr<const sys::FileInfo> file;
    bool fileMissing = false;
    bool hasService = false;
    bool serviceRunning = false;
    bool moduleFound = false;
    // Synthetic row describing the totals reported by the object manager.
    uint32_t totalReported = 0;
    uint32_t totalVisible = 0;
};

struct DriverObjectTraits {
    using Model = ui::TListModel<DriverObjectItem, DriverObjectTraits>;
    static std::wstring Text(const DriverObjectItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const DriverObjectItem& item);
    static std::wstring Details(const DriverObjectItem& item, const Model& model);
    static std::wstring Key(const DriverObjectItem& item);
    static std::wstring Path(const DriverObjectItem& item) { return item.imagePath; }
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
};

class DriverObjectView final : public ListPage<DriverObjectView, DriverObjectItem, DriverObjectTraits> {
public:
    static void Load(std::vector<DriverObjectItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    void OnItemsSet() override { VerifyFileSignatures(&DriverObjectItem::file); }
};

// ---- 微过滤器: file system minifilters and legacy filter drivers.
struct MinifilterItem {
    sys::Minifilter filter;
    std::wstring imagePath;
    std::wstring serviceState;
    std::shared_ptr<const sys::FileInfo> file;
    bool fileMissing = false;
    bool hasService = false;
};

struct MinifilterTraits {
    using Model = ui::TListModel<MinifilterItem, MinifilterTraits>;
    static std::wstring Text(const MinifilterItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const MinifilterItem& item);
    static std::wstring Details(const MinifilterItem& item, const Model& model);
    static std::wstring Key(const MinifilterItem& item);
    static std::wstring Path(const MinifilterItem& item) { return item.imagePath; }
};

class MinifilterView final : public ListPage<MinifilterView, MinifilterItem, MinifilterTraits> {
public:
    static void Load(std::vector<MinifilterItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    void OnItemsSet() override { VerifyFileSignatures(&MinifilterItem::file); }
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring KernelModuleRiskText(const KernelModuleItem& item);
void KernelSelfTest(std::wstring& report);

}  // namespace wh::views
