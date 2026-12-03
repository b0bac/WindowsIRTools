#pragma once
#include <string>
#include <vector>

#include "sys/driver_client.h"
#include "views/list_page.h"

namespace wh::views {

struct SsdtTraits {
    using Model = ui::TListModel<sys::SsdtEntryInfo, SsdtTraits>;
    static std::wstring Text(const sys::SsdtEntryInfo& item, int column, const Model&);
    static ui::Risk RiskOf(const sys::SsdtEntryInfo& item);
    static std::wstring Details(const sys::SsdtEntryInfo& item, const Model&);
    static bool LessThan(size_t a, size_t b, int column, const Model& model);
    static std::wstring Key(const sys::SsdtEntryInfo& item);
    static std::wstring Path(const sys::SsdtEntryInfo& item) { return item.modulePath; }
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class SsdtView final : public ListPage<SsdtView, sys::SsdtEntryInfo, SsdtTraits> {
public:
    static void Load(std::vector<sys::SsdtEntryInfo>& items, CancellationToken& cancel);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
    std::wstring EmptyText() const override;
    void OnItemsSet() override;
};

struct CallbackTraits {
    using Model = ui::TListModel<sys::KernelCallbackInfo, CallbackTraits>;
    static std::wstring Text(const sys::KernelCallbackInfo& item, int column, const Model&);
    static ui::Risk RiskOf(const sys::KernelCallbackInfo& item);
    static std::wstring Details(const sys::KernelCallbackInfo& item, const Model&);
    static bool LessThan(size_t a, size_t b, int column, const Model& model);
    static std::wstring Key(const sys::KernelCallbackInfo& item);
    static std::wstring Path(const sys::KernelCallbackInfo& item) { return item.modulePath; }
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class KernelCallbackView final : public ListPage<KernelCallbackView, sys::KernelCallbackInfo, CallbackTraits> {
public:
    static void Load(std::vector<sys::KernelCallbackInfo>& items, CancellationToken& cancel);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
    std::wstring EmptyText() const override;
    void OnItemsSet() override;
};

struct HiddenProcessTraits {
    using Model = ui::TListModel<sys::KernelProcessInfo, HiddenProcessTraits>;
    static std::wstring Text(const sys::KernelProcessInfo& item, int column, const Model&);
    static ui::Risk RiskOf(const sys::KernelProcessInfo& item);
    static std::wstring Details(const sys::KernelProcessInfo& item, const Model&);
    static bool LessThan(size_t a, size_t b, int column, const Model& model);
    static std::wstring Key(const sys::KernelProcessInfo& item);
    static std::wstring Path(const sys::KernelProcessInfo& item) { return item.path; }
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class HiddenProcessView final : public ListPage<HiddenProcessView, sys::KernelProcessInfo, HiddenProcessTraits> {
public:
    static void Load(std::vector<sys::KernelProcessInfo>& items, CancellationToken& cancel);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
    std::wstring EmptyText() const override;
};

void DriverClientSelfTest(std::wstring& report);

}  // namespace wh::views
