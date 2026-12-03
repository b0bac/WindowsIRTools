#pragma once
#include <memory>
#include <string>

#include "sys/services.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

struct ServiceItem {
    sys::ServiceEntry service;
    std::wstring svchostGroup;      // -k <group> of a shared process service
    bool svchostRegistered = true;  // listed in that group under ...\Svchost
    std::shared_ptr<const sys::FileInfo> file;
    bool fileMissing = false;
};

struct ServiceTraits {
    using Model = ui::TListModel<ServiceItem, ServiceTraits>;
    static std::wstring Text(const ServiceItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const ServiceItem& item);
    static std::wstring Details(const ServiceItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const ServiceItem& item);
    static std::wstring Path(const ServiceItem& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class ServiceView final : public ListPage<ServiceView, ServiceItem, ServiceTraits> {
public:
    static void Load(std::vector<ServiceItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    void OnItemsSet() override { VerifyFileSignatures(&ServiceItem::file); }
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring ServiceRiskText(const ServiceItem& item);
void ServiceSelfTest(std::wstring& report);

}  // namespace wh::views
