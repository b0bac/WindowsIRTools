#pragma once
#include <memory>
#include <string>

#include "sys/file_ver.h"
#include "sys/wmi.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

// One row: a permanent event subscription (or a filter / consumer left without one), or a
// WMI provider.
struct WmiItem {
    enum class Kind : uint8_t { Subscription, Filter, Consumer, Provider };
    Kind kind = Kind::Subscription;
    sys::WmiSubscription sub;
    sys::WmiProvider provider;
    std::shared_ptr<const sys::FileInfo> file;         // signature of the program behind the row
    std::shared_ptr<const sys::FileInfo> payloadFile;  // signature of a script file
    bool fileMissing = false;
    bool payloadMissing = false;
};

struct WmiTraits {
    using Model = ui::TListModel<WmiItem, WmiTraits>;
    static std::wstring Text(const WmiItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const WmiItem& item);
    static std::wstring Details(const WmiItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const WmiItem& item);
    static std::wstring Path(const WmiItem& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class WmiView final : public ListPage<WmiView, WmiItem, WmiTraits> {
public:
    static void Load(std::vector<WmiItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    bool OnActivate(WmiItem& item, Model& model) override;
    void OnItemsSet() override;
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring WmiRiskText(const WmiItem& item);
void WmiSelfTest(std::wstring& report);

}  // namespace wh::views
