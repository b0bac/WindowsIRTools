#pragma once
#include <memory>
#include <string>

#include "sys/autostart.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

struct AutostartItem {
    sys::AutostartEntry entry;
    std::shared_ptr<const sys::FileInfo> file;         // signature of imagePath
    std::shared_ptr<const sys::FileInfo> payloadFile;  // signature of a script/DLL payload
    bool fileMissing = false;
    bool payloadMissing = false;
};

struct AutostartTraits {
    using Model = ui::TListModel<AutostartItem, AutostartTraits>;
    static std::wstring Text(const AutostartItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const AutostartItem& item);
    static std::wstring Details(const AutostartItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const AutostartItem& item);
    static std::wstring Path(const AutostartItem& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class AutostartView final : public ListPage<AutostartView, AutostartItem, AutostartTraits> {
public:
    static void Load(std::vector<AutostartItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    void OnItemsSet() override;
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring AutostartRiskText(const AutostartItem& item);
void AutostartSelfTest(std::wstring& report);

}  // namespace wh::views
