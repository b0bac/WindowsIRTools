#pragma once
#include <memory>
#include <string>

#include "sys/file_ver.h"
#include "sys/firewall.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

// One rule of the Windows Firewall.
struct FirewallItem {
    sys::FirewallRule rule;
    std::wstring name;   // rule name in the user's language
    std::wstring group;  // rule group in the user's language
    std::shared_ptr<const sys::FileInfo> file;
    bool fileMissing = false;
};

struct FirewallTraits {
    using Model = ui::TListModel<FirewallItem, FirewallTraits>;
    static std::wstring Text(const FirewallItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const FirewallItem& item);
    static std::wstring Details(const FirewallItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const FirewallItem& item);
    static std::wstring Path(const FirewallItem& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class FirewallView final : public ListPage<FirewallView, FirewallItem, FirewallTraits> {
public:
    static void Load(std::vector<FirewallItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
    void OnItemsSet() override { VerifyFileSignatures(&FirewallItem::file); }
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring FirewallRiskText(const FirewallItem& item);
void FirewallSelfTest(std::wstring& report);

}  // namespace wh::views
