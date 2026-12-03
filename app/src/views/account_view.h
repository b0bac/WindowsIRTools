#pragma once
#include <memory>
#include <string>
#include <vector>

#include "sys/accounts.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

struct AccountTraits {
    using Model = ui::TListModel<sys::AccountEntry, AccountTraits>;
    static std::wstring Text(const sys::AccountEntry& account, int column, const Model& model);
    static ui::Risk RiskOf(const sys::AccountEntry& account);
    static std::wstring Details(const sys::AccountEntry& account, const Model& model);
    static std::wstring Key(const sys::AccountEntry& account) { return account.sid; }
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

class AccountView final : public ListPage<AccountView, sys::AccountEntry, AccountTraits> {
public:
    static void Load(std::vector<sys::AccountEntry>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring AccountRiskText(const sys::AccountEntry& account);
void AccountSelfTest(std::wstring& report);

}  // namespace wh::views
