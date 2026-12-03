#pragma once
#include <string>

#include "sys/baseline.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

struct BaselineTraits {
    using Model = ui::TListModel<sys::CheckItem, BaselineTraits>;
    static std::wstring Text(const sys::CheckItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const sys::CheckItem& item);
    static std::wstring Details(const sys::CheckItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const sys::CheckItem& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

// The host baseline: one row per check.
class BaselineView final : public ListPage<BaselineView, sys::CheckItem, BaselineTraits> {
public:
    static void Load(std::vector<sys::CheckItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring StatusText() const override;
    bool OnActivate(sys::CheckItem& item, Model& model) override;
};

// The checks as a text that can be kept with an incident's notes.
std::wstring BaselineReportText(const std::vector<sys::CheckItem>& items);
void BaselineSelfTest(std::wstring& report);

}  // namespace wh::views
