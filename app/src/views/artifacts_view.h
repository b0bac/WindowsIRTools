#pragma once
#include <string>
#include <vector>

#include "sys/artifacts.h"
#include "ui/list_model.h"
#include "views/list_page.h"

namespace wh::views {

struct ArtifactTraits {
    using Model = ui::TListModel<sys::ExecutionArtifact, ArtifactTraits>;
    static std::wstring Text(const sys::ExecutionArtifact& item, int column, const Model& model);
    static ui::Risk RiskOf(const sys::ExecutionArtifact& item);
    static std::wstring Details(const sys::ExecutionArtifact& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const sys::ExecutionArtifact& item);
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};

// Recent execution & PowerShell artifacts (PSReadLine history, profiles, BAM, Prefetch,
// UserAssist, RunMRU, TypedPaths, RDP client history, MuiCache, ShimCache).
class ArtifactsView final : public ListPage<ArtifactsView, sys::ExecutionArtifact, ArtifactTraits> {
public:
    static void Load(std::vector<sys::ExecutionArtifact>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    bool OnActivate(sys::ExecutionArtifact& item, Model& model) override;
};

// The reasons behind the risk level ("[风险] ..."), empty when the item is not flagged.
std::wstring ArtifactRiskText(const sys::ExecutionArtifact& item);
void ArtifactsSelfTest(std::wstring& report);

}  // namespace wh::views
