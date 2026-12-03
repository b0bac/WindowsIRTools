#pragma once
#include <string>
#include <vector>

#include "sys/filetools.h"
#include "ui/list_model.h"
#include "ui/list_view.h"
#include "ui/ui.h"

namespace wh::views {

class FileToolView final : public ui::View {
public:
    FileToolView();
    ~FileToolView() override;

    void Refresh() override;
    void SetFilter(const std::wstring& text) override;
    void SetFlaggedOnly(bool enabled) override { list_.SetFlaggedOnly(enabled); }
    bool FlaggedOnly() const override { return list_.FlaggedOnly(); }
    bool HandleCommand(int id) override;
    void Navigate(const std::wstring& argument) override;
    std::wstring ExportText() override { return list_.ExportVisibleTsv(); }
    void OnDpiChanged() override;

private:
    void OnCreated() override;
    void OnLayout(int width, int height) override;
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override;

    void AddPaths(const std::vector<std::wstring>& paths, bool deepScan);
    void ReanalyzeIndices(const std::vector<size_t>& rows, bool deepScan);
    void ShowPendingRebootDeletes();
    void CloseLockersForSelection(const std::vector<size_t>& rows);
    void TerminateLockersForSelection(const std::vector<size_t>& rows);
    void ClearAttributesForSelection(const std::vector<size_t>& rows);
    void ForceDeleteSelection(const std::vector<size_t>& rows);
    void ScheduleRebootDeleteSelection(const std::vector<size_t>& rows);
    void ComputeHashesForSelection(const std::vector<size_t>& rows);
    void RemoveSelection(const std::vector<size_t>& rows);
    void ClearAll();

    void ApplyResults(std::vector<sys::FileAnalysis> results, bool replaceAll);
    void UpdateChrome();
    void OnSelection(const std::vector<size_t>& rows);
    void ExtendMenu(HMENU menu, const std::vector<size_t>& rows);
    bool InvokeCommand(int id, const std::vector<size_t>& rows);

    HWND pathEdit_ = nullptr;
    HWND analyzeBtn_ = nullptr;
    HWND addBtn_ = nullptr;
    HWND deepBtn_ = nullptr;
    HWND deleteBtn_ = nullptr;
    HWND clearBtn_ = nullptr;
    ui::ListView list_;
    std::vector<sys::FileAnalysis> items_;
};

void FileToolSelfTest(std::wstring& report);

}  // namespace wh::views
