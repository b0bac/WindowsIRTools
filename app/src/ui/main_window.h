#pragma once
#include <atomic>
#include <memory>
#include <string>

#include "ui/ui.h"
#include "views/views.h"

namespace wh::ui {

class MainWindow final : public Window {
public:
    MainWindow() = default;
    ~MainWindow() override;
    MainWindow(const MainWindow&) = delete;
    MainWindow& operator=(const MainWindow&) = delete;

    bool Create(int showCommand);

    void ShowDetails(const std::wstring& text);
    void SetStatus(const std::wstring& text);
    void SetCount(const std::wstring& text);
    void SetDriverStatus(const std::wstring& text);
    void RefreshActiveView();
    void RefreshActiveViewLater(UINT delayMilliseconds);
    // Selects a navigation node and hands 'argument' to its page (see View::Navigate).
    void NavigateTo(views::NodeId node, const std::wstring& argument = std::wstring());
    views::NodeId ActiveNode() const noexcept { return activeNode_; }
    View* ActiveView() const noexcept { return view_.get(); }
    // Automation: visits every navigation node, saves a PNG per node, then exits. With
    // 'riskOnly' every page is switched to its flagged rows first.
    void StartScreenshotTour(const std::wstring& directory, bool riskOnly = false);

protected:
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override;
    void OnCreated() override;

private:
    void BuildMenu();
    void PopulateTree();
    void Layout();
    void ShowNode(views::NodeId node);
    void UpdateRiskOnlyCheck();
    HTREEITEM FindTreeItem(views::NodeId node) const;
    void ApplyFilter();
    void ExportCurrent();
    void GenerateReport();
    void RestartElevated();
    void ManageTestSigning();
    void ShowAssistant();
    void SaveSettings();
    void ShowDriverMenu();
    void LoadDriver();
    void UnloadDriver();
    void ShowAbout();
    void OnTourTick();

    std::unique_ptr<Window> splitter_;
    std::unique_ptr<View> view_;
    HWND tree_ = nullptr;
    HWND status_ = nullptr;
    HWND details_ = nullptr;
    HWND refreshButton_ = nullptr;
    HWND filterEdit_ = nullptr;
    HWND exportButton_ = nullptr;
    HWND reportButton_ = nullptr;
    HWND driverButton_ = nullptr;
    HWND assistantButton_ = nullptr;
    views::NodeId activeNode_ = views::NodeId::None;
    std::wstring filterText_;
    std::wstring statusText_ = L"就绪";
    std::wstring countText_;
    std::wstring driverText_ = L"驱动：未加载";
    int treeWidth_ = 240;  // 96-dpi pixels
    bool showDetails_ = true;
    bool topMost_ = false;
    bool reportBusy_ = false;
    std::shared_ptr<std::atomic_bool> alive_ = std::make_shared<std::atomic_bool>(true);
    std::wstring tourDirectory_;
    bool tourRiskOnly_ = false;
    size_t tourIndex_ = 0;
    int tourTicks_ = 0;
};

}  // namespace wh::ui
