#pragma once
#include <memory>
#include <string>
#include <vector>

#include "sys/registry.h"
#include "ui/list_view.h"
#include "ui/ui.h"

namespace wh::views {

class RegistryView final : public ui::View {
public:
    struct ValueEntry {
        std::wstring keyPath;
        std::wstring name;
        uint32_t type = 0;
        std::vector<uint8_t> data;
        std::wstring displayValue;
        std::wstring filePath;
        uint64_t keyLastWrite = 0;
    };

    RegistryView();
    ~RegistryView() override;

    void Refresh() override;
    void SetFilter(const std::wstring& text) override;
    void SetFlaggedOnly(bool enabled) override { list_.SetFlaggedOnly(enabled); }
    bool FlaggedOnly() const override { return list_.FlaggedOnly(); }
    bool HandleCommand(int id) override;
    void Navigate(const std::wstring& argument) override;
    std::wstring ExportText() override { return list_.ExportVisibleTsv(); }
    void OnDpiChanged() override;

private:
    struct TreeNode {
        HKEY root = nullptr;
        std::wstring fullRootName;
        std::wstring subPath;
        bool childrenLoaded = false;
    };

    void OnCreated() override;
    void OnLayout(int width, int height) override;
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override;

    static LRESULT CALLBACK AddressEditProc(HWND edit, UINT message, WPARAM wParam, LPARAM lParam,
                                            UINT_PTR id, DWORD_PTR reference);

    void PopulateRoots();
    HTREEITEM InsertNode(HTREEITEM parent, const std::wstring& label, HKEY root,
                         const std::wstring& fullRootName, const std::wstring& subPath, bool addDummy);
    void EnsureChildrenLoaded(HTREEITEM item);
    void ReloadSubtree(HTREEITEM item);
    void SelectNode(HTREEITEM item);
    bool NavigateToPath(const std::wstring& fullPath);

    void ShowBookmarksMenu();
    void ShowNewValueMenu();
    void ShowTreeContextMenu(POINT screenPos, HTREEITEM item);

    void CreateSubKey(HTREEITEM parentItem);
    void DeleteSubKey(HTREEITEM item);
    void ExportKey(HTREEITEM item);
    void CreateValue(uint32_t type);
    void EditSelectedValue(size_t row);
    void ViewFullValue(size_t row);
    void DeleteSelectedValues(const std::vector<size_t>& rows);

    void UpdateChrome();
    void OnSelection(const std::vector<size_t>& rows);
    void ExtendListMenu(HMENU menu, const std::vector<size_t>& rows);
    bool InvokeListCommand(int id, const std::vector<size_t>& rows);

    TreeNode* NodeOf(HTREEITEM item) const;
    std::wstring FullKeyPath(const TreeNode* node) const;

    HWND addressEdit_ = nullptr;
    HWND goBtn_ = nullptr;
    HWND bookmarkBtn_ = nullptr;
    HWND newValBtn_ = nullptr;
    HWND newKeyBtn_ = nullptr;
    HWND exportBtn_ = nullptr;
    HWND tree_ = nullptr;
    ui::ListView list_;

    std::vector<std::unique_ptr<TreeNode>> nodes_;
    HTREEITEM currentItem_ = nullptr;
    sys::RegKeyInfo currentInfo_{};
    Status currentOpenStatus_ = Status::None();
    std::vector<ValueEntry> values_;
    bool navigatedOnce_ = false;
};

void RegistrySelfTest(std::wstring& report);

}  // namespace wh::views
