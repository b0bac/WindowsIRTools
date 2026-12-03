#pragma once
#include <string>
#include <vector>

namespace wh::ui {

// Standard context-menu entries (copy, open in Explorer, file properties) together with
// the data they need. A list model keeps one instance: FillContextMenu fills it through
// Traits::FillContextMenu and InvokeCommand passes unknown command ids to Handle().
class ContextMenu {
public:
    // Page specific entry.
    void Add(int command, const wchar_t* text);
    void Add(int command, const std::wstring& text);
    void AddDisabled(const wchar_t* text);
    void Separator();
    // Adds "复制<label>" which copies 'text' to the clipboard.
    void AddCopy(const wchar_t* label, const std::wstring& text);
    void AddOpenLocation(const std::wstring& path, bool isDirectory = false);
    void AddFileProperties(const std::wstring& path);
    void AddOpenRegistryKey(const std::wstring& regPath);

    // Executes a common command; returns false when 'command' belongs to the page.
    bool Handle(int command, HWND owner) const;

    void Reset(HMENU menu) {
        *this = ContextMenu();
        menu_ = menu;
    }
    void Clear() { *this = ContextMenu(); }

private:
    HMENU menu_ = nullptr;
    std::vector<std::wstring> copies_;
    std::wstring location_;
    std::wstring properties_;
    std::wstring regPath_;
    bool hasLocation_ = false;
    bool locationIsDirectory_ = false;
};

}  // namespace wh::ui
