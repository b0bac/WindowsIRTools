#pragma once
#include <string>

namespace wh::ui {

// A top-level window that shows read-only text (task XML, hashes, a registry export): fixed
// width font, copy and save commands, Esc closes. The window manages its own lifetime.
// 'fileName' is the suggestion for the Save command; empty hides the command.
void ShowTextView(HWND owner, const std::wstring& title, const std::wstring& text, const std::wstring& fileName = std::wstring());

// Opens a viewer with sample text, checks its content, saves a picture of it when 'shotPath'
// is not empty, closes it and appends the result to 'report'. The window appears briefly.
bool TextViewSelfTest(const std::wstring& shotPath, std::wstring& report);

}  // namespace wh::ui
