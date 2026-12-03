#pragma once
#include <string>
#include <vector>

namespace wh::ui {

bool CopyTextToClipboard(HWND owner, const std::wstring& text);

// Saves a picture of the window (including its frame) as PNG using WIC.
bool SaveWindowImagePng(HWND window, const std::wstring& path);

// Common dialog; returns "" when cancelled. 'filter' uses the usual "Description (*.x)\0*.x\0" format.
std::wstring SaveFileDialog(HWND owner, const wchar_t* filter, const wchar_t* defaultExtension,
                            const std::wstring& suggestedName);
// File-open dialog with multiple selection; empty when cancelled.
std::vector<std::wstring> OpenFileDialogs(HWND owner, const wchar_t* filter, const std::wstring& initialDirectory = std::wstring());

// Writes text as UTF-8 with a BOM (Excel-friendly for CSV/TSV exports).
bool WriteUtf8File(const std::wstring& path, const std::wstring& text);
// Writes text as UTF-16 little-endian with a BOM (the encoding task XML declares).
bool WriteUtf16File(const std::wstring& path, const std::wstring& text);

}  // namespace wh::ui
