#pragma once
#include <cstdint>
#include <string>

namespace wh::views {

// Opens a modeless, tabbed process inspector (Summary/Token/SHA256, Threads, Modules,
// Handles, Windows, Memory & Inline Hooks). The window manages its own lifetime.
void ShowProcessDetail(HWND owner, uint32_t pid, const std::wstring& imageName, const std::wstring& path,
                       const std::wstring& commandLine);

// Verifies process-detail queries (modules, threads, handles, windows, memory, hooks, token,
// file hashes) on the current process and smoke-tests the inspector window.
void ProcessDetailSelfTest(std::wstring& report, const std::wstring& shotDirectory = std::wstring());

}  // namespace wh::views
