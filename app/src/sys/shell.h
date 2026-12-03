#pragma once
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// Path of a known folder (FOLDERID_Startup, ...); empty on failure.
std::wstring KnownFolder(const KNOWNFOLDERID& folderId);

// Full paths of the files and directories directly inside 'directory'.
std::vector<std::wstring> ListDirectory(const std::wstring& directory);

// Moves a file or directory to the Recycle Bin, asking nothing (the caller confirms first).
Status RecycleFile(const std::wstring& path);

// Target of a shell shortcut (.lnk). Uses COM; safe to call from a worker thread.
bool ResolveShortcut(const std::wstring& shortcutPath, std::wstring& target, std::wstring& arguments,
                     std::wstring& workingDirectory);

}  // namespace wh::sys
