#pragma once
#include <string>
#include <vector>

namespace wh::paths {

// Converts an NT device path (\Device\HarddiskVolume3\Windows\x.exe) to a drive path
// (C:\Windows\x.exe). Network devices map to UNC paths. Unknown devices are returned as is.
std::wstring NtToWin32(const std::wstring& ntPath);

// Converts C:\Windows\x.exe to \Device\HarddiskVolume3\Windows\x.exe ("" when not resolvable).
std::wstring Win32ToNt(const std::wstring& win32Path);

// Directory of a path without the trailing backslash ("C:\a\b" -> "C:\a"; "C:\" -> "C:").
std::wstring Directory(const std::wstring& path);
std::wstring FileName(const std::wstring& path);

// Case-insensitive "path is inside directory" test.
bool IsUnder(const std::wstring& path, const std::wstring& directory);

// Directory names without trailing backslash.
const std::wstring& WindowsDirectory();
const std::wstring& SystemDirectory();
const std::wstring& ProgramFilesDirectory();
const std::wstring& ProgramFilesX86Directory();  // same as ProgramFilesDirectory on 32-bit systems
const std::wstring& ProgramDataDirectory();

// True when the file lives in an OS-owned location (%SystemRoot%, %ProgramFiles%).
bool IsSystemOwned(const std::wstring& path);
// True when normal users can write to the location (user profile, temp, public, drive root...).
bool IsUserWritableLocation(const std::wstring& path);

}  // namespace wh::paths
