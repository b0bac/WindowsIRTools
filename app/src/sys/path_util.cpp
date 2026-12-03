#include "pch.h"
#include "sys/path_util.h"

#include "base/string_util.h"

namespace wh::paths {

namespace {

struct DriveMapping {
    std::wstring device;   // \Device\HarddiskVolume3
    std::wstring drive;   // C:
};

std::mutex g_driveMutex;
std::vector<DriveMapping> g_drives;

// Parses "\Device\LanmanRedirector\;C:0000000000000c4d)\server\share\file" and "\Device\Mup\server\share\file".
bool NetworkPathToUnc(const std::wstring& ntPath, std::wstring& out) {
    static const wchar_t* const kNetworkDevices[] = {L"\\Device\\Mup\\", L"\\Device\\LanmanRedirector\\", L"\\Device\\LanmanServer\\"};
    for (const wchar_t* device : kNetworkDevices) {
        if (!IStartsWith(ntPath, device)) {
            continue;
        }
        std::wstring rest = ntPath.substr(wcslen(device));
        if (rest.empty()) {
            return false;
        }
        if (rest[0] == L';') {
            // Per logon session prefix ";\X:<id>)"; the UNC tail starts after the closing parenthesis.
            const size_t close = rest.find(L')');
            if (close == std::wstring::npos) {
                return false;
            }
            rest = rest.substr(close + 1);
        }
        out = L"\\\\" + rest;
        return true;
    }
    return false;
}

}  // namespace

std::wstring NtToWin32(const std::wstring& ntPath) {
    if (ntPath.empty()) {
        return ntPath;
    }
    // \??\C:\x  ->  C:\x      \??\UNC\server\share -> \\server\share
    if (IStartsWith(ntPath, L"\\??\\UNC\\")) {
        return L"\\\\" + ntPath.substr(8);
    }
    if (IStartsWith(ntPath, L"\\??\\")) {
        return ntPath.substr(4);
    }

    std::wstring unc;
    if (NetworkPathToUnc(ntPath, unc)) {
        return unc;
    }

    {
        std::lock_guard<std::mutex> lock(g_driveMutex);
        if (g_drives.empty()) {
            wchar_t roots[1024];
            const DWORD length = GetLogicalDriveStringsW(_countof(roots), roots);
            for (DWORD i = 0; i < length;) {
                const wchar_t* root = roots + i;
                const size_t rootLength = wcslen(root);
                if (rootLength == 2 && root[1] == L':') {
                    wchar_t target[512];
                    const DWORD targetLength = QueryDosDeviceW(root, target, _countof(target));
                    if (targetLength > 0) {
                        g_drives.push_back(DriveMapping{std::wstring(target), std::wstring(root)});
                    }
                }
                i += static_cast<DWORD>(rootLength) + 1;
            }
        }
        const DriveMapping* best = nullptr;
        for (const auto& mapping : g_drives) {
            if (mapping.device.size() < 2) {
                continue;
            }
            if (IStartsWith(ntPath, mapping.device) &&
                (ntPath.size() == mapping.device.size() || ntPath[mapping.device.size()] == L'\\') &&
                (best == nullptr || mapping.device.size() > best->device.size())) {
                best = &mapping;
            }
        }
        if (best != nullptr) {
            return best->drive + ntPath.substr(best->device.size());
        }
    }

    static const struct {
        const wchar_t* device;
        const wchar_t* win32;
    } kAliases[] = {{L"\\SystemRoot", L"%SystemRoot%"}, {L"\\Windows", L"%SystemRoot%\\Windows"}};
    for (const auto& alias : kAliases) {
        if (IStartsWith(ntPath, alias.device) &&
            (ntPath.size() == wcslen(alias.device) || ntPath[wcslen(alias.device)] == L'\\')) {
            wchar_t expanded[MAX_PATH];
            ExpandEnvironmentStringsW(alias.win32, expanded, _countof(expanded));
            return std::wstring(expanded) + ntPath.substr(wcslen(alias.device));
        }
    }
    return ntPath;
}

std::wstring Win32ToNt(const std::wstring& win32Path) {
    if (win32Path.size() >= 3 && win32Path[1] == L':' && win32Path[2] == L'\\') {
        wchar_t target[512];
        const DWORD length = QueryDosDeviceW(win32Path.substr(0, 2).c_str(), target, _countof(target));
        if (length > 0) {
            return std::wstring(target) + win32Path.substr(2);
        }
        return std::wstring();
    }
    if (IStartsWith(win32Path, L"\\\\")) {
        return L"\\Device\\Mup\\" + win32Path.substr(2);
    }
    if (IStartsWith(win32Path, L"\\??\\")) {
        return win32Path;
    }
    return win32Path;
}

std::wstring Directory(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return std::wstring();
    }
    if (slash == 2 && path[1] == L':' && path.size() >= 2) {
        return path.substr(0, 3);  // "C:\"
    }
    return path.substr(0, slash);
}

std::wstring FileName(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

bool IsUnder(const std::wstring& path, const std::wstring& directory) {
    if (directory.empty() || path.size() < directory.size()) {
        return false;
    }
    if (!IStartsWith(path, directory)) {
        return false;
    }
    if (path.size() == directory.size()) {
        return true;
    }
    const wchar_t last = directory.back();
    return last == L'\\' || last == L'/' || path[directory.size()] == L'\\' || path[directory.size()] == L'/';
}

const std::wstring& WindowsDirectory() {
    static const std::wstring directory = [] {
        wchar_t buffer[MAX_PATH];
        const UINT length = GetWindowsDirectoryW(buffer, _countof(buffer));
        std::wstring out(buffer, length);
        while (out.size() > 3 && out.back() == L'\\') {
            out.pop_back();
        }
        return out;
    }();
    return directory;
}

const std::wstring& SystemDirectory() {
    static const std::wstring directory = [] {
        // GetSystemDirectory returns a fully qualified path (%SystemRoot%\System32).
        wchar_t buffer[MAX_PATH];
        const UINT length = GetSystemDirectoryW(buffer, _countof(buffer));
        std::wstring out(buffer, length);
        while (out.size() > 3 && out.back() == L'\\') {
            out.pop_back();
        }
        return out;
    }();
    return directory;
}

const std::wstring& ProgramFilesDirectory() {
    static const std::wstring directory = [] {
        wchar_t buffer[MAX_PATH];
        *buffer = 0;
        GetEnvironmentVariableW(L"ProgramFiles", buffer, _countof(buffer));
        std::wstring out(buffer);
        while (out.size() > 3 && out.back() == L'\\') {
            out.pop_back();
        }
        return out;
    }();
    return directory;
}

const std::wstring& ProgramFilesX86Directory() {
    static const std::wstring directory = [] {
        wchar_t buffer[MAX_PATH];
        *buffer = 0;
        GetEnvironmentVariableW(L"ProgramFiles(x86)", buffer, _countof(buffer));
        if (*buffer == 0) {
            return ProgramFilesDirectory();
        }
        std::wstring out(buffer);
        while (out.size() > 3 && out.back() == L'\\') {
            out.pop_back();
        }
        return out;
    }();
    return directory;
}

const std::wstring& ProgramDataDirectory() {
    static const std::wstring directory = [] {
        wchar_t buffer[MAX_PATH];
        *buffer = 0;
        GetEnvironmentVariableW(L"ProgramData", buffer, _countof(buffer));
        return std::wstring(buffer);
    }();
    return directory;
}

bool IsSystemOwned(const std::wstring& path) {
    return IsUnder(path, WindowsDirectory()) || IsUnder(path, ProgramFilesDirectory()) ||
           IsUnder(path, ProgramFilesX86Directory());
}

bool IsUserWritableLocation(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    const bool hasDrive = path.size() >= 2 && path[1] == L':';
    const std::wstring drive = hasDrive ? path.substr(0, 3) : std::wstring();
    // A file sitting directly in the root of a drive ("C:\x.exe", "C:\tools\x.exe"): users can create folders there.
    if (hasDrive && path.size() > 3 && path.find(L'\\', 3) == std::wstring::npos) {
        return true;
    }
    static const wchar_t* const kRoots[] = {L"Users", L"Documents and Settings", L"ProgramData", L"Recovery", L"PerfLogs",
                                            L"MSOCache"};
    for (const wchar_t* root : kRoots) {
        if (IsUnder(path, drive + root)) {
            return true;
        }
    }
    static const wchar_t* const kSystemWritable[] = {L"\\Temp", L"\\Tasks", L"\\Addins", L"\\Fonts", L"\\Help",
                                                     L"\\Media", L"\\System32\\spool\\PRINTERS", L"\\tracing"};
    for (const wchar_t* sub : kSystemWritable) {
        if (IsUnder(path, WindowsDirectory() + sub)) {
            return true;
        }
    }
    return false;
}

}  // namespace wh::paths
