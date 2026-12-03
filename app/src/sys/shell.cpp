#include "pch.h"
#include "sys/shell.h"

#include "base/com.h"
#include "base/handle.h"
#include "base/string_util.h"
#include "sys/indirect.h"
#include "sys/path_util.h"

namespace wh::sys {

namespace {

bool ResolveShortcutInApartment(COINIT apartment, const std::wstring& shortcutPath, std::wstring& target,
                                std::wstring& arguments, std::wstring& workingDirectory) {
    const ComScope scope(apartment);
    if (!scope.ok()) {
        return false;  // RPC_E_CHANGED_MODE: the thread belongs to the other apartment
    }
    IShellLinkW* rawLink = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rawLink))) || rawLink == nullptr) {
        return false;
    }
    const ComPtr<IShellLinkW> link(rawLink);
    IPersistFile* rawFile = nullptr;
    if (FAILED(link->QueryInterface(IID_PPV_ARGS(&rawFile))) || rawFile == nullptr) {
        return false;
    }
    const ComPtr<IPersistFile> file(rawFile);
    if (FAILED(file->Load(shortcutPath.c_str(), STGM_READ))) {
        return false;
    }
    wchar_t path[MAX_PATH] = {};
    WIN32_FIND_DATAW data{};
    if (FAILED(link->GetPath(path, _countof(path), &data, SLGP_RAWPATH))) {
        return false;
    }
    target = ExpandEnvironment(path);  // shortcuts may store %USERPROFILE%\... targets
    wchar_t text[INFOTIPSIZE] = {};
    if (SUCCEEDED(link->GetArguments(text, _countof(text)))) {
        arguments = text;
    }
    if (SUCCEEDED(link->GetWorkingDirectory(text, _countof(text)))) {
        workingDirectory = text;
    }
    return !target.empty();
}

}  // namespace

std::wstring KnownFolder(const KNOWNFOLDERID& folderId) {
    PWSTR path = nullptr;
    if (FAILED(SHGetKnownFolderPath(folderId, KF_FLAG_DONT_VERIFY, nullptr, &path)) || path == nullptr) {
        return std::wstring();
    }
    std::wstring result(path);
    CoTaskMemFree(path);
    return result;
}

std::vector<std::wstring> ListDirectory(const std::wstring& directory) {
    std::vector<std::wstring> entries;
    WIN32_FIND_DATAW data{};
    const UniqueHandle find(FindFirstFileExW((directory + L"\\*").c_str(), FindExInfoBasic, &data, FindExSearchNameMatch, nullptr,
                                             FIND_FIRST_EX_LARGE_FETCH));
    if (!find) {
        return entries;
    }
    do {
        if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }
        entries.push_back(directory + L"\\" + data.cFileName);
    } while (FindNextFileW(find.Get(), &data));
    return entries;
}

Status RecycleFile(const std::wstring& path) {
    // SHFileOperation takes a double-null-terminated list and may modify its buffer.
    std::vector<wchar_t> buffer(path.begin(), path.end());
    buffer.push_back(L'\0');
    buffer.push_back(L'\0');
    SHFILEOPSTRUCTW operation{};
    operation.hwnd = nullptr;
    operation.wFunc = FO_DELETE;
    operation.pFrom = buffer.data();
    operation.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
    const int result = SHFileOperationW(&operation);
    // 0x71 (DE_SAMEFILE) and 0x78 map to generic errors; every other code is a Win32 error.
    if (result != 0) {
        return Status::FromWin32(static_cast<uint32_t>(result));
    }
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return Status::None();
    }
    return Status::FromWin32(ERROR_REQUEST_ABORTED);  // the shell skipped the item (blocked, in use, ...)
}

bool ResolveShortcut(const std::wstring& shortcutPath, std::wstring& target, std::wstring& arguments,
                     std::wstring& workingDirectory) {
    // Worker threads are free to choose the apartment; the UI thread is an STA, where the first
    // attempt fails with RPC_E_CHANGED_MODE and the second one runs.
    return ResolveShortcutInApartment(COINIT_MULTITHREADED, shortcutPath, target, arguments, workingDirectory) ||
           ResolveShortcutInApartment(COINIT_APARTMENTTHREADED, shortcutPath, target, arguments, workingDirectory);
}

}  // namespace wh::sys
