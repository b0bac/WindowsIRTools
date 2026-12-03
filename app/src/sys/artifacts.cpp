#include "pch.h"
#include "sys/artifacts.h"

#include <objbase.h>
#include <shlobj.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/command.h"
#include "sys/indirect.h"
#include "sys/path_util.h"
#include "sys/registry.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

std::wstring CurrentUserNameAndSid(std::wstring& sidOut) {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return std::wstring();
    }
    const UniqueHandle token(rawToken);
    DWORD size = 0;
    GetTokenInformation(token.Get(), TokenUser, nullptr, 0, &size);
    if (size == 0) {
        return std::wstring();
    }
    std::vector<uint8_t> buffer(size);
    if (!GetTokenInformation(token.Get(), TokenUser, buffer.data(), size, &size)) {
        return std::wstring();
    }
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    sidOut = SidToString(user->User.Sid);
    const std::wstring name = AccountFromSid(user->User.Sid);
    return name.empty() ? sidOut : name;
}

bool LooksLikeLocalPath(const std::wstring& path) {
    return path.size() >= 3 && iswalpha(path[0]) && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/');
}

void AttachFileInfo(ExecutionArtifact& item, const std::wstring& path) {
    if (!LooksLikeLocalPath(path)) {
        return;
    }
    item.hasLocalFile = true;
    item.filePath = path;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD err = GetLastError();
        item.fileMissing = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
    }
}

uint64_t FileLastWriteTime(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return 0;
    }
    return (static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime;
}

std::wstring ReadTextFileUtf8OrUtf16(const std::wstring& path, size_t maxBytes = 512 * 1024) {
    const UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) {
        return std::wstring();
    }
    LARGE_INTEGER fileSize{};
    if (GetFileSizeEx(file.Get(), &fileSize) && fileSize.QuadPart > static_cast<LONGLONG>(maxBytes)) {
        // Keep the tail (most recent history lines).
        LARGE_INTEGER offset{};
        offset.QuadPart = fileSize.QuadPart - static_cast<LONGLONG>(maxBytes);
        SetFilePointerEx(file.Get(), offset, nullptr, FILE_BEGIN);
    }
    std::string bytes;
    char buf[8192];
    DWORD read = 0;
    while (bytes.size() < maxBytes && ReadFile(file.Get(), buf, sizeof(buf), &read, nullptr) && read != 0) {
        bytes.append(buf, read);
    }
    if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0xFF && static_cast<unsigned char>(bytes[1]) == 0xFE) {
        return std::wstring(reinterpret_cast<const wchar_t*>(bytes.data() + 2), (bytes.size() - 2) / sizeof(wchar_t));
    }
    size_t offset = 0;
    if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF && static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
        offset = 3;
    }
    const std::string_view view(bytes.data() + offset, bytes.size() - offset);
    std::wstring wide = Utf8ToWide(view);
    if (!wide.empty() || view.empty()) {
        return wide;
    }
    const int needed = MultiByteToWideChar(CP_ACP, 0, view.data(), static_cast<int>(view.size()), nullptr, 0);
    if (needed <= 0) {
        return std::wstring();
    }
    wide.resize(static_cast<size_t>(needed));
    MultiByteToWideChar(CP_ACP, 0, view.data(), static_cast<int>(view.size()), wide.data(), needed);
    return wide;
}

// ---- PowerShell PSReadLine history & profile scripts ---------------------------------------

void CollectPowerShellHistoryFile(const std::wstring& path, const std::wstring& user, std::vector<ExecutionArtifact>& out) {
    const std::wstring content = ReadTextFileUtf8OrUtf16(path, 256 * 1024);
    if (content.empty()) {
        return;
    }
    const uint64_t mtime = FileLastWriteTime(path);
    std::vector<std::wstring> lines;
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t end = content.find(L'\n', pos);
        std::wstring line = Trim(end == std::wstring::npos ? std::wstring_view(content).substr(pos)
                                                           : std::wstring_view(content).substr(pos, end - pos));
        if (!line.empty()) {
            lines.push_back(std::move(line));
        }
        if (end == std::wstring::npos) {
            break;
        }
        pos = end + 1;
    }
    // Emit newest lines first (up to 150 lines per user).
    const size_t limit = (std::min)(lines.size(), static_cast<size_t>(150));
    for (size_t i = 0; i < limit; ++i) {
        const size_t idx = lines.size() - 1 - i;
        ExecutionArtifact item;
        item.source = ArtifactSource::PowerShellHistory;
        item.sourceName = L"PowerShell 历史";
        item.timestamp = mtime;
        item.target = lines[idx];
        item.user = user;
        item.extra = Format(L"第 %u 行 (%ls)", static_cast<unsigned>(idx + 1), path.c_str());
        item.filePath = path;
        item.hasLocalFile = true;
        out.push_back(std::move(item));
    }
}

void CollectPowerShellArtifacts(const std::wstring& currentUser, std::vector<ExecutionArtifact>& out) {
    std::unordered_set<std::wstring> seenFiles;
    const std::wstring appData = ExpandEnvironment(L"%APPDATA%");
    if (!appData.empty() && appData[0] != L'%') {
        const std::wstring curHist = appData + L"\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
        if (FileExists(curHist) && seenFiles.insert(ToLower(curHist)).second) {
            CollectPowerShellHistoryFile(curHist, currentUser, out);
        }
    }
    // Other user profiles under C:\Users (accessible when elevated or shared).
    const std::wstring usersRoot = paths::Directory(ExpandEnvironment(L"%USERPROFILE%"));
    if (LooksLikeLocalPath(usersRoot)) {
        WIN32_FIND_DATAW fd{};
        const HANDLE find = FindFirstFileW((usersRoot + L"\\*").c_str(), &fd);
        if (find != INVALID_HANDLE_VALUE) {
            do {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 || fd.cFileName[0] == L'.') {
                    continue;
                }
                const std::wstring hist =
                    usersRoot + L"\\" + fd.cFileName + L"\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
                if (FileExists(hist) && seenFiles.insert(ToLower(hist)).second) {
                    CollectPowerShellHistoryFile(hist, fd.cFileName, out);
                }
            } while (FindNextFileW(find, &fd));
            FindClose(find);
        }
    }

    // PowerShell profile scripts (auto-executed on every PowerShell startup — persistence vector).
    const std::pair<std::wstring, const wchar_t*> profiles[] = {
        {paths::SystemDirectory() + L"\\WindowsPowerShell\\v1.0\\profile.ps1", L"计算机级 (PS 5.1)"},
        {paths::SystemDirectory() + L"\\WindowsPowerShell\\v1.0\\Microsoft.PowerShell_profile.ps1", L"计算机级 (PS 5.1 Console)"},
        {ExpandEnvironment(L"%USERPROFILE%\\Documents\\WindowsPowerShell\\profile.ps1"), L"当前用户 (PS 5.1)"},
        {ExpandEnvironment(L"%USERPROFILE%\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1"), L"当前用户 (PS 5.1 Console)"},
        {ExpandEnvironment(L"%USERPROFILE%\\Documents\\PowerShell\\profile.ps1"), L"当前用户 (PS 7)"},
        {ExpandEnvironment(L"%USERPROFILE%\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1"), L"当前用户 (PS 7 Console)"},
    };
    for (const auto& entry : profiles) {
        if (!FileExists(entry.first)) {
            continue;
        }
        const std::wstring content = Trim(ReadTextFileUtf8OrUtf16(entry.first, 32 * 1024));
        if (content.empty()) {
            continue;
        }
        ExecutionArtifact item;
        item.source = ArtifactSource::PowerShellProfile;
        item.sourceName = L"PowerShell 配置";
        item.timestamp = FileLastWriteTime(entry.first);
        item.target = entry.first;
        item.user = IStartsWith(entry.second, L"计算机") ? L"所有用户" : currentUser;
        std::wstring snippet = content;
        for (wchar_t& c : snippet) {
            if (c == L'\r' || c == L'\n' || c == L'\t') c = L' ';
        }
        if (snippet.size() > 240) {
            snippet.resize(240);
            snippet += L"…";
        }
        item.extra = std::wstring(entry.second) + L" | " + snippet;
        AttachFileInfo(item, entry.first);
        out.push_back(std::move(item));
    }
}

// ---- BAM / DAM (Background Activity Moderator — requires admin) ----------------------------

void CollectBam(std::vector<ExecutionArtifact>& out, std::vector<std::wstring>& denied) {
    RegKey root;
    Status st = root.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings");
    if (st.Failed()) {
        st = root.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings");
    }
    if (st.Failed()) {
        if (st.code == ERROR_ACCESS_DENIED) {
            denied.push_back(L"BAM");
        }
        return;
    }
    bool sawDenied = false;
    for (const auto& sid : root.SubKeyNames()) {
        RegKey userKey;
        const Status subSt = userKey.Open(root.Get(), sid.c_str());
        if (subSt.Failed()) {
            if (subSt.code == ERROR_ACCESS_DENIED) {
                sawDenied = true;
            }
            continue;
        }
        const std::wstring account = AccountFromSidString(sid);
        const std::wstring userLabel = account.empty() ? sid : account;
        for (const auto& val : userKey.Values()) {
            if (val.type != REG_BINARY || val.data.size() < 8 || val.name.empty() || val.name[0] != L'\\') {
                continue;
            }
            uint64_t ft = 0;
            memcpy(&ft, val.data.data(), sizeof(ft));
            const std::wstring path = paths::NtToWin32(val.name);
            ExecutionArtifact item;
            item.source = ArtifactSource::Bam;
            item.sourceName = L"BAM";
            item.timestamp = ft;
            item.target = path;
            item.user = userLabel;
            AttachFileInfo(item, path);
            out.push_back(std::move(item));
        }
    }
    if (sawDenied) {
        denied.push_back(L"BAM");
    }
}

// ---- Prefetch (C:\Windows\Prefetch\*.pf — requires admin) ----------------------------------

bool DecompressMam(const std::vector<uint8_t>& compressed, std::vector<uint8_t>& plain) {
    if (compressed.size() < 12 || memcmp(compressed.data(), "MAM\x04", 4) != 0) {
        return false;
    }
    uint32_t uncompressedSize = 0;
    memcpy(&uncompressedSize, compressed.data() + 4, 4);
    if (uncompressedSize < 0x100 || uncompressedSize > 16 * 1024 * 1024) {
        return false;
    }
    using RtlGetCompressionWorkSpaceSizeFn = LONG(NTAPI*)(USHORT, PULONG, PULONG);
    using RtlDecompressBufferExFn = LONG(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto getWs = reinterpret_cast<RtlGetCompressionWorkSpaceSizeFn>(GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize"));
    const auto decompress = reinterpret_cast<RtlDecompressBufferExFn>(GetProcAddress(ntdll, "RtlDecompressBufferEx"));
    if (getWs == nullptr || decompress == nullptr) {
        return false;
    }
    constexpr USHORT kXpressHuff = 4;  // COMPRESSION_FORMAT_XPRESS_HUFF
    ULONG compWs = 0, fragWs = 0;
    if (getWs(kXpressHuff, &compWs, &fragWs) < 0) {
        return false;
    }
    std::vector<uint8_t> workspace(fragWs != 0 ? fragWs : 65536);
    plain.resize(uncompressedSize);
    ULONG finalSize = 0;
    const LONG status = decompress(kXpressHuff, plain.data(), uncompressedSize,
                                   const_cast<PUCHAR>(compressed.data() + 8), static_cast<ULONG>(compressed.size() - 8),
                                   &finalSize, workspace.data());
    if (status < 0) {
        plain.clear();
        return false;
    }
    plain.resize(finalSize);
    return true;
}

void ParsePrefetchFile(const std::wstring& fullPath, uint64_t& lastRun, uint32_t& runCount) {
    const UniqueHandle file(CreateFileW(fullPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) {
        return;
    }
    std::vector<uint8_t> raw(64 * 1024);
    DWORD read = 0;
    if (!ReadFile(file.Get(), raw.data(), static_cast<DWORD>(raw.size()), &read, nullptr) || read < 0x100) {
        return;
    }
    raw.resize(read);
    std::vector<uint8_t> buf;
    const std::vector<uint8_t>* data = &raw;
    if (raw.size() >= 8 && memcmp(raw.data(), "MAM\x04", 4) == 0) {
        if (!DecompressMam(raw, buf)) {
            return;
        }
        data = &buf;
    }
    if (data->size() < 0xE0 || memcmp(data->data() + 4, "SCCA", 4) != 0) {
        return;
    }
    uint32_t version = 0;
    memcpy(&version, data->data(), 4);
    if (version == 23 && data->size() >= 0x9C) {  // Windows 7
        memcpy(&lastRun, data->data() + 0x80, 8);
        memcpy(&runCount, data->data() + 0x98, 4);
    } else if (version == 26 && data->size() >= 0xD4) {  // Windows 8 / 8.1
        memcpy(&lastRun, data->data() + 0x80, 8);
        memcpy(&runCount, data->data() + 0xD0, 4);
    } else if (version == 30 && data->size() >= 0xD4) {  // Windows 10 / 11
        memcpy(&lastRun, data->data() + 0x80, 8);
        // Win10 1903+ shifted run count from 0xD0 to 0xC8; 0xC8 holds a valid small count while 0xD0 is hash/zero.
        uint32_t c8 = 0, d0 = 0;
        memcpy(&c8, data->data() + 0xC8, 4);
        memcpy(&d0, data->data() + 0xD0, 4);
        runCount = (c8 > 0 && c8 < 1000000) ? c8 : d0;
    }
}

void CollectPrefetch(std::vector<ExecutionArtifact>& out, std::vector<std::wstring>& denied) {
    const std::wstring dir = paths::WindowsDirectory() + L"\\Prefetch";
    WIN32_FIND_DATAW fd{};
    const HANDLE find = FindFirstFileW((dir + L"\\*.pf").c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_ACCESS_DENIED) {
            denied.push_back(L"Prefetch");
        }
        return;
    }
    std::vector<std::pair<std::wstring, uint64_t>> files;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            continue;
        }
        const uint64_t mtime = (static_cast<uint64_t>(fd.ftLastWriteTime.dwHighDateTime) << 32) | fd.ftLastWriteTime.dwLowDateTime;
        files.emplace_back(fd.cFileName, mtime);
    } while (FindNextFileW(find, &fd));
    FindClose(find);

    // Keep the 250 most recent prefetch files so parsing stays instant.
    std::sort(files.begin(), files.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (files.size() > 250) {
        files.resize(250);
    }
    for (const auto& entry : files) {
        const std::wstring full = dir + L"\\" + entry.first;
        uint64_t lastRun = entry.second;
        uint32_t runCount = 0;
        ParsePrefetchFile(full, lastRun, runCount);
        std::wstring exeName = entry.first;
        const size_t dash = exeName.rfind(L'-');
        if (dash != std::wstring::npos) {
            exeName.resize(dash);
        }
        ExecutionArtifact item;
        item.source = ArtifactSource::Prefetch;
        item.sourceName = L"Prefetch";
        item.timestamp = lastRun != 0 ? lastRun : entry.second;
        item.target = exeName;
        item.runCount = runCount;
        item.extra = entry.first;
        item.filePath = full;
        item.hasLocalFile = true;
        out.push_back(std::move(item));
    }
}

// ---- UserAssist (ROT13-encoded GUI execution log) ------------------------------------------

std::wstring Rot13(const std::wstring& input) {
    std::wstring out = input;
    for (wchar_t& c : out) {
        if (c >= L'a' && c <= L'z') {
            c = static_cast<wchar_t>(L'a' + (c - L'a' + 13) % 26);
        } else if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(L'A' + (c - L'A' + 13) % 26);
        }
    }
    return out;
}

std::wstring ExpandKnownFolderPrefix(const std::wstring& path) {
    if (path.size() < 38 || path[0] != L'{') {
        return path;
    }
    const size_t close = path.find(L'}');
    if (close == std::wstring::npos || close > 40) {
        return path;
    }
    const std::wstring guidStr = path.substr(0, close + 1);
    static std::mutex cacheMutex;
    static std::unordered_map<std::wstring, std::wstring> cache;
    const std::wstring key = ToLower(guidStr);
    std::wstring resolved;
    bool cached = false;
    {
        std::lock_guard<std::mutex> lock(cacheMutex);
        auto it = cache.find(key);
        if (it != cache.end()) {
            resolved = it->second;
            cached = true;
        }
    }
    if (!cached) {
        GUID guid{};
        if (SUCCEEDED(CLSIDFromString(guidStr.c_str(), &guid))) {
            PWSTR folder = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(guid, 0, nullptr, &folder)) && folder != nullptr) {
                resolved = folder;
                CoTaskMemFree(folder);
            }
        }
        std::lock_guard<std::mutex> lock(cacheMutex);
        cache.emplace(key, resolved);
    }
    if (resolved.empty()) {
        return path;
    }
    return resolved + path.substr(close + 1);
}

void CollectUserAssist(const std::wstring& currentUser, std::vector<ExecutionArtifact>& out) {
    static const wchar_t* const kGuids[] = {
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count",
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}\\Count",
    };
    for (const wchar_t* subKey : kGuids) {
        RegKey key;
        if (key.Open(HKEY_CURRENT_USER, subKey).Failed()) {
            continue;
        }
        for (const auto& val : key.Values()) {
            if (val.type != REG_BINARY || val.data.size() < 68) {
                continue;
            }
            const std::wstring decoded = ExpandKnownFolderPrefix(Rot13(val.name));
            if (decoded.empty() || IStartsWith(decoded, L"UEME_")) {
                continue;
            }
            uint32_t count = 0;
            uint64_t lastRun = 0;
            memcpy(&count, val.data.data() + 4, 4);
            memcpy(&lastRun, val.data.data() + 60, 8);
            if (lastRun == 0 && count == 0) {
                continue;
            }
            ExecutionArtifact item;
            item.source = ArtifactSource::UserAssist;
            item.sourceName = L"UserAssist";
            item.timestamp = lastRun;
            item.target = decoded;
            item.user = currentUser;
            item.runCount = count;
            AttachFileInfo(item, decoded);
            out.push_back(std::move(item));
        }
    }
}

// ---- RunMRU / TypedPaths / RDP Client History / MuiCache -----------------------------------

void CollectShellAndRdpMru(const std::wstring& currentUser, std::vector<ExecutionArtifact>& out) {
    // Win+R RunMRU
    RegKey runMru;
    if (runMru.Open(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU").Ok()) {
        RegKeyInfo info{};
        runMru.QueryInfo(info);
        const std::wstring order = runMru.ReadString(L"MRUList").value_or(L"");
        std::vector<std::wstring> names;
        for (wchar_t c : order) {
            names.push_back(std::wstring(1, c));
        }
        if (names.empty()) {
            for (const auto& v : runMru.Values()) {
                if (v.name.size() == 1) names.push_back(v.name);
            }
        }
        for (const auto& name : names) {
            auto cmd = runMru.ReadString(name.c_str());
            if (!cmd || cmd->empty()) {
                continue;
            }
            if (IEndsWith(*cmd, L"\\1")) {
                cmd->resize(cmd->size() - 2);
            }
            ExecutionArtifact item;
            item.source = ArtifactSource::RunMru;
            item.sourceName = L"RunMRU (Win+R)";
            item.timestamp = info.lastWriteTime;
            item.target = Trim(*cmd);
            item.user = currentUser;
            out.push_back(std::move(item));
        }
    }

    // Explorer address bar TypedPaths (e.g. \\10.0.0.5\c$)
    RegKey typed;
    if (typed.Open(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths").Ok()) {
        RegKeyInfo info{};
        typed.QueryInfo(info);
        for (const auto& val : typed.Values()) {
            const std::wstring text = Trim(FormatRegValue(val.type, val.data.data(), val.data.size()));
            if (text.empty()) {
                continue;
            }
            ExecutionArtifact item;
            item.source = ArtifactSource::TypedPaths;
            item.sourceName = L"资源管理器路径";
            item.timestamp = info.lastWriteTime;
            item.target = text;
            item.user = currentUser;
            AttachFileInfo(item, text);
            out.push_back(std::move(item));
        }
    }

    // Outbound RDP client history
    std::unordered_set<std::wstring> rdpHosts;
    RegKey rdpServers;
    if (rdpServers.Open(HKEY_CURRENT_USER, L"Software\\Microsoft\\Terminal Server Client\\Servers").Ok()) {
        for (const auto& host : rdpServers.SubKeyNames()) {
            RegKey serverKey;
            uint64_t ts = 0;
            std::wstring hint;
            if (serverKey.Open(rdpServers.Get(), host.c_str()).Ok()) {
                RegKeyInfo info{};
                if (serverKey.QueryInfo(info)) ts = info.lastWriteTime;
                hint = serverKey.ReadString(L"UsernameHint").value_or(L"");
            }
            rdpHosts.insert(ToLower(host));
            ExecutionArtifact item;
            item.source = ArtifactSource::RdpHistory;
            item.sourceName = L"RDP 连接记录";
            item.timestamp = ts;
            item.target = host;
            item.user = currentUser;
            item.extra = hint.empty() ? std::wstring() : L"用户名提示：" + hint;
            out.push_back(std::move(item));
        }
    }
    RegKey rdpDefault;
    if (rdpDefault.Open(HKEY_CURRENT_USER, L"Software\\Microsoft\\Terminal Server Client\\Default").Ok()) {
        RegKeyInfo info{};
        rdpDefault.QueryInfo(info);
        for (const auto& val : rdpDefault.Values()) {
            if (!IStartsWith(val.name, L"MRU")) {
                continue;
            }
            const std::wstring host = Trim(FormatRegValue(val.type, val.data.data(), val.data.size()));
            if (host.empty() || !rdpHosts.insert(ToLower(host)).second) {
                continue;
            }
            ExecutionArtifact item;
            item.source = ArtifactSource::RdpHistory;
            item.sourceName = L"RDP 连接记录";
            item.timestamp = info.lastWriteTime;
            item.target = host;
            item.user = currentUser;
            out.push_back(std::move(item));
        }
    }

    // MuiCache (records every GUI executable path ever shown by Shell, even after deletion)
    RegKey mui;
    if (mui.Open(HKEY_CURRENT_USER, L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache").Ok()) {
        for (const auto& val : mui.Values()) {
            if (!IEndsWith(val.name, L".FriendlyAppName")) {
                continue;
            }
            const std::wstring path = val.name.substr(0, val.name.size() - 16);
            if (!LooksLikeLocalPath(path)) {
                continue;
            }
            ExecutionArtifact item;
            item.source = ArtifactSource::MuiCache;
            item.sourceName = L"MuiCache";
            item.target = path;
            item.user = currentUser;
            item.extra = FormatRegValue(val.type, val.data.data(), val.data.size());
            AttachFileInfo(item, path);
            out.push_back(std::move(item));
        }
    }
}

// ---- AppCompatCache / ShimCache (Win7 0xbadc0fee, Win8 00ts, Win10/11 10ts) ----------------

void CollectShimCache(std::vector<ExecutionArtifact>& out) {
    RegKey key;
    if (key.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache").Failed()) {
        return;
    }
    const auto raw = key.ReadBinary(L"AppCompatCache");
    if (!raw || raw->size() < 64) {
        return;
    }
    const uint8_t* data = raw->data();
    const size_t size = raw->size();
    uint32_t magic = 0;
    memcpy(&magic, data, 4);

    constexpr size_t kMaxShimEntries = 300;
    size_t added = 0;

    if (magic == 0xbadc0fee && size >= 0x80) {
        // Windows 7 x64 format
        uint32_t count = 0;
        memcpy(&count, data + 4, 4);
        size_t offset = 0x80;
        for (uint32_t i = 0; i < count && offset + 48 <= size && added < kMaxShimEntries; ++i, offset += 48) {
            uint16_t pathLen = 0;
            uint64_t pathOff = 0, modTime = 0;
            memcpy(&pathLen, data + offset, 2);
            memcpy(&pathOff, data + offset + 8, 8);
            memcpy(&modTime, data + offset + 16, 8);
            if (pathLen == 0 || pathOff + pathLen > size) {
                continue;
            }
            std::wstring path(reinterpret_cast<const wchar_t*>(data + pathOff), pathLen / sizeof(wchar_t));
            if (IStartsWith(path, L"\\??\\")) {
                path.erase(0, 4);
            }
            ExecutionArtifact item;
            item.source = ArtifactSource::ShimCache;
            item.sourceName = L"ShimCache";
            item.timestamp = modTime;
            item.target = path;
            item.extra = Format(L"顺序 #%u（文件修改时间）", static_cast<unsigned>(added + 1));
            AttachFileInfo(item, path);
            out.push_back(std::move(item));
            ++added;
        }
        return;
    }

    // Windows 8/8.1 (00ts) and Windows 10/11 (10ts): first DWORD is the header size (0x30 / 0x34 / 0x80).
    size_t offset = magic;
    if (offset < 16 || offset + 16 > size) {
        return;
    }
    while (offset + 16 <= size && added < kMaxShimEntries) {
        const bool isWin10 = memcmp(data + offset, "10ts", 4) == 0;
        const bool isWin8 = memcmp(data + offset, "00ts", 4) == 0;
        if (!isWin10 && !isWin8) {
            break;
        }
        uint32_t entryDataSize = 0;
        memcpy(&entryDataSize, data + offset + 8, 4);
        const size_t next = offset + 12 + entryDataSize;
        if (next > size || entryDataSize < 12) {
            break;
        }
        uint16_t pathLen = 0;
        memcpy(&pathLen, data + offset + 12, 2);
        if (pathLen > 0 && offset + 14 + pathLen + 8 <= next) {
            std::wstring path(reinterpret_cast<const wchar_t*>(data + offset + 14), pathLen / sizeof(wchar_t));
            if (IStartsWith(path, L"\\??\\")) {
                path.erase(0, 4);
            }
            uint64_t modTime = 0;
            memcpy(&modTime, data + offset + 14 + pathLen, 8);
            ExecutionArtifact item;
            item.source = ArtifactSource::ShimCache;
            item.sourceName = L"ShimCache";
            item.timestamp = modTime;
            item.target = path;
            item.extra = Format(L"顺序 #%u（文件修改时间）", static_cast<unsigned>(added + 1));
            AttachFileInfo(item, path);
            out.push_back(std::move(item));
            ++added;
        }
        offset = next;
    }
}

}  // namespace

Status QueryExecutionArtifacts(std::vector<ExecutionArtifact>& out, std::wstring& note) {
    out.clear();
    note.clear();
    std::wstring currentSid;
    const std::wstring currentUser = CurrentUserNameAndSid(currentSid);
    std::vector<std::wstring> denied;

    CollectPowerShellArtifacts(currentUser, out);
    CollectBam(out, denied);
    CollectPrefetch(out, denied);
    CollectUserAssist(currentUser, out);
    CollectShellAndRdpMru(currentUser, out);
    CollectShimCache(out);

    std::stable_sort(out.begin(), out.end(), [](const ExecutionArtifact& a, const ExecutionArtifact& b) {
        if (a.timestamp != b.timestamp) {
            return a.timestamp > b.timestamp;
        }
        return static_cast<int>(a.source) < static_cast<int>(b.source);
    });

    if (!denied.empty()) {
        std::wstring joined;
        for (size_t i = 0; i < denied.size(); ++i) {
            if (i != 0) joined += L"、";
            joined += denied[i];
        }
        note = joined + L" 需要管理员权限才能读取";
    }
    return Status::None();
}

}  // namespace wh::sys
