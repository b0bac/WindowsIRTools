#include "pch.h"
#include "sys/autostart.h"

#include <algorithm>
#include <initializer_list>
#include <unordered_map>
#include <unordered_set>

#include "base/string_util.h"
#include "sys/command.h"
#include "sys/indirect.h"
#include "sys/path_util.h"
#include "sys/shell.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

// ---- Registry locations ------------------------------------------------------------------

constexpr const wchar_t* kRun = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr const wchar_t* kRunOnce = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
constexpr const wchar_t* kRunOnceEx = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx";
constexpr const wchar_t* kPoliciesRun = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run";
constexpr const wchar_t* kNtCurrentVersion = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
constexpr const wchar_t* kWowNtCurrentVersion = L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion";
constexpr const wchar_t* kNtWindows = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
constexpr const wchar_t* kNtWinlogon = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
constexpr const wchar_t* kNtWinlogonNotify = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify";
constexpr const wchar_t* kIfeoSuffix = L"\\Image File Execution Options";
constexpr const wchar_t* kSilentProcessExit = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit";
constexpr const wchar_t* kCommandProcessor = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Command Processor";
constexpr const wchar_t* kWowRun = L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr const wchar_t* kWowRunOnce = L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
constexpr const wchar_t* kWowCommandProcessor =L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Command Processor";
constexpr const wchar_t* kAppPaths = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths";
constexpr const wchar_t* kActiveSetupSuffix = L"\\Active Setup\\Installed Components";
constexpr const wchar_t* kPolicySystem = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
constexpr const wchar_t* kDesktop = L"Control Panel\\Desktop";
constexpr const wchar_t* kPolicyDesktop = L"Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop";
constexpr const wchar_t* kUserShellFolders = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
constexpr const wchar_t* kGpoScripts = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\Scripts";
constexpr const wchar_t* kPolicyScripts = L"SOFTWARE\\Policies\\Microsoft\\Windows\\System\\Scripts";
constexpr const wchar_t* kStartupApproved = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved";
constexpr const wchar_t* kSessionManager = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
constexpr const wchar_t* kAppCertDlls = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls";
constexpr const wchar_t* kSafeBoot = L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot";
constexpr const wchar_t* kLsa = L"SYSTEM\\CurrentControlSet\\Control\\Lsa";
constexpr const wchar_t* kLsaOsConfig = L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\OSConfig";
constexpr const wchar_t* kPrintMonitors = L"SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors";
constexpr const wchar_t* kNetsh = L"SOFTWARE\\Microsoft\\Netsh";
constexpr const wchar_t* kNetworkProviderOrder = L"SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order";
constexpr const wchar_t* kServices = L"SYSTEM\\CurrentControlSet\\Services";
constexpr const wchar_t* kAuthentication = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication";
constexpr const wchar_t* kExplorer = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer";
constexpr const wchar_t* kProfileList = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";

// Relative path of the Startup folder inside a profile.
constexpr const wchar_t* kProfileStartup = L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";

// One loaded registry hive: the machine or a user.
struct Hive {
    HKEY root = nullptr;   // predefined key (HKEY_LOCAL_MACHINE or HKEY_USERS)
    std::wstring base;     // "" or the subkey under HKEY_USERS
    std::wstring prefix;   // "HKLM" or "HKU\\S-1-5-..."
    std::wstring user;     // account name; empty for the machine
    bool perUser = false;
};

// Friendly name and server of a CLSID key.
struct ClsidServer {
    std::wstring name;
    std::wstring dll;
    std::wstring arguments;
    bool found = false;
};

std::wstring ValueText(const RegValue& value) {
    if (value.type != REG_SZ && value.type != REG_EXPAND_SZ && value.type != REG_LINK) {
        return std::wstring();
    }
    const size_t characters = value.data.size() / sizeof(wchar_t);
    std::wstring text(characters, L'\0');
    if (characters != 0) {
        memcpy(text.data(), value.data.data(), characters * sizeof(wchar_t));
        const size_t end = text.find(L'\0');
        if (end != std::wstring::npos) {
            text.resize(end);
        }
    }
    return text;
}

uint64_t LastWrite(const RegKey& key) {
    RegKeyInfo info;
    return key.QueryInfo(info) ? info.lastWriteTime : 0;
}

uint64_t FileTime(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return 0;
    }
    return (static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime;
}

bool IsDigits(const std::wstring& text) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
}

bool IsClsid(const std::wstring& text) {
    return text.size() == 38 && text[0] == L'{' && text.back() == L'}';
}

std::wstring CleanServerPath(std::wstring path) {
    path = Trim(path);
    if (!path.empty() && path[0] == L'"') {
        const size_t close = path.find(L'"', 1);
        path = close == std::wstring::npos ? path.substr(1) : path.substr(1, close - 1);
    }
    if (IStartsWith(path, L"file:///")) {  // CodeBase values carry file URLs
        path = path.substr(8);
        std::replace(path.begin(), path.end(), L'/', L'\\');
    }
    return path;
}

// True when the text names a file rather than, say, a .NET display name or a CLSID.
bool LooksLikeFile(const std::wstring& text) {
    return !text.empty() && text[0] != L'{' && text.find(L',') == std::wstring::npos && text.find(L'=') == std::wstring::npos;
}

// "%SystemRoot%\system32\localspl.dll", "localspl.dll" or "msv1_0" -> full path.
std::wstring SystemFile(const std::wstring& text) {
    std::wstring path = ExpandEnvironment(Trim(text));
    if (path.empty()) {
        return path;
    }
    if (path.find(L'\\') == std::wstring::npos) {
        if (paths::FileName(path).find(L'.') == std::wstring::npos) {
            path += L".dll";
        }
        return paths::SystemDirectory() + L"\\" + path;
    }
    return NormalizeExecutablePath(path);
}

// Program behind an opened COM server key: a DLL for an in-process server, an EXE plus
// arguments for a local server. Both are empty when the key names none.
std::wstring ServerProgram(const RegKey& server, std::wstring& arguments) {
    arguments.clear();
    std::wstring path = CleanServerPath(server.ReadExpandedString(L"").value_or(L""));
    if (IEquals(paths::FileName(path), L"mscoree.dll") || path.empty()) {
        // .NET assemblies go through mscoree.dll; the code sits in CodeBase (a file URL) or is named by Assembly.
        if (const auto codeBase = server.ReadExpandedString(L"CodeBase")) {
            path = CleanServerPath(*codeBase);
        } else if (const auto assembly = server.ReadString(L"Assembly")) {
            path = *assembly;
        }
    }
    std::wstring program;
    if (LooksLikeFile(path) && SplitCommandLine(path, program, arguments)) {
        path = program;
    }
    return path;
}

bool ReadClsid(const RegKey& clsid, ClsidServer& out) {
    out.name = clsid.ReadExpandedString(L"").value_or(L"");
    for (const wchar_t* serverName : {L"InprocServer32", L"LocalServer32", L"InprocHandler32"}) {
        RegKey server;
        if (!server.Open(clsid.Get(), serverName).Ok()) {
            continue;
        }
        out.dll = ServerProgram(server, out.arguments);
        if (!out.dll.empty()) {
            out.found = true;
            return true;
        }
    }
    return false;
}

// Machine-wide registration of a CLSID: the 32-bit view first for a 32-bit client.
bool LookupMachineClsid(const std::wstring& clsid, bool wow, ClsidServer& out) {
    out = ClsidServer{};
    RegKey key;
    const std::wstring native = L"SOFTWARE\\Classes\\CLSID\\" + clsid;
    const std::wstring wow64 = L"SOFTWARE\\Classes\\Wow6432Node\\CLSID\\" + clsid;
    if (key.Open(HKEY_LOCAL_MACHINE, (wow ? wow64 : native).c_str()).Ok()) {
        return ReadClsid(key, out);
    }
    if (key.Open(HKEY_LOCAL_MACHINE, (wow ? native : wow64).c_str()).Ok()) {
        return ReadClsid(key, out);
    }
    return false;
}

// Fills one AutostartEntry from an opened registry key that registers a COM class by CLSID
// (browser helper objects, credential providers, shell objects).
void FillClsidEntry(AutostartEntry& entry, const std::wstring& clsid, const std::wstring& displayName) {
    ClsidServer info;
    const bool found = LookupMachineClsid(clsid, false, info);
    entry.name = !displayName.empty() ? displayName : (info.name.empty() ? clsid : info.name);
    entry.command = found ? info.dll : std::wstring();
    entry.arguments = info.arguments;
    entry.imagePath = found && LooksLikeFile(info.dll) ? NormalizeExecutablePath(info.dll) : std::wstring();
    entry.extra = clsid;
    if (found && !info.name.empty() && !IEquals(info.name, entry.name)) {
        entry.extra += L"；" + info.name;
    }
}

// Walks every autostart location once.
class Collector {
public:
    Collector(std::vector<AutostartEntry>& out, std::wstring& note) : out_(out), note_(note) {
        machine_.root = HKEY_LOCAL_MACHINE;
        machine_.prefix = L"HKLM";
        haveProfiles_ = profiles_.Open(HKEY_LOCAL_MACHINE, kProfileList).Ok();
    }

    void Run() {
        CollectMachine();
        CollectStartupFolder(machine_, KnownFolder(FOLDERID_CommonStartup), L"启动文件夹（所有用户）");
        std::vector<Hive> hives;
        CollectHives(hives);
        for (const Hive& hive : hives) {
            CollectUser(hive);
        }
        CollectOfflineProfiles();
        if (skippedHives_ != 0) {
            AddNote(Format(L"有 %u 个用户的注册表配置单元无法读取（需要管理员权限）", static_cast<unsigned>(skippedHives_)));
        }
    }

private:
    void AddNote(const std::wstring& text) {
        if (!note_.empty()) {
            note_ += L"；";
        }
        note_ += text;
    }

    bool Open(const Hive& hive, const std::wstring& subKey, RegKey& key, uint32_t access = KEY_READ) {
        if (hive.base.empty()) {
            return key.Open(hive.root, subKey.c_str(), access).Ok();
        }
        return key.Open(hive.root, (hive.base + L"\\" + subKey).c_str(), access).Ok();
    }

    // Appends an entry and returns it for the caller to fill. The reference lasts until the
    // next Add, so entries are completed one at a time.
    AutostartEntry& Add(AutostartKind kind, const wchar_t* category, const Hive& hive) {
        AutostartEntry entry;
        entry.kind = kind;
        entry.category = category;
        entry.root = hive.prefix;
        entry.user = hive.user;
        entry.perUser = hive.perUser;
        out_.push_back(std::move(entry));
        return out_.back();
    }

    static void FillCommand(AutostartEntry& entry) {
        std::wstring program;
        std::wstring arguments;
        if (SplitCommandLine(entry.command, program, arguments)) {
            entry.imagePath = program;
            entry.arguments = arguments;
            entry.payload = ScriptPayload(program, arguments);
        }
    }

    std::wstring ProfileDirectory(const std::wstring& sid) {
        RegKey profile;
        if (!haveProfiles_ || !profile.Open(profiles_.Get(), sid.c_str()).Ok()) {
            return std::wstring();
        }
        return profile.ReadExpandedString(L"ProfileImagePath").value_or(L"");
    }

    // Startup folder of a user hive. The service hives (.DEFAULT, S-1-5-18, ...) carry the same
    // %USERPROFILE% template as a real profile, which would expand to our own profile here, so
    // a redirected folder is only accepted when it lies inside the user's profile directory.
    std::wstring StartupFolder(const Hive& hive) {
        const std::wstring profile = ExpandEnvironment(ProfileDirectory(hive.base));
        RegKey shellFolders;
        if (Open(hive, kUserShellFolders, shellFolders)) {
            const auto raw = shellFolders.ReadString(L"Startup");
            if (raw && !raw->empty()) {
                const std::wstring expanded = ExpandEnvironment(*raw);
                if (raw->find(L'%') == std::wstring::npos || (!profile.empty() && paths::IsUnder(expanded, profile))) {
                    return expanded;
                }
            }
        }
        return profile.empty() ? std::wstring() : profile + kProfileStartup;
    }

    // ---- StartupApproved (the Task Manager "Startup apps" switch) --------------------------
    // A value holds 12 bytes: the first is 02/06 for enabled and 03/07 for disabled, then an
    // optional FILETIME. Values are named after the Run value or the Startup folder file.
    bool IsApprovedDisabled(const Hive& hive, const wchar_t* group, const std::wstring& name) {
        const std::wstring cacheKey = hive.prefix + L"\\" + group;
        auto found = approved_.find(cacheKey);
        if (found == approved_.end()) {
            std::unordered_set<std::wstring> disabled;
            RegKey key;
            if (Open(hive, (std::wstring(kStartupApproved) + L"\\" + group).c_str(), key)) {
                for (const auto& value : key.Values()) {
                    if (!value.data.empty() && (value.data[0] & 1) != 0) {
                        disabled.insert(ToLower(value.name));
                    }
                }
            }
            found = approved_.emplace(cacheKey, std::move(disabled)).first;
        }
        return found->second.count(ToLower(name)) != 0;
    }

    void ApplyApproved(const Hive& hive, AutostartEntry& entry, const wchar_t* group, const std::wstring& name) {
        entry.approvedKey = std::wstring(kStartupApproved) + L"\\" + group;
        entry.approvedName = name;
        entry.disabled = IsApprovedDisabled(hive, group, name);
    }

    // ---- Hives -------------------------------------------------------------------------------

    void CollectHives(std::vector<Hive>& hives) {
        RegKey users;
        if (users.Open(HKEY_USERS, L"").Failed()) {
            return;
        }
        for (const auto& name : users.SubKeyNames()) {
            if (IEndsWith(name, L"_Classes")) {
                continue;  // the Classes half of a hive; reached through <sid>\Software\Classes
            }
            Hive hive;
            hive.root = HKEY_USERS;
            hive.base = name;
            hive.prefix = L"HKU\\" + name;
            hive.perUser = true;
            RegKey software;
            if (software.Open(HKEY_USERS, (name + L"\\SOFTWARE").c_str()).Failed()) {
                ++skippedHives_;
                continue;
            }
            hive.user = name == L".DEFAULT" ? L".DEFAULT（登录界面）" : AccountFromSidString(name);
            if (!ProfileDirectory(name).empty()) {
                loadedProfiles_.push_back(name);
            }
            hives.push_back(std::move(hive));
        }
    }

    // ---- Per-hive locations ------------------------------------------------------------------

    // Every string value of a key is one command line (Run, RunOnce, policies, ...).
    void CollectCommandKey(const Hive& hive, const std::wstring& keyPath, AutostartKind kind, const wchar_t* category,
                           const wchar_t* approvedGroup) {
        RegKey key;
        if (!Open(hive, keyPath, key)) {
            return;
        }
        const uint64_t time = LastWrite(key);
        for (const auto& value : key.Values()) {
            const std::wstring command = ValueText(value);
            if (command.empty()) {
                continue;
            }
            AutostartEntry& entry = Add(kind, category, hive);
            entry.name = value.name.empty() ? L"(默认)" : value.name;
            entry.command = command;
            FillCommand(entry);
            entry.keyPath = keyPath;
            entry.valueName = value.name;
            entry.lastWriteTime = time;
            if (approvedGroup != nullptr) {
                ApplyApproved(hive, entry, approvedGroup, value.name);
            }
        }
    }

    // RunOnceEx: numbered values hold commands, numbered subkeys may name a DLL.
    void CollectRunOnceEx(const Hive& hive, const std::wstring& keyPath) {
        RegKey key;
        if (!Open(hive, keyPath, key)) {
            return;
        }
        const uint64_t time = LastWrite(key);
        for (const auto& value : key.Values()) {
            const std::wstring command = ValueText(value);
            if (command.empty() || !IsDigits(value.name)) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::Run, L"注册表启动项 (RunOnceEx)", hive);
            entry.name = value.name;
            entry.command = command;
            FillCommand(entry);
            entry.keyPath = keyPath;
            entry.valueName = value.name;
            entry.lastWriteTime = time;
        }
        for (const auto& subKeyName : key.SubKeyNames()) {
            RegKey subKey;
            if (!subKey.Open(key.Get(), subKeyName.c_str()).Ok()) {
                continue;
            }
            const auto dll = subKey.ReadExpandedString(L"Dll");
            if (!dll || dll->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::Run, L"注册表启动项 (RunOnceEx)", hive);
            entry.name = subKeyName;
            entry.command = *dll;
            entry.imagePath = SystemFile(*dll);
            entry.keyPath = keyPath + L"\\" + subKeyName;
            entry.wholeKey = true;
            entry.lastWriteTime = LastWrite(subKey);
        }
    }

    // Named values of one key (load/run, AutoRun, Shell, ...); empty values are skipped.
    void CollectNamedValues(const Hive& hive, const wchar_t* keyPath, std::initializer_list<const wchar_t*> names,
                            AutostartKind kind, const wchar_t* category) {
        RegKey key;
        if (!Open(hive, keyPath, key)) {
            return;
        }
        const uint64_t time = LastWrite(key);
        for (const wchar_t* valueName : names) {
            const auto command = key.ReadExpandedString(valueName);
            if (!command || command->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(kind, category, hive);
            entry.name = valueName;
            entry.command = *command;
            FillCommand(entry);
            entry.keyPath = keyPath;
            entry.valueName = valueName;
            entry.lastWriteTime = time;
        }
    }

    void CollectScreensaver(const Hive& hive) {
        struct Source {
            const wchar_t* key;
            const wchar_t* label;
        };
        static const Source kSources[] = {
            {kDesktop, L"屏幕保护程序"},
            {kPolicyDesktop, L"屏幕保护程序（策略）"},
        };
        for (const auto& source : kSources) {
            RegKey key;
            if (!Open(hive, source.key, key)) {
                continue;
            }
            const auto saver = key.ReadExpandedString(L"SCRNSAVE.EXE");
            if (!saver || saver->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::Screensaver, source.label, hive);
            entry.name = L"SCRNSAVE.EXE";
            entry.command = *saver;
            entry.imagePath = NormalizeExecutablePath(*saver);
            entry.keyPath = source.key;
            entry.valueName = L"SCRNSAVE.EXE";
            entry.lastWriteTime = LastWrite(key);
        }
    }

    void CollectWinlogon(const Hive& hive) {
        const bool perUser = hive.perUser;
        CollectNamedValues(hive, kNtWinlogon, {L"Shell", L"Userinit", L"Taskman", L"GinaDll", L"AppSetup", L"VmApplet"},
                           AutostartKind::Winlogon, perUser ? L"Winlogon（用户）" : L"Winlogon");
        CollectNamedValues(hive, kPolicySystem, {L"Shell", L"Userinit"}, AutostartKind::Winlogon, L"自定义界面（组策略）");
        // Winlogon notification packages (NT era).
        RegKey notify;
        if (!Open(hive, kNtWinlogonNotify, notify)) {
            return;
        }
        for (const auto& name : notify.SubKeyNames()) {
            RegKey package;
            if (!package.Open(notify.Get(), name.c_str()).Ok()) {
                continue;
            }
            const auto dll = package.ReadExpandedString(L"DLLName");
            if (!dll || dll->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::Winlogon, L"Winlogon 通知包", hive);
            entry.name = name;
            entry.command = *dll;
            entry.imagePath = SystemFile(*dll);
            entry.keyPath = std::wstring(kNtWinlogonNotify) + L"\\" + name;
            entry.valueName = L"DLLName";
            entry.lastWriteTime = LastWrite(package);
        }
    }

    void CollectAppPaths(const Hive& hive) {
        RegKey root;
        if (!Open(hive, kAppPaths, root)) {
            return;
        }
        const wchar_t* category = hive.perUser ? L"App Paths（用户级，可重定向程序名）" : L"App Paths（应用程序路径）";
        for (const auto& name : root.SubKeyNames()) {
            RegKey key;
            if (!key.Open(root.Get(), name.c_str()).Ok()) {
                continue;
            }
            const auto target = key.ReadExpandedString(L"");
            if (!target || target->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::AppPaths, category, hive);
            entry.name = name;
            entry.command = *target;
            // A few installers register the program's folder instead of the executable.
            const DWORD attributes = GetFileAttributesW(entry.command.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                entry.imagePath = NormalizeExecutablePath(*target);
            }
            entry.keyPath = std::wstring(kAppPaths) + L"\\" + name;
            entry.wholeKey = true;
            entry.lastWriteTime = LastWrite(key);
        }
    }

    // COM classes registered for one user. A per-user registration that shadows a
    // machine-wide CLSID redirects every COM activation of that class: the classic hijack.
    void CollectComClasses(const Hive& hive) {
        struct View {
            const wchar_t* base;
            const wchar_t* label;
            bool wow;
        };
        static const View kViews[] = {
            {L"Software\\Classes\\CLSID", L"COM 组件（用户级）", false},
            {L"Software\\Classes\\Wow6432Node\\CLSID", L"COM 组件（用户级，32 位）", true},
        };
        for (const auto& view : kViews) {
            RegKey root;
            if (!Open(hive, view.base, root)) {
                continue;
            }
            for (const auto& clsidName : root.SubKeyNames()) {
                RegKey clsid;
                if (!clsid.Open(root.Get(), clsidName.c_str()).Ok()) {
                    continue;
                }
                const uint64_t time = LastWrite(clsid);
                const std::wstring friendly = clsid.ReadExpandedString(L"").value_or(L"");
                ClsidServer machine;
                const bool machineHas = LookupMachineClsid(clsidName, view.wow, machine);
                for (const wchar_t* serverName : {L"InprocServer32", L"LocalServer32", L"InprocHandler32", L"TreatAs"}) {
                    RegKey server;
                    if (!server.Open(clsid.Get(), serverName).Ok()) {
                        continue;
                    }
                    std::wstring arguments;
                    std::wstring program = ServerProgram(server, arguments);
                    bool treatAs = false;
                    if (IsClsid(program)) {  // TreatAs names another class that activations are redirected to
                        treatAs = true;
                        ClsidServer target;
                        program = LookupMachineClsid(program, view.wow, target) ? target.dll : program;
                    }
                    if (program.empty()) {
                        continue;
                    }
                    // The same program registered for the user and for the machine is an
                    // installer's doing; a different program behind a machine-wide CLSID
                    // is the hijack. A shadowing key goes away as a whole (the machine
                    // registration takes over again); otherwise only the server subkey is.
                    const bool shadow = machineHas && !treatAs && !IEquals(program, machine.dll);
                    AutostartEntry& entry = Add(AutostartKind::ComClass, view.label, hive);
                    entry.name = clsidName;
                    entry.command = program;
                    entry.arguments = arguments;
                    entry.imagePath = LooksLikeFile(program) ? NormalizeExecutablePath(program) : std::wstring();
                    entry.extra = friendly;
                    if (treatAs) {
                        entry.extra += entry.extra.empty() ? L"TreatAs" : L"；TreatAs";
                    }
                    if (shadow) {
                        entry.shadowsMachine = true;
                        entry.extra += entry.extra.empty() ? L"覆盖计算机级注册: " : L"；覆盖计算机级注册: ";
                        entry.extra += machine.dll;
                    }
                    entry.keyPath =
                        std::wstring(view.base) + L"\\" + clsidName + (shadow ? std::wstring() : L"\\" + std::wstring(serverName));
                    entry.wholeKey = true;
                    entry.lastWriteTime = time;
                }
            }
        }
    }

    // Browser helper objects (subkeys named by CLSID) and shell objects whose values name a CLSID.
    void CollectShellObjects(const Hive& hive) {
        struct Source {
            const wchar_t* suffix;
            const wchar_t* label;
            bool subkeys;
        };
        static const Source kSources[] = {
            {L"\\Browser Helper Objects", L"浏览器辅助对象 (BHO)", true},
            {L"\\ShellServiceObjectDelayLoad", L"Shell 服务对象（延迟加载）", false},
            {L"\\SharedTaskScheduler", L"共享任务计划 (SharedTaskScheduler)", false},
            {L"\\ShellExecuteHooks", L"ShellExecuteHooks", false},
        };
        for (const auto& source : kSources) {
            const std::wstring keyPath = std::wstring(kExplorer) + source.suffix;
            RegKey key;
            if (!Open(hive, keyPath, key)) {
                continue;
            }
            const uint64_t time = LastWrite(key);
            if (source.subkeys) {
                for (const auto& clsidName : key.SubKeyNames()) {
                    if (!IsClsid(clsidName)) {
                        continue;
                    }
                    RegKey subKey;
                    if (!subKey.Open(key.Get(), clsidName.c_str()).Ok()) {
                        continue;
                    }
                    AutostartEntry& entry = Add(AutostartKind::ShellObject, source.label, hive);
                    FillClsidEntry(entry, clsidName, subKey.ReadExpandedString(L"").value_or(L""));
                    entry.keyPath = keyPath + L"\\" + clsidName;
                    entry.wholeKey = true;
                    entry.lastWriteTime = LastWrite(subKey);
                }
            } else {
                for (const auto& value : key.Values()) {
                    const std::wstring clsidName = Trim(ValueText(value));
                    if (!IsClsid(clsidName)) {
                        continue;
                    }
                    AutostartEntry& entry = Add(AutostartKind::ShellObject, source.label, hive);
                    FillClsidEntry(entry, clsidName, value.name);
                    entry.keyPath = keyPath;
                    entry.valueName = value.name;
                    entry.lastWriteTime = time;
                }
            }
        }
    }

    // Group policy scripts: every subkey (up to a few levels down) that carries a "Script" value.
    void CollectScripts(const Hive& hive, const wchar_t* rootKey, const wchar_t* category) {
        CollectScriptsUnder(hive, rootKey, category, 0);
    }

    void CollectScriptsUnder(const Hive& hive, const std::wstring& keyPath, const wchar_t* category, int depth) {
        RegKey key;
        if (!Open(hive, keyPath, key)) {
            return;
        }
        const auto script = key.ReadExpandedString(L"Script");
        if (script && !script->empty()) {
            const std::wstring parameters = key.ReadExpandedString(L"Parameters").value_or(L"");
            AutostartEntry& entry = Add(AutostartKind::LogonScript, category, hive);
            entry.name = paths::FileName(*script);
            entry.command = *script + (parameters.empty() ? L"" : L" " + parameters);
            entry.imagePath = NormalizeExecutablePath(*script);
            entry.payload = entry.imagePath;  // the script itself is what runs
            entry.arguments = parameters;
            entry.keyPath = keyPath;
            entry.valueName = L"Script";
            entry.lastWriteTime = LastWrite(key);
        }
        if (depth >= 3) {
            return;
        }
        for (const auto& name : key.SubKeyNames()) {
            CollectScriptsUnder(hive, keyPath + L"\\" + name, category, depth + 1);
        }
    }

    void CollectActiveSetup(const Hive& hive, const wchar_t* base) {
        const std::wstring rootKey = std::wstring(base) + kActiveSetupSuffix;
        RegKey root;
        if (!Open(hive, rootKey, root)) {
            return;
        }
        for (const auto& name : root.SubKeyNames()) {
            RegKey key;
            if (!key.Open(root.Get(), name.c_str()).Ok()) {
                continue;
            }
            const auto stub = key.ReadExpandedString(L"StubPath");
            if (!stub || stub->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::ActiveSetup, L"Active Setup 组件", hive);
            entry.name = key.ReadExpandedString(L"").value_or(L"");
            if (entry.name.empty()) {
                entry.name = name;
            }
            entry.command = *stub;
            FillCommand(entry);
            entry.extra = name;
            entry.keyPath = rootKey + L"\\" + name;
            entry.valueName = L"StubPath";
            entry.lastWriteTime = LastWrite(key);
        }
    }

    void CollectStartupFolder(const Hive& hive, const std::wstring& folder, const wchar_t* category) {
        if (folder.empty()) {
            return;
        }
        for (const auto& path : ListDirectory(folder)) {
            const DWORD attributes = GetFileAttributesW(path.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                (attributes & FILE_ATTRIBUTE_SYSTEM) != 0) {  // desktop.ini
                continue;
            }
            const std::wstring name = paths::FileName(path);
            AutostartEntry& entry = Add(AutostartKind::StartupFolder, category, hive);
            entry.name = name;
            entry.fileEntry = true;
            entry.keyPath = path;
            entry.lastWriteTime = FileTime(path);
            entry.command = path;
            entry.imagePath = path;
            if (IEndsWith(name, L".lnk")) {
                std::wstring target;
                std::wstring arguments;
                std::wstring directory;
                if (ResolveShortcut(path, target, arguments, directory)) {
                    entry.command = L"\"" + target + L"\"" + (arguments.empty() ? L"" : L" " + arguments);
                    entry.imagePath = target;
                    entry.arguments = arguments;
                    entry.payload = ScriptPayload(target, arguments);
                }
            } else {
                // A script placed in the Startup folder runs as-is.
                const std::wstring lower = ToLower(name);
                for (const wchar_t* extension : {L".bat", L".cmd", L".vbs", L".vbe", L".js", L".jse", L".wsf", L".wsh", L".ps1", L".hta"}) {
                    if (IEndsWith(lower, extension)) {
                        entry.payload = path;
                        break;
                    }
                }
            }
            ApplyApproved(hive, entry, L"StartupFolder", name);
        }
    }

    void CollectUser(const Hive& hive) {
        CollectCommandKey(hive, kRun, AutostartKind::Run, L"注册表启动项 (Run)", L"Run");
        CollectCommandKey(hive, kRunOnce, AutostartKind::Run, L"注册表启动项 (RunOnce)", nullptr);
        CollectRunOnceEx(hive, kRunOnceEx);
        CollectCommandKey(hive, kPoliciesRun, AutostartKind::Run, L"策略启动项 (Run 策略)", nullptr);
        CollectNamedValues(hive, kNtWindows, {L"load", L"run"}, AutostartKind::Run, L"启动项 (Windows load/run)");
        CollectNamedValues(hive, kCommandProcessor, {L"AutoRun"}, AutostartKind::CommandProcessor, L"cmd.exe 自动运行 (AutoRun)");
        CollectScreensaver(hive);
        CollectWinlogon(hive);
        CollectAppPaths(hive);
        CollectComClasses(hive);
        CollectShellObjects(hive);
        CollectScripts(hive, kGpoScripts, L"组策略脚本（登录/注销）");
        CollectScripts(hive, kPolicyScripts, L"组策略脚本（登录/注销，策略）");
        CollectActiveSetup(hive, kNtCurrentVersion);
        CollectStartupFolder(hive, StartupFolder(hive), L"启动文件夹");
    }

    // ---- Machine-wide locations -------------------------------------------------------------

    void CollectMachine() {
        const Hive& hive = machine_;
        CollectCommandKey(hive, kRun, AutostartKind::Run, L"注册表启动项 (Run)", L"Run");
        CollectCommandKey(hive, kWowRun, AutostartKind::Run, L"注册表启动项 (Run，32 位)", L"Run32");
        CollectCommandKey(hive, kRunOnce, AutostartKind::Run, L"注册表启动项 (RunOnce)", nullptr);
        CollectCommandKey(hive, kWowRunOnce, AutostartKind::Run, L"注册表启动项 (RunOnce，32 位)", nullptr);
        CollectRunOnceEx(hive, kRunOnceEx);
        CollectCommandKey(hive, kPoliciesRun, AutostartKind::Run, L"策略启动项 (Run 策略)", nullptr);
        CollectNamedValues(hive, kNtWindows, {L"load", L"run"}, AutostartKind::Run, L"启动项 (Windows load/run)");
        CollectNamedValues(hive, kCommandProcessor, {L"AutoRun"}, AutostartKind::CommandProcessor, L"cmd.exe 自动运行 (AutoRun)");
        CollectNamedValues(hive, kWowCommandProcessor, {L"AutoRun"}, AutostartKind::CommandProcessor, L"cmd.exe 自动运行 (AutoRun，32 位)");
        CollectScreensaver(hive);
        CollectAppPaths(hive);
        CollectActiveSetup(hive, kNtCurrentVersion);
        CollectActiveSetup(hive, kWowNtCurrentVersion);
        CollectAppInit(std::wstring(kNtCurrentVersion) + L"\\Windows", L"AppInit_DLLs");
        CollectAppInit(std::wstring(kWowNtCurrentVersion) + L"\\Windows", L"AppInit_DLLs（32 位）");
        CollectIfeo(kNtCurrentVersion, L"映像劫持 (IFEO 调试器)");
        CollectIfeo(kWowNtCurrentVersion, L"映像劫持 (IFEO 调试器，32 位)");
        CollectSilentProcessExit();
        CollectWinlogon(hive);
        CollectLsa();
        CollectBootExecute();
        CollectAppCertDlls();
        CollectSafeBoot();
        CollectShellObjects(hive);
        CollectCredentialProviders();
        CollectPrintMonitors();
        CollectNetshHelpers();
        CollectNetworkProviders();
        CollectScripts(hive, kGpoScripts, L"组策略脚本（启动/关机）");
        CollectScripts(hive, kPolicyScripts, L"组策略脚本（启动/关机，策略）");
    }

    void CollectAppInit(const std::wstring& keyPath, const wchar_t* category) {
        RegKey key;
        if (!Open(machine_, keyPath, key)) {
            return;
        }
        uint32_t load = 0;
        key.ReadDword(L"LoadAppInit_DLLs", load);
        const std::wstring list = key.ReadExpandedString(L"AppInit_DLLs").value_or(L"");
        if (list.empty()) {
            return;
        }
        const uint64_t time = LastWrite(key);
        for (const auto& part : Split(list, L' ')) {
            for (const auto& dll : Split(part, L',')) {
                if (dll.empty()) {
                    continue;
                }
                AutostartEntry& entry = Add(AutostartKind::AppInit, category, machine_);
                entry.name = paths::FileName(dll);
                entry.command = dll;
                entry.imagePath = SystemFile(dll);
                entry.extra = Format(L"LoadAppInit_DLLs=%u", load);
                entry.active = load != 0;
                entry.keyPath = keyPath;
                entry.valueName = L"AppInit_DLLs";
                entry.lastWriteTime = time;
            }
        }
    }

    void CollectIfeo(const wchar_t* base, const wchar_t* category) {
        const std::wstring rootKey = std::wstring(base) + kIfeoSuffix;
        RegKey root;
        if (!Open(machine_, rootKey, root)) {
            return;
        }
        for (const auto& name : root.SubKeyNames()) {
            RegKey key;
            if (!key.Open(root.Get(), name.c_str()).Ok()) {
                continue;
            }
            const auto debugger = key.ReadExpandedString(L"Debugger");
            const auto verifier = key.ReadExpandedString(L"VerifierDlls");
            std::vector<std::wstring> envLines = key.ReadMultiString(L"Environment");
            if (envLines.empty()) {
                if (const auto single = key.ReadString(L"Environment"); single && !single->empty()) {
                    envLines.push_back(*single);
                }
            }
            std::vector<std::wstring> profilerLines;
            std::wstring profilerPath;
            std::wstring profilerClsid;
            for (const auto& line : envLines) {
                const size_t eq = line.find(L'=');
                const std::wstring var = Trim(eq == std::wstring::npos ? line : line.substr(0, eq));
                const std::wstring val = eq == std::wstring::npos ? std::wstring() : Trim(line.substr(eq + 1));
                if (IStartsWith(var, L"COR_PROFILER") || IStartsWith(var, L"CORECLR_PROFILER") || IEquals(var, L"COR_ENABLE_PROFILER") ||
                    IEquals(var, L"CORECLR_ENABLE_PROFILER")) {
                    profilerLines.push_back(line);
                    if (IStartsWith(var, L"COR_PROFILER_PATH") || IStartsWith(var, L"CORECLR_PROFILER_PATH")) {
                        if (profilerPath.empty() && !val.empty()) {
                            profilerPath = ExpandEnvironment(val);
                        }
                    } else if ((IEquals(var, L"COR_PROFILER") || IEquals(var, L"CORECLR_PROFILER")) && profilerClsid.empty()) {
                        profilerClsid = val;
                    }
                }
            }
            if ((!debugger || debugger->empty()) && (!verifier || verifier->empty()) && profilerLines.empty()) {
                continue;  // most keys only carry mitigation settings
            }
            const uint64_t time = LastWrite(key);
            if (debugger && !debugger->empty()) {
                std::wstring extra;
                uint32_t useFilter = 0;
                if (key.ReadDword(L"UseFilter", useFilter) && useFilter != 0) {
                    RegKey filter;
                    if (filter.Open(key.Get(), L"Filter").Ok()) {
                        for (const auto& index : filter.SubKeyNames()) {
                            RegKey rule;
                            if (rule.Open(filter.Get(), index.c_str()).Ok()) {
                                const auto fullPath = rule.ReadExpandedString(L"FilterFullPath");
                                if (fullPath && !fullPath->empty()) {
                                    extra = L"仅对 " + *fullPath + L" 生效";
                                    break;
                                }
                            }
                        }
                    }
                }
                AutostartEntry& entry = Add(AutostartKind::ImageHijack, category, machine_);
                entry.name = name;
                entry.command = *debugger;
                FillCommand(entry);
                entry.extra = extra;
                entry.keyPath = rootKey + L"\\" + name;
                entry.valueName = L"Debugger";
                entry.lastWriteTime = time;
            }
            if (verifier && !verifier->empty()) {
                AutostartEntry& entry = Add(AutostartKind::ImageHijack, L"映像劫持 (VerifierDlls)", machine_);
                entry.name = name;
                entry.command = *verifier;
                entry.imagePath = SystemFile(*verifier);
                entry.keyPath = rootKey + L"\\" + name;
                entry.valueName = L"VerifierDlls";
                entry.lastWriteTime = time;
            }
            if (!profilerLines.empty()) {
                if (profilerPath.empty() && !profilerClsid.empty()) {
                    ComClassInfo info;
                    if (ResolveComClass(profilerClsid, false, info) && !info.server.empty()) {
                        profilerPath = info.server;
                    }
                }
                std::wstring joined;
                for (size_t i = 0; i < profilerLines.size(); ++i) {
                    if (i != 0) {
                        joined += L"; ";
                    }
                    joined += profilerLines[i];
                }
                AutostartEntry& entry = Add(AutostartKind::EnvironmentInject, L"环境变量注入 (IFEO Environment)", machine_);
                entry.name = name;
                entry.command = joined;
                entry.imagePath = profilerPath;
                entry.keyPath = rootKey + L"\\" + name;
                entry.valueName = L"Environment";
                entry.lastWriteTime = time;
            }
        }
    }

    void CollectSilentProcessExit() {
        RegKey root;
        if (!Open(machine_, kSilentProcessExit, root)) {
            return;
        }
        for (const auto& name : root.SubKeyNames()) {
            RegKey key;
            if (!key.Open(root.Get(), name.c_str()).Ok()) {
                continue;
            }
            const auto monitor = key.ReadExpandedString(L"MonitorProcess");
            if (!monitor || monitor->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::SilentProcessExit, L"进程退出监视器 (SilentProcessExit)", machine_);
            entry.name = name;
            entry.command = *monitor;
            FillCommand(entry);
            entry.keyPath = std::wstring(kSilentProcessExit) + L"\\" + name;
            entry.valueName = L"MonitorProcess";
            entry.lastWriteTime = LastWrite(key);
        }
    }

    void CollectLsa() {
        struct Source {
            const wchar_t* key;
            const wchar_t* value;
            const wchar_t* label;
        };
        static const Source kSources[] = {
            {kLsa, L"Authentication Packages", L"LSA 身份验证包"},
            {kLsa, L"Notification Packages", L"LSA 通知包"},
            {kLsa, L"Security Packages", L"SSP 安全包"},
            {kLsaOsConfig, L"Security Packages", L"SSP 安全包"},
        };
        for (const auto& source : kSources) {
            RegKey key;
            if (!Open(machine_, source.key, key)) {
                continue;
            }
            const uint64_t time = LastWrite(key);
            for (const auto& package : key.ReadMultiString(source.value)) {
                // Some systems carry a literal "" or blank padding entries.
                if (package.empty() || package.find(L'"') != std::wstring::npos) {
                    continue;
                }
                AutostartEntry& entry = Add(AutostartKind::LsaPackage, source.label, machine_);
                entry.name = package;
                entry.command = SystemFile(package);
                entry.imagePath = entry.command;
                entry.keyPath = source.key;
                entry.valueName = source.value;
                entry.lastWriteTime = time;
            }
        }
    }

    void CollectBootExecute() {
        RegKey key;
        if (!Open(machine_, kSessionManager, key)) {
            return;
        }
        const uint64_t time = LastWrite(key);
        for (const wchar_t* valueName : {L"BootExecute", L"SetupExecute", L"Execute"}) {
            for (const auto& line : key.ReadMultiString(valueName)) {
                if (line.empty()) {
                    continue;
                }
                AutostartEntry& entry = Add(AutostartKind::BootExecute, L"启动执行程序 (Session Manager)", machine_);
                entry.name = valueName;
                entry.command = line;
                entry.keyPath = kSessionManager;
                entry.valueName = valueName;
                entry.lastWriteTime = time;
                if (IStartsWith(line, L"autocheck ")) {  // the default is "autocheck autochk *"
                    entry.imagePath = paths::SystemDirectory() + L"\\autochk.exe";
                    entry.arguments = Trim(line.substr(10));
                } else {
                    FillCommand(entry);
                }
            }
        }
    }

    void CollectAppCertDlls() {
        RegKey key;
        if (!Open(machine_, kAppCertDlls, key)) {
            return;
        }
        const uint64_t time = LastWrite(key);
        for (const auto& value : key.Values()) {
            const std::wstring dll = ValueText(value);
            if (dll.empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::AppCertDll, L"AppCertDlls（应用程序证书 DLL）", machine_);
            entry.name = value.name.empty() ? paths::FileName(dll) : value.name;
            entry.command = dll;
            entry.imagePath = SystemFile(dll);
            entry.keyPath = kAppCertDlls;
            entry.valueName = value.name;
            entry.lastWriteTime = time;
        }
    }

    void CollectSafeBoot() {
        RegKey key;
        if (!Open(machine_, kSafeBoot, key)) {
            return;
        }
        const auto shell = key.ReadExpandedString(L"AlternateShell");
        if (!shell || shell->empty()) {
            return;
        }
        uint32_t use = 0;
        RegKey option;
        if (option.Open(key.Get(), L"Option").Ok()) {
            option.ReadDword(L"UseAlternateShell", use);
        }
        AutostartEntry& entry = Add(AutostartKind::SafeBoot, L"安全模式备用 Shell", machine_);
        entry.name = L"AlternateShell";
        entry.command = *shell;
        entry.imagePath = NormalizeExecutablePath(*shell);
        entry.active = use != 0;
        entry.keyPath = kSafeBoot;
        entry.valueName = L"AlternateShell";
        entry.lastWriteTime = LastWrite(key);
    }

    void CollectCredentialProviders() {
        struct Source {
            const wchar_t* suffix;
            const wchar_t* label;
        };
        static const Source kSources[] = {
            {L"\\Credential Providers", L"凭据提供程序"},
            {L"\\Credential Provider Filters", L"凭据提供程序筛选器"},
            {L"\\PLAP Providers", L"预登录访问提供程序 (PLAP)"},
        };
        for (const auto& source : kSources) {
            const std::wstring keyPath = std::wstring(kAuthentication) + source.suffix;
            RegKey key;
            if (!Open(machine_, keyPath, key)) {
                continue;
            }
            const uint64_t time = LastWrite(key);
            // Providers are registered as subkeys named by CLSID; some components add a plain
            // value that names the same CLSID instead, so both are read and deduplicated.
            struct Registration {
                std::wstring clsid;
                std::wstring displayName;
                std::wstring keyPath;
                std::wstring valueName;  // empty for the subkey form
                uint64_t time = 0;
            };
            std::vector<Registration> registrations;
            for (const auto& subKeyName : key.SubKeyNames()) {
                RegKey subKey;
                if (!IsClsid(subKeyName) || !subKey.Open(key.Get(), subKeyName.c_str()).Ok()) {
                    continue;
                }
                Registration registration;
                registration.clsid = subKeyName;
                registration.displayName = subKey.ReadExpandedString(L"").value_or(L"");
                registration.keyPath = keyPath + L"\\" + subKeyName;
                registration.time = LastWrite(subKey);
                registrations.push_back(std::move(registration));
            }
            for (const auto& value : key.Values()) {
                const std::wstring clsidName = Trim(ValueText(value));
                const bool known = std::any_of(registrations.begin(), registrations.end(),
                                                [&clsidName](const Registration& registration) { return IEquals(registration.clsid, clsidName); });
                if (!IsClsid(clsidName) || known) {
                    continue;
                }
                Registration registration;
                registration.clsid = clsidName;
                registration.displayName = value.name;
                registration.keyPath = keyPath;
                registration.valueName = value.name;
                registration.time = time;
                registrations.push_back(std::move(registration));
            }
            for (const auto& registration : registrations) {
                AutostartEntry& entry = Add(AutostartKind::CredentialProvider, source.label, machine_);
                FillClsidEntry(entry, registration.clsid, registration.displayName);
                entry.keyPath = registration.keyPath;
                entry.valueName = registration.valueName;
                entry.wholeKey = registration.valueName.empty();
                entry.lastWriteTime = registration.time;
            }
        }
    }

    void CollectPrintMonitors() {
        RegKey root;
        if (!Open(machine_, kPrintMonitors, root)) {
            return;
        }
        for (const auto& name : root.SubKeyNames()) {
            RegKey key;
            if (!key.Open(root.Get(), name.c_str()).Ok()) {
                continue;
            }
            const auto driver = key.ReadExpandedString(L"Driver");
            if (!driver || driver->empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::PrintMonitor, L"打印监视器", machine_);
            entry.name = name;
            entry.command = *driver;
            entry.imagePath = SystemFile(*driver);
            entry.keyPath = std::wstring(kPrintMonitors) + L"\\" + name;
            entry.wholeKey = true;
            entry.lastWriteTime = LastWrite(key);
        }
    }

    void CollectNetshHelpers() {
        RegKey key;
        if (!Open(machine_, kNetsh, key)) {
            return;
        }
        const uint64_t time = LastWrite(key);
        for (const auto& value : key.Values()) {
            const std::wstring dll = ValueText(value);
            if (dll.empty()) {
                continue;
            }
            AutostartEntry& entry = Add(AutostartKind::NetshHelper, L"Netsh 辅助 DLL", machine_);
            entry.name = value.name;
            entry.command = dll;
            entry.imagePath = SystemFile(dll);
            entry.keyPath = kNetsh;
            entry.valueName = value.name;
            entry.lastWriteTime = time;
        }
    }

    void CollectNetworkProviders() {
        RegKey order;
        if (!Open(machine_, kNetworkProviderOrder, order)) {
            return;
        }
        const auto providers = order.ReadExpandedString(L"ProviderOrder");
        if (!providers) {
            return;
        }
        for (const auto& name : Split(*providers, L',')) {
            if (name.empty()) {
                continue;
            }
            const std::wstring keyPath = std::wstring(kServices) + L"\\" + name + L"\\NetworkProvider";
            std::wstring path;
            uint64_t time = 0;
            RegKey provider;
            if (Open(machine_, keyPath, provider)) {
                path = provider.ReadExpandedString(L"ProviderPath").value_or(L"");
                time = LastWrite(provider);
            }
            AutostartEntry& entry = Add(AutostartKind::NetworkProvider, L"网络提供程序", machine_);
            entry.name = name;
            entry.command = path;
            entry.imagePath = path.empty() ? path : NormalizeExecutablePath(path);
            entry.keyPath = keyPath;
            entry.valueName = L"ProviderPath";
            entry.lastWriteTime = time;
        }
    }

    // Profiles whose hive is not loaded (user logged off): the Startup folder can still be read.
    void CollectOfflineProfiles() {
        if (!haveProfiles_) {
            return;
        }
        for (const auto& sid : profiles_.SubKeyNames()) {
            if (std::find(loadedProfiles_.begin(), loadedProfiles_.end(), sid) != loadedProfiles_.end()) {
                continue;
            }
            const std::wstring profile = ProfileDirectory(sid);
            if (profile.empty()) {
                continue;
            }
            Hive hive;
            hive.root = HKEY_USERS;
            hive.base = sid;
            hive.prefix = L"HKU\\" + sid;
            hive.perUser = true;
            hive.user = AccountFromSidString(sid);
            CollectStartupFolder(hive, ExpandEnvironment(profile) + kProfileStartup, L"启动文件夹（未登录的用户）");
        }
    }

    Hive machine_;
    std::vector<AutostartEntry>& out_;
    std::wstring& note_;
    RegKey profiles_;  // HKLM\...\ProfileList
    bool haveProfiles_ = false;
    std::unordered_map<std::wstring, std::unordered_set<std::wstring>> approved_;  // hive + group -> disabled names
    std::vector<std::wstring> loadedProfiles_;  // SIDs with a loaded hive and a profile
    unsigned skippedHives_ = 0;
};

}  // namespace

Status QueryAutostarts(std::vector<AutostartEntry>& out, std::wstring& note) {
    Collector collector(out, note);
    collector.Run();
    std::stable_sort(out.begin(), out.end(), [](const AutostartEntry& a, const AutostartEntry& b) {
        if (a.kind != b.kind) {
            return a.kind < b.kind;
        }
        const int order = NaturalCompare(a.name, b.name);
        return order != 0 ? order < 0 : a.root < b.root;
    });
    return Status::None();
}

bool SplitRegPath(const std::wstring& path, HKEY& root, std::wstring& subKey) {
    static const struct {
        const wchar_t* name;
        HKEY key;
    } kRoots[] = {
        {L"HKLM", HKEY_LOCAL_MACHINE}, {L"HKU", HKEY_USERS},      {L"HKCU", HKEY_CURRENT_USER},
        {L"HKCR", HKEY_CLASSES_ROOT},  {L"HKCC", HKEY_CURRENT_CONFIG},
    };
    const size_t slash = path.find(L'\\');
    const std::wstring name = path.substr(0, slash);
    for (const auto& candidate : kRoots) {
        if (IEquals(name, candidate.name)) {
            root = candidate.key;
            subKey = slash == std::wstring::npos ? std::wstring() : path.substr(slash + 1);
            return true;
        }
    }
    return false;
}

std::wstring FullRegPath(const AutostartEntry& entry) {
    return entry.keyPath.empty() ? entry.root : entry.root + L"\\" + entry.keyPath;
}

// A class without a server subkey can still be activated when its AppID names a service
// whose process hosts the class (Windows' own servicing and setup tasks work this way).
bool LookupAppIdService(const std::wstring& clsid, ComClassInfo& info) {
    RegKey key;
    if (!key.Open(HKEY_LOCAL_MACHINE, (L"SOFTWARE\\Classes\\CLSID\\" + clsid).c_str()).Ok()) {
        return false;
    }
    const auto appId = key.ReadString(L"AppID");
    if (!appId) {
        return false;
    }
    info.name = key.ReadExpandedString(L"").value_or(L"");
    RegKey app;
    if (!app.Open(HKEY_LOCAL_MACHINE, (L"SOFTWARE\\Classes\\AppID\\" + *appId).c_str()).Ok()) {
        return false;
    }
    const auto service = app.ReadExpandedString(L"LocalService");
    if (!service) {
        return false;
    }
    RegKey serviceKey;
    if (!serviceKey.Open(HKEY_LOCAL_MACHINE, (L"SYSTEM\\CurrentControlSet\\Services\\" + *service).c_str()).Ok()) {
        return false;
    }
    const auto image = serviceKey.ReadExpandedString(L"ImagePath");
    if (!image) {
        return false;
    }
    if (!SplitCommandLine(*image, info.server, info.arguments)) {
        info.server = *image;
    }
    info.server = NormalizeExecutablePath(info.server);
    info.host = L"服务 " + *service;
    return true;
}

// A class served by a Windows app package (the index lists every installed version).
bool LookupPackagedClass(const std::wstring& clsid, ComClassInfo& info) {
    RegKey index;
    if (!index.Open(HKEY_LOCAL_MACHINE, (L"SOFTWARE\\Classes\\PackagedCom\\ClassIndex\\" + clsid).c_str()).Ok()) {
        return false;
    }
    const std::wstring appsRoot = paths::ProgramFilesDirectory() + L"\\WindowsApps\\";
    std::wstring best;
    bool bestInstalled = false;
    for (const auto& package : index.SubKeyNames()) {
        const bool installed = GetFileAttributesW((appsRoot + package).c_str()) != INVALID_FILE_ATTRIBUTES;
        if (best.empty() || (installed && !bestInstalled) || (installed == bestInstalled && NaturalLess(best, package))) {
            best = package;
            bestInstalled = installed;
        }
    }
    if (best.empty()) {
        return false;
    }
    info.package = best;
    info.name = best.substr(0, best.find(L'_'));
    info.host = L"应用包 " + best;
    return true;
}

bool ResolveComClass(const std::wstring& clsid, bool wow64, ComClassInfo& info) {
    ClsidServer server;
    const bool found = LookupMachineClsid(clsid, wow64, server);
    info.name = server.name;
    info.server = found ? server.dll : std::wstring();
    info.arguments = server.arguments;
    if (found) {
        return true;
    }
    return LookupAppIdService(clsid, info) || LookupPackagedClass(clsid, info);
}

Status DeleteAutostart(const AutostartEntry& entry) {
    if (entry.fileEntry) {
        return RecycleFile(entry.keyPath);
    }
    HKEY root = nullptr;
    std::wstring subKey;
    if (entry.root.empty() || !SplitRegPath(FullRegPath(entry), root, subKey)) {
        return Status::FromWin32(ERROR_BAD_PATHNAME);
    }
    if (entry.wholeKey) {
        // Remove the key through its parent (RegDeleteTree also clears subkeys).
        const size_t slash = subKey.rfind(L'\\');
        const std::wstring parent = slash == std::wstring::npos ? std::wstring() : subKey.substr(0, slash);
        RegKey key;
        const Status status = key.Open(root, parent.c_str(), DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_SET_VALUE);
        if (status.Failed()) {
            return status;
        }
        const LONG result = RegDeleteTreeW(key.Get(), subKey.c_str() + slash + 1);
        return result == ERROR_SUCCESS ? Status::None() : Status::FromWin32(static_cast<uint32_t>(result));
    }
    RegKey key;
    const Status status = key.Open(root, subKey.c_str(), KEY_SET_VALUE);
    if (status.Failed()) {
        return status;
    }
    return key.DeleteValue(entry.valueName.c_str());
}

Status SetAutostartDisabled(const AutostartEntry& entry, bool disabled) {
    if (entry.approvedKey.empty()) {
        return Status::FromWin32(ERROR_NOT_SUPPORTED);
    }
    HKEY root = nullptr;
    std::wstring subKey;
    if (!SplitRegPath(entry.root + L"\\" + entry.approvedKey, root, subKey)) {
        return Status::FromWin32(ERROR_BAD_PATHNAME);
    }
    RegKey key;
    const Status status = key.Create(root, subKey.c_str(), KEY_SET_VALUE);  // the group key is created on first use
    if (status.Failed()) {
        return status;
    }
    uint8_t data[12] = {};
    data[0] = disabled ? 3 : 2;
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    memcpy(data + 4, &now, sizeof(now));
    return key.WriteBinary(entry.approvedName.c_str(), REG_BINARY, data, sizeof(data));
}

}  // namespace wh::sys
