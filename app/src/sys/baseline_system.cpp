#include "pch.h"
#include "sys/baseline.h"
#include "sys/baseline_internal.h"

#include <lm.h>
#include <ntsecapi.h>
#include <powrprof.h>

#include "base/com.h"
#include "base/handle.h"
#include "base/string_util.h"
#include "sys/accounts.h"
#include "sys/autostart.h"
#include "sys/command.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "sys/wmi.h"

namespace wh::sys::baseline {

namespace {

constexpr uint64_t kDay = 24ull * 60 * 60 * 10000000;  // FILETIME ticks

constexpr wchar_t kWinlogon[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
constexpr wchar_t kSystemPolicy[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
constexpr wchar_t kLsa[] = L"SYSTEM\\CurrentControlSet\\Control\\Lsa";
constexpr wchar_t kIfeo[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
constexpr wchar_t kExplorerPolicy[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer";
constexpr wchar_t kPowerShellPolicy[] = L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell";
constexpr wchar_t kDefenderPolicy[] = L"SOFTWARE\\Policies\\Microsoft\\Windows Defender";
constexpr wchar_t kSecurityCenter[] = L"root\\SecurityCenter2";
constexpr wchar_t kDefenderNamespace[] = L"root\\Microsoft\\Windows\\Defender";
constexpr wchar_t kDeviceGuardNamespace[] = L"root\\Microsoft\\Windows\\DeviceGuard";

// Bits of SYSTEM_CODE_INTEGRITY_INFORMATION.CodeIntegrityOptions.
constexpr uint32_t kCiEnabled = 0x01;
constexpr uint32_t kCiTestSign = 0x02;
constexpr uint32_t kCiUmci = 0x04;
constexpr uint32_t kCiUmciAudit = 0x08;
constexpr uint32_t kCiDebugMode = 0x80;
constexpr uint32_t kCiHvci = 0x400;

bool IsDigits(const std::wstring& text) {
    if (text.empty()) {
        return false;
    }
    for (const wchar_t c : text) {
        if (!iswdigit(c)) {
            return false;
        }
    }
    return true;
}

// A WMI datetime ("20261202061058.000000+000") in local time.
std::wstring WmiDateTimeText(const std::wstring& text) {
    if (text.size() < 14 || !IsDigits(text.substr(0, 14))) {
        return text;
    }
    const auto part = [&text](size_t at, size_t count) {
        return static_cast<WORD>(wcstoul(text.substr(at, count).c_str(), nullptr, 10));
    };
    SYSTEMTIME utc = {};
    utc.wYear = part(0, 4);
    utc.wMonth = part(4, 2);
    utc.wDay = part(6, 2);
    utc.wHour = part(8, 2);
    utc.wMinute = part(10, 2);
    utc.wSecond = part(12, 2);
    FILETIME utcTime{}, localTime{};
    if (!SystemTimeToFileTime(&utc, &utcTime) || !FileTimeToLocalFileTime(&utcTime, &localTime)) {
        return text;
    }
    return FormatDateTime((static_cast<uint64_t>(localTime.dwHighDateTime) << 32) | localTime.dwLowDateTime);
}

// ---- logon and accounts --------------------------------------------------------------------

void CheckAutoLogon(Builder& b) {
    RegKey key;
    key.Open(HKEY_LOCAL_MACHINE, kWinlogon);
    CheckItem& item = b.Add(Logon, L"自动登录");
    if (!key.IsValid()) {
        item.unverified = true;
        item.value = L"无法读取";
        return;
    }
    const std::wstring enabled = Read(key, L"AutoAdminLogon");
    const std::wstring user = Read(key, L"DefaultUserName");
    const std::wstring domain = Read(key, L"DefaultDomainName");
    // Whether a password is stored is the point; it is never shown.
    const auto password = key.ReadBinary(L"DefaultPassword");
    const bool clearText = password && !password->empty();
    item.value = enabled == L"1" ? Format(L"已启用（账户 %ls%ls）", domain.empty() ? L"" : (domain + L"\\").c_str(), user.c_str()) : L"未启用";
    if (enabled == L"1") {
        item.level = CheckLevel::High;
        item.advice = clearText ? L"开机后自动登录到桌面，并且密码以明文保存在注册表（Winlogon\\DefaultPassword）中，任何程序都能读取"
                                : L"开机后自动登录到桌面：任何能接触到本机的人都可以直接使用这个账户";
        AddField(item, L"密码", clearText ? L"明文保存在注册表中（此处不显示）" : L"保存在 LSA 机密中");
    }
}

void CheckUac(Builder& b) {
    RegKey key;
    key.Open(HKEY_LOCAL_MACHINE, kSystemPolicy);
    CheckItem& item = b.Add(Logon, L"用户账户控制 (UAC)");
    if (!key.IsValid()) {
        item.unverified = true;
        item.value = L"无法读取";
        return;
    }
    const bool enabled = ReadOr(key, L"EnableLUA", 1) != 0;
    const uint32_t consent = ReadOr(key, L"ConsentPromptBehaviorAdmin", 5);
    const bool secureDesktop = ReadOr(key, L"PromptOnSecureDesktop", 1) != 0;
    static const wchar_t* const kConsent[] = {L"不提示，直接提权", L"要求输入凭据", L"在安全桌面上请求同意", L"请求同意", L"对非系统程序请求同意",
                                              L"对非系统程序请求同意（默认）"};
    const wchar_t* consentText = consent < std::size(kConsent) ? kConsent[consent] : L"未知";
    item.value = !enabled ? L"已关闭" : Format(L"已启用（管理员提权时%ls）", consentText);
    if (!enabled) {
        item.level = CheckLevel::High;
        item.advice = L"UAC 已关闭：以管理员账户运行的程序（包括恶意软件）直接拥有管理员权限，IE 和 Edge 的保护模式也随之失效";
    } else if (consent == 0) {
        item.level = CheckLevel::Medium;
        item.advice = L"管理员账户提权时不提示（ConsentPromptBehaviorAdmin = 0）：UAC 的管理员批准模式形同虚设";
    } else if (!secureDesktop) {
        item.level = CheckLevel::Low;
        item.advice = L"提权提示不显示在安全桌面上：提示窗口可以被界面仿冒";
    }
    const bool fullToken = ReadOr(key, L"LocalAccountTokenFilterPolicy", 0) != 0;
    AddField(item, L"本地账户的网络登录令牌", fullToken ? L"完全令牌" : L"受限令牌（默认）");
    if (fullToken) {
        Flag(item, CheckLevel::Medium,
             L"本地账户通过网络登录时得到完整的管理员令牌（LocalAccountTokenFilterPolicy = 1）：利于哈希传递攻击");
    }
}

void CheckScreenLock(Builder& b) {
    CheckItem& item = b.Add(Logon, L"自动锁屏与屏幕保护");
    RegKey desktop, policy, machinePolicy, winlogon;
    desktop.Open(HKEY_CURRENT_USER, L"Control Panel\\Desktop");
    policy.Open(HKEY_CURRENT_USER, L"Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop");
    machinePolicy.Open(HKEY_LOCAL_MACHINE, kSystemPolicy);
    winlogon.Open(HKEY_LOCAL_MACHINE, kWinlogon);
    std::wstring timeout = Read(desktop, L"ScreenSaveTimeOut");
    std::wstring secure = Read(desktop, L"ScreenSaverIsSecure");
    if (!Read(policy, L"ScreenSaveTimeOut").empty()) {
        timeout = Read(policy, L"ScreenSaveTimeOut");
    }
    if (!Read(policy, L"ScreenSaverIsSecure").empty()) {
        secure = Read(policy, L"ScreenSaverIsSecure");
    }
    uint64_t seconds = 0;
    ParseUint(timeout, seconds);
    const bool saverOn = Read(desktop, L"ScreenSaveActive") == L"1" && !Read(desktop, L"SCRNSAVE.EXE").empty();
    const bool withPassword = saverOn && secure == L"1";
    const uint32_t inactivity = ReadOr(machinePolicy, L"InactivityTimeoutSecs", 0);

    // When the display goes dark in the power plan that is active now.
    uint32_t display = 0;
    GUID* rawScheme = nullptr;
    if (SUCCEEDED(PowerGetActiveScheme(nullptr, &rawScheme)) && rawScheme != nullptr) {
        SYSTEM_POWER_STATUS power{};
        GetSystemPowerStatus(&power);
        DWORD value = 0;
        const HRESULT hr = power.ACLineStatus == 0
                               ? PowerReadDCValueIndex(nullptr, rawScheme, &GUID_VIDEO_SUBGROUP, &GUID_VIDEO_POWERDOWN_TIMEOUT, &value)
                               : PowerReadACValueIndex(nullptr, rawScheme, &GUID_VIDEO_SUBGROUP, &GUID_VIDEO_POWERDOWN_TIMEOUT, &value);
        display = SUCCEEDED(hr) ? value : 0;
        LocalFree(rawScheme);
    }

    item.value = withPassword ? Format(L"屏幕保护 %ls 后启动，恢复时需要密码", DurationText(static_cast<uint32_t>(seconds)).c_str())
                    : saverOn ? Format(L"屏幕保护 %ls 后启动，不需要密码", DurationText(static_cast<uint32_t>(seconds)).c_str())
                              : L"未设置屏幕保护";
    AddField(item, L"显示器关闭时间", DurationText(display));
    AddField(item, L"不活动自动锁定", inactivity != 0 ? DurationText(inactivity) + L"后" : std::wstring());
    if (!withPassword && inactivity == 0) {
        Flag(item, CheckLevel::Low, L"没有带密码的屏幕保护：离开电脑后不会自动锁定");
    }
    if (ReadOr(winlogon, L"DisableLockWorkstation", 0) != 0) {
        Flag(item, CheckLevel::Medium, L"禁止了锁定工作站（Win+L 不可用）");
    }
}

void CheckCredentials(Builder& b, const Context& cx) {
    RegKey lsa;
    lsa.Open(HKEY_LOCAL_MACHINE, kLsa);
    if (cx.build >= 9600) {
        RegKey digest;
        digest.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest");
        CheckItem& digestItem = b.Add(Logon, L"WDigest 明文凭据");
        const uint32_t use = ReadOr(digest, L"UseLogonCredential", 0);
        digestItem.value = use ? L"在内存中保存明文密码" : L"不保存（默认）";
        if (use) {
            digestItem.level = CheckLevel::High;
            digestItem.advice = L"WDigest 被设置为在 lsass.exe 内存中保存明文密码：凭据转储工具可以直接读出所有已登录账户的密码";
        }

        // A protected lsass.exe refuses to be opened, even by administrators.
        CheckItem& protection = b.Add(Logon, L"LSA 进程保护 (RunAsPPL)");
        const uint32_t runAsPpl = ReadOr(lsa, L"RunAsPPL", 0);
        protection.value = runAsPpl ? L"已启用" : L"未启用";
        if (!runAsPpl) {
            protection.level = CheckLevel::Low;
            protection.advice = L"未启用 LSA 保护：任何有管理员权限的程序都能打开 lsass.exe 读取内存，这是凭据转储的第一步";
        }
    }

    // The Local Security Authority registers its process at boot: a different process
    // calling itself lsass.exe, or more than one, is a sign of impersonation.
    CheckItem& item = b.Add(Logon, L"lsass.exe 进程");
    uint32_t registered = 0;
    const bool present = Read(lsa, L"LsaPid", registered);
    std::vector<ProcessSnapshot> processes;
    QueryProcessSnapshot(processes);
    std::vector<std::wstring> listed;
    const std::wstring expected = paths::SystemDirectory() + L"\\lsass.exe";
    for (const auto& process : processes) {
        if (!IEquals(process.imageName, L"lsass.exe")) {
            continue;
        }
        const uint32_t pid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(process.pid));
        const std::wstring path = ImagePathOf(pid);
        listed.push_back(Format(L"PID %u，会话 %u，%ls", pid, process.sessionId, path.empty() ? L"（无法打开进程）" : path.c_str()));
        if (present && pid != registered) {
            Flag(item, CheckLevel::High,
                 Format(L"LSA 登记的进程号 (%u) 与正在运行的 lsass.exe (PID %u) 不一致：可能有进程冒充 lsass", registered, pid));
        }
        if (process.sessionId != 0 || (!path.empty() && !IEquals(path, expected))) {
            Flag(item, CheckLevel::High, Format(L"PID %u 名为 lsass.exe，但不在会话 0 的系统目录中运行", pid));
        }
    }
    if (listed.empty()) {
        item.unverified = true;
        item.value = L"未找到 lsass.exe";
        item.advice = L"进程列表中没有 lsass.exe：进程被隐藏，或者系统进程信息不可读";
    } else {
        if (listed.size() != 1) {
            Flag(item, CheckLevel::High, Format(L"存在 %u 个名为 lsass.exe 的进程", static_cast<unsigned>(listed.size())));
        }
        item.value = item.level == CheckLevel::Ok ? Format(L"PID %u，与 LSA 的登记一致", registered) : Join(listed, L"；");
    }
}

void CheckInstaller(Builder& b) {
    CheckItem& item = b.Add(Logon, L"Windows Installer 始终以高权限安装");
    RegKey machine, user;
    machine.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer");
    user.Open(HKEY_CURRENT_USER, L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer");
    const uint32_t policy = ReadOr(machine, L"AlwaysInstallElevated", 0);
    const uint32_t setting = ReadOr(user, L"AlwaysInstallElevated", 0);
    item.value = policy != 0 || setting != 0 ? L"已启用" : L"未启用（默认）";
    if (policy != 0 || setting != 0) {
        item.level = CheckLevel::High;
        item.advice = L"AlwaysInstallElevated 已启用：任何账户都能借一个 MSI 安装包以系统权限运行程序（常用的提权手段）";
    }
}

void CheckAccounts(Builder& b) {
    std::vector<AccountEntry> accounts;
    std::vector<LocalGroup> groups;
    AccountPolicy policy;
    std::wstring note;
    QueryAccounts(accounts, groups, policy, note);

    CheckItem& item = b.Add(Logon, L"账户密码与锁定策略");
    item.value = Format(L"最短 %u 位、%u 天后过期、%ls", policy.minPasswordLength, static_cast<unsigned>(policy.maxPasswordAgeSeconds / 86400),
                        policy.lockoutThreshold != 0 ? Format(L"%u 次错误后锁定", policy.lockoutThreshold).c_str() : L"不锁定");
    AddField(item, L"密码历史", Format(L"保留 %u 个", policy.passwordHistory));
    if (policy.minPasswordLength == 0) {
        Flag(item, CheckLevel::Low, L"密码最短长度为 0：允许使用空密码");
    } else if (policy.minPasswordLength < 8) {
        Flag(item, CheckLevel::Low, L"密码最短长度不足 8 位");
    }
    if (policy.lockoutThreshold == 0) {
        Flag(item, CheckLevel::Low, L"没有账户锁定策略：可以无限次尝试密码");
    }
    if (policy.maxPasswordAgeSeconds == 0) {
        Flag(item, CheckLevel::Low, L"密码永不过期");
    }
    RegKey lsa;
    lsa.Open(HKEY_LOCAL_MACHINE, kLsa);
    if (ReadOr(lsa, L"LimitBlankPasswordUse", 1) == 0) {
        Flag(item, CheckLevel::Medium, L"允许使用空密码的账户进行网络登录（LimitBlankPasswordUse = 0）");
    }

    const AccountEntry* guest = nullptr;
    const AccountEntry* administrator = nullptr;
    std::vector<std::wstring> administrators, sleepingAdministrators;
    for (const auto& account : accounts) {
        const bool enabled = (account.flags & UF_ACCOUNTDISABLE) == 0;
        if (account.rid == 501) {
            guest = &account;
        }
        if (account.rid == 500) {
            administrator = &account;
        }
        bool isAdmin = false;
        for (const auto& group : account.groups) {
            isAdmin = isAdmin || IEquals(group, L"Administrators");
        }
        if (isAdmin) {
            (enabled ? administrators : sleepingAdministrators).push_back(account.name);
        }
    }

    CheckItem& guestItem = b.Add(Logon, L"来宾账户");
    if (guest == nullptr) {
        guestItem.value = L"不存在";
    } else {
        const bool enabled = (guest->flags & UF_ACCOUNTDISABLE) == 0;
        guestItem.value = enabled ? L"已启用" : L"已禁用";
        if (enabled) {
            guestItem.level = CheckLevel::Medium;
            guestItem.advice = L"来宾账户已启用：这个账户通常没有密码，可被用来登录本机";
        }
        guestItem.target = CheckTarget::Accounts;
        guestItem.targetArgument = guest->name;
    }

    CheckItem& adminItem = b.Add(Logon, L"内置管理员账户");
    if (administrator == nullptr) {
        adminItem.value = L"不存在";
    } else {
        const bool enabled = (administrator->flags & UF_ACCOUNTDISABLE) == 0;
        adminItem.value = Format(L"%ls：%ls", administrator->name.c_str(), enabled ? L"已启用" : L"已禁用");
        if (!IEquals(administrator->name, L"Administrator")) {
            AddField(adminItem, L"说明", L"账户已改名（RID 500 保持不变）");
        }
        if (enabled) {
            adminItem.level = CheckLevel::Medium;
            adminItem.advice = L"内置管理员账户已启用：它是攻击者最想启用的账户，请确认是否为本人操作";
        }
        adminItem.target = CheckTarget::Accounts;
        adminItem.targetArgument = administrator->name;
    }

    CheckItem& admins = b.Add(Logon, L"管理员组成员");
    admins.value = administrators.empty() ? L"无" : Join(administrators, L"、");
    AddField(admins, L"已禁用的成员", Join(sleepingAdministrators, L"、"));
    admins.target = CheckTarget::Accounts;
}

}  // namespace

void CheckLogon(Builder& b, const Context& cx) {
    CheckAutoLogon(b);
    CheckUac(b);
    CheckScreenLock(b);
    CheckCredentials(b, cx);
    CheckInstaller(b);
    CheckAccounts(b);
}

namespace {

// ---- hardening -----------------------------------------------------------------------------

int PolicyRank(const std::wstring& text) {
    if (IEquals(text, L"Bypass")) return 4;
    if (IEquals(text, L"Unrestricted")) return 3;
    if (IEquals(text, L"RemoteSigned")) return 2;
    if (IEquals(text, L"AllSigned")) return 1;
    return IEquals(text, L"Restricted") ? 0 : -1;
}

// The execution policy that applies to a PowerShell host. A policy scope that is set wins;
// otherwise the most permissive local setting does.
std::wstring EffectiveExecutionPolicy(bool core, std::wstring& source) {
    struct Scope {
        HKEY root;  // null: the process environment variable
        const wchar_t* path;
        const wchar_t* label;
    };
    static const Scope kWindows[] = {
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ExecutionPolicies", L"计算机策略"},
        {HKEY_CURRENT_USER, L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ExecutionPolicies", L"用户策略"},
        {nullptr, nullptr, L"环境变量"},
        {HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell", L"当前用户"},
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell", L"本地计算机"},
    };
    static const Scope kCore[] = {
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ExecutionPolicies", L"计算机策略"},
        {HKEY_CURRENT_USER, L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ExecutionPolicies", L"用户策略"},
        {nullptr, nullptr, L"环境变量"},
        {HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\PowerShellCore\\ShellIds\\Microsoft.PowerShell", L"当前用户"},
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\PowerShellCore\\ShellIds\\Microsoft.PowerShell", L"本地计算机"},
        {HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\PowerShellCore\\1\\ShellIds\\Microsoft.PowerShell", L"当前用户"},
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\PowerShellCore\\1\\ShellIds\\Microsoft.PowerShell", L"本地计算机"},
    };
    const Scope* scopes = core ? kCore : kWindows;
    const size_t count = core ? std::size(kCore) : std::size(kWindows);
    int bestRank = -1;
    std::wstring best;
    source.clear();
    for (size_t index = 0; index < count; ++index) {
        const Scope& scope = scopes[index];
        std::wstring text;
        if (scope.root == nullptr) {
            wchar_t buffer[128];
            const DWORD length = GetEnvironmentVariableW(L"PSExecutionPolicyPreference", buffer, static_cast<DWORD>(std::size(buffer)));
            text = length > 0 && length < std::size(buffer) ? std::wstring(buffer, length) : std::wstring();
        } else {
            RegKey key;
            if (key.Open(scope.root, scope.path).Failed()) {
                continue;
            }
            text = Read(key, L"ExecutionPolicy");
        }
        const int rank = PolicyRank(text);
        if (rank < 0) {
            continue;
        }
        if (index < 3) {
            source = scope.label;
            return text;  // a policy overrides everything below it
        }
        if (rank > bestRank) {
            bestRank = rank;
            best = text;
            source = scope.label;
        }
    }
    if (bestRank < 0) {
        best = L"Restricted";
        source = L"默认";
    }
    return best;
}

void CheckPowerShell(Builder& b) {
    CheckItem& item = b.Add(Hardening, L"PowerShell 执行策略");
    std::wstring source;
    const std::wstring policy = EffectiveExecutionPolicy(false, source);
    item.value = Format(L"%ls（%ls）", policy.c_str(), source.c_str());
    if (PolicyRank(policy) >= 3) {
        item.level = CheckLevel::Medium;
        item.advice = L"执行策略为 Unrestricted 或 Bypass：从网络下载的脚本也能直接运行，这是恶意软件常用的放开手段";
    }
    WIN32_FIND_DATAW found = {};
    const UniqueHandle search(FindFirstFileW((paths::ProgramFilesDirectory() + L"\\PowerShell\\*\\pwsh.exe").c_str(), &found));
    if (search) {
        std::wstring coreSource;
        const std::wstring core = EffectiveExecutionPolicy(true, coreSource);
        AddField(item, L"PowerShell 7", Format(L"%ls（%ls）", core.c_str(), coreSource.c_str()));
        if (PolicyRank(core) >= 3) {
            Flag(item, CheckLevel::Medium, L"PowerShell 7 的执行策略为 Unrestricted 或 Bypass");
        }
    }

    // Script block logging is what leaves a trace of PowerShell attacks afterwards.
    CheckItem& logging = b.Add(Hardening, L"PowerShell 脚本块日志");
    RegKey blocks, modules, transcripts;
    blocks.Open(HKEY_LOCAL_MACHINE, (std::wstring(kPowerShellPolicy) + L"\\ScriptBlockLogging").c_str());
    modules.Open(HKEY_LOCAL_MACHINE, (std::wstring(kPowerShellPolicy) + L"\\ModuleLogging").c_str());
    transcripts.Open(HKEY_LOCAL_MACHINE, (std::wstring(kPowerShellPolicy) + L"\\Transcription").c_str());
    const bool on = ReadOr(blocks, L"EnableScriptBlockLogging", 0) != 0;
    const bool modulesOn = ReadOr(modules, L"EnableModuleLogging", 0) != 0;
    const bool transcriptsOn = ReadOr(transcripts, L"EnableTranscripting", 0) != 0 || ReadOr(transcripts, L"EnableTranscription", 0) != 0;
    logging.value = on ? L"已开启" : L"未开启";
    AddField(logging, L"模块日志", modulesOn ? L"已开启" : L"未开启");
    AddField(logging, L"转录", transcriptsOn ? L"已开启" : L"未开启");
    if (!on) {
        logging.level = CheckLevel::Low;
        logging.advice = L"未开启 PowerShell 脚本块日志（事件 4104）：PowerShell 攻击的痕迹事后无法追溯";
    }
}

void CheckAutorun(Builder& b) {
    CheckItem& item = b.Add(Hardening, L"移动介质自动运行 (AutoRun)");
    RegKey machine, user, autoplay;
    machine.Open(HKEY_LOCAL_MACHINE, kExplorerPolicy);
    user.Open(HKEY_CURRENT_USER, kExplorerPolicy);
    autoplay.Open(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers");
    uint32_t value = 0;
    const bool present = Read(machine, L"NoDriveTypeAutoRun", value) || Read(user, L"NoDriveTypeAutoRun", value);
    if (!present) {
        value = 0x91;  // the system default
    }
    const bool removable = (value & 0x4) == 0;  // DRIVE_REMOVABLE may still autorun
    const bool autoplayOff = ReadOr(autoplay, L"DisableAutoplay", 0) != 0;
    item.value = Format(L"可移动介质自动运行：%ls；自动播放：%ls", removable ? L"未禁用" : L"已禁用", autoplayOff ? L"已关闭" : L"已开启");
    if (removable) {
        item.level = CheckLevel::Low;
        item.advice = L"未禁用可移动介质的自动运行：这是 U 盘病毒的主要传播途径（NoDriveTypeAutoRun 应包含可移动驱动器，或设为 0xFF）";
    }
}

void CheckSmartScreen(Builder& b) {
    CheckItem& item = b.Add(Hardening, L"SmartScreen");
    RegKey explorer, policy;
    explorer.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer");
    policy.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\System");
    uint32_t enabled = 0;
    const std::wstring mode = Read(explorer, L"SmartScreenEnabled");
    if (Read(policy, L"EnableSmartScreen", enabled)) {
        item.value = enabled ? L"已启用（策略）" : L"已关闭（策略）";
    } else {
        item.value = mode.empty() ? L"已启用（默认）" : IEquals(mode, L"Off") ? L"已关闭" : IEquals(mode, L"Block") ? L"阻止并警告" : L"警告";
    }
    if (IEquals(item.value, L"已关闭") || IEquals(item.value, L"已关闭（策略）")) {
        item.level = CheckLevel::Low;
        item.advice = L"SmartScreen 已关闭：下载的程序和网站不再经过信誉检查";
    }

    CheckItem& host = b.Add(Hardening, L"Windows Script Host");
    RegKey settings;
    settings.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Script Host\\Settings");
    host.value = ReadOr(settings, L"Enabled", 1) != 0 ? L"已启用（默认）" : L"已禁用";
}

void CheckCodeIntegrity(Builder& b) {
    CheckItem& item = b.Add(Hardening, L"代码完整性与调试");
    const nt::NativeApi& native = nt::Nt();
    nt::SysCodeIntegrityInfo info = {};
    info.Length = sizeof(info);
    if (native.NtQuerySystemInformation(static_cast<ULONG>(nt::SysInfoClass::CodeIntegrityInformation), &info, sizeof(info), nullptr) < 0) {
        item.unverified = true;
        item.value = L"无法读取";
        return;
    }
    const uint32_t options = info.CodeIntegrityOptions;
    struct {
        BOOLEAN Enabled;
        BOOLEAN NotPresent;
    } debugger = {};
    ULONG returned = 0;
    const bool debuggerKnown =
        native.NtQuerySystemInformation(static_cast<ULONG>(nt::SysInfoClass::KernelDebuggerInformation), &debugger, sizeof(debugger), &returned) >= 0;
    item.value = Format(L"代码完整性：%ls；测试签名模式：%ls；内存完整性：%ls", (options & kCiEnabled) != 0 ? L"已启用" : L"已关闭",
                        (options & kCiTestSign) != 0 ? L"开启" : L"关闭", (options & kCiHvci) != 0 ? L"运行中" : L"未运行");
    AddField(item, L"用户模式代码完整性", (options & kCiUmci) == 0 ? L"未启用" : (options & kCiUmciAudit) != 0 ? L"审计模式" : L"强制");
    if (debuggerKnown) {
        AddField(item, L"内核调试器", debugger.Enabled ? L"已连接" : L"未连接");
    }
    if ((options & kCiEnabled) == 0) {
        Flag(item, CheckLevel::High, L"内核代码完整性检查已关闭");
    }
    if ((options & kCiTestSign) != 0) {
        Flag(item, CheckLevel::Medium, L"系统处于测试签名模式：任何带测试签名的驱动都能加载进内核");
    }
    if ((options & kCiDebugMode) != 0 || (debuggerKnown && debugger.Enabled)) {
        Flag(item, CheckLevel::Medium, L"内核调试已启用：内核可以被外部调试器读写");
    }
    RegKey config;
    config.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config");
    uint32_t blocklist = 1;
    if (Read(config, L"VulnerableDriverBlocklistEnable", blocklist) && blocklist == 0) {
        Flag(item, CheckLevel::Medium, L"易受攻击驱动的阻止列表已禁用：攻击者可以加载有漏洞的正规驱动来取得内核权限（BYOVD）");
    }
}

// Audit subcategories, by their well-known identifiers.
#define WH_AUDIT_GUID(name, first) const GUID name = {first, 0x69ae, 0x11d9, {0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}
WH_AUDIT_GUID(kAuditLogon, 0x0cce9215);
WH_AUDIT_GUID(kAuditSpecialLogon, 0x0cce921b);
WH_AUDIT_GUID(kAuditProcess, 0x0cce922b);
WH_AUDIT_GUID(kAuditPolicyChange, 0x0cce922f);
WH_AUDIT_GUID(kAuditUserAccount, 0x0cce9235);
WH_AUDIT_GUID(kAuditSecurityGroup, 0x0cce9237);
WH_AUDIT_GUID(kAuditStateChange, 0x0cce9210);
#undef WH_AUDIT_GUID

void CheckAudit(Builder& b) {
    CheckItem& item = b.Add(Hardening, L"审核策略（安全日志）");
    struct Setting {
        const GUID* guid;
        const wchar_t* label;
        CheckLevel level;
        const wchar_t* advice;
    };
    static const Setting kSettings[] = {
        {&kAuditLogon, L"登录", CheckLevel::Medium,
         L"未开启登录审核：安全日志中没有登录成功和失败的记录（4624/4625），无法追溯谁在何时登录过"},
        {&kAuditSpecialLogon, L"特殊登录", CheckLevel::Low, L"未开启特殊登录审核（4672）：管理员权限的使用不留安全日志"},
        {&kAuditProcess, L"进程创建", CheckLevel::Low, L"未开启进程创建审核（4688）：安全日志中不记录程序的启动"},
        {&kAuditUserAccount, L"用户账户管理", CheckLevel::Low, L"未开启账户管理审核：新建、删除账户和重设密码不留安全日志"},
        {&kAuditSecurityGroup, L"安全组管理", CheckLevel::Low, L"未开启安全组管理审核：账户被加入管理员组不留安全日志"},
        {&kAuditPolicyChange, L"审核策略更改", CheckLevel::Low, L"未开启审核策略更改审核：审计被关闭时不会留痕"},
        {&kAuditStateChange, L"安全状态更改", CheckLevel::Low, L"未开启安全状态更改审核：系统的启动和关闭不留安全日志"},
    };
    GUID* categories = nullptr;
    ULONG categoryCount = 0;
    if (!AuditEnumerateCategories(&categories, &categoryCount) || categories == nullptr) {
        item.unverified = true;
        item.value = L"无法读取";
        return;
    }
    // Only ask for the subcategories this system has (older ones lack a few).
    std::vector<const Setting*> wanted;
    std::vector<GUID> guids;
    for (ULONG index = 0; index < categoryCount; ++index) {
        GUID* subcategories = nullptr;
        ULONG count = 0;
        if (!AuditEnumerateSubCategories(&categories[index], FALSE, &subcategories, &count) || subcategories == nullptr) {
            continue;
        }
        for (ULONG subcategory = 0; subcategory < count; ++subcategory) {
            for (const auto& setting : kSettings) {
                if (IsEqualGUID(subcategories[subcategory], *setting.guid)) {
                    wanted.push_back(&setting);
                    guids.push_back(subcategories[subcategory]);
                }
            }
        }
        AuditFree(subcategories);
    }
    AuditFree(categories);
    if (guids.empty()) {
        item.unverified = true;
        item.value = L"无法读取";
        return;
    }
    // The documented layout of AUDIT_POLICY_INFORMATION; the SDK's own differs in the trailing fields.
    struct PolicyInformation {
        GUID subCategory;
        ULONG auditingMode;
        ULONG targetLength;
        PVOID target;
    };
    PolicyInformation* policies = nullptr;
    if (!AuditQuerySystemPolicy(guids.data(), static_cast<ULONG>(guids.size()), reinterpret_cast<PAUDIT_POLICY_INFORMATION*>(&policies)) ||
        policies == nullptr) {
        item.unverified = true;
        item.value = L"—";
        item.advice = L"需要管理员权限（“管理审核和安全日志”）才能读取审核策略";
        return;
    }
    RegKey commandLines;
    commandLines.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit");
    const uint32_t includeCommandLine = ReadOr(commandLines, L"ProcessCreationIncludeCmdLine_Required", 0);
    std::vector<std::wstring> summary;
    for (size_t index = 0; index < wanted.size(); ++index) {
        const ULONG mode = policies[index].auditingMode;
        const wchar_t* text = mode == 0 ? L"不审核" : mode == 3 ? L"成功和失败" : mode == 1 ? L"仅成功" : mode == 2 ? L"仅失败" : L"其他";
        summary.push_back(Format(L"%ls：%ls", wanted[index]->label, text));
        if (mode == 0) {
            Flag(item, wanted[index]->level, wanted[index]->advice);
        } else if (wanted[index]->guid == &kAuditProcess && includeCommandLine == 0) {
            Flag(item, CheckLevel::Low, L"进程创建审核没有记录命令行（需要启用“在进程创建事件中包含命令行”）");
        }
    }
    AuditFree(policies);
    item.value = Join(summary, L"；");
}

bool IsProfilerVariable(const std::wstring& name) {
    return IStartsWith(name, L"COR_PROFILER") || IStartsWith(name, L"CORECLR_PROFILER") || IEquals(name, L"COR_ENABLE_PROFILER") ||
           IEquals(name, L"CORECLR_ENABLE_PROFILER");
}

void CheckInjection(Builder& b) {
    // Environment variables that make every .NET program load a profiler DLL.
    CheckItem& item = b.Add(Hardening, L"AMSI 与 .NET Profiler 注入");
    std::vector<std::wstring> found;
    const std::pair<HKEY, const wchar_t*> sources[] = {
        {HKEY_CURRENT_USER, L"Environment"},
        {HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"},
    };
    for (const auto& source : sources) {
        RegKey key;
        if (key.Open(source.first, source.second).Failed()) {
            continue;
        }
        const wchar_t* scope = source.first == HKEY_CURRENT_USER ? L"用户" : L"系统";
        for (const auto& value : key.Values()) {
            if (IsProfilerVariable(value.name)) {
                found.push_back(Format(L"%ls环境变量 %ls=%ls", scope, value.name.c_str(),
                                       FormatRegValue(value.type, value.data.data(), value.data.size()).c_str()));
            }
        }
    }
    RegKey ifeo;
    if (ifeo.Open(HKEY_LOCAL_MACHINE, kIfeo).Ok()) {
        for (const auto& name : ifeo.SubKeyNames()) {
            RegKey key;
            const auto environment = key.Open(ifeo.Get(), name.c_str()).Ok() ? key.ReadBinary(L"Environment") : std::nullopt;
            if (!environment || environment->empty()) {
                continue;
            }
            std::wstring text(reinterpret_cast<const wchar_t*>(environment->data()), environment->size() / sizeof(wchar_t));
            std::replace(text.begin(), text.end(), L'\0', L' ');  // REG_MULTI_SZ lists the variables one after another
            if (IContains(text, L"COR_PROFILER") || IContains(text, L"CORECLR_PROFILER") || IContains(text, L"ENABLE_PROFILER")) {
                found.push_back(Format(L"IFEO\\%ls 的 Environment：%ls", name.c_str(), Trim(text).c_str()));
            }
        }
    }
    item.value = found.empty() ? L"未发现" : Join(found, L"；");
    if (!found.empty()) {
        item.level = CheckLevel::High;
        item.advice = L"注册了 .NET Profiler：所有 .NET 程序（包括 PowerShell）启动时都会加载这个 DLL，是代码注入和绕过 AMSI 的常用手法";
    }

    // AMSI is the interface through which script engines hand their content to the antivirus product.
    CheckItem& amsi = b.Add(Hardening, L"AMSI 提供程序");
    RegKey providers;
    if (providers.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\AMSI\\Providers").Failed()) {
        b.RemoveLast();  // there is no AMSI before Windows 10
        return;
    }
    const auto names = providers.SubKeyNames();
    if (names.empty()) {
        amsi.value = L"没有已注册的提供程序";
        amsi.level = CheckLevel::High;
        amsi.advice = L"没有已注册的 AMSI 提供程序：PowerShell、VBScript、JScript 的内容不再被杀毒软件扫描（典型的规避手段）";
        return;
    }
    std::vector<std::wstring> listed;
    for (const auto& name : names) {
        RegKey provider;
        if (provider.Open(providers.Get(), name.c_str()).Failed()) {
            continue;
        }
        const std::wstring clsid = Read(provider, L"CLSID");
        listed.push_back(name + (clsid.empty() ? L"" : L" → " + clsid));
        if (clsid.empty()) {
            continue;
        }
        ComClassInfo info;
        const std::wstring withBraces = clsid[0] == L'{' ? clsid : L"{" + clsid + L"}";
        if (!ResolveComClass(withBraces, false, info) || info.server.empty() || !FileExists(info.server)) {
            Flag(amsi, CheckLevel::High, Format(L"AMSI 提供程序 %ls 的组件缺失或没有注册：脚本内容不再被杀毒软件扫描", name.c_str()));
        }
    }
    amsi.value = Join(listed, L"；");
}

}  // namespace

void CheckHardening(Builder& b, const Context& cx) {
    (void)cx;  // the hardening settings do not depend on what is running
    CheckPowerShell(b);
    CheckAutorun(b);
    CheckSmartScreen(b);
    CheckCodeIntegrity(b);
    CheckAudit(b);
    CheckInjection(b);
}

namespace {

// ---- protection and updates ----------------------------------------------------------------

struct Product {
    std::wstring name;
    uint32_t state = 0;
};

std::vector<Product> ReadProducts(WmiConnection& connection, const wchar_t* className) {
    std::vector<Product> out;
    std::vector<WmiInstance> instances;
    if (connection.Query(Format(L"SELECT * FROM %ls", className).c_str(), instances).Ok()) {
        for (const auto& instance : instances) {
            Product product;
            product.name = instance.Get(L"displayName");
            uint64_t state = 0;
            product.state = ParseUint(instance.Get(L"productState"), state) ? static_cast<uint32_t>(state) : 0;
            out.push_back(std::move(product));
        }
    }
    return out;
}

// The security center packs "enabled" and "up to date" into two bytes of the state; this
// reading is what its own user interface is built on.
bool ProductActive(uint32_t state) {
    return ((state >> 8) & 0x11) != 0;
}

std::wstring ProductStateText(uint32_t state) {
    const uint32_t middle = (state >> 8) & 0xFF;
    if ((middle & 0x10) != 0) {
        return (state & 0x10) != 0 ? L"已启用，病毒库过期" : L"已启用，病毒库最新";
    }
    return (middle & 0x01) != 0 ? L"已暂停" : L"已关闭";
}

void CheckDefender(Builder& b, const Context& cx, bool thirdParty) {
    const ServiceEntry* service = cx.Service(L"WinDefend");
    CheckItem& item = b.Add(Protection, L"Windows Defender 防病毒");
    if (service == nullptr) {
        item.value = L"未安装";
        return;
    }
    std::vector<WmiInstance> statuses, preferences;
    const Status queried = InMtaApartment([&]() -> Status {
        WmiConnection connection;
        Status status = connection.Connect(kDefenderNamespace);
        if (status.Failed()) {
            return status;
        }
        status = connection.Query(L"SELECT * FROM MSFT_MpComputerStatus", statuses);
        if (status.Failed()) {
            return status;
        }
        return connection.Query(L"SELECT * FROM MSFT_MpPreference", preferences);
    });
    if (statuses.empty()) {
        const bool running = service->state == SERVICE_RUNNING;
        item.value = running ? L"状态未知" : thirdParty ? L"未运行（有第三方杀毒软件在位）" : L"未运行";
        item.unverified = running;
        if (!running && !thirdParty) {
            Flag(item, CheckLevel::High, L"Defender 服务 (WinDefend) 没有运行，也没有其他杀毒软件在位");
        }
        if (queried.Failed()) {
            AddField(item, L"无法读取状态的原因", queried.Message());
        }
    } else {
        const WmiInstance& status = statuses.front();
        static const WmiInstance none;  // for a preference instance that was not read
        const WmiInstance& preference = preferences.empty() ? none : preferences.front();
        const std::wstring mode = status.Get(L"AMRunningMode");
        const bool passive = IContains(mode, L"Passive");
        const bool enabled = status.Get(L"AntivirusEnabled") == L"TRUE";
        const bool realTime = status.Get(L"RealTimeProtectionEnabled") == L"TRUE";
        const bool tamper = status.Get(L"IsTamperProtected") == L"TRUE";
        uint64_t signatureAge = 0, quickScanAge = 0;
        ParseUint(status.Get(L"AntivirusSignatureAge"), signatureAge);
        ParseUint(status.Get(L"QuickScanAge"), quickScanAge);
        item.value = passive ? Format(L"被动模式（%ls）", mode.c_str())
                             : enabled ? (realTime ? L"已启用，实时保护开启" : L"已启用，实时保护已关闭") : L"已关闭";
        AddField(item, L"运行模式", mode);
        AddField(item, L"平台版本", status.Get(L"AMProductVersion"));
        AddField(item, L"病毒库", status.Get(L"AntivirusSignatureVersion") + L"，更新于 " + WmiDateTimeText(status.Get(L"AntivirusSignatureLastUpdated")));
        AddField(item, L"防篡改保护", tamper ? L"已开启" : L"未开启");
        AddField(item, L"快速扫描", quickScanAge != 0 && quickScanAge < 0xFFFFFFFF ? Format(L"%u 天前", static_cast<unsigned>(quickScanAge)) : std::wstring());
        if (!passive) {
            if (!enabled || !realTime) {
                Flag(item, CheckLevel::High, L"Defender 实时保护已关闭");
            }
            if (enabled && status.Get(L"BehaviorMonitorEnabled") != L"TRUE") {
                Flag(item, CheckLevel::Medium, L"行为监控已关闭");
            }
            if (enabled && status.Get(L"IoavProtectionEnabled") != L"TRUE") {
                Flag(item, CheckLevel::Medium, L"下载文件和附件的实时扫描 (IOAV) 已关闭");
            }
            if (enabled && !tamper) {
                Flag(item, CheckLevel::Low, L"防篡改保护未开启：其他程序可以修改这些设置");
            }
            if (enabled && signatureAge > 7) {
                Flag(item, CheckLevel::Medium, Format(L"病毒库已经 %u 天没有更新", static_cast<unsigned>(signatureAge)));
            } else if (enabled && status.Get(L"DefenderSignaturesOutOfDate") == L"TRUE") {
                Flag(item, CheckLevel::Low, L"病毒库已过期");
            }
        }
        // Exclusions are the quiet way to switch protection off for one place.
        struct Exclusion {
            const wchar_t* property;
            const wchar_t* label;
        };
        static const Exclusion kExclusions[] = {
            {L"ExclusionPath", L"排除的路径"},
            {L"ExclusionProcess", L"排除的进程"},
            {L"ExclusionExtension", L"排除的扩展名"},
        };
        bool any = false, wide = false;
        for (const auto& exclusion : kExclusions) {
            const std::wstring value = preference.Get(exclusion.property);
            if (value.empty() || IContains(value, L"N/A")) {
                continue;  // only administrators may see the exclusion lists
            }
            AddField(item, exclusion.label, value);
            any = true;
            for (const auto& part : Split(value, L',')) {
                const std::wstring entry = ToLower(Trim(part));
                wide = wide || entry == L"*" || entry == L".*" || IEndsWith(entry, L":\\") || entry == L"%systemroot%" ||
                       entry == L"%userprofile%" || entry == L"%temp%" || entry == L"%programdata%";
            }
        }
        if (any) {
            Flag(item, wide ? CheckLevel::High : CheckLevel::Low,
                 wide ? L"Defender 排除项覆盖了整个磁盘、系统目录或所有进程：等于关闭了防护"
                      : L"Defender 存在排除项：请确认是本人添加（恶意软件常把自己所在的目录加入排除）");
        }
    }
    // Group policy settings: the local user interface cannot turn these back on.
    RegKey policy, realTimePolicy;
    policy.Open(HKEY_LOCAL_MACHINE, kDefenderPolicy);
    realTimePolicy.Open(policy.Get(), L"Real-Time Protection");
    const bool disabledByPolicy = ReadOr(policy, L"DisableAntiSpyware", 0) != 0 || ReadOr(policy, L"DisableAntiVirus", 0) != 0;
    const uint32_t realTimeOff = ReadOr(realTimePolicy, L"DisableRealtimeMonitoring", 0);
    if (disabledByPolicy || realTimeOff != 0) {
        AddField(item, L"策略设置", Format(L"DisableAntiSpyware / DisableAntiVirus：%u，DisableRealtimeMonitoring：%u", disabledByPolicy ? 1 : 0, realTimeOff));
    }
    if (disabledByPolicy && !thirdParty) {
        Flag(item, CheckLevel::High, L"Defender 被策略禁用（Policies\\Microsoft\\Windows Defender\\DisableAntiSpyware 或 DisableAntiVirus）");
    }
    if (realTimeOff != 0 && !thirdParty) {
        Flag(item, CheckLevel::High, L"Defender 实时保护被策略关闭（DisableRealtimeMonitoring）");
    }
}

void CheckSecurityProducts(Builder& b, const std::vector<Product>& antivirus, const std::vector<Product>& firewalls, const Status& status) {
    CheckItem& item = b.Add(Protection, L"已注册的杀毒软件与防火墙");
    if (status.Failed()) {
        item.unverified = true;
        item.value = L"无法读取";
        item.advice = L"无法连接安全中心（WMI root\\SecurityCenter2）：" + status.Message();
        return;
    }
    std::vector<std::wstring> listed;
    for (const auto& product : antivirus) {
        listed.push_back(product.name + L"（" + ProductStateText(product.state) + L"）");
    }
    for (const auto& product : firewalls) {
        listed.push_back(L"防火墙 " + product.name + L"（" + ProductStateText(product.state) + L"）");
    }
    item.value = listed.empty() ? L"无" : Join(listed, L"；");
    if (antivirus.empty()) {
        item.level = CheckLevel::High;
        item.advice = L"没有已注册的杀毒软件";
    }
}

void CheckSecurityServices(Builder& b, const Context& cx) {
    CheckItem& item = b.Add(Protection, L"安全相关服务");
    struct Entry {
        const wchar_t* name;
        const wchar_t* label;
        CheckLevel level;
    };
    static const Entry kEntries[] = {
        {L"EventLog", L"Windows 事件日志", CheckLevel::High},
        {L"BFE", L"基本筛选引擎 (BFE)", CheckLevel::High},
        {L"wscsvc", L"安全中心", CheckLevel::Medium},
        {L"SecurityHealthService", L"Windows 安全中心", CheckLevel::Low},
    };
    std::vector<std::wstring> listed;
    for (const auto& entry : kEntries) {
        const ServiceEntry* service = cx.Service(entry.name);
        if (service == nullptr) {
            continue;
        }
        const bool running = service->state == SERVICE_RUNNING;
        listed.push_back(Format(L"%ls：%ls", entry.label, running ? L"运行中" : ServiceStartName(service->startType)));
        // A manual service that is idle is normal; a disabled one, or an automatic one that
        // is down, is not.
        if (!running && (service->startType == SERVICE_AUTO_START || service->startType == SERVICE_DISABLED)) {
            Flag(item, entry.level,
                 Format(L"%ls 服务%ls", entry.label, service->startType == SERVICE_DISABLED ? L"被禁用" : L"没有运行"));
            if (item.target == CheckTarget::None) {
                item.target = CheckTarget::Services;
                item.targetArgument = service->name;
            }
        }
    }
    item.value = Join(listed, L"；");
}

void CheckUpdates(Builder& b, const Context& cx) {
    CheckItem& item = b.Add(Protection, L"Windows 更新");
    const ServiceEntry* update = cx.Service(L"wuauserv");
    const ServiceEntry* orchestrator = cx.Service(L"UsoSvc");
    RegKey experience, automatic;
    experience.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings");
    automatic.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU");
    const std::wstring paused = Read(experience, L"PauseUpdatesExpiryTime");
    const bool turnedOff = ReadOr(automatic, L"NoAutoUpdate", 0) != 0 || ReadOr(automatic, L"AUOptions", 3) == 1;
    item.value = !paused.empty() ? L"已暂停至 " + paused : turnedOff ? L"自动更新已关闭" : L"自动更新已开启";
    if (!paused.empty()) {
        Flag(item, CheckLevel::Low, L"Windows 更新处于暂停状态");
    }
    if (turnedOff) {
        Flag(item, CheckLevel::Low, L"自动更新被策略关闭：系统不再获取安全补丁");
    }
    if (update != nullptr && update->startType == SERVICE_DISABLED) {
        Flag(item, CheckLevel::Medium, L"Windows 更新服务 (wuauserv) 被禁用：系统不再获取安全补丁");
        item.target = CheckTarget::Services;
        item.targetArgument = L"wuauserv";
    }
    if (orchestrator != nullptr && orchestrator->startType == SERVICE_DISABLED) {
        Flag(item, CheckLevel::Medium, L"更新编排器服务 (UsoSvc) 被禁用：Windows 更新无法安装");
    }
    // The newest installed cumulative update tells how far behind the system is.
    const wchar_t* prefix = cx.build >= 9600 ? L"Package_for_RollupFix" : L"Package_for_KB";
    uint64_t installed = 0;
    if (PackageInstalled(prefix, &installed) && installed != 0) {
        AddField(item, L"最近一次更新安装时间", FormatDateTime(installed));
        const uint64_t now = Now();
        if (now > installed && now - installed > 60 * kDay) {
            Flag(item, CheckLevel::Low, Format(L"最近一次更新安装于 %ls，已超过 60 天", FormatDateTime(installed).c_str()));
        }
    }
}

void CheckVirtualizationSecurity(Builder& b, const Context& cx) {
    if (cx.build < 10240) {
        return;  // virtualization-based security exists since Windows 10
    }
    CheckItem& item = b.Add(Hardening, L"安全启动与基于虚拟化的安全");
    // FIRMWARE_TYPE: 1 legacy BIOS, 2 UEFI. The function is resolved dynamically: Windows 7 has none.
    using GetFirmwareTypeFn = BOOL(WINAPI*)(DWORD*);
    const auto getFirmwareType = reinterpret_cast<GetFirmwareTypeFn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetFirmwareType"));
    DWORD firmware = 0;
    const bool firmwareKnown = getFirmwareType != nullptr && getFirmwareType(&firmware);
    RegKey state;
    state.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State");
    uint32_t secureBoot = 0;
    const bool bootKnown = Read(state, L"UEFISecureBootEnabled", secureBoot);
    std::wstring text = !firmwareKnown ? L"固件类型未知"
                        : firmware == 2 ? Format(L"UEFI 固件，安全启动%ls", bootKnown ? (secureBoot ? L"已开启" : L"未开启") : L"状态未知")
                                        : L"传统 BIOS 固件（不支持安全启动）";
    std::vector<WmiInstance> instances;
    InMtaApartment([&]() -> Status {
        WmiConnection connection;
        const Status status = connection.Connect(kDeviceGuardNamespace);
        return status.Failed() ? status : connection.Query(L"SELECT * FROM Win32_DeviceGuard", instances);
    });
    if (!instances.empty()) {
        static const wchar_t* const kStates[] = {L"未启用", L"已启用，未运行", L"正在运行"};
        uint64_t vbs = 0;
        ParseUint(instances.front().Get(L"VirtualizationBasedSecurityStatus"), vbs);
        text += Format(L"；基于虚拟化的安全：%ls", vbs < std::size(kStates) ? kStates[vbs] : L"未知");
        static const wchar_t* const kServices[] = {L"", L"凭据保护", L"内存完整性 (HVCI)", L"System Guard 安全启动", L"SMM 固件度量"};
        std::vector<std::wstring> running;
        for (const auto& part : Split(instances.front().Get(L"SecurityServicesRunning"), L',')) {
            uint64_t service = 0;
            if (ParseUint(Trim(part), service) && service < std::size(kServices) && service != 0) {
                running.push_back(kServices[service]);
            }
        }
        AddField(item, L"正在运行的安全服务", Join(running, L"、"));
        uint64_t policy = 0;
        ParseUint(instances.front().Get(L"UsermodeCodeIntegrityPolicyEnforcementStatus"), policy);
        AddField(item, L"用户模式代码完整性策略", policy == 2 ? L"强制" : policy == 1 ? L"审计模式" : L"未启用");
    }
    item.value = text;
    if (firmware == 2 && bootKnown && secureBoot == 0) {
        Flag(item, CheckLevel::Low, L"安全启动未开启：引导链不受固件校验，Bootkit 可以直接加载");
    }
}

}  // namespace

void CheckProtection(Builder& b, const Context& cx, std::wstring& note) {
    (void)note;
    std::vector<Product> antivirus, firewalls;
    const Status status = InMtaApartment([&]() -> Status {
        WmiConnection connection;
        Status result = connection.Connect(kSecurityCenter);
        if (result.Failed()) {
            return result;
        }
        antivirus = ReadProducts(connection, L"AntiVirusProduct");
        firewalls = ReadProducts(connection, L"FirewallProduct");
        return Status::None();
    });
    bool thirdParty = false;
    for (const auto& product : antivirus) {
        if (!IContains(ToLower(product.name), L"defender") && ProductActive(product.state)) {
            thirdParty = true;
        }
    }
    CheckDefender(b, cx, thirdParty);
    CheckSecurityProducts(b, antivirus, firewalls, status);
    CheckSecurityServices(b, cx);
    CheckUpdates(b, cx);
    CheckVirtualizationSecurity(b, cx);
}

}  // namespace wh::sys::baseline
