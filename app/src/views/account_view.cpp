#include "pch.h"
#include "views/account_view.h"

#include <lm.h>

#include "app.h"
#include "base/string_util.h"
#include "sys/privilege.h"
#include "ui/prompt.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "views/common.h"

namespace wh::views {

namespace {

enum Column {
    ColName = 0,
    ColFullName,
    ColType,
    ColState,
    ColLastLogon,
    ColLogons,
    ColPasswordSet,
    ColPassword,
    ColGroups,
    ColSid,
    ColProfileCreated,
    ColSessions
};

enum Command {
    CmdToggleDisabled = kCmdUser + 0,
    CmdSetPassword,
    CmdRemoveFromAdmins,
    CmdShowPolicy,
    CmdDelete,
};

// A profile that appeared within this period dates the account as new.
constexpr uint64_t kRecentInterval = 7ull * 24 * 60 * 60 * 10000000;  // FILETIME ticks (100 ns)

// What Load() found besides the accounts; handed over when the items arrive.
struct Extra {
    std::vector<sys::LocalGroup> groups;
    sys::AccountPolicy policy;
};

std::mutex g_extraMutex;
std::shared_ptr<const Extra> g_extra;

std::wstring ElevationHint() {
    return L"\n\n提示：修改账户需要以管理员身份运行。";
}

bool IsAdministrator(const sys::AccountEntry& account) {
    for (const auto& group : account.groups) {
        if (IEquals(group, L"Administrators")) {
            return true;
        }
    }
    return false;
}

// Windows' own managed accounts are hidden from the logon screen by design.
bool IsSystemManaged(const sys::AccountEntry& account) {
    return account.rid == 503 || account.rid == 504;
}

bool IsCurrentUser(const sys::AccountEntry& account) {
    wchar_t name[UNLEN + 1] = {};
    DWORD size = _countof(name);
    return GetUserNameW(name, &size) && IEquals(name, account.name);
}

std::wstring TypeText(const sys::AccountEntry& account) {
    switch (account.rid) {
    case 500: return L"内置管理员";
    case 501: return L"来宾";
    case 503:
    case 504: return L"系统";
    default: return IsAdministrator(account) ? L"管理员" : L"标准用户";
    }
}

std::wstring StateText(const sys::AccountEntry& account) {
    std::wstring text = (account.flags & UF_ACCOUNTDISABLE) != 0 ? L"已禁用" : (account.flags & UF_LOCKOUT) != 0 ? L"已锁定" : L"启用";
    if (account.hiddenInSam) {
        text += L"（SAM 中隐藏）";
    }
    if (account.hiddenAtLogon) {
        text += L"（登录界面隐藏）";
    }
    return text;
}

std::wstring PasswordText(const sys::AccountEntry& account) {
    std::wstring text;
    for (const auto& part : {std::make_pair(UF_PASSWD_NOTREQD, L"不要求密码"), std::make_pair(UF_PASSWD_CANT_CHANGE, L"不能更改"),
                             std::make_pair(UF_DONT_EXPIRE_PASSWD, L"永不过期"), std::make_pair(UF_PASSWORD_EXPIRED, L"已过期")}) {
        if ((account.flags & part.first) != 0) {
            text += text.empty() ? L"" : L"，";
            text += part.second;
        }
    }
    return text;
}

std::wstring GroupsText(const sys::AccountEntry& account, const wchar_t* separator) {
    std::wstring text;
    for (const auto& group : account.groups) {
        if (!text.empty()) {
            text += separator;
        }
        text += group;
    }
    return text;
}

void EvaluateAccountRisk(const sys::AccountEntry& account, RiskAccumulator& risk) {
    const bool disabled = (account.flags & UF_ACCOUNTDISABLE) != 0;

    // ---- accounts that are kept out of sight ----
    if (account.hiddenInSam || IEndsWith(account.name, L"$")) {
        risk.Add(ui::Risk::High, L"隐藏账户：存在于 SAM 中，但账户枚举接口不列出（名称以 $ 结尾）");
    }
    if (account.hiddenAtLogon && !IsSystemManaged(account)) {
        risk.Add(ui::Risk::Medium, L"账户被设置为不在登录界面显示（SpecialAccounts\\UserList）");
    }

    // ---- dangerous rights ----
    if (account.rid == 501 && !disabled) {
        risk.Add(ui::Risk::Medium, L"来宾账户已启用");
    }
    if ((account.flags & UF_TRUSTED_FOR_DELEGATION) != 0 && account.rid != 504) {
        risk.Add(ui::Risk::Medium, L"账户被信任用于委派（可被用来冒充其他用户访问网络资源）");
    }
    if (!account.scriptPath.empty()) {
        risk.Add(ui::Risk::Medium, L"登录脚本：" + account.scriptPath);
    }

    // ---- new account ----
    if (account.profileCreated != 0) {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const uint64_t now64 = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        if (now64 > account.profileCreated && now64 - account.profileCreated < kRecentInterval) {
            risk.Add(ui::Risk::Low, L"配置文件在最近 7 天内创建（新账户或首次登录）");
        }
    }

    // ---- not in effect ----
    if (disabled) {
        risk.Cap(ui::Risk::Low, L"账户已禁用，无法用来登录");
    }
}

// Everything about the password policy and the local groups, for the text viewer.
std::wstring PolicyText(const std::vector<sys::AccountEntry>& accounts, const std::vector<sys::LocalGroup>& groups,
                        const sys::AccountPolicy& policy) {
    std::map<std::wstring, std::wstring> sidNames;
    for (const auto& account : accounts) {
        sidNames[account.sid] = account.name;
    }
    std::wstring text =
        Format(L"密码策略\r\n  最短长度：%u 位\r\n  历史记录：保留 %u 个\r\n  最长使用期限：%u 天\r\n  最短使用期限：%u 天\r\n", policy.minPasswordLength,
               policy.passwordHistory, static_cast<unsigned>(policy.maxPasswordAgeSeconds / 86400),
               static_cast<unsigned>(policy.minPasswordAgeSeconds / 86400));
    text += policy.lockoutThreshold == 0
                ? L"  锁定策略：从不锁定\r\n"
                : Format(L"  锁定策略：%u 次错误后锁定 %u 分钟\r\n", policy.lockoutThreshold, static_cast<unsigned>(policy.lockoutDurationSeconds / 60));
    text += L"\r\n本机组\r\n";
    for (const auto& group : groups) {
        text += L"  " + group.name;
        if (!group.comment.empty()) {
            text += L"（" + group.comment + L"）";
        }
        text += group.memberSids.empty() ? L"：无成员\r\n" : L"\r\n";
        for (const auto& sid : group.memberSids) {
            const auto known = sidNames.find(sid);
            text += Format(L"      %ls%ls%ls\r\n", sid.c_str(), known == sidNames.end() ? L"" : L"  ", known == sidNames.end() ? L"" : known->second.c_str());
        }
    }
    return text;
}

// The write paths, on a temporary local account; only administrators may create accounts.
std::wstring AccountWriteTest() {
    if (!sys::IsElevated()) {
        return L"  write test: skipped (需要管理员权限)\n";
    }
    const wchar_t* name = L"WinHunterSelfTest";
    sys::DeleteAccount(name);  // leftover of an earlier run
    GUID random{};
    CoCreateGuid(&random);
    wchar_t password[64] = {};
    swprintf_s(password, L"Wh%08lX%08lX", static_cast<unsigned long>(random.Data1), static_cast<unsigned long>(random.Data2) << 16 | random.Data3);
    const Status created = sys::CreateAccount(name, password);
    SecureZeroMemory(password, sizeof(password));
    sys::AccountEntry entry;
    const Status disable = sys::SetAccountDisabled(name, true);
    const bool disabled = sys::QueryAccount(name, entry).Ok() && (entry.flags & UF_ACCOUNTDISABLE) != 0;
    const Status enable = sys::SetAccountDisabled(name, false);
    const bool enabled = sys::QueryAccount(name, entry).Ok() && (entry.flags & UF_ACCOUNTDISABLE) == 0;
    const Status removed = sys::DeleteAccount(name);
    const bool gone = sys::QueryAccount(name, entry).Failed();
    return Format(L"  write test: create=%ls disable=%ls(state %u) enable=%ls(state %u) delete=%ls gone=%u\n", created.Hex().c_str(),
                  disable.Hex().c_str(), disabled ? 1 : 0, enable.Hex().c_str(), enabled ? 1 : 0, removed.Hex().c_str(), gone ? 1 : 0);
}

std::wstring ExtraStatus() {
    std::shared_ptr<const Extra> extra;
    {
        std::lock_guard<std::mutex> lock(g_extraMutex);
        extra = g_extra;
    }
    if (extra == nullptr || extra->groups.empty()) {
        return std::wstring();
    }
    return Format(L"；密码策略：最短 %u 位、%u 天后过期%s；%u 个本机组", extra->policy.minPasswordLength,
                  static_cast<unsigned>(extra->policy.maxPasswordAgeSeconds / 86400), extra->policy.lockoutThreshold == 0 ? L"、不锁定" : L"",
                  static_cast<unsigned>(extra->groups.size()));
}

}  // namespace

void AccountView::Load(std::vector<sys::AccountEntry>& items, CancellationToken& token) {
    (void)token;
    auto extra = std::make_shared<Extra>();
    std::wstring note;
    const Status status = sys::QueryAccounts(items, extra->groups, extra->policy, note);
    if (status.Failed()) {
        note += Format(L"本机组信息不完整：%ls", status.Message().c_str());
    }
    if (!note.empty()) {
        SetLoadNote(std::move(note));
    }
    std::lock_guard<std::mutex> lock(g_extraMutex);
    g_extra = std::move(extra);
}

std::vector<ui::Column> AccountView::DefineColumns() const {
    return {
        {L"用户名", 170},      {L"全名", 150},          {L"类型", 90},       {L"状态", 150},        {L"最后登录", 140},
        {L"登录次数", 80},     {L"密码修改", 140},      {L"密码策略", 150},  {L"所属组", 230},      {L"SID", 150},
        {L"配置文件创建", 140}, {L"当前会话", 170},
    };
}

std::wstring AccountView::CountText(size_t count) const { return Format(L"%u 个账户", static_cast<unsigned>(count)); }

std::wstring AccountView::StatusText() const { return ListPage::StatusText() + ExtraStatus(); }

std::wstring AccountTraits::Text(const sys::AccountEntry& account, int column, const Model&) {
    switch (column) {
    case ColName: return account.name;
    case ColFullName: return account.fullName;
    case ColType: return TypeText(account);
    case ColState: return StateText(account);
    case ColLastLogon: return FormatDateTime(account.lastLogon);
    case ColLogons: return std::to_wstring(account.logonCount);
    case ColPasswordSet: return FormatDateTime(account.passwordSet);
    case ColPassword: return PasswordText(account);
    case ColGroups: return GroupsText(account, L"，");
    case ColSid: return account.sid;
    case ColProfileCreated: return FormatDateTime(account.profileCreated);
    case ColSessions: return account.sessions == 0 ? std::wstring() : std::to_wstring(account.sessions) + L" 个：" + account.sessionClients;
    default: return std::wstring();
    }
}

ui::Risk AccountTraits::RiskOf(const sys::AccountEntry& account) {
    RiskAccumulator risk;
    EvaluateAccountRisk(account, risk);
    return risk.Level();
}

std::wstring AccountRiskText(const sys::AccountEntry& account) {
    RiskAccumulator risk;
    EvaluateAccountRisk(account, risk);
    return risk.Text();
}

std::wstring AccountTraits::Details(const sys::AccountEntry& account, const Model&) {
    RiskAccumulator risk;
    EvaluateAccountRisk(account, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"用户名", account.name);
    text.Add(L"全名", account.fullName);
    text.Add(L"备注", account.comment);
    text.Add(L"类型", TypeText(account));
    text.Add(L"状态", StateText(account));
    text.Add(L"密码", PasswordText(account).empty() ? L"按账户策略" : PasswordText(account));
    text.Add(L"密码修改时间", FormatDateTime(account.passwordSet));
    text.Add(L"最后登录", FormatDateTime(account.lastLogon));
    text.Add(L"登录次数", std::to_wstring(account.logonCount));
    text.Add(L"错误密码次数", std::to_wstring(account.badPasswordCount));
    text.Add(L"所属组", GroupsText(account, L"，"));
    text.Add(L"当前会话", account.sessions == 0 ? L"无" : std::to_wstring(account.sessions) + L" 个：" + account.sessionClients);
    text.Add(L"主组 ID", std::to_wstring(account.primaryGroupId));
    text.Add(L"登录脚本", account.scriptPath);
    text.Add(L"主目录", account.homeDirectory);
    text.Add(L"配置文件", account.profilePath);
    text.Add(L"配置文件创建时间", FormatDateTime(account.profileCreated));
    text.Add(L"SID", account.sid);
    text.Add(L"标志", Format(L"0x%08X", account.flags));
    return text.Build();
}

void AccountTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const sys::AccountEntry& account = model.Item(rows[0]);
    const bool disabled = (account.flags & UF_ACCOUNTDISABLE) != 0;
    menu.Add(CmdToggleDisabled, disabled ? L"启用账户" : L"禁用账户");
    menu.Add(CmdSetPassword, L"重设密码…");
    if (IsAdministrator(account) && account.rid != 500) {
        menu.Add(CmdRemoveFromAdmins, L"从管理员组中移除");
    }
    menu.Separator();
    menu.Add(CmdShowPolicy, L"查看密码策略与本机组…");
    menu.AddCopy(L"用户名", account.name);
    menu.AddCopy(L"SID", account.sid);
    if (account.rid != 500 && account.rid != 501) {
        menu.Separator();
        menu.Add(CmdDelete, L"删除账户…");
    }
}

bool AccountTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    const HWND window = OwnerWindow();
    const sys::AccountEntry account = model.Item(rows[0]);  // copied: the page may reload meanwhile
    const std::wstring name = account.name;
    switch (command) {
    case CmdToggleDisabled: {
        const bool disable = (account.flags & UF_ACCOUNTDISABLE) == 0;
        if (disable && IsCurrentUser(account) &&
            !App::Confirm(window, L"这是当前登录的账户，禁用后将无法再用它登录。\n\n确定要继续吗？", L"禁用账户")) {
            return true;
        }
        RunOffUiThread(L"账户", [name, disable] {
            const Status status = sys::SetAccountDisabled(name, disable);
            return status.Failed() ? Format(L"无法%s账户“%ls”：%ls%ls", disable ? L"禁用" : L"启用", name.c_str(), status.Message().c_str(),
                                            ElevationHint().c_str())
                                   : std::wstring();
        });
        return true;
    }
    case CmdSetPassword: {
        std::wstring password;
        if (!ui::PromptText(window, Format(L"重设“%ls”的密码", name.c_str()), L"新密码：", true, std::wstring(), password)) {
            return true;
        }
        RunOffUiThread(L"重设密码", [name, password]() mutable {
            const Status status = sys::SetAccountPassword(name, password);
            SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
            return status.Failed() ? Format(L"无法重设“%ls”的密码：%ls%ls", name.c_str(), status.Message().c_str(), ElevationHint().c_str())
                                   : std::wstring();
        });
        return true;
    }
    case CmdRemoveFromAdmins: {
        const std::wstring sid = account.sid;
        RunOffUiThread(L"管理员组", [name, sid] {
            const Status status = sys::RemoveAccountFromGroup(L"Administrators", sid);
            return status.Failed() ? Format(L"无法把“%ls”移出管理员组：%ls%ls", name.c_str(), status.Message().c_str(), ElevationHint().c_str())
                                   : std::wstring();
        });
        return true;
    }
    case CmdShowPolicy: {
        std::vector<sys::AccountEntry> accounts;
        for (size_t row = 0; row < model.RowCount(); ++row) {
            accounts.push_back(model.Item(row));
        }
        std::shared_ptr<const Extra> extra;
        {
            std::lock_guard<std::mutex> lock(g_extraMutex);
            extra = g_extra;
        }
        const Extra empty;
        ui::ShowTextView(window, L"密码策略与本机组", PolicyText(accounts, extra != nullptr ? extra->groups : empty.groups,
                                                                extra != nullptr ? extra->policy : empty.policy));
        return true;
    }
    case CmdDelete:
        if (!App::Confirm(window,
                          Format(L"确定要删除本地账户“%ls”吗？\n\n类型：%ls\nSID：%ls\n\n账户及其访问权限将被删除（配置文件目录保留），此操作无法撤消。",
                                 name.c_str(), TypeText(account).c_str(), account.sid.c_str()),
                          L"删除账户")) {
            return true;
        }
        RunOffUiThread(L"删除账户", [name] {
            const Status status = sys::DeleteAccount(name);
            return status.Failed() ? Format(L"无法删除账户“%ls”：%ls%ls", name.c_str(), status.Message().c_str(), ElevationHint().c_str())
                                   : std::wstring();
        });
        return true;
    default:
        return false;
    }
}

void AccountSelfTest(std::wstring& report) {
    const ULONGLONG start = GetTickCount64();
    std::vector<sys::AccountEntry> accounts;
    std::vector<sys::LocalGroup> groups;
    sys::AccountPolicy policy;
    std::wstring note;
    const Status status = sys::QueryAccounts(accounts, groups, policy, note);
    report += Format(L"[accounts] status=%ls count=%u groups=%u time=%ums note=<%ls>\n", status.Hex().c_str(),
                     static_cast<unsigned>(accounts.size()), static_cast<unsigned>(groups.size()),
                     static_cast<unsigned>(GetTickCount64() - start), note.c_str());
    report += Format(L"  policy: min=%u history=%u maxAge=%ud lockout=%u/%us\n", policy.minPasswordLength, policy.passwordHistory,
                     static_cast<unsigned>(policy.maxPasswordAgeSeconds / 86400), policy.lockoutThreshold, policy.lockoutDurationSeconds);
    for (const auto& account : accounts) {
        RiskAccumulator risk;
        EvaluateAccountRisk(account, risk);
        report += Format(L"  %ls | %ls | %ls | flags=0x%X | logons=%u last=%ls pwset=%ls pw=%ls profile=%ls sessions=%u groups=<%ls>%s\n",
                         account.name.c_str(), account.sid.c_str(), StateText(account).c_str(), account.flags,
                         static_cast<unsigned>(account.logonCount), FormatDateTime(account.lastLogon).c_str(),
                         FormatDateTime(account.passwordSet).c_str(), PasswordText(account).c_str(), FormatDateTime(account.profileCreated).c_str(),
                         account.sessions, GroupsText(account, L",").c_str(), risk.Flagged() ? L" | RISK" : L"");
        if (risk.Flagged()) {
            report += Format(L"      RISK(%u) %ls\n", static_cast<unsigned>(risk.Level()), risk.Text().c_str());
        }
    }
    report += AccountWriteTest();
}

}  // namespace wh::views
