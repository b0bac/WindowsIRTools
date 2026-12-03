#include "pch.h"
#include "sys/eventlog.h"

#include <winevt.h>

#include "base/string_util.h"
#include "sys/command.h"
#include "sys/indirect.h"
#include "sys/path_util.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

class EvtHandle {
public:
    EvtHandle() = default;
    explicit EvtHandle(EVT_HANDLE handle) noexcept : handle_(handle) {}
    ~EvtHandle() { Close(); }
    EvtHandle(const EvtHandle&) = delete;
    EvtHandle& operator=(const EvtHandle&) = delete;
    EvtHandle(EvtHandle&& other) noexcept : handle_(other.handle_) { other.handle_ = nullptr; }
    EvtHandle& operator=(EvtHandle&& other) noexcept {
        if (this != &other) {
            Close();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }
    void Close() noexcept {
        if (handle_ != nullptr) {
            EvtClose(handle_);
            handle_ = nullptr;
        }
    }
    EVT_HANDLE Get() const noexcept { return handle_; }
    explicit operator bool() const noexcept { return handle_ != nullptr; }

private:
    EVT_HANDLE handle_ = nullptr;
};

void Raise(EventRecord& rec, EventLevel level, const std::wstring& reason) {
    if (level > rec.level) {
        rec.level = level;
    }
    if (!reason.empty()) {
        if (!rec.riskReason.empty()) {
            rec.riskReason += L"；";
        }
        rec.riskReason += reason;
    }
}

std::wstring UnescapeXml(std::wstring_view raw) {
    std::wstring out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] != L'&') {
            out.push_back(raw[i]);
            continue;
        }
        const size_t semi = raw.find(L';', i + 1);
        if (semi == std::wstring_view::npos || semi - i > 10) {
            out.push_back(raw[i]);
            continue;
        }
        const std::wstring_view ent = raw.substr(i + 1, semi - i - 1);
        if (ent == L"lt") {
            out.push_back(L'<');
        } else if (ent == L"gt") {
            out.push_back(L'>');
        } else if (ent == L"amp") {
            out.push_back(L'&');
        } else if (ent == L"quot") {
            out.push_back(L'"');
        } else if (ent == L"apos") {
            out.push_back(L'\'');
        } else if (!ent.empty() && ent[0] == L'#') {
            uint64_t code = 0;
            const bool hex = ent.size() > 1 && (ent[1] == L'x' || ent[1] == L'X');
            if (ParseUint(ent.substr(hex ? 2 : 1), code, hex ? 16 : 10) && code > 0 && code <= 0xFFFF) {
                out.push_back(static_cast<wchar_t>(code));
            } else {
                out.append(raw.substr(i, semi - i + 1));
            }
        } else {
            out.append(raw.substr(i, semi - i + 1));
        }
        i = semi;
    }
    return out;
}

// Extracts attribute value from a single start tag, e.g. Name='foo' or Name="foo".
std::wstring TagAttr(std::wstring_view tag, std::wstring_view attrName) {
    size_t pos = 0;
    while (pos < tag.size()) {
        pos = tag.find(attrName, pos);
        if (pos == std::wstring_view::npos) {
            return std::wstring();
        }
        const bool boundaryOk = pos > 0 && iswspace(tag[pos - 1]);
        const size_t after = pos + attrName.size();
        if (boundaryOk && after + 1 < tag.size() && tag[after] == L'=' && (tag[after + 1] == L'\'' || tag[after + 1] == L'"')) {
            const wchar_t quote = tag[after + 1];
            const size_t end = tag.find(quote, after + 2);
            if (end != std::wstring_view::npos) {
                return UnescapeXml(tag.substr(after + 2, end - (after + 2)));
            }
        }
        pos = after;
    }
    return std::wstring();
}

// ISO-8601 UTC timestamp "2026-12-02T15:23:02.4119425Z" -> FILETIME.
uint64_t ParseIsoTime(const std::wstring& iso) {
    if (iso.size() < 19) {
        return 0;
    }
    uint64_t y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    const std::wstring_view sv(iso);
    if (!ParseUint(sv.substr(0, 4), y) || !ParseUint(sv.substr(5, 2), mo) || !ParseUint(sv.substr(8, 2), d) ||
        !ParseUint(sv.substr(11, 2), h) || !ParseUint(sv.substr(14, 2), mi) || !ParseUint(sv.substr(17, 2), s)) {
        return 0;
    }
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(y);
    st.wMonth = static_cast<WORD>(mo);
    st.wDay = static_cast<WORD>(d);
    st.wHour = static_cast<WORD>(h);
    st.wMinute = static_cast<WORD>(mi);
    st.wSecond = static_cast<WORD>(s);
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) {
        return 0;
    }
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

std::wstring ElementText(std::wstring_view xml, std::wstring_view tagName) {
    const std::wstring open1 = L"<" + std::wstring(tagName) + L">";
    const std::wstring open2 = L"<" + std::wstring(tagName) + L" ";
    size_t start = xml.find(open1);
    size_t contentStart = 0;
    if (start != std::wstring_view::npos) {
        contentStart = start + open1.size();
    } else {
        start = xml.find(open2);
        if (start == std::wstring_view::npos) {
            return std::wstring();
        }
        const size_t gt = xml.find(L'>', start);
        if (gt == std::wstring_view::npos || (gt > start && xml[gt - 1] == L'/')) {
            return std::wstring();
        }
        contentStart = gt + 1;
    }
    const std::wstring close = L"</" + std::wstring(tagName) + L">";
    const size_t end = xml.find(close, contentStart);
    if (end == std::wstring_view::npos) {
        return std::wstring();
    }
    return UnescapeXml(xml.substr(contentStart, end - contentStart));
}

std::wstring FindStartTag(std::wstring_view xml, std::wstring_view tagName) {
    const std::wstring needle = L"<" + std::wstring(tagName) + L" ";
    const size_t start = xml.find(needle);
    if (start == std::wstring_view::npos) {
        return std::wstring();
    }
    const size_t gt = xml.find(L'>', start);
    return gt == std::wstring_view::npos ? std::wstring() : std::wstring(xml.substr(start, gt - start + 1));
}

struct ParsedXml {
    std::wstring provider;
    uint32_t eventId = 0;
    uint64_t timestamp = 0;
    uint64_t recordId = 0;
    uint32_t processId = 0;
    std::wstring securitySid;
    std::vector<std::pair<std::wstring, std::wstring>> fields;

    std::wstring Field(const wchar_t* name) const {
        for (const auto& kv : fields) {
            if (IEquals(kv.first, name)) {
                return kv.second;
            }
        }
        return std::wstring();
    }
};

ParsedXml ParseEventXml(const std::wstring& xml) {
    ParsedXml out;
    const std::wstring_view sv(xml);

    // <System> section.
    const size_t sysEnd = sv.find(L"</System>");
    const std::wstring_view sysPart = sysEnd == std::wstring_view::npos ? sv : sv.substr(0, sysEnd);
    out.provider = TagAttr(FindStartTag(sysPart, L"Provider"), L"Name");
    uint64_t id = 0;
    if (ParseUint(ElementText(sysPart, L"EventID"), id)) {
        out.eventId = static_cast<uint32_t>(id);
    }
    out.timestamp = ParseIsoTime(TagAttr(FindStartTag(sysPart, L"TimeCreated"), L"SystemTime"));
    ParseUint(ElementText(sysPart, L"EventRecordID"), out.recordId);
    uint64_t pid = 0;
    if (ParseUint(TagAttr(FindStartTag(sysPart, L"Execution"), L"ProcessID"), pid)) {
        out.processId = static_cast<uint32_t>(pid);
    }
    out.securitySid = TagAttr(FindStartTag(sysPart, L"Security"), L"UserID");

    // <EventData>: named <Data Name='...'> or positional <Data>.
    const size_t edStart = sv.find(L"<EventData");
    const size_t edEnd = edStart == std::wstring_view::npos ? std::wstring_view::npos : sv.find(L"</EventData>", edStart);
    if (edStart != std::wstring_view::npos && edEnd != std::wstring_view::npos) {
        const std::wstring_view ed = sv.substr(edStart, edEnd - edStart);
        size_t pos = 0;
        unsigned positional = 0;
        while ((pos = ed.find(L"<Data", pos)) != std::wstring_view::npos) {
            const size_t gt = ed.find(L'>', pos);
            if (gt == std::wstring_view::npos) {
                break;
            }
            const std::wstring_view tag = ed.substr(pos, gt - pos + 1);
            std::wstring name = TagAttr(tag, L"Name");
            if (name.empty()) {
                name = Format(L"Data[%u]", positional++);
            }
            if (gt > pos && ed[gt - 1] == L'/') {
                pos = gt + 1;
                continue;
            }
            const size_t close = ed.find(L"</Data>", gt + 1);
            if (close == std::wstring_view::npos) {
                break;
            }
            std::wstring val = UnescapeXml(ed.substr(gt + 1, close - (gt + 1)));
            if (!val.empty() && val != L"(NULL)" && !IStartsWith(name, L"Unused")) {
                out.fields.emplace_back(std::move(name), std::move(val));
            }
            pos = close + 7;
        }
    }

    // <UserData>: custom wrapper containing leaf <Element>value</Element> children.
    const size_t udStart = sv.find(L"<UserData");
    const size_t udEnd = udStart == std::wstring_view::npos ? std::wstring_view::npos : sv.find(L"</UserData>", udStart);
    if (udStart != std::wstring_view::npos && udEnd != std::wstring_view::npos) {
        const size_t udTagEnd = sv.find(L'>', udStart);
        if (udTagEnd != std::wstring_view::npos && udTagEnd < udEnd) {
            // Skip the inner wrapper start tag (<EventXML ...> / <Operation_...>).
            const size_t wrapStart = sv.find(L'<', udTagEnd + 1);
            const size_t wrapEnd = wrapStart != std::wstring_view::npos ? sv.find(L'>', wrapStart) : std::wstring_view::npos;
            if (wrapEnd != std::wstring_view::npos && wrapEnd < udEnd) {
                size_t pos = wrapEnd + 1;
                while (pos < udEnd) {
                    const size_t open = sv.find(L'<', pos);
                    if (open == std::wstring_view::npos || open >= udEnd) {
                        break;
                    }
                    if (sv[open + 1] == L'/') {
                        pos = sv.find(L'>', open);
                        if (pos == std::wstring_view::npos) {
                            break;
                        }
                        ++pos;
                        continue;
                    }
                    const size_t gt = sv.find(L'>', open);
                    if (gt == std::wstring_view::npos || gt >= udEnd) {
                        break;
                    }
                    if (sv[gt - 1] == L'/') {
                        pos = gt + 1;
                        continue;
                    }
                    size_t nameEnd = open + 1;
                    while (nameEnd < gt && !iswspace(sv[nameEnd])) {
                        ++nameEnd;
                    }
                    const std::wstring_view tagName = sv.substr(open + 1, nameEnd - (open + 1));
                    const std::wstring closeTag = L"</" + std::wstring(tagName) + L">";
                    const size_t close = sv.find(closeTag, gt + 1);
                    if (close == std::wstring_view::npos || close > udEnd) {
                        pos = gt + 1;
                        continue;
                    }
                    const std::wstring_view inner = sv.substr(gt + 1, close - (gt + 1));
                    // Only store leaf text elements (skip nested wrapper tags).
                    if (inner.find(L'<') == std::wstring_view::npos) {
                        std::wstring val = UnescapeXml(inner);
                        if (!val.empty()) {
                            out.fields.emplace_back(std::wstring(tagName), std::move(val));
                        }
                    }
                    pos = close + closeTag.size();
                }
            }
        }
    }
    return out;
}

std::wstring RenderXml(EVT_HANDLE event) {
    DWORD used = 0, props = 0;
    EvtRender(nullptr, event, EvtRenderEventXml, 0, nullptr, &used, &props);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || used == 0) {
        return std::wstring();
    }
    std::vector<wchar_t> buffer(used / sizeof(wchar_t) + 1);
    if (!EvtRender(nullptr, event, EvtRenderEventXml, used, buffer.data(), &used, &props)) {
        return std::wstring();
    }
    return buffer.data();
}

std::wstring CompactSnippet(const std::wstring& raw, size_t maxLen = 180) {
    std::wstring out;
    out.reserve((std::min)(raw.size(), maxLen + 8));
    bool lastSpace = false;
    for (wchar_t c : raw) {
        if (c == L'\r' || c == L'\n' || c == L'\t') {
            c = L' ';
        }
        if (c == L' ') {
            if (lastSpace || out.empty()) {
                continue;
            }
            lastSpace = true;
        } else {
            lastSpace = false;
        }
        out.push_back(c);
        if (out.size() >= maxLen) {
            out += L"…";
            break;
        }
    }
    return out;
}

bool IsRemoteAddress(const std::wstring& ip) {
    if (ip.empty() || ip == L"-" || ip == L"本地" || IEquals(ip, L"LOCAL") || ip == L"127.0.0.1" || ip == L"::1" || ip == L"0.0.0.0" ||
        ip == L"::") {
        return false;
    }
    return true;
}

std::wstring CleanWin32Path(const std::wstring& raw) {
    std::wstring path = Trim(raw);
    if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"') {
        path = path.substr(1, path.size() - 2);
    }
    if (IStartsWith(path, L"\\??\\") || IStartsWith(path, L"\\\\?\\")) {
        path.erase(0, 4);
    }
    return path;
}

// Lightweight script/command threat patterns for PowerShell / 4688 / 7045.
void EvaluateScriptThreat(EventRecord& rec, const std::wstring& text) {
    struct Rule {
        const wchar_t* needle;
        EventLevel level;
        const wchar_t* reason;
    };
    static const Rule kRules[] = {
        {L"amsiutils", EventLevel::High, L"疑似 AMSI 绕过代码"},
        {L"amsiinitfailed", EventLevel::High, L"疑似 AMSI 绕过代码"},
        {L"amsiscanbuffer", EventLevel::High, L"疑似 AMSI 内存补丁"},
        {L"mimikatz", EventLevel::High, L"包含 Mimikatz 凭据窃取关键字"},
        {L"invoke-mimikatz", EventLevel::High, L"包含 Mimikatz 凭据窃取关键字"},
        {L"sekurlsa", EventLevel::High, L"包含凭据转储关键字 (sekurlsa)"},
        {L"add-mppreference", EventLevel::High, L"尝试修改 Defender 排除项"},
        {L"set-mppreference", EventLevel::High, L"尝试修改 Defender 防护配置"},
        {L"disablerealtimemonitoring", EventLevel::High, L"尝试关闭 Defender 实时保护"},
        {L"virtualalloc", EventLevel::High, L"申请可执行内存（常见于 Shellcode 注入）"},
        {L"frombase64string", EventLevel::Medium, L"解码 Base64 载荷"},
        {L"downloadstring", EventLevel::High, L"从网络下载并执行远程脚本 (DownloadString)"},
        {L"downloadfile", EventLevel::Medium, L"从网络下载文件 (DownloadFile)"},
        {L"reflection.assembly", EventLevel::Medium, L"通过 .NET 反射在内存中加载程序集"},
        {L" -enc ", EventLevel::High, L"使用编码命令 (-EncodedCommand)"},
        {L" -encodedcommand ", EventLevel::High, L"使用编码命令 (-EncodedCommand)"},
        {L" -w hidden", EventLevel::Medium, L"隐藏窗口运行 PowerShell"},
        {L" -windowstyle hidden", EventLevel::Medium, L"隐藏窗口运行 PowerShell"},
        {L"iex(", EventLevel::Medium, L"动态执行表达式 (IEX)"},
        {L"iex (", EventLevel::Medium, L"动态执行表达式 (IEX)"},
        {L"invoke-expression", EventLevel::Medium, L"动态执行表达式 (Invoke-Expression)"},
        {L"certutil", EventLevel::Medium, L"调用 certutil（常用于下载或解码载荷）"},
        {L"vssadmin delete shadows", EventLevel::High, L"删除卷影副本（勒索软件常见行为）"},
        {L"wbadmin delete catalog", EventLevel::High, L"删除系统备份目录（勒索软件常见行为）"},
        {L"bcdedit /set", EventLevel::Medium, L"修改系统启动配置 (bcdedit)"},
        {L"wevtutil cl", EventLevel::High, L"尝试清除 Windows 事件日志"},
    };
    const std::wstring lower = ToLower(text);
    for (const auto& rule : kRules) {
        if (lower.find(rule.needle) != std::wstring::npos) {
            Raise(rec, rule.level, rule.reason);
        }
    }
}

std::wstring LogonTypeName(const std::wstring& code) {
    if (code == L"2") return L"交互登录 (2)";
    if (code == L"3") return L"网络登录 (3)";
    if (code == L"4") return L"批处理 (4)";
    if (code == L"5") return L"服务 (5)";
    if (code == L"7") return L"解锁 (7)";
    if (code == L"8") return L"网络明文 (8)";
    if (code == L"9") return L"新凭据 (9)";
    if (code == L"10") return L"远程桌面 RDP (10)";
    if (code == L"11") return L"缓存交互 (11)";
    return code;
}

bool IsMicrosoftUrl(const std::wstring& url) {
    static const wchar_t* const kDomains[] = {
        L".microsoft.com/",       L".windowsupdate.com/", L".msedge.net/",      L".windows.com/",
        L".live.com/",            L".bing.com/",          L".office.com/",      L".office365.com/",
        L".skype.com/",           L".msn.com/",           L".visualstudio.com/", L".digicert.com/",
    };
    const std::wstring lower = ToLower(url);
    for (const wchar_t* d : kDomains) {
        if (lower.find(d) != std::wstring::npos) {
            return true;
        }
    }
    return false;
}

bool IsSecurityServiceName(const std::wstring& name) {
    static const wchar_t* const kNames[] = {
        L"windefend", L"mpssvc", L"eventlog", L"bfe", L"wscsvc", L"sense", L"securityhealthservice", L"wdnissvc", L"mdcoresvc",
    };
    for (const wchar_t* svc : kNames) {
        if (IEquals(name, svc)) {
            return true;
        }
    }
    return false;
}

std::wstring BuildXPath(const wchar_t* filterExpr, uint32_t days) {
    if (days == 0) {
        return Format(L"*[System[%ls]]", filterExpr);
    }
    const uint64_t ms = static_cast<uint64_t>(days) * 86400ULL * 1000ULL;
    return Format(L"*[System[(%ls) and TimeCreated[timediff(@SystemTime) <= %llu]]]", filterExpr, ms);
}

// Per-channel builder; returns false to drop routine noise.
using RecordBuilder = bool (*)(const ParsedXml& px, EventRecord& rec);

bool BuildSecurity(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"Security";
    const std::wstring targetUser = px.Field(L"TargetUserName");
    const std::wstring targetDomain = px.Field(L"TargetDomainName");
    const std::wstring subjectUser = px.Field(L"SubjectUserName");
    const std::wstring fullTarget =
        targetDomain.empty() || targetDomain == L"-" ? targetUser : targetDomain + L"\\" + targetUser;
    rec.user = !fullTarget.empty() && fullTarget != L"-" ? fullTarget : subjectUser;
    const std::wstring ip = px.Field(L"IpAddress");
    if (IsRemoteAddress(ip)) {
        rec.sourceIp = ip;
    }

    switch (px.eventId) {
    case 4624: {
        const std::wstring lt = px.Field(L"LogonType");
        if (lt != L"2" && lt != L"3" && lt != L"7" && lt != L"8" && lt != L"10" && lt != L"11") {
            return false;  // skip service (5) / system (0) chatter
        }
        if (IEquals(targetUser, L"ANONYMOUS LOGON") || IEquals(targetUser, L"SYSTEM") || IStartsWith(targetUser, L"DWM-") ||
            IStartsWith(targetUser, L"UMFD-") || (!targetUser.empty() && targetUser.back() == L'$')) {
            return false;
        }
        rec.category = L"登录与远程";
        rec.eventName = L"账户登录成功";
        rec.summary = Format(L"%ls — %ls%ls", rec.user.c_str(), LogonTypeName(lt).c_str(),
                             rec.sourceIp.empty() ? L"" : (L"，来源 " + rec.sourceIp).c_str());
        if (lt == L"10") {
            Raise(rec, EventLevel::Medium, L"远程桌面 (RDP) 登录成功，请确认是否为本人操作");
        } else if (lt == L"8") {
            Raise(rec, EventLevel::Medium, L"网络明文凭据登录 (LogonType 8)");
        } else if (lt == L"3" && !rec.sourceIp.empty()) {
            Raise(rec, EventLevel::Low, L"来自远程 IP 的网络登录 (SMB / WinRM / RPC)");
        }
        return true;
    }
    case 4625: {
        rec.category = L"登录与远程";
        rec.eventName = L"账户登录失败";
        const std::wstring lt = px.Field(L"LogonType");
        const std::wstring subStatus = px.Field(L"SubStatus");
        rec.summary = Format(L"%ls — %ls%ls（状态 %ls）", rec.user.c_str(), LogonTypeName(lt).c_str(),
                             rec.sourceIp.empty() ? L"" : (L"，来源 " + rec.sourceIp).c_str(), subStatus.c_str());
        Raise(rec, EventLevel::Low, L"登录认证失败");
        return true;
    }
    case 4648: {
        const std::wstring proc = px.Field(L"ProcessName");
        if (IEndsWith(proc, L"\\winlogon.exe") || IEndsWith(proc, L"\\lsass.exe") || IEndsWith(proc, L"\\svchost.exe")) {
            return false;
        }
        rec.category = L"登录与远程";
        rec.eventName = L"使用显式凭据登录";
        rec.summary = Format(L"%ls 使用凭据 %ls（目标服务器 %ls，进程 %ls）", subjectUser.c_str(), fullTarget.c_str(),
                             px.Field(L"TargetServerName").c_str(), paths::FileName(proc).c_str());
        rec.targetPath = proc;
        Raise(rec, EventLevel::Low, L"使用显式凭据启动进程或横向连接");
        return true;
    }
    case 4672: {
        const std::wstring su = subjectUser;
        if (su.empty() || IEquals(su, L"SYSTEM") || IEquals(su, L"LOCAL SERVICE") || IEquals(su, L"NETWORK SERVICE") ||
            IStartsWith(su, L"DWM-") || IStartsWith(su, L"UMFD-") || su.back() == L'$') {
            return false;
        }
        rec.category = L"账户与权限";
        rec.eventName = L"分配管理员特权";
        rec.user = su;
        rec.summary = Format(L"账户 %ls 登录时获得了管理员特权", su.c_str());
        return true;
    }
    case 4688: {
        const std::wstring proc = px.Field(L"NewProcessName");
        const std::wstring cmd = px.Field(L"CommandLine");
        rec.category = L"进程与下载";
        rec.eventName = L"新进程创建";
        rec.user = subjectUser;
        rec.targetPath = proc;
        rec.summary = cmd.empty() ? proc : CompactSnippet(cmd, 200);
        if (!cmd.empty()) {
            EvaluateScriptThreat(rec, cmd);
        }
        if (paths::IsUserWritableLocation(proc) && (IContains(proc, L"\\temp\\") || IContains(proc, L"\\users\\public\\"))) {
            Raise(rec, EventLevel::Medium, L"从临时或公共目录启动进程");
        }
        return true;
    }
    case 4697: {
        const std::wstring svc = px.Field(L"ServiceName");
        const std::wstring file = px.Field(L"ServiceFileName");
        rec.category = L"服务与持久化";
        rec.eventName = L"安装新服务 (安全日志)";
        rec.user = subjectUser;
        rec.targetPath = CleanWin32Path(file);
        rec.summary = Format(L"%ls → %ls", svc.c_str(), file.c_str());
        EvaluateScriptThreat(rec, file);
        if (paths::IsUserWritableLocation(rec.targetPath)) {
            Raise(rec, EventLevel::Medium, L"新服务指向用户可写目录");
        }
        return true;
    }
    case 4698:
    case 4702: {
        rec.category = L"服务与持久化";
        rec.eventName = px.eventId == 4698 ? L"创建计划任务" : L"更新计划任务";
        rec.user = subjectUser;
        rec.summary = px.Field(L"TaskName");
        EvaluateScriptThreat(rec, px.Field(L"TaskContent"));
        Raise(rec, EventLevel::Low, L"计划任务变更，请核对任务内容");
        return true;
    }
    case 4719:
        rec.category = L"日志与系统";
        rec.eventName = L"系统审核策略被修改";
        rec.user = subjectUser;
        rec.summary = Format(L"%ls 修改了 %ls（%ls）", subjectUser.c_str(), px.Field(L"SubcategoryGuid").c_str(),
                             px.Field(L"AuditPolicyChanges").c_str());
        Raise(rec, EventLevel::High, L"系统审核策略被更改，可能是攻击者试图关闭审计");
        return true;
    case 4720:
        rec.category = L"账户与权限";
        rec.eventName = L"新建本地账户";
        rec.summary = Format(L"%ls 创建了账户 %ls", subjectUser.c_str(), targetUser.c_str());
        Raise(rec, EventLevel::High, L"新建本地账户，请核对是否为后门账号");
        return true;
    case 4722:
        rec.category = L"账户与权限";
        rec.eventName = L"启用本地账户";
        rec.summary = Format(L"%ls 启用了账户 %ls", subjectUser.c_str(), targetUser.c_str());
        Raise(rec, EventLevel::Medium, L"本地账户被重新启用");
        return true;
    case 4724:
        rec.category = L"账户与权限";
        rec.eventName = L"重设账户密码";
        rec.summary = Format(L"%ls 尝试重设账户 %ls 的密码", subjectUser.c_str(), targetUser.c_str());
        Raise(rec, EventLevel::Medium, L"账户密码被重设");
        return true;
    case 4726:
        rec.category = L"账户与权限";
        rec.eventName = L"删除本地账户";
        rec.summary = Format(L"%ls 删除了账户 %ls", subjectUser.c_str(), targetUser.c_str());
        Raise(rec, EventLevel::Low, L"本地账户被删除");
        return true;
    case 4728:
    case 4732:
    case 4756: {
        rec.category = L"账户与权限";
        rec.eventName = L"将成员加入安全组";
        const std::wstring group = targetUser;
        const std::wstring member = px.Field(L"MemberName");
        const std::wstring memberSid = px.Field(L"MemberSid");
        const std::wstring who = !member.empty() && member != L"-" ? member : AccountFromSidString(memberSid);
        rec.summary = Format(L"%ls 将 %ls 加入组 %ls", subjectUser.c_str(), who.empty() ? memberSid.c_str() : who.c_str(), group.c_str());
        const bool privileged = IEquals(group, L"Administrators") || IEquals(group, L"Remote Desktop Users") ||
                                IEquals(group, L"Remote Management Users") || IEquals(group, L"Domain Admins");
        Raise(rec, privileged ? EventLevel::High : EventLevel::Medium,
              privileged ? L"将账户加入高权限或远程登录组，请立即核对" : L"安全组成员变更");
        return true;
    }
    case 1102:
        rec.category = L"日志与系统";
        rec.eventName = L"安全审计日志被清除";
        rec.user = subjectUser;
        rec.summary = Format(L"账户 %ls 清除了安全日志 (Security)", subjectUser.c_str());
        Raise(rec, EventLevel::High, L"安全日志被手动清除，可能是攻击者销毁入侵痕迹");
        return true;
    default: return false;
    }
}

bool BuildSystem(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"System";
    switch (px.eventId) {
    case 7045: {
        const std::wstring name = px.Field(L"ServiceName");
        const std::wstring image = px.Field(L"ImagePath");
        const std::wstring svcType = px.Field(L"ServiceType");
        const std::wstring account = px.Field(L"AccountName");
        rec.category = L"服务与持久化";
        rec.eventName = L"安装新服务";
        rec.summary = Format(L"%ls → %ls（%ls）", name.c_str(), image.c_str(), svcType.c_str());
        if (!account.empty()) {
            rec.user = account;
        }
        std::wstring prog, args;
        if (SplitCommandLine(CleanWin32Path(image), prog, args) && !prog.empty()) {
            rec.targetPath = prog;
        } else {
            rec.targetPath = CleanWin32Path(image);
        }
        EvaluateScriptThreat(rec, image);
        if (!rec.targetPath.empty() && (IContains(rec.targetPath, L"\\temp\\") || IContains(rec.targetPath, L"\\users\\public\\"))) {
            Raise(rec, EventLevel::High, L"新服务指向临时或公共目录");
        } else if (!rec.targetPath.empty() && paths::IsUserWritableLocation(rec.targetPath)) {
            Raise(rec, EventLevel::Medium, L"新服务指向用户可写目录");
        }
        if (IContains(svcType, L"内核") || IContains(svcType, L"kernel")) {
            Raise(rec, EventLevel::Low, L"安装了新的内核模式驱动程序");
        }
        return true;
    }
    case 7040: {
        const std::wstring svcDisplay = px.Field(L"param1");
        const std::wstring fromState = px.Field(L"param2");
        const std::wstring toState = px.Field(L"param3");
        const std::wstring svcName = px.Field(L"param4");
        // Drop noisy automatic OS start-type flips.
        if (IEquals(svcName, L"BITS") || IEquals(svcName, L"TrustedInstaller") || IEquals(svcName, L"UsoSvc") ||
            IEquals(svcName, L"WaaSMedicSvc") || IEquals(svcName, L"DoSvc") || IStartsWith(svcName, L"McAfee Scheduled Task")) {
            return false;
        }
        const bool securitySvc = IsSecurityServiceName(svcName);
        const bool disabled = IContains(toState, L"禁用") || IContains(toState, L"disabled");
        const bool remoteSvc = IEquals(svcName, L"TermService") || IEquals(svcName, L"WinRM") || IEquals(svcName, L"sshd") ||
                               IEquals(svcName, L"RemoteRegistry");
        if (!securitySvc && !remoteSvc) {
            return false;  // only keep IR-relevant service startup changes
        }
        rec.category = L"服务与持久化";
        rec.eventName = L"关键服务启动类型变更";
        rec.summary = Format(L"%ls (%ls)：%ls → %ls", svcDisplay.c_str(), svcName.c_str(), fromState.c_str(), toState.c_str());
        if (securitySvc && disabled) {
            Raise(rec, EventLevel::High, L"安全防护或日志服务被禁用");
        } else if (remoteSvc && !disabled) {
            Raise(rec, EventLevel::Medium, L"远程管理服务被启用或改为自动启动");
        } else {
            Raise(rec, EventLevel::Low, L"关键服务启动类型被修改");
        }
        return true;
    }
    case 104: {
        if (!IEquals(px.provider, L"Microsoft-Windows-Eventlog")) {
            return false;
        }
        rec.category = L"日志与系统";
        rec.eventName = L"事件日志被清除";
        const std::wstring clearedChannel = px.Field(L"Channel");
        const std::wstring who = px.Field(L"SubjectUserName");
        if (!who.empty()) {
            rec.user = who;
        }
        rec.summary = Format(L"日志“%ls”被 %ls 清除", clearedChannel.c_str(), rec.user.c_str());
        Raise(rec, EventLevel::High, L"事件日志被手动清除，可能是攻击者抹除痕迹");
        return true;
    }
    case 6005:
    case 6006:
    case 6008:
        if (!IEquals(px.provider, L"EventLog")) {
            return false;
        }
        rec.category = L"日志与系统";
        rec.eventName = px.eventId == 6005 ? L"事件日志服务启动（开机）" : px.eventId == 6006 ? L"事件日志服务停止（关机）" : L"系统曾意外关机";
        rec.summary = rec.eventName;
        if (px.eventId == 6008) {
            Raise(rec, EventLevel::Low, L"上次系统未正常关闭（蓝屏、断电或强制重启）");
        }
        return true;
    case 1074:
        if (!IEquals(px.provider, L"User32")) {
            return false;
        }
        rec.category = L"日志与系统";
        rec.eventName = L"计划重启或关机";
        rec.summary = Format(L"进程 %ls 发起 %ls（原因：%ls）", px.Field(L"param1").c_str(), px.Field(L"param5").c_str(),
                             px.Field(L"param3").c_str());
        if (!px.Field(L"param7").empty()) {
            rec.user = px.Field(L"param7");
        }
        return true;
    case 1: {
        if (!IEquals(px.provider, L"Microsoft-Windows-Kernel-General")) {
            return false;
        }
        // Reason 2 is resuming from sleep/hibernate (RTC jump); only real time changes matter.
        if (px.Field(L"Reason") == L"2") {
            return false;
        }
        const uint64_t oldT = ParseIsoTime(px.Field(L"OldTime"));
        const uint64_t newT = ParseIsoTime(px.Field(L"NewTime"));
        const uint64_t diffSec = (oldT > newT ? oldT - newT : newT - oldT) / 10000000ULL;
        if (diffSec < 600) {
            return false;  // ignore routine NTP clock sync (< 10 minutes)
        }
        rec.category = L"日志与系统";
        rec.eventName = L"系统时间被大幅修改";
        rec.summary = Format(L"从 %ls 跳变到 %ls（相差 %llu 分钟）", FormatDateTime(oldT).c_str(), FormatDateTime(newT).c_str(),
                             diffSec / 60);
        Raise(rec, EventLevel::Medium, L"系统时间发生大幅跳变，需排查是否有人篡改时间绕过证书或日志关联");
        return true;
    }
    default: return false;
    }
}

bool BuildDefender(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"Defender";
    rec.category = L"防护与告警";
    switch (px.eventId) {
    case 1116:
    case 1117:
    case 1118:
    case 1119: {
        const std::wstring threat = px.Field(L"Threat Name");
        const std::wstring path = px.Field(L"Path");
        const std::wstring action = px.Field(L"Action Name");
        const std::wstring user = px.Field(L"Detection User");
        if (!user.empty()) {
            rec.user = user;
        }
        rec.eventName = px.eventId == 1116   ? L"Defender 检测到威胁"
                        : px.eventId == 1117 ? L"Defender 已处置威胁"
                                             : L"Defender 处置威胁失败";
        rec.summary = Format(L"%ls%ls | %ls", threat.c_str(), action.empty() ? L"" : (L"（" + action + L"）").c_str(),
                             CompactSnippet(path, 140).c_str());
        if (IStartsWith(path, L"file:_")) {
            rec.targetPath = path.substr(6);
        }
        Raise(rec, px.eventId == 1117 ? EventLevel::Medium : EventLevel::High,
              px.eventId == 1117 ? L"Defender 对检测到的威胁采取了隔离或清除动作" : L"Defender 触发恶意软件告警，请核对来源路径");
        return true;
    }
    case 5001:
    case 5010:
    case 5012:
        rec.eventName = px.eventId == 5001 ? L"Defender 实时保护已关闭" : L"Defender 扫描功能已禁用";
        rec.summary = rec.eventName;
        Raise(rec, EventLevel::High, L"杀毒防护功能被关闭，常见于攻击者免杀落地前");
        return true;
    case 5007: {
        const std::wstring newVal = px.Field(L"New Value");
        const std::wstring oldVal = px.Field(L"Old Value");
        const std::wstring lower = ToLower(newVal + L" " + oldVal);
        const bool interesting = lower.find(L"exclusion") != std::wstring::npos ||
                                 lower.find(L"disablerealtimemonitoring") != std::wstring::npos ||
                                 lower.find(L"disablebehaviormonitoring") != std::wstring::npos ||
                                 lower.find(L"disableioavprotection") != std::wstring::npos ||
                                 lower.find(L"disablescriptscanning") != std::wstring::npos ||
                                 lower.find(L"disableantispyware") != std::wstring::npos ||
                                 lower.find(L"disableantivirus") != std::wstring::npos ||
                                 lower.find(L"tamperprotection") != std::wstring::npos ||
                                 lower.find(L"puaprotection") != std::wstring::npos;
        if (!interesting) {
            return false;  // drop UX / signature / scan timestamp noise
        }
        rec.eventName = L"Defender 安全配置变更";
        rec.summary = CompactSnippet(newVal.empty() ? oldVal : newVal, 180);
        const bool weakened = lower.find(L"exclusion") != std::wstring::npos || IContains(newVal, L"= 0x1");
        Raise(rec, weakened ? EventLevel::High : EventLevel::Low,
              lower.find(L"exclusion") != std::wstring::npos ? L"Defender 排除列表被修改" : L"Defender 关键防护开关发生变化");
        return true;
    }
    default: return false;
    }
}

bool BuildPowerShellOp(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"PowerShell/Op";
    rec.category = L"PowerShell";
    if (px.eventId == 4104) {
        const std::wstring script = px.Field(L"ScriptBlockText");
        if (script.empty()) {
            return false;
        }
        // Skip Windows' own CIM module auto-generated CmdletAdapter wrappers (including continuation fragments).
        if (IContains(script, L"CimCmdletAdapter") || IContains(script, L"$__cmdletization_") ||
            IContains(script, L"Microsoft.PowerShell.Cmdletization.")) {
            return false;
        }
        rec.eventName = L"PowerShell 脚本块执行";
        rec.summary = CompactSnippet(script, 180);
        rec.targetPath = px.Field(L"Path");
        EvaluateScriptThreat(rec, script);
        return true;
    }
    if (px.eventId == 4103) {
        const std::wstring payload = px.Field(L"Payload");
        const std::wstring context = px.Field(L"ContextInfo");
        rec.eventName = L"PowerShell 命令管道";
        rec.summary = CompactSnippet(payload.empty() ? context : payload, 180);
        EvaluateScriptThreat(rec, payload + L" " + context);
        return true;
    }
    return false;
}

bool BuildPowerShellClassic(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"PowerShell";
    rec.category = L"PowerShell";
    const std::wstring blob = px.Field(L"Data[2]");
    if (blob.empty()) {
        return false;
    }
    // Extract HostApplication=... (may span lines until \tEngineVersion=).
    const size_t ha = IFind(blob, L"HostApplication=");
    if (ha == std::wstring::npos) {
        return false;
    }
    const size_t valStart = ha + 16;
    size_t valEnd = IFind(blob, L"\tEngineVersion=");
    if (valEnd == std::wstring::npos || valEnd < valStart) {
        valEnd = blob.find(L'\n', valStart);
    }
    const std::wstring hostApp = Trim(valEnd == std::wstring::npos ? blob.substr(valStart) : blob.substr(valStart, valEnd - valStart));
    if (hostApp.empty()) {
        return false;
    }
    // Skip bare interactive shells with no command-line arguments.
    const std::wstring lower = ToLower(hostApp);
    if (IEndsWith(lower, L"powershell.exe") || IEndsWith(lower, L"powershell.exe\"")) {
        return false;
    }
    rec.eventName = px.eventId == 400 ? L"PowerShell 引擎启动" : L"PowerShell 管道执行";
    rec.summary = CompactSnippet(hostApp, 180);
    EvaluateScriptThreat(rec, hostApp);
    return true;
}

bool BuildWmi(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"WMI-Activity";
    rec.category = L"服务与持久化";
    const std::wstring user = px.Field(L"User");
    if (!user.empty()) {
        rec.user = user;
    }
    switch (px.eventId) {
    case 5861:
        rec.eventName = L"创建永久 WMI 事件消费者";
        rec.summary = CompactSnippet(px.Field(L"Namespace") + L" | " + px.Field(L"Consumer") + L" | " + px.Field(L"ESS"), 180);
        Raise(rec, EventLevel::High, L"创建了永久 WMI 事件订阅（典型的无文件持久化手法）");
        return true;
    case 5860: {
        const std::wstring query = px.Field(L"Query");
        rec.eventName = L"临时 WMI 事件订阅";
        rec.summary = Format(L"%ls：%ls", px.Field(L"NamespaceName").c_str(), CompactSnippet(query, 140).c_str());
        if (IContains(query, L"Win32_ProcessStartTrace") && !IEquals(user, L"NT AUTHORITY\\SYSTEM")) {
            Raise(rec, EventLevel::Low, L"非 SYSTEM 账户注册了进程启动 WMI 监听");
        }
        return true;
    }
    case 5857: {
        const std::wstring path = ExpandEnvironment(CleanWin32Path(px.Field(L"ProviderPath")));
        if (path.empty() || paths::IsUnder(path, paths::SystemDirectory()) ||
            paths::IsUnder(path, paths::WindowsDirectory() + L"\\SysWOW64") ||
            paths::IsUnder(path, paths::ProgramDataDirectory() + L"\\Microsoft\\Windows Defender\\Platform")) {
            return false;  // skip built-in system and Defender WMI provider loads
        }
        rec.eventName = L"加载非系统 WMI 提供程序";
        rec.targetPath = path;
        rec.summary = Format(L"%ls → %ls", px.Field(L"ProviderName").c_str(), path.c_str());
        if (IContains(path, L"\\temp\\") || IContains(path, L"\\users\\public\\") ||
            (paths::IsUserWritableLocation(path) && !paths::IsUnder(path, paths::ProgramDataDirectory() + L"\\Microsoft"))) {
            Raise(rec, EventLevel::High, L"WMI 提供程序 DLL 位于用户可写目录");
        } else if (!paths::IsSystemOwned(path)) {
            Raise(rec, EventLevel::Low, L"非系统目录的 WMI 提供程序");
        }
        return true;
    }
    default: return false;
    }
}

bool BuildTaskScheduler(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"TaskScheduler";
    rec.category = L"服务与持久化";
    const std::wstring task = px.Field(L"TaskName");
    const std::wstring user = px.Field(L"UserContext");
    if (!user.empty()) {
        rec.user = user;
    }
    if (IStartsWith(task, L"\\Microsoft\\Windows\\")) {
        return false;  // skip built-in OS maintenance tasks
    }
    rec.eventName = px.eventId == 106 ? L"注册新计划任务" : px.eventId == 140 ? L"更新计划任务" : L"删除计划任务";
    rec.summary = task;
    if (px.eventId == 106 || px.eventId == 140) {
        Raise(rec, EventLevel::Low, L"非系统路径的计划任务变更");
    }
    return true;
}

bool BuildRdpLocal(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"RDP/LocalSession";
    rec.category = L"登录与远程";
    const std::wstring user = px.Field(L"User");
    const std::wstring addr = px.Field(L"Address");
    const std::wstring sid = px.Field(L"SessionID");
    if (!user.empty()) {
        rec.user = user;
    }
    if (IsRemoteAddress(addr)) {
        rec.sourceIp = addr;
    }
    rec.eventName = px.eventId == 21   ? L"终端会话登录"
                    : px.eventId == 23 ? L"终端会话注销"
                    : px.eventId == 24 ? L"终端会话断开"
                                       : L"终端会话重连";
    rec.summary = Format(L"%ls（会话 %ls%ls）", rec.user.c_str(), sid.c_str(),
                         addr.empty() ? L"" : (L"，来源 " + addr).c_str());
    if (!rec.sourceIp.empty() && (px.eventId == 21 || px.eventId == 25)) {
        Raise(rec, EventLevel::Medium, L"来自远程 IP 的桌面会话登录/重连，请确认是否为本人操作");
    }
    return true;
}

bool BuildRdpRemote(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"RDP/RemoteConn";
    rec.category = L"登录与远程";
    const std::wstring user = px.Field(L"Param1");
    const std::wstring domain = px.Field(L"Param2");
    const std::wstring ip = px.Field(L"Param3");
    rec.user = domain.empty() ? user : domain + L"\\" + user;
    if (IsRemoteAddress(ip)) {
        rec.sourceIp = ip;
    }
    rec.eventName = L"RDP 远程认证成功";
    rec.summary = Format(L"%ls 从 %ls 通过 RDP 认证", rec.user.c_str(), ip.c_str());
    Raise(rec, EventLevel::Medium, L"远程桌面认证成功，请核对来源 IP");
    return true;
}

bool BuildBits(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"BITS";
    rec.category = L"进程与下载";
    const std::wstring url = px.Field(L"url");
    const std::wstring name = px.Field(L"name");
    if (url.empty() || IsMicrosoftUrl(url)) {
        return false;
    }
    rec.eventName = L"BITS 后台下载";
    rec.summary = Format(L"%ls ← %ls", name.c_str(), CompactSnippet(url, 150).c_str());
    const std::wstring lower = ToLower(url);
    if (IContains(lower, L".exe") || IContains(lower, L".dll") || IContains(lower, L".ps1") || IContains(lower, L".bat") ||
        IContains(lower, L".vbs") || IContains(lower, L".hta") || IContains(lower, L".msi")) {
        Raise(rec, EventLevel::Medium, L"BITS 下载可执行文件或脚本（常用于绕过代理或静默落地载荷）");
    }
    return true;
}

bool BuildApplication(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"Application";
    rec.category = L"进程与下载";
    if (!IEquals(px.provider, L"MsiInstaller")) {
        return false;
    }
    if (px.eventId == 1033) {
        rec.eventName = L"MSI 安装/卸载完成";
        rec.summary = Format(L"%ls %ls（发布者：%ls）", px.Field(L"Data[0]").c_str(), px.Field(L"Data[1]").c_str(),
                             px.Field(L"Data[4]").c_str());
        return true;
    }
    if (px.eventId == 1040) {
        const std::wstring path = px.Field(L"Data[0]");
        if (path.empty()) {
            return false;
        }
        rec.eventName = L"开始运行 MSI 安装包";
        rec.summary = path;
        rec.targetPath = path;
        if (IContains(path, L"\\temp\\") || IContains(path, L"\\users\\public\\")) {
            Raise(rec, EventLevel::Low, L"从临时或公共目录运行 MSI 安装包");
        }
        return true;
    }
    return false;
}

bool BuildUsb(const ParsedXml& px, EventRecord& rec) {
    const std::wstring devId = px.Field(L"DeviceInstanceId");
    if (!IStartsWith(devId, L"USBSTOR\\")) {
        return false;
    }
    rec.channel = L"Kernel-PnP";
    rec.category = L"USB 设备";
    rec.eventName = px.eventId == 400 ? L"配置 USB 存储设备" : L"启动 USB 存储设备";
    rec.summary = devId;
    return true;
}

bool BuildSysmon(const ParsedXml& px, EventRecord& rec) {
    rec.channel = L"Sysmon";
    rec.user = px.Field(L"User");
    switch (px.eventId) {
    case 1: {
        rec.category = L"进程与下载";
        rec.eventName = L"Sysmon 进程创建";
        const std::wstring cmd = px.Field(L"CommandLine");
        rec.targetPath = px.Field(L"Image");
        rec.summary = CompactSnippet(cmd.empty() ? rec.targetPath : cmd, 180);
        EvaluateScriptThreat(rec, cmd);
        return rec.level != EventLevel::Ok;  // only surface suspicious Sysmon 1 to avoid flooding
    }
    case 8:
        rec.category = L"进程与下载";
        rec.eventName = L"Sysmon 远程线程注入";
        rec.targetPath = px.Field(L"SourceImage");
        rec.summary = Format(L"%ls → %ls", px.Field(L"SourceImage").c_str(), px.Field(L"TargetImage").c_str());
        Raise(rec, EventLevel::High, L"检测到跨进程创建远程线程 (CreateRemoteThread)");
        return true;
    case 10: {
        const std::wstring target = px.Field(L"TargetImage");
        if (!IEndsWith(target, L"\\lsass.exe")) {
            return false;
        }
        rec.category = L"防护与告警";
        rec.eventName = L"Sysmon 访问 LSASS";
        rec.targetPath = px.Field(L"SourceImage");
        rec.summary = Format(L"%ls 访问 lsass.exe（权限 %ls）", rec.targetPath.c_str(), px.Field(L"GrantedAccess").c_str());
        Raise(rec, EventLevel::High, L"进程读取 lsass.exe 内存，疑似凭据窃取");
        return true;
    }
    case 15:
        rec.category = L"进程与下载";
        rec.eventName = L"Sysmon 文件流创建 (ADS)";
        rec.targetPath = px.Field(L"TargetFilename");
        rec.summary = rec.targetPath;
        Raise(rec, EventLevel::Medium, L"创建了 NTFS 备用数据流 (ADS)");
        return true;
    default: return false;
    }
}

struct ChannelSpec {
    const wchar_t* path;
    const wchar_t* displayName;
    const wchar_t* filterExpr;
    RecordBuilder build;
    bool optional;  // true for channels that may not exist on a machine (e.g. Sysmon)
};

constexpr ChannelSpec kChannels[] = {
    {L"Security", L"Security",
     L"EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672 or EventID=4688 or EventID=4697 or EventID=4698 or "
     L"EventID=4702 or EventID=4719 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4726 or EventID=4728 or "
     L"EventID=4732 or EventID=4756 or EventID=1102",
     BuildSecurity, false},
    {L"System", L"System",
     L"EventID=7045 or EventID=7040 or EventID=104 or EventID=6005 or EventID=6006 or EventID=6008 or EventID=1074 or EventID=1",
     BuildSystem, false},
    {L"Microsoft-Windows-Windows Defender/Operational", L"Defender",
     L"EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012",
     BuildDefender, true},
    {L"Microsoft-Windows-PowerShell/Operational", L"PowerShell/Op", L"EventID=4104 or EventID=4103", BuildPowerShellOp, true},
    {L"Windows PowerShell", L"PowerShell", L"EventID=400 or EventID=800", BuildPowerShellClassic, true},
    {L"Microsoft-Windows-WMI-Activity/Operational", L"WMI-Activity", L"EventID=5861 or EventID=5860 or EventID=5857", BuildWmi, true},
    {L"Microsoft-Windows-TaskScheduler/Operational", L"TaskScheduler", L"EventID=106 or EventID=140 or EventID=141", BuildTaskScheduler, true},
    {L"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", L"RDP/LocalSession",
     L"EventID=21 or EventID=23 or EventID=24 or EventID=25", BuildRdpLocal, true},
    {L"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", L"RDP/RemoteConn", L"EventID=1149", BuildRdpRemote, true},
    {L"Microsoft-Windows-BITS-Client/Operational", L"BITS", L"EventID=59", BuildBits, true},
    {L"Application", L"Application", L"Provider[@Name='MsiInstaller'] and (EventID=1033 or EventID=1040)", BuildApplication, false},
    {L"Microsoft-Windows-Kernel-PnP/Configuration", L"Kernel-PnP", L"EventID=400 or EventID=410", BuildUsb, true},
    {L"Microsoft-Windows-Sysmon/Operational", L"Sysmon", L"EventID=1 or EventID=8 or EventID=10 or EventID=15", BuildSysmon, true},
};

void QueryOneChannel(const ChannelSpec& spec, const EventQueryOptions& options, EventQueryStats& stats, std::vector<EventRecord>& out,
                     CancellationToken& token) {
    const std::wstring xpath = BuildXPath(spec.filterExpr, options.days);
    const EvtHandle query(EvtQuery(nullptr, spec.path, xpath.c_str(), EvtQueryChannelPath | EvtQueryReverseDirection));
    if (!query) {
        const DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            ++stats.channelsAccessDenied;
            stats.deniedChannels.push_back(spec.displayName);
        } else {
            ++stats.channelsMissing;
        }
        return;
    }
    ++stats.channelsQueried;

    // Deduplicate repetitive identical service-install / PowerShell noise per channel.
    std::unordered_map<std::wstring, unsigned> repeatCounts;
    unsigned kept = 0;
    unsigned scanned = 0;
    const unsigned scanLimit = (std::max)(options.maxPerChannel * 8U, 2400U);

    EVT_HANDLE batch[64] = {};
    DWORD returned = 0;
    while (!token.Cancelled() && kept < options.maxPerChannel && scanned < scanLimit) {
        if (!EvtNext(query.Get(), static_cast<DWORD>(std::size(batch)), batch, 2000, 0, &returned) || returned == 0) {
            break;
        }
        for (DWORD i = 0; i < returned; ++i) {
            const EvtHandle ev(batch[i]);
            if (token.Cancelled() || kept >= options.maxPerChannel) {
                continue;  // EvtHandle still closes the rest of the batch cleanly
            }
            ++scanned;
            std::wstring xml = RenderXml(ev.Get());
            if (xml.empty()) {
                continue;
            }
            ParsedXml px = ParseEventXml(xml);
            EventRecord rec;
            rec.timestamp = px.timestamp;
            rec.recordId = px.recordId;
            rec.eventId = px.eventId;
            rec.processId = px.processId;
            rec.fullChannel = spec.path;
            rec.provider = px.provider;
            if (!px.securitySid.empty()) {
                const std::wstring resolved = AccountFromSidString(px.securitySid);
                rec.user = resolved.empty() ? px.securitySid : resolved;
            }
            if (!spec.build(px, rec)) {
                continue;
            }
            // Keep at most 3 identical (eventId, summary) entries per channel unless flagged High,
            // so chatty software (e.g. McAfee reinstalling a subjob service every 15 min) does not
            // crowd out unique events.
            if (rec.level < EventLevel::High) {
                const std::wstring dedupKey = Format(L"%u|%ls", rec.eventId, rec.summary.c_str());
                if (++repeatCounts[dedupKey] > 3) {
                    continue;
                }
            }
            rec.fields = std::move(px.fields);
            rec.xml = std::move(xml);
            out.push_back(std::move(rec));
            ++kept;
        }
    }
}

void CorrelateBruteForce(std::vector<EventRecord>& records) {
    std::unordered_map<std::wstring, unsigned> byIp;
    std::unordered_map<std::wstring, unsigned> byUser;
    for (const auto& rec : records) {
        if (rec.eventId != 4625 || rec.channel != L"Security") {
            continue;
        }
        if (!rec.sourceIp.empty()) {
            ++byIp[rec.sourceIp];
        }
        if (!rec.user.empty()) {
            ++byUser[ToLower(rec.user)];
        }
    }
    for (auto& rec : records) {
        if (rec.eventId != 4625 || rec.channel != L"Security") {
            continue;
        }
        const unsigned ipCount = rec.sourceIp.empty() ? 0 : byIp[rec.sourceIp];
        const unsigned userCount = rec.user.empty() ? 0 : byUser[ToLower(rec.user)];
        if (ipCount >= 5) {
            Raise(rec, EventLevel::High, Format(L"疑似暴力破解：同一来源 IP (%ls) 累计失败 %u 次", rec.sourceIp.c_str(), ipCount));
        } else if (userCount >= 5) {
            Raise(rec, EventLevel::High, Format(L"疑似暴力破解：同一账户累计登录失败 %u 次", userCount));
        }
    }
}

}  // namespace

Status QueryTriageEvents(std::vector<EventRecord>& out, const EventQueryOptions& options, EventQueryStats& stats,
                         CancellationToken& token) {
    out.clear();
    stats = EventQueryStats{};
    for (const auto& spec : kChannels) {
        if (token.Cancelled()) {
            break;
        }
        QueryOneChannel(spec, options, stats, out, token);
    }
    CorrelateBruteForce(out);
    std::stable_sort(out.begin(), out.end(), [](const EventRecord& a, const EventRecord& b) {
        if (a.timestamp != b.timestamp) {
            return a.timestamp > b.timestamp;
        }
        return a.recordId > b.recordId;
    });
    return Status::None();
}

}  // namespace wh::sys
