#include "pch.h"
#include "sys/baseline.h"
#include "sys/baseline_internal.h"

#include <chrono>
#include <future>
#include <ntsecapi.h>
#include <winhttp.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/command.h"
#include "sys/firewall.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "sys/process.h"
#include "sys/sid.h"

namespace wh::sys {

namespace baseline {

// ---- shared helpers ------------------------------------------------------------------------

CheckItem& Builder::Add(int category, const wchar_t* name) {
    out_.emplace_back();
    CheckItem& item = out_.back();
    item.category = CheckCategories()[static_cast<size_t>(category)];
    item.name = name;
    return item;
}

void Builder::Unverified(int category, const wchar_t* name, const wchar_t* why, const wchar_t* value) {
    CheckItem& item = Add(category, name);
    item.unverified = true;
    item.value = value;
    item.advice = why;
}

const ServiceEntry* Context::Service(const wchar_t* name) const {
    for (const auto& service : services) {
        if (IEquals(service.name, name)) {
            return &service;
        }
    }
    return nullptr;
}

std::wstring Context::ProcessName(uint32_t pid) const {
    if (pid == 4) {
        return L"System";
    }
    for (const auto& process : processes) {
        if (reinterpret_cast<ULONG_PTR>(process.pid) == pid) {
            return process.imageName;
        }
    }
    return std::wstring();
}

void Flag(CheckItem& item, CheckLevel level, const std::wstring& text) {
    if (level > item.level) {
        item.level = level;
    }
    if (!item.advice.empty()) {
        item.advice += L"；";
    }
    item.advice += text;
}

void AddField(CheckItem& item, const std::wstring& label, const std::wstring& text) {
    if (!text.empty()) {
        item.details.emplace_back(label, text);
    }
}

bool Read(RegKey& key, const wchar_t* name, uint32_t& value) {
    return key.IsValid() && key.ReadDword(name, value);
}

uint32_t ReadOr(RegKey& key, const wchar_t* name, uint32_t fallback) {
    uint32_t value = 0;
    return Read(key, name, value) ? value : fallback;
}

std::wstring Read(RegKey& key, const wchar_t* name) {
    const auto value = key.IsValid() ? key.ReadExpandedString(name) : std::nullopt;
    return value ? *value : std::wstring();
}

std::wstring DurationText(uint32_t seconds) {
    if (seconds == 0) {
        return L"从不";
    }
    if (seconds % 3600 == 0) {
        return std::to_wstring(seconds / 3600) + L" 小时";
    }
    if (seconds >= 60) {
        return std::to_wstring(seconds / 60) + L" 分钟";
    }
    return std::to_wstring(seconds) + L" 秒";
}

std::wstring ProcessText(const Context& cx, uint32_t pid) {
    std::wstring name = cx.ProcessName(pid);
    if (name.empty()) {
        const std::wstring path = ImagePathOf(pid);
        if (!path.empty()) {
            name = paths::FileName(path);
        }
    }
    return name.empty() ? Format(L"PID %u", pid) : Format(L"%ls (PID %u)", name.c_str(), pid);
}

std::wstring ImagePathOf(uint32_t pid) {
    const UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    wchar_t buffer[1024];
    DWORD size = static_cast<DWORD>(std::size(buffer));
    if (!process || !QueryFullProcessImageNameW(process.Get(), 0, buffer, &size)) {
        return std::wstring();
    }
    return std::wstring(buffer, size);
}

std::wstring Join(const std::vector<std::wstring>& parts, const wchar_t* separator) {
    std::wstring text;
    for (const auto& part : parts) {
        if (!text.empty()) {
            text += separator;
        }
        text += part;
    }
    return text;
}

// Where servicing keeps a record of every package the system ever installed.
constexpr wchar_t kCbsPackages[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";

uint64_t Now() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

bool PackageInstalled(const wchar_t* prefix, uint64_t* installed) {
    RegKey root;
    if (root.Open(HKEY_LOCAL_MACHINE, kCbsPackages).Failed()) {
        return false;
    }
    bool found = false;
    for (const auto& name : root.SubKeyNames()) {
        if (!IStartsWith(name, prefix)) {
            continue;
        }
        RegKey package;
        if (package.Open(root.Get(), name.c_str()).Failed() || ReadOr(package, L"CurrentState", 0) != 0x70) {
            continue;  // 0x70 installed, 0x50 superseded, 0x40 removed
        }
        found = true;
        uint32_t high = 0, low = 0;
        if (installed != nullptr && Read(package, L"InstallTimeHigh", high) && Read(package, L"InstallTimeLow", low)) {
            *installed = (std::max)(*installed, (static_cast<uint64_t>(high) << 32) | low);
        }
    }
    return found;
}

namespace {

constexpr DWORD kProtectionBudgetMs = 8000;
constexpr uint64_t kWeek = 7ull * 24 * 60 * 60 * 10000000;  // FILETIME ticks

constexpr wchar_t kInternetSettings[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
constexpr wchar_t kTcpip[] = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
constexpr wchar_t kLsa[] = L"SYSTEM\\CurrentControlSet\\Control\\Lsa";
constexpr wchar_t kLsaMsv1[] = L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0";
constexpr wchar_t kLanmanServer[] = L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters";
constexpr wchar_t kLanmanWorkstation[] = L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters";
constexpr wchar_t kTerminalServer[] = L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server";
constexpr wchar_t kTerminalPolicy[] = L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services";
constexpr wchar_t kRemoteAssistance[] = L"SYSTEM\\CurrentControlSet\\Control\\Remote Assistance";

// Domains that belong to security vendors: a hosts entry that points elsewhere keeps the
// product from updating and the user from reaching the vendor's site.
constexpr const wchar_t* const kSecurityDomains[] = {
    L".kaspersky.com.",     L".symantec.com.",        L".norton.com.",       L".mcafee.com.",      L".eset.com.",
    L".eset.eu.",           L".avast.com.",           L".avg.com.",          L".bitdefender.com.", L".trendmicro.com.",
    L".sophos.com.",        L".f-secure.com.",        L".avira.com.",        L".malwarebytes.org.", L".virustotal.com.",
    L".pandasecurity.com.", L".360.cn.",              L".360safe.com.",      L".qihoo.com.",       L".huorong.cn.",
    L".rising.com.",        L".rising.com.cn.",       L".kingsoft.com.",     L".duba.net.",
};

// Windows Update: blocking these keeps the system from getting patches.
constexpr const wchar_t* const kUpdateDomains[] = {L".windowsupdate.com.", L".update.microsoft.com."};

// Widely used sites: pointing one of these at a server of the attacker's choice is phishing.
constexpr const wchar_t* const kBrandDomains[] = {
    L".microsoft.com.", L".live.com.", L".microsoftonline.com.", L".outlook.com.", L".office.com.", L".google.com.",
    L".gmail.com.",     L".apple.com.", L".icloud.com.",          L".qq.com.",      L".baidu.com.",  L".taobao.com.",
    L".alipay.com.",    L".alibaba.com.", L".jd.com.",            L".github.com.",  L".amazon.com.", L".paypal.com.",
    L".bing.com.",      L".msn.com.",
};

template <size_t N>
bool MatchesAny(const std::wstring& text, const wchar_t* const (&needles)[N]) {
    for (const wchar_t* needle : needles) {
        if (IContains(text, needle)) {
            return true;
        }
    }
    return false;
}

// Runs 'work' on its own thread and waits at most 'milliseconds'. A run that takes longer
// is left to finish on its own and its results are dropped, so 'work' must only write to
// storage that it keeps alive itself.
template <typename Work>
bool WithTimeout(DWORD milliseconds, Work work) {
    const auto signal = std::make_shared<std::promise<void>>();
    std::thread([signal, work]() mutable {
        work();
        signal->set_value();
    }).detach();
    return signal->get_future().wait_for(std::chrono::milliseconds(milliseconds)) == std::future_status::ready;
}

std::wstring TakeString(wchar_t* text) {
    const std::wstring out(text != nullptr ? text : L"");
    if (text != nullptr) {
        GlobalFree(text);
    }
    return out;
}

// Text file as UTF-16 (with BOM), UTF-8 or ANSI, whichever it is.
std::wstring ReadTextFile(const std::wstring& path, size_t limit) {
    const UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) {
        return std::wstring();
    }
    std::string bytes;
    char buffer[8192];
    DWORD read = 0;
    while (bytes.size() < limit && ReadFile(file.Get(), buffer, sizeof(buffer), &read, nullptr) && read != 0) {
        bytes.append(buffer, read);
    }
    if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0xFF && static_cast<unsigned char>(bytes[1]) == 0xFE) {
        return std::wstring(reinterpret_cast<const wchar_t*>(bytes.data()), bytes.size() / 2);
    }
    size_t offset = 0;
    if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF && static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
        offset = 3;
    }
    const char* first = bytes.data() + offset;
    const int size = static_cast<int>((std::min)(bytes.size() - offset, static_cast<size_t>(0x7FFFFFFF)));
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, first, size, nullptr, 0);
    UINT page = CP_UTF8;
    if (length <= 0) {
        page = CP_ACP;
        length = MultiByteToWideChar(page, 0, first, size, nullptr, 0);
    }
    if (length <= 0) {
        return std::wstring();
    }
    std::wstring out(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(page, 0, first, size, &out[0], length);
    return out;
}

// The first host:port of a proxy setting ("1.2.3.4:8080", "http=a:80;https=b:443", "[::1]:3128").
void SplitProxy(const std::wstring& setting, std::wstring& host, uint32_t& port) {
    port = 0;
    host.clear();
    const auto parts = Split(setting, L';', true);
    if (parts.empty()) {
        return;
    }
    std::wstring first = Trim(parts[0]);
    const size_t equal = first.find(L'=');
    if (equal != std::wstring::npos) {
        first = Trim(std::wstring_view(first).substr(equal + 1));
    }
    for (const wchar_t* scheme : {L"http://", L"https://", L"socks://"}) {
        if (IStartsWith(first, scheme)) {
            first = first.substr(wcslen(scheme));
        }
    }
    if (first.empty()) {
        return;
    }
    if (first[0] == L'[') {
        const size_t close = first.find(L']');
        if (close != std::wstring::npos) {
            host = first.substr(1, close - 1);
            uint64_t number = 0;
            if (close + 2 < first.size() && first[close + 1] == L':' && ParseUint(std::wstring_view(first).substr(close + 2), number)) {
                port = static_cast<uint32_t>(number);
            }
        }
        return;
    }
    const size_t colon = first.rfind(L':');
    if (colon == std::wstring::npos) {
        host = first;
        return;
    }
    host = first.substr(0, colon);
    uint64_t number = 0;
    if (ParseUint(std::wstring_view(first).substr(colon + 1), number) && number <= 65535) {
        port = static_cast<uint32_t>(number);
    }
}

bool IsLoopbackHost(const std::wstring& host) {
    return IEquals(host, L"localhost") || IStartsWith(host, L"127.") || host == L"::1" || host == L"0.0.0.0";
}

// A process listening on 'port' (TCP), 0 when there is none.
uint32_t ListenerOf(const Context& cx, uint32_t port) {
    for (const auto& connection : cx.connections) {
        if (connection.localPort == port && IsListening(connection)) {
            return connection.processId;
        }
    }
    return 0;
}

std::wstring CurrentUserSid() {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return std::wstring();
    }
    const UniqueHandle token(rawToken);
    BYTE buffer[256];
    DWORD size = sizeof(buffer);
    if (!GetTokenInformation(token.Get(), TokenUser, buffer, sizeof(buffer), &size)) {
        return std::wstring();
    }
    return SidToString(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid);
}

// ---- hosts file ----------------------------------------------------------------------------

enum class AddressKind : uint8_t { Public, Loopback, Unspecified, Private, Other };

AddressKind ClassifyAddress(const std::wstring& address) {
    if (address.find(L':') != std::wstring::npos) {  // IPv6
        const std::wstring lower = ToLower(address);
        if (IStartsWith(lower, L"::ffff:")) {
            return ClassifyAddress(lower.substr(7));
        }
        if (lower == L"::" || lower == L"0:0:0:0:0:0:0:0") {
            return AddressKind::Unspecified;
        }
        if (lower == L"::1") {
            return AddressKind::Loopback;
        }
        const wchar_t second = lower.size() > 1 ? lower[1] : L' ';
        return lower[0] == L'f' && (second == L'c' || second == L'd' || second == L'e') ? AddressKind::Private : AddressKind::Public;
    }
    const auto parts = Split(address, L'.');
    uint64_t a = 0, b = 0, c = 0, d = 0;
    if (parts.size() != 4 || !ParseUint(parts[0], a) || !ParseUint(parts[1], b) || !ParseUint(parts[2], c) || !ParseUint(parts[3], d) ||
        a > 255 || b > 255 || c > 255 || d > 255) {
        return AddressKind::Other;
    }
    if (a == 127) return AddressKind::Loopback;
    if (a == 0) return AddressKind::Unspecified;
    if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254)) return AddressKind::Private;
    if (a == 255) return AddressKind::Other;
    return AddressKind::Public;
}

void CheckHosts(Builder& b) {
    const std::wstring standard = paths::SystemDirectory() + L"\\drivers\\etc";
    std::wstring directory = standard;
    RegKey tcpip;
    if (tcpip.Open(HKEY_LOCAL_MACHINE, kTcpip).Ok()) {
        const auto stored = tcpip.ReadExpandedString(L"DataBasePath");
        if (stored && !stored->empty()) {
            directory = (*stored)[1] == L':' ? *stored : paths::SystemDirectory() + L"\\" + *stored;
        }
    }
    while (directory.size() > 3 && directory.back() == L'\\') {
        directory.pop_back();
    }

    CheckItem& location = b.Add(Network, L"hosts 文件位置");
    location.value = directory;
    location.file = directory + L"\\hosts";
    if (!IEquals(directory, standard)) {
        location.level = CheckLevel::High;
        location.advice = L"主机名解析数据库被改到了系统目录之外（Tcpip\\Parameters\\DataBasePath），hosts 文件可以是任何内容";
    }

    CheckItem& item = b.Add(Network, L"hosts 文件内容");
    const std::wstring hosts = directory + L"\\hosts";
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (!GetFileAttributesExW(hosts.c_str(), GetFileExInfoStandard, &attributes)) {
        item.unverified = true;
        item.value = L"无法读取";
        item.advice = L"hosts 文件不存在或无法读取";
        return;
    }
    struct Entry {
        std::wstring address;
        AddressKind kind = AddressKind::Other;
        std::vector<std::wstring> names;
    };
    std::vector<Entry> entries;
    const std::wstring text = ReadTextFile(hosts, 8 * 1024 * 1024);
    for (const auto& raw : Split(text, L'\n', true)) {
        std::wstring line = Trim(raw.substr(0, raw.find(L'#')));
        if (line.empty()) {
            continue;
        }
        std::replace(line.begin(), line.end(), L'\t', L' ');
        Entry entry;
        for (const auto& token : Split(line, L' ')) {
            if (entry.address.empty()) {
                entry.address = token;
                entry.kind = ClassifyAddress(token);
            } else {
                entry.names.push_back(token);
            }
        }
        if (!entry.address.empty() && !entry.names.empty()) {
            entries.push_back(std::move(entry));
        }
    }

    unsigned blocked = 0, privateAddress = 0, publicAddress = 0, security = 0, update = 0, brands = 0, brandBlocked = 0;
    std::vector<std::wstring> suspicious, lines;
    for (const auto& entry : entries) {
        if (entry.kind == AddressKind::Loopback || entry.kind == AddressKind::Unspecified) {
            ++blocked;
        } else if (entry.kind == AddressKind::Private) {
            ++privateAddress;
        } else {
            ++publicAddress;
        }
        for (const auto& name : entry.names) {
            const std::wstring dotted = L"." + ToLower(name) + L".";
            if (MatchesAny(dotted, kSecurityDomains)) {
                ++security;
                suspicious.push_back(name + L" → " + entry.address);
            } else if (MatchesAny(dotted, kUpdateDomains)) {
                ++update;
                suspicious.push_back(name + L" → " + entry.address);
            } else if (MatchesAny(dotted, kBrandDomains)) {
                if (entry.kind == AddressKind::Public) {
                    ++brands;
                    suspicious.push_back(name + L" → " + entry.address);
                } else {
                    ++brandBlocked;
                }
            }
        }
        lines.push_back(entry.address + L"  " + Join(entry.names, L" "));
    }

    const uint64_t written =
        (static_cast<uint64_t>(attributes.ftLastWriteTime.dwHighDateTime) << 32) | attributes.ftLastWriteTime.dwLowDateTime;
    item.value = entries.empty() ? L"无自定义映射（默认内容）"
                                 : Format(L"%u 条映射（最近修改 %ls）", static_cast<unsigned>(entries.size()), FormatDateTime(written).c_str());
    if (security != 0) {
        Flag(item, CheckLevel::High, Format(L"%u 个安全厂商域名被指向了其他地址：会阻止杀毒软件更新和访问官网，是恶意软件的典型手法", security));
    }
    if (update != 0) {
        Flag(item, CheckLevel::Medium, Format(L"%u 个 Windows 更新域名被指向了其他地址：系统将无法获取补丁", update));
    }
    if (brands != 0) {
        Flag(item, CheckLevel::Medium, Format(L"%u 个知名网站域名被指向了非官方地址（钓鱼或流量劫持）", brands));
    }
    if (publicAddress > brands) {
        Flag(item, CheckLevel::Low, Format(L"%u 条映射把域名指向了公网地址", publicAddress - brands));
    }
    if (brandBlocked != 0) {
        Flag(item, CheckLevel::Low, Format(L"屏蔽了 %u 个知名网站域名：常见于去广告、关闭遥测的工具，也可能是恶意软件所为", brandBlocked));
    }
    const uint64_t now = Now();
    if (!entries.empty() && now > written && now - written < kWeek) {
        Flag(item, CheckLevel::Medium, L"hosts 文件在最近 7 天内被修改");
    }
    if ((attributes.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0) {
        Flag(item, CheckLevel::Low, L"hosts 文件带有隐藏或系统属性（刻意隐藏修改痕迹）");
    }
    AddField(item, L"指向本机的映射（屏蔽）", std::to_wstring(blocked));
    AddField(item, L"指向内网地址", std::to_wstring(privateAddress));
    AddField(item, L"指向公网地址", std::to_wstring(publicAddress));
    for (size_t i = 0; i < suspicious.size() && i < 20; ++i) {
        AddField(item, L"需要核对的映射", suspicious[i]);
    }
    for (size_t i = 0; i < lines.size() && i < 30; ++i) {
        AddField(item, L"条目", lines[i]);
    }
    item.file = hosts;
}

// ---- proxies -------------------------------------------------------------------------------

void CheckProxy(Builder& b, const Context& cx) {
    CheckItem& item = b.Add(Network, L"系统代理（当前用户）");
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config = {};
    if (!WinHttpGetIEProxyConfigForCurrentUser(&config)) {
        item.unverified = true;
        item.value = L"无法读取";
        item.advice = L"无法读取当前用户的 Internet 设置";
        return;
    }
    const std::wstring server = TakeString(config.lpszProxy);
    const std::wstring bypass = TakeString(config.lpszProxyBypass);
    const std::wstring script = TakeString(config.lpszAutoConfigUrl);
    item.value = !server.empty() ? server : !script.empty() ? L"自动配置脚本 " + script : config.fAutoDetect ? L"自动检测设置 (WPAD)" : L"未设置";
    if (!script.empty()) {
        Flag(item, CheckLevel::Medium, L"使用了自动配置脚本 (PAC)：脚本可把全部上网流量引到任意代理服务器");
    }
    if (!server.empty()) {
        std::wstring host;
        uint32_t port = 0;
        SplitProxy(server, host, port);
        if (IsLoopbackHost(host)) {
            const uint32_t owner = ListenerOf(cx, port);
            if (owner != 0) {
                Flag(item, CheckLevel::Low, Format(L"本机代理，由进程 %ls 提供：请确认它是已安装的代理或加速软件", ProcessText(cx, owner).c_str()));
                item.target = CheckTarget::Processes;
                item.targetArgument = std::to_wstring(owner);
            } else {
                Flag(item, CheckLevel::Medium,
                     Format(L"代理指向本机端口 %u，但没有进程在该端口监听：代理已失效，或监听进程对检测隐藏了", port));
            }
        } else {
            Flag(item, CheckLevel::Medium, L"代理指向其他主机 " + host + L"：全部上网流量都经过它");
        }
        AddField(item, L"不使用代理的地址", bypass);
    } else if (config.fAutoDetect) {
        Flag(item, CheckLevel::Low, L"开启了“自动检测代理设置”(WPAD)：名称解析被劫持时会被指向恶意代理");
    }
    AddField(item, L"设置位置", L"HKCU\\" + std::wstring(kInternetSettings));

    // Other accounts that are logged on keep their own proxy settings.
    CheckItem& others = b.Add(Network, L"其他账户的系统代理");
    std::vector<std::wstring> found;
    bool remote = false;
    const std::wstring self = CurrentUserSid();
    RegKey users;
    if (users.Open(HKEY_USERS, L"").Ok()) {
        for (const auto& sid : users.SubKeyNames()) {
            if (!IStartsWith(sid, L"S-1-5-21-") || IEquals(sid, self)) {
                continue;
            }
            RegKey settings;
            if (settings.Open(HKEY_USERS, (sid + L"\\" + kInternetSettings).c_str()).Failed()) {
                continue;
            }
            const std::wstring theirServer = Read(settings, L"ProxyServer");
            const std::wstring theirScript = Read(settings, L"AutoConfigURL");
            if (ReadOr(settings, L"ProxyEnable", 0) == 0 && theirScript.empty()) {
                continue;
            }
            const std::wstring account = AccountFromSidString(sid);
            found.push_back(account.empty() ? sid : account);
            std::wstring host;
            uint32_t port = 0;
            SplitProxy(theirServer.empty() ? theirScript : theirServer, host, port);
            remote = remote || !theirScript.empty() || !IsLoopbackHost(host);
        }
    }
    others.value = found.empty() ? L"其他已登录的账户均未设置" : Join(found, L"、") + L" 设置了代理";
    if (!found.empty()) {
        others.level = remote ? CheckLevel::Medium : CheckLevel::Low;
        others.advice = L"代理设置只对这一个账户生效：请确认该账户的使用者自己设置过";
    }

    // The machine-wide setting applies to services and to every account.
    CheckItem& machine = b.Add(Network, L"计算机级代理 (WinHTTP)");
    WINHTTP_PROXY_INFO info = {};
    if (!WinHttpGetDefaultProxyConfiguration(&info)) {
        machine.unverified = true;
        machine.value = L"无法读取";
        machine.advice = L"无法读取 WinHTTP 代理设置";
        return;
    }
    const std::wstring machineProxy = TakeString(info.lpszProxy);
    machine.value = info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY ? L"代理 " + machineProxy
                        : info.dwAccessType == WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY ? L"自动检测"
                                                                                    : L"直接访问";
    RegKey settings;
    settings.Open(HKEY_LOCAL_MACHINE, kInternetSettings);
    const std::wstring allUsers = Read(settings, L"ProxyServer");
    const std::wstring allUsersScript = Read(settings, L"AutoConfigURL");
    if (info.dwAccessType != WINHTTP_ACCESS_TYPE_NO_PROXY && info.dwAccessType != 0) {
        Flag(machine, CheckLevel::Medium, L"系统服务使用的 WinHTTP 代理被设置为 " + machine.value);
    }
    if (ReadOr(settings, L"ProxyEnable", 0) != 0 || !allUsersScript.empty()) {
        Flag(machine, CheckLevel::Medium, L"设置了计算机级的系统代理（对所有账户生效）：" + (allUsersScript.empty() ? allUsers : allUsersScript));
    }
    AddField(machine, L"计算机级设置", allUsers.empty() && allUsersScript.empty() ? std::wstring() : allUsers + L" " + allUsersScript);

    // Command line tools (curl, git, pip, ...) take proxies from the environment.
    CheckItem& environment = b.Add(Network, L"代理环境变量");
    std::vector<std::wstring> variables;
    const std::pair<HKEY, const wchar_t*> sources[] = {
        {HKEY_CURRENT_USER, L"Environment"},
        {HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"},
    };
    for (const auto& source : sources) {
        RegKey key;
        if (key.Open(source.first, source.second).Failed()) {
            continue;
        }
        for (const auto& value : key.Values()) {
            const std::wstring name = ToLower(value.name);
            if (name == L"http_proxy" || name == L"https_proxy" || name == L"all_proxy" || name == L"ftp_proxy") {
                variables.push_back(value.name + L"=" + FormatRegValue(value.type, value.data.data(), value.data.size()) +
                                    (source.first == HKEY_CURRENT_USER ? L"（用户）" : L"（系统）"));
            }
        }
    }
    environment.value = variables.empty() ? L"未设置" : Join(variables, L"；");
    if (!variables.empty()) {
        environment.level = CheckLevel::Low;
        environment.advice = L"设置了代理环境变量：命令行工具的下载请求都会经过该代理";
    }
}

void CheckDns(Builder& b) {
    CheckItem& item = b.Add(Network, L"DNS 服务器");
    std::vector<Adapter> adapters;
    std::vector<std::wstring> servers;
    if (QueryAdapters(adapters).Ok()) {
        for (const auto& adapter : adapters) {
            if (adapter.up && !adapter.dnsServers.empty()) {
                servers.push_back(adapter.name + L"：" + Join(adapter.dnsServers, L"、"));
            }
        }
    }
    item.value = servers.empty() ? L"无" : Join(servers, L"；");
    item.target = CheckTarget::Adapters;
}

// ---- firewall ------------------------------------------------------------------------------

void CheckFirewall(Builder& b, const Context& cx) {
    FirewallState state;
    QueryFirewallState(state);
    CheckItem& item = b.Add(Network, L"Windows 防火墙");
    if (!state.available && !state.registryRead) {
        item.unverified = true;
        item.value = L"无法读取";
        item.advice = L"防火墙服务没有响应，注册表设置也无法读取";
        return;
    }
    unsigned enabled = 0;
    for (const auto& profile : state.profiles) {
        const wchar_t* label = profile.type == kFwProfileDomain ? L"域" : profile.type == kFwProfilePrivate ? L"专用" : L"公用";
        const bool current = state.available && (state.currentProfiles & profile.type) != 0;
        enabled += profile.enabled;
        AddField(item, current ? Format(L"%ls配置文件（当前网络）", label) : Format(L"%ls配置文件", label),
                 Format(L"%ls；默认入站：%ls；默认出站：%ls", profile.enabled ? L"已启用" : L"已关闭", profile.inboundBlocked ? L"阻止" : L"允许",
                        profile.outboundBlocked ? L"阻止" : L"允许"));
        if (!profile.enabled) {
            Flag(item, current ? CheckLevel::High : CheckLevel::Medium,
                 Format(L"%ls配置文件的防火墙已关闭%ls", label, profile.fromPolicy ? L"（由策略部署，本地无法重新开启）" : L""));
        }
        if (!profile.inboundBlocked) {
            Flag(item, CheckLevel::High, Format(L"%ls配置文件默认允许所有入站连接", label));
        }
    }
    const ServiceEntry* service = cx.Service(L"mpssvc");
    const bool running = service != nullptr && service->state == SERVICE_RUNNING;
    item.value = !running ? L"服务未运行" : enabled == state.profiles.size()
                                    ? L"已启用"
                                    : Format(L"%u / %u 个配置文件已启用", enabled, static_cast<unsigned>(state.profiles.size()));
    if (service != nullptr && !running) {
        Flag(item, CheckLevel::High, L"防火墙服务 (mpssvc) 未运行：本机所有监听端口都可以被直接访问");
    }
    if (!state.available) {
        AddField(item, L"说明", L"防火墙服务没有响应，以上来自注册表");
    }
    item.target = CheckTarget::FirewallRules;

    // What the enabled rules let in.
    std::vector<FirewallRule> rules;
    QueryFirewallRules(rules);
    CheckItem& inbound = b.Add(Network, L"防火墙入站放行规则");
    if (rules.empty()) {
        inbound.unverified = true;
        inbound.value = L"无法读取";
        inbound.advice = L"无法读取防火墙规则";
        return;
    }
    unsigned total = 0, thirdParty = 0, tempWritable = 0, userWritable = 0, openPort = 0, missing = 0, disabled = 0;
    std::vector<std::wstring> notable;
    for (const auto& rule : rules) {
        if (!rule.enabled) {
            ++disabled;
            continue;
        }
        if (!rule.inbound || !rule.allow) {
            continue;  // outbound rules and inbound blocks open nothing
        }
        ++total;
        if (IsBuiltInFirewallRule(rule) || !rule.package.empty() || !rule.localUser.empty()) {
            continue;  // Windows' own rules, and those of app packages
        }
        ++thirdParty;
        const std::wstring name = FirewallRuleText(rule.name);
        const bool byProgram = !rule.application.empty() && !IEquals(rule.application, L"System");
        if (byProgram) {
            if (!FileExists(rule.application)) {
                ++missing;
            } else if (IContains(rule.application, L"\\temp\\") || IContains(rule.application, L"\\tmp\\") ||
                       IContains(rule.application, L"\\users\\public\\") || paths::IsUnder(rule.application, paths::ProgramDataDirectory())) {
                ++tempWritable;
                notable.push_back(name + L" → " + rule.application);
            } else if (paths::IsUserWritableLocation(rule.application)) {
                ++userWritable;
                notable.push_back(name + L" → " + rule.application);
            }
        } else if (rule.service.empty() && rule.protocol != 1 && rule.protocol != 58) {
            ++openPort;
            notable.push_back(name + (rule.localPorts.empty() ? std::wstring() : L"（端口 " + rule.localPorts + L"）"));
        }
    }
    inbound.value = Format(L"%u 条（非系统规则 %u 条）", total, thirdParty);
    if (tempWritable != 0) {
        Flag(inbound, CheckLevel::Medium, Format(L"%u 条规则允许临时或公共目录中的程序接收入站连接", tempWritable));
    }
    if (userWritable != 0) {
        Flag(inbound, CheckLevel::Low, Format(L"%u 条规则允许用户目录中的程序接收入站连接：这类目录里的文件普通用户也能替换", userWritable));
    }
    if (openPort != 0) {
        Flag(inbound, CheckLevel::Medium, Format(L"%u 条非系统规则对所有程序开放了端口，请核对是否必要", openPort));
    }
    if (missing != 0) {
        Flag(inbound, CheckLevel::Low, Format(L"%u 条规则指向的程序已不存在（卸载残留）", missing));
    }
    AddField(inbound, L"规则总数", Format(L"%u 条，其中 %u 条已禁用", static_cast<unsigned>(rules.size()), disabled));
    for (size_t i = 0; i < notable.size() && i < 30; ++i) {
        AddField(inbound, L"需要核对的规则", notable[i]);
    }
    inbound.target = CheckTarget::FirewallRules;
}

// ---- SMB and authentication settings -------------------------------------------------------

void CheckSmb(Builder& b, const Context& cx) {
    RegKey server, client, smb1Client;
    server.Open(HKEY_LOCAL_MACHINE, kLanmanServer);
    client.Open(HKEY_LOCAL_MACHINE, kLanmanWorkstation);
    smb1Client.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\mrxsmb10");

    CheckItem& smb1 = b.Add(Network, L"SMBv1 协议");
    uint32_t value = 0;
    // Before Windows 10 1709 SMBv1 is part of the system; since then it is an optional feature.
    const bool serverOn = Read(server, L"SMB1", value) ? value != 0 : cx.build < 16299;
    bool clientOn = cx.build < 16299;
    if (smb1Client.IsValid()) {
        clientOn = ReadOr(smb1Client, L"Start", 3) != SERVICE_DISABLED;
    }
    smb1.value = Format(L"服务器端：%ls；客户端：%ls", serverOn ? L"启用" : L"已禁用", clientOn ? L"启用" : L"已禁用");
    if (serverOn || clientOn) {
        smb1.level = CheckLevel::Medium;
        smb1.advice = L"SMBv1 已启用：永恒之蓝 (MS17-010) 等漏洞利用的前提，没有访问旧系统共享的需要时应卸载“SMB 1.0/CIFS 客户端和服务器”功能";
    }

    CheckItem& signing = b.Add(Network, L"SMB 签名");
    // Windows 11 22H2 requires signing for outgoing connections, 24H2 for shares as well.
    const bool serverRequired = Read(server, L"RequireSecuritySignature", value) ? value != 0 : cx.build >= 26100;
    const bool clientRequired = Read(client, L"RequireSecuritySignature", value) ? value != 0 : cx.build >= 22621;
    signing.value = Format(L"服务器端：%ls；客户端：%ls", serverRequired ? L"要求签名" : L"不要求", clientRequired ? L"要求签名" : L"不要求");
    if (!serverRequired || !clientRequired) {
        signing.level = CheckLevel::Low;
        signing.advice = L"未强制要求 SMB 签名：可被用于 NTLM 中继攻击（SMB Relay）";
    }

    CheckItem& misc = b.Add(Network, L"SMB 客户端安全设置");
    const bool plainText = ReadOr(client, L"EnablePlainTextPassword", 0) != 0;
    const bool guest = ReadOr(client, L"AllowInsecureGuestAuth", 0) != 0;
    misc.value = Format(L"发送明文密码：%ls；不安全的来宾登录：%ls", plainText ? L"允许" : L"禁止", guest ? L"允许" : L"禁止");
    if (plainText) {
        Flag(misc, CheckLevel::Medium, L"允许向第三方 SMB 服务器发送明文密码");
    }
    if (guest) {
        Flag(misc, CheckLevel::Medium, L"允许不安全的来宾登录：可被用于强制身份验证（NTLM 中继）和投放恶意程序");
    }
}

void CheckAnonymous(Builder& b) {
    RegKey lsa, server;
    lsa.Open(HKEY_LOCAL_MACHINE, kLsa);
    server.Open(HKEY_LOCAL_MACHINE, kLanmanServer);
    CheckItem& item = b.Add(Network, L"匿名访问（空会话）");
    const bool sam = ReadOr(lsa, L"restrictanonymoussam", 1) == 0;
    const bool everyone = ReadOr(lsa, L"everyoneincludesanonymous", 0) != 0;
    const bool enumerate = ReadOr(lsa, L"restrictanonymous", 0) == 0;
    std::vector<std::wstring> shares;
    for (const auto& share : server.ReadMultiString(L"NullSessionShares")) {
        if (!share.empty()) {
            shares.push_back(share);
        }
    }
    item.value = Format(L"匿名枚举账户名：%ls；匿名枚举共享：%ls", sam ? L"允许" : L"禁止", enumerate ? L"允许（默认）" : L"禁止");
    if (sam) {
        Flag(item, CheckLevel::Medium, L"允许匿名枚举 SAM 账户名（restrictanonymoussam = 0）：攻击者不需要凭据就能列出用户名");
    }
    if (everyone) {
        Flag(item, CheckLevel::Medium, L"匿名用户被加入 Everyone 组（everyoneincludesanonymous = 1）");
    }
    if (!shares.empty()) {
        Flag(item, CheckLevel::Medium, L"共享 " + Join(shares, L"、") + L" 允许匿名（空会话）访问");
    }
}

void CheckNtlm(Builder& b) {
    RegKey lsa, msv1;
    lsa.Open(HKEY_LOCAL_MACHINE, kLsa);
    msv1.Open(HKEY_LOCAL_MACHINE, kLsaMsv1);
    CheckItem& item = b.Add(Network, L"LM / NTLM 身份验证");
    uint32_t value = 0;
    const uint32_t level = ReadOr(lsa, L"LmCompatibilityLevel", 3);
    const wchar_t* text = level <= 1 ? L"发送 LM 和 NTLM 响应" : level == 2 ? L"仅发送 NTLM 响应" : level == 3 ? L"仅发送 NTLMv2 响应（默认）"
                                                                      : L"仅发送 NTLMv2，拒绝 LM 和 NTLM";
    item.value = Format(L"级别 %u（%ls）", level, text);
    if (level < 3) {
        Flag(item, CheckLevel::Medium, L"允许发送 LM/NTLMv1 响应：可被离线破解和重放，应设为 3 或更高");
    }
    if (Read(lsa, L"NoLmHash", value) && value == 0) {
        Flag(item, CheckLevel::Low, L"保留 LM 哈希（NoLmHash = 0）");
    }
    const uint32_t clientSecurity = ReadOr(msv1, L"NtlmMinClientSec", 0x20000000);
    const uint32_t serverSecurity = ReadOr(msv1, L"NtlmMinServerSec", 0x20000000);
    if (clientSecurity < 0x20000000 || serverSecurity < 0x20000000) {
        Flag(item, CheckLevel::Low, L"未要求 NTLM 会话使用 128 位加密");
    }
}

void CheckCredssp(Builder& b, const Context& cx) {
    RegKey parameters;
    parameters.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters");
    CheckItem& item = b.Add(Network, L"远程桌面身份验证 (CredSSP)");
    uint32_t oracle = 0;
    const bool present = Read(parameters, L"AllowEncryptionOracle", oracle);
    item.value = !present ? L"默认（已修正）" : oracle == 2 ? L"存在漏洞（允许降级到未加密）" : oracle == 1 ? L"已缓解" : L"已修正";
    if (present && oracle == 2) {
        item.level = CheckLevel::Medium;
        item.advice = L"CredSSP 允许未加密的降级连接：远程桌面服务可被用于远程代码执行 (CVE-2018-0886)";
    } else if (present && oracle == 1) {
        item.level = CheckLevel::Low;
        item.advice = L"CredSSP 加密预言机仅做了缓解，未完全修正";
    }
    // Windows 7 needs the update that introduced the setting.
    if (!present && cx.build < 9600) {
        uint64_t installed = 0;
        const bool patched = PackageInstalled(L"Package_for_KB4093120", &installed);
        if (installed != 0 && !patched) {
            item.level = CheckLevel::Medium;
            item.advice = L"未安装 CredSSP 加密预言机修正程序 (KB4093120)：远程桌面服务可被用于远程代码执行 (CVE-2018-0886)";
        }
    }
}

}  // namespace

void CheckNetwork(Builder& b, const Context& cx) {
    CheckHosts(b);
    CheckProxy(b, cx);
    CheckDns(b);
    CheckFirewall(b, cx);
    CheckSmb(b, cx);
    CheckAnonymous(b);
    CheckNtlm(b);
    CheckCredssp(b, cx);
}

namespace {

// ---- remote access -------------------------------------------------------------------------

// Accounts and groups that hold a user right; returns false when the policy cannot be read.
bool AccountsForRight(LSA_HANDLE policy, const wchar_t* right, std::vector<std::wstring>& out) {
    out.clear();
    LSA_UNICODE_STRING name = {};
    name.Buffer = const_cast<PWSTR>(right);
    name.Length = static_cast<USHORT>(wcslen(right) * sizeof(wchar_t));
    name.MaximumLength = name.Length + sizeof(wchar_t);
    PLSA_ENUMERATION_INFORMATION buffer = nullptr;
    ULONG count = 0;
    const NTSTATUS status = LsaEnumerateAccountsWithUserRight(policy, &name, reinterpret_cast<PVOID*>(&buffer), &count);
    if (status == static_cast<NTSTATUS>(0xC0000034)) {  // STATUS_OBJECT_NAME_NOT_FOUND: no account holds the right
        return true;
    }
    if (status < 0) {
        return false;
    }
    if (buffer != nullptr) {
        for (ULONG index = 0; index < count; ++index) {
            std::wstring account = AccountFromSid(buffer[index].Sid);
            out.push_back(account.empty() ? SidToString(buffer[index].Sid) : account);
        }
        LsaFreeMemory(buffer);
    }
    return true;
}

void CheckRemoteDesktop(Builder& b, const Context& cx) {
    RegKey ts, policy, listener, parameters;
    ts.Open(HKEY_LOCAL_MACHINE, kTerminalServer);
    policy.Open(HKEY_LOCAL_MACHINE, kTerminalPolicy);
    listener.Open(ts.Get(), L"WinStations\\RDP-Tcp");
    parameters.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TermService\\Parameters");
    if (!ts.IsValid() && !listener.IsValid()) {
        b.Unverified(Remote, L"远程桌面 (RDP)", L"无法读取远程桌面服务的设置");
        return;
    }
    uint32_t value = 0;
    uint32_t deny = 1;
    Read(ts, L"fDenyTSConnections", deny);
    bool byPolicy = false;
    if (Read(policy, L"fDenyTSConnections", value)) {
        deny = value;
        byPolicy = true;
    }
    uint32_t port = 3389;
    Read(listener, L"PortNumber", port);
    uint32_t nla = 1;
    Read(listener, L"UserAuthentication", nla);
    Read(policy, L"UserAuthentication", nla);
    uint32_t security = 2;
    Read(listener, L"SecurityLayer", security);
    uint32_t winStation = 1;
    Read(listener, L"fEnableWinStation", winStation);
    const bool enabled = deny == 0 && winStation != 0;
    const ServiceEntry* service = cx.Service(L"TermService");
    const bool running = service != nullptr && service->state == SERVICE_RUNNING;

    CheckItem& item = b.Add(Remote, L"远程桌面 (RDP)");
    item.value = !enabled ? L"未启用"
                          : Format(L"已启用（端口 %u，%ls）", port, nla ? L"要求网络级别身份验证" : L"未要求网络级别身份验证");
    AddField(item, L"安全层", security == 0 ? L"RDP 安全层（未使用 TLS）" : security == 1 ? L"TLS" : L"协商");
    AddField(item, L"服务", Format(L"TermService：%ls", running ? L"运行中" : L"未运行"));
    AddField(item, L"设置来源", byPolicy ? L"组策略" : L"本地设置");
    if (enabled) {
        Flag(item, CheckLevel::Medium, L"已启用远程桌面：凭据一旦泄露，攻击者可以直接登录桌面，请确认是否为本人开启");
        if (!nla) {
            Flag(item, CheckLevel::High, L"未要求网络级别身份验证 (NLA)：可被用于强制身份验证和 BlueKeep 类漏洞");
        }
        if (security == 0) {
            Flag(item, CheckLevel::Medium, L"安全层设为“RDP 安全层”，通信不使用 TLS 加密");
        }
        const uint32_t owner = ListenerOf(cx, port);
        if (owner != 0) {
            AddField(item, L"监听进程", Format(L"%u/tcp ← %ls", port, ProcessText(cx, owner).c_str()));
            if (!running && !IEquals(paths::FileName(ImagePathOf(owner)), L"svchost.exe")) {
                Flag(item, CheckLevel::High, L"监听远程桌面端口的不是远程桌面服务（svchost.exe / TermService）");
            }
        } else {
            AddField(item, L"监听", Format(L"端口 %u 当前没有进程监听", port));
        }
    }
    item.target = CheckTarget::Services;
    item.targetArgument = L"TermService";

    // A replaced termsrv.dll is how RDPWrap and similar patches work.
    CheckItem& image = b.Add(Remote, L"远程桌面服务组件");
    if (!parameters.IsValid()) {
        image.value = L"未安装";
    } else {
        const auto dll = parameters.ReadExpandedString(L"ServiceDll");
        image.value = dll && !dll->empty() ? *dll : L"未设置";
        if (!dll || dll->empty()) {
            image.level = CheckLevel::Low;
            image.advice = L"远程桌面服务没有登记 ServiceDll";
        } else if (!IEquals(*dll, paths::SystemDirectory() + L"\\termsrv.dll")) {
            image.level = CheckLevel::High;
            image.advice = L"远程桌面服务加载的不是系统自带的 termsrv.dll：可能是 RDPWrap（破解多用户并发）之类的补丁，也可能是劫持";
        }
    }

    if (cx.build >= 9600) {
        // Shadowing lets an administrator watch or use another user's session.
        CheckItem& shadow = b.Add(Remote, L"远程桌面影子会话 (Shadow)");
        uint32_t shadowPolicy = 1;
        bool present = Read(listener, L"Shadow", shadowPolicy);
        present = Read(policy, L"Shadow", shadowPolicy) || present;
        const uint32_t level = shadowPolicy;
        shadow.value = !present || level <= 1 ? L"需要用户同意" : level == 2 ? L"完全控制，无需用户同意" : level == 3 ? L"仅查看，需要用户同意"
                                                      : level == 4 ? L"仅查看，无需用户同意" : L"未知";
        if (level == 2 || level == 4) {
            Flag(shadow, level == 2 ? CheckLevel::High : CheckLevel::Medium, L"无需用户同意即可查看或控制其桌面");
            if (!enabled) {
                shadow.level = CheckLevel::Low;
                shadow.advice += L"（当前未启用远程桌面，暂不生效）";
            }
        }
    }

    // Who may connect; the list of user rights needs elevation.
    CheckItem& users = b.Add(Remote, L"允许远程桌面登录的账户");
    LSA_OBJECT_ATTRIBUTES attributes = {};
    attributes.Length = sizeof(attributes);
    LSA_HANDLE handle = nullptr;
    std::vector<std::wstring> allowed, denied;
    const bool opened = LsaOpenPolicy(nullptr, &attributes, POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION, &handle) >= 0;
    const bool readOk = opened && AccountsForRight(handle, L"SeRemoteInteractiveLogonRight", allowed);
    if (opened) {
        AccountsForRight(handle, L"SeDenyRemoteInteractiveLogonRight", denied);
        LsaClose(handle);
    }
    if (!readOk) {
        users.unverified = true;
        users.value = L"—";
        users.advice = L"需要管理员权限才能读取用户权限分配";
        return;
    }
    users.value = allowed.empty() ? L"没有账户被允许" : Join(allowed, L"、");
    AddField(users, L"明确拒绝", Join(denied, L"、"));
}

void CheckRemoteAssistance(Builder& b) {
    RegKey key;
    key.Open(HKEY_LOCAL_MACHINE, kRemoteAssistance);
    CheckItem& item = b.Add(Remote, L"远程协助");
    if (!key.IsValid()) {
        item.value = L"不可用";
        return;
    }
    uint32_t allow = 1;
    const bool present = Read(key, L"fAllowToGetHelp", allow);
    item.value = !present || allow ? L"已启用" : L"已禁用";
    if (!present || allow) {
        item.level = CheckLevel::Low;
        item.advice = L"已启用远程协助：用户发出邀请后他人即可远程控制本机，邀请文件常被钓鱼利用";
    }
}

void CheckRemoteServices(Builder& b, const Context& cx) {
    CheckItem& winrm = b.Add(Remote, L"WinRM 远程管理");
    const ServiceEntry* winrmService = cx.Service(L"WinRM");
    if (winrmService == nullptr) {
        winrm.value = L"未安装";
    } else {
        const bool running = winrmService->state == SERVICE_RUNNING;
        winrm.value = Format(L"%ls（启动类型：%ls）", running ? L"运行中" : L"未运行", ServiceStartName(winrmService->startType));
        for (const uint16_t port : {static_cast<uint16_t>(5985), static_cast<uint16_t>(5986)}) {
            const uint32_t owner = ListenerOf(cx, port);
            if (owner != 0) {
                AddField(winrm, L"监听", Format(L"%u/tcp ← %ls", port, ProcessText(cx, owner).c_str()));
            }
        }
        if (running) {
            winrm.level = CheckLevel::Medium;
            winrm.advice = L"WinRM 远程管理正在运行：拥有管理员权限的账户可以远程执行任意 PowerShell 命令，请确认是否需要";
        } else if (winrmService->startType == SERVICE_AUTO_START) {
            winrm.level = CheckLevel::Low;
            winrm.advice = L"WinRM 服务被设为自动启动（客户端系统默认为手动）";
        }
        winrm.target = CheckTarget::Services;
        winrm.targetArgument = L"WinRM";
    }

    struct Entry {
        const wchar_t* name;
        const wchar_t* label;
        CheckLevel running;
        CheckLevel automatic;
    };
    // A level of Ok means "not worth a remark".
    static const Entry kEntries[] = {
        {L"sshd", L"OpenSSH 服务器（SSH 远程登录）", CheckLevel::Medium, CheckLevel::Low},
        {L"TlntSvr", L"Telnet 服务器（明文传输）", CheckLevel::High, CheckLevel::Medium},
        {L"RemoteRegistry", L"远程注册表", CheckLevel::Medium, CheckLevel::Low},
        {L"RemoteAccess", L"路由和远程访问（VPN/拨入）", CheckLevel::Medium, CheckLevel::Ok},
        {L"MSFTPSVC", L"FTP 服务器 (IIS)", CheckLevel::Medium, CheckLevel::Low},
        {L"FTPSVC", L"FTP 发布服务", CheckLevel::Medium, CheckLevel::Low},
        {L"W3SVC", L"Web 服务器 (IIS)", CheckLevel::Low, CheckLevel::Ok},
        {L"SMTPSVC", L"SMTP 服务器", CheckLevel::Medium, CheckLevel::Low},
        {L"SNMP", L"SNMP 服务（明文团体名）", CheckLevel::Medium, CheckLevel::Low},
        {L"Simptcp", L"简单 TCP/IP 服务（echo、chargen 等）", CheckLevel::Medium, CheckLevel::Medium},
        {L"WebClient", L"WebDAV 客户端（常用于强制身份验证攻击）", CheckLevel::Low, CheckLevel::Ok},
        {L"SSDP", L"SSDP 发现服务", CheckLevel::Low, CheckLevel::Ok},
        {L"upnphost", L"UPnP 设备主机", CheckLevel::Low, CheckLevel::Ok},
    };
    CheckItem& services = b.Add(Remote, L"远程访问与高风险服务");
    std::vector<std::wstring> found;
    for (const auto& entry : kEntries) {
        const ServiceEntry* service = cx.Service(entry.name);
        if (service == nullptr) {
            continue;
        }
        const bool running = service->state == SERVICE_RUNNING;
        found.push_back(Format(L"%ls：%ls", entry.label, running ? L"运行中" : ServiceStartName(service->startType)));
        if (running && entry.running != CheckLevel::Ok) {
            Flag(services, entry.running, Format(L"%ls 正在运行，请确认是否需要", entry.label));
        } else if (!running && service->startType == SERVICE_AUTO_START && entry.automatic != CheckLevel::Ok) {
            Flag(services, entry.automatic, Format(L"%ls 被设为自动启动", entry.label));
        }
        if (services.level != CheckLevel::Ok && services.target == CheckTarget::None) {
            services.target = CheckTarget::Services;
            services.targetArgument = service->name;
        }
    }
    RegKey snmp;
    snmp.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities");
    if (snmp.IsValid()) {
        std::vector<std::wstring> communities;
        for (const auto& community : snmp.Values()) {
            communities.push_back(community.name + (IEquals(community.name, L"public") ? L"（默认团体名）" : L""));
        }
        AddField(services, L"SNMP 团体名", Join(communities, L"、"));
    }
    services.value = found.empty() ? L"未发现" : Join(found, L"；");
}

// True when 'keyword' appears at a word start (not glued onto the end of another ASCII word,
// so "rserver" does not match "TimeBrokerServer" and "radmin" does not match "ServerAdmin").
bool MatchesWordStart(const std::wstring& lower, const wchar_t* keyword) {
    size_t pos = lower.find(keyword);
    while (pos != std::wstring::npos) {
        if (pos == 0 || lower[pos - 1] < L'a' || lower[pos - 1] > L'z') {
            return true;
        }
        pos = lower.find(keyword, pos + 1);
    }
    return false;
}

// Names of the remote-control products that show up in incidents.
bool IsRemoteTool(const std::wstring& text) {
    static const wchar_t* const kWordKeywords[] = {
        L"teamviewer", L"anydesk",     L"todesk",     L"sunlogin",    L"oray",        L"rustdesk",      L"radmin",     L"rserver",
        L"famatech",   L"ammyy",       L"vnc",        L"tightvnc",    L"realvnc",     L"ultravnc",      L"tigervnc",   L"winvnc",
        L"tvnserver",  L"splashtop",   L"screenconnect", L"connectwise", L"netsupport", L"dameware",    L"logmein",    L"parsec",
        L"supremo",    L"remotepc",    L"aeroadmin",  L"ultraviewer", L"meshagent",   L"action1",       L"向日葵",
    };
    const std::wstring lower = ToLower(text);
    for (const wchar_t* keyword : kWordKeywords) {
        if (MatchesWordStart(lower, keyword)) {
            return true;
        }
    }
    return false;
}

void CheckRemoteTools(Builder& b, const Context& cx) {
    CheckItem& item = b.Add(Remote, L"远程控制软件");
    std::vector<std::wstring> running, installed, clients;
    for (const auto& service : cx.services) {
        if (!IsRemoteTool(service.name + L" " + service.displayName + L" " + service.imagePath + L" " + service.serviceDll)) {
            continue;
        }
        std::wstring text = Format(L"%ls（服务 %ls）", service.displayName.empty() ? service.name.c_str() : service.displayName.c_str(),
                                   service.name.c_str());
        (service.state == SERVICE_RUNNING ? running : installed).push_back(std::move(text));
    }
    // The tools can also run as a plain program, without a service.
    std::unordered_set<std::wstring> seen;
    for (const auto& process : cx.processes) {
        const uint32_t pid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(process.pid));
        const std::wstring path = ImagePathOf(pid);
        const std::wstring& name = path.empty() ? process.imageName : path;
        if (name.empty() || !seen.insert(ToLower(name)).second) {
            continue;
        }
        const std::wstring file = ToLower(paths::FileName(name));
        if (file == L"mstsc.exe" || file == L"msra.exe") {
            clients.push_back(Format(L"%ls (PID %u)", file.c_str(), pid));
        } else if (IsRemoteTool(name)) {
            running.push_back(path.empty() ? Format(L"%ls (PID %u)", process.imageName.c_str(), pid)
                                           : Format(L"%ls (PID %u：%ls)", paths::FileName(path).c_str(), pid, path.c_str()));
            if (item.targetArgument.empty()) {
                item.target = CheckTarget::Processes;
                item.targetArgument = std::to_wstring(pid);
            }
        }
    }
    item.value = !running.empty() ? Format(L"%u 个正在运行：%ls", static_cast<unsigned>(running.size()), Join(running, L"；").c_str())
                  : !installed.empty() ? Format(L"已安装 %u 个，均未运行", static_cast<unsigned>(installed.size()))
                                       : L"未发现";
    if (!running.empty()) {
        item.level = CheckLevel::Medium;
        item.advice = L"正在运行远程控制软件：请确认是否为本人安装；来路不明的远程控制软件是攻击者维持控制的常用手段";
    }
    for (const auto& text : running) {
        AddField(item, L"正在运行", text);
    }
    for (const auto& text : installed) {
        AddField(item, L"已安装", text);
    }
    AddField(item, L"正在使用的系统远程桌面/协助程序", Join(clients, L"；"));
}

void CheckAdminPorts(Builder& b, const Context& cx) {
    CheckItem& item = b.Add(Remote, L"远程管理端口监听");
    struct Port {
        uint16_t first;
        uint16_t last;
        const wchar_t* label;
        CheckLevel level;
    };
    static const Port kPorts[] = {
        {23, 23, L"Telnet", CheckLevel::High},
        {22, 22, L"SSH", CheckLevel::Low},
        {3389, 3389, L"远程桌面", CheckLevel::Low},
        {5900, 5910, L"VNC", CheckLevel::Medium},
        {5985, 5986, L"WinRM 远程管理", CheckLevel::Low},
        {4899, 4899, L"Radmin", CheckLevel::Medium},
        {5938, 5938, L"TeamViewer", CheckLevel::Medium},
        {7070, 7070, L"AnyDesk", CheckLevel::Medium},
        {21115, 21119, L"RustDesk", CheckLevel::Medium},
        {5650, 5650, L"ScreenConnect", CheckLevel::Medium},
        {6568, 6568, L"NetSupport Manager", CheckLevel::Medium},
    };
    std::vector<std::wstring> found;
    for (const auto& connection : cx.connections) {
        if (!IsListening(connection) || !IsPublicEndpoint(connection)) {
            continue;  // loopback listeners are not reachable from other machines
        }
        const Port* match = nullptr;
        for (const auto& port : kPorts) {
            if (connection.localPort >= port.first && connection.localPort <= port.last) {
                match = &port;
                break;
            }
        }
        if (match == nullptr) {
            continue;
        }
        const uint32_t pid = connection.processId;
        const std::wstring owner = ProcessText(cx, pid);
        const std::wstring text = Format(L"%u/tcp（%ls）← %ls", connection.localPort, match->label, owner.c_str());
        if (std::find(found.begin(), found.end(), text) != found.end()) {
            continue;  // the same listener on IPv4 and IPv6
        }
        found.push_back(text);
        Flag(item, match->level, Format(L"%u/tcp（%ls）正由 %ls 监听，请确认是否为本人使用", connection.localPort, match->label, owner.c_str()));
    }
    item.value = found.empty() ? L"无" : Join(found, L"；");
}

}  // namespace

void CheckRemoteAccess(Builder& b, const Context& cx) {
    CheckRemoteDesktop(b, cx);
    CheckRemoteAssistance(b);
    CheckRemoteServices(b, cx);
    CheckRemoteTools(b, cx);
    CheckAdminPorts(b, cx);
}

}  // namespace wh::sys::baseline

const std::vector<std::wstring>& CheckCategories() {
    static const std::vector<std::wstring> categories = {L"网络", L"远程访问", L"登录与账户", L"系统加固", L"防护与更新"};
    return categories;
}

Status QueryBaseline(std::vector<CheckItem>& out, std::wstring& note) {
    out.clear();
    Status status = Status::None();
    // Shared by the checks below and by the protection check, which may still be running
    // when this function returns.
    const auto cx = std::make_shared<baseline::Context>();
    cx->build = nt::OsBuildNumber();
    status = QueryServices(cx->services);
    QueryConnections(cx->connections);
    QueryProcessSnapshot(cx->processes);

    // The antivirus products answer through WMI and can take a moment: they get their own
    // budget and must not hold up the rest of the checks.
    const auto protection = std::make_shared<std::vector<CheckItem>>();
    const auto protectionNote = std::make_shared<std::wstring>();
    const bool finished = baseline::WithTimeout(baseline::kProtectionBudgetMs, [cx, protection, protectionNote] {
        baseline::Builder builder(*protection);
        baseline::CheckProtection(builder, *cx, *protectionNote);
    });

    baseline::Builder builder(out);
    baseline::CheckNetwork(builder, *cx);
    baseline::CheckRemoteAccess(builder, *cx);
    baseline::CheckLogon(builder, *cx);
    baseline::CheckHardening(builder, *cx);
    if (finished) {
        out.insert(out.end(), protection->begin(), protection->end());
        note += *protectionNote;
    } else {
        builder.Unverified(baseline::Protection, L"防护软件状态", L"查询超时：安全中心或 Defender 服务没有响应");
        note += L"防护软件状态查询超时";
    }
    return status;
}

}  // namespace wh::sys
