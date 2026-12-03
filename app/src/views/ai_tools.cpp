#include "pch.h"
#include "views/ai_tools_internal.h"

#include <lm.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/accounts.h"
#include "sys/artifacts.h"
#include "sys/autostart.h"
#include "sys/baseline.h"
#include "sys/driver_client.h"
#include "sys/eventlog.h"
#include "sys/file_ver.h"
#include "sys/filetools.h"
#include "sys/firewall.h"
#include "sys/indirect.h"
#include "sys/kernel.h"
#include "sys/network.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "sys/process.h"
#include "sys/process_detail.h"
#include "sys/registry.h"
#include "sys/services.h"
#include "sys/shell.h"
#include "sys/sysinfo.h"
#include "sys/tasks.h"
#include "sys/wmi.h"
#include "views/account_view.h"
#include "views/artifacts_view.h"
#include "views/autostart_view.h"
#include "views/common.h"
#include "views/firewall_view.h"
#include "views/html_report.h"
#include "views/kernel_views.h"
#include "views/network_views.h"
#include "views/service_view.h"
#include "views/task_view.h"
#include "views/wmi_view.h"

namespace wh::views {

namespace aid {

// ---- schema pieces -----------------------------------------------------------------------

Json J(const std::wstring& value) { return Json::String(value); }

Json Object(std::initializer_list<std::pair<const wchar_t*, Json>> members) {
    Json object = Json::Object();
    for (const auto& member : members) {
        object.Set(member.first, member.second);
    }
    return object;
}

Json Text(const wchar_t* description) { return Object({{L"type", J(L"string")}, {L"description", J(description)}}); }

Json Choice(const wchar_t* description, std::initializer_list<const wchar_t*> values) {
    Json list = Json::Array();
    for (const wchar_t* value : values) {
        list.Push(J(value));
    }
    return Object({{L"type", J(L"string")}, {L"enum", std::move(list)}, {L"description", J(description)}});
}

Json Number(const wchar_t* description, int64_t minimum, int64_t maximum) {
    return Object({{L"type", J(L"integer")}, {L"minimum", Json::Integer(minimum)}, {L"maximum", Json::Integer(maximum)},
                   {L"description", J(description)}});
}

Json Flag(const wchar_t* description) { return Object({{L"type", J(L"boolean")}, {L"description", J(description)}}); }

Json List(const wchar_t* description) { return Object({{L"type", J(L"array")}, {L"items", Text(L"")}, {L"description", J(description)}}); }

Json Schema(std::initializer_list<std::pair<const wchar_t*, Json>> properties, std::initializer_list<const wchar_t*> required) {
    Json schema = Object({{L"type", J(L"object")}, {L"additionalProperties", Json::Boolean(false)}});
    Json members = Json::Object();
    for (const auto& property : properties) {
        members.Set(property.first, property.second);
    }
    Json needed = Json::Array();
    for (const wchar_t* name : required) {
        needed.Push(J(name));
    }
    schema.Set(L"properties", std::move(members));
    schema.Set(L"required", std::move(needed));
    return schema;
}

ToolDefinition Make(const wchar_t* name, const wchar_t* description, Json schema, ToolClass clazz, Run run, Describe describe) {
    ToolDefinition tool;
    tool.name = name;
    tool.description = description;
    tool.schema = std::move(schema);
    tool.clazz = clazz;
    tool.run = run;
    if (describe != nullptr) {
        tool.describe = describe;
    }
    return tool;
}

// ---- reading arguments -------------------------------------------------------------------

std::wstring Args::Text(const wchar_t* key) const { return Trim(input_.Get(key).AsText()); }

std::wstring Args::Lower(const wchar_t* key) const { return ToLower(Text(key)); }

int64_t Args::Int(const wchar_t* key, int64_t fallback, int64_t minimum, int64_t maximum) const {
    int64_t value = fallback;
    const Json& given = input_.Get(key);
    if (given.IsNumber()) {
        value = given.AsInt();
    } else if (given.IsString()) {
        const std::wstring text = Trim(given.AsString());
        if (text.size() <= 18 && !text.empty() &&
            std::all_of(text.begin(), text.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; })) {
            value = std::stoll(text);
        }
    }
    return (std::max)(minimum, (std::min)(maximum, value));
}

bool Args::Flag(const wchar_t* key, bool fallback) const {
    const Json& given = input_.Get(key);
    if (given.IsBool()) {
        return given.AsBool();
    }
    return given.IsString() ? IEquals(given.AsString(), L"true") : fallback;
}

// ---- writing results ---------------------------------------------------------------------

std::wstring Cell(const std::wstring& value) {
    std::wstring out;
    const size_t shown = (std::min)(value.size(), kMaxCell);
    out.reserve(shown + 1);
    for (size_t i = 0; i < shown; ++i) {
        const wchar_t c = value[i];
        out += c == L'\t' || c == L'\r' || c == L'\n' || c < 0x20 ? L' ' : c;
    }
    if (shown < value.size()) {
        out += L"…";
    }
    return out;
}

const wchar_t* RiskLabel(ui::Risk risk) noexcept {
    switch (risk) {
    case ui::Risk::High: return L"高风险";
    case ui::Risk::Medium: return L"需关注";
    case ui::Risk::Low: return L"提示";
    default: return L"";
    }
}

std::wstring Finish(std::wstring text, size_t maxChars) {
    if (text.size() <= maxChars) {
        return text;
    }
    size_t cut = text.rfind(L'\n', maxChars);
    if (cut == std::wstring::npos || cut < maxChars / 2) {
        cut = maxChars;
    }
    text.resize(cut);
    text += L"\n…（输出已截断：请用更具体的筛选条件缩小范围）\n";
    return text;
}

ToolResult Failure(const std::wstring& text) { return {text, true}; }

std::wstring ActionFailure(const wchar_t* what, const Status& status) {
    const bool needsElevation = status.code == ERROR_ELEVATION_REQUIRED || status.code == ERROR_ACCESS_DENIED;
    return Format(L"%ls失败：%ls%ls", what, status.Message().c_str(),
                  needsElevation ? L"（提示：需要以管理员身份运行 WinHunter）" : L"");
}

uint32_t PidOf(HANDLE pid) noexcept { return static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(pid)); }

std::wstring UptimeText(uint64_t seconds) {
    const uint64_t days = seconds / 86400;
    const uint64_t hours = (seconds % 86400) / 3600;
    const uint64_t minutes = (seconds % 3600) / 60;
    if (days > 0) return Format(L"%llu 天 %llu 小时", static_cast<unsigned long long>(days), static_cast<unsigned long long>(hours));
    if (hours > 0) return Format(L"%llu 小时 %llu 分钟", static_cast<unsigned long long>(hours), static_cast<unsigned long long>(minutes));
    return Format(L"%llu 分钟", static_cast<unsigned long long>(minutes));
}

void AddLine(std::wstring& out, const wchar_t* name, const std::wstring& value) {
    if (!value.empty()) {
        out += std::wstring(name) + L": " + value + L"\n";
    }
}

std::wstring LeafName(const std::wstring& objectPath) {
    const size_t slash = objectPath.rfind(L'\\');
    return slash == std::wstring::npos ? objectPath : objectPath.substr(slash + 1);
}

bool IsDrivePath(const std::wstring& text) noexcept { return text.size() >= 3 && text[1] == L':' && (text[2] == L'\\' || text[2] == L'/'); }

// ---- shared pieces -----------------------------------------------------------------------

void SignatureVerifier::Verify(std::shared_ptr<const sys::FileInfo>& target, const std::wstring& path, bool flagged) {
    if (target != nullptr || budget_ == 0 || path.empty()) {
        return;
    }
    if (!flagged && paths::IsSystemOwned(path)) {
        return;
    }
    target = sys::FileVerService::Get().Get(path);
    --budget_;
}

std::wstring SignatureOf(const std::shared_ptr<const sys::FileInfo>& file) {
    return file != nullptr ? file->SignatureText() : std::wstring();
}

void LoadProcessSet(ProcessSet& set, const CancellationToken& cancel) {
    std::vector<sys::ProcessSnapshot> snapshot;
    sys::QueryProcessSnapshot(snapshot);
    std::unordered_map<uint32_t, std::wstring> names;
    names.reserve(snapshot.size() * 2);
    for (const auto& process : snapshot) {
        names[PidOf(process.pid)] = process.imageName;
    }
    set.items.clear();
    set.byPid.clear();
    set.items.reserve(snapshot.size());
    for (auto& process : snapshot) {
        ProcessItem item;
        item.snap = std::move(process);
        const auto parent = names.find(PidOf(item.snap.parentPid));
        if (parent != names.end()) {
            item.parentName = parent->second;
        }
        set.byPid[PidOf(item.snap.pid)] = set.items.size();
        set.items.push_back(std::move(item));
    }
    for (auto& item : set.items) {
        if (cancel.Cancelled()) {
            return;
        }
        sys::ProcessBasic basic;
        sys::QueryProcessBasic(item.snap.pid, basic);
        item.path = basic.path;
        item.commandLine = basic.commandLine;
        item.user = basic.user;
        item.integrity = basic.integrity;
        item.protection = basic.protection;
        item.enriched = true;
        item.noFile = basic.path.empty();
    }
}

void VerifyProcessSignatures(ProcessSet& set, unsigned budget) {
    SignatureVerifier verifier(budget);
    for (auto& item : set.items) {
        if (item.noFile) {
            continue;
        }
        std::wstring reason;
        verifier.Verify(item.file, item.path, EvaluateProcessRisk(item, reason) != ui::Risk::None);
    }
}

// Shortens one long value (a registry value's data) for a table cell.
std::wstring Clip(const std::wstring& text, size_t limit) {
    if (text.size() <= limit) {
        return text;
    }
    std::wstring out = text.substr(0, limit);
    for (wchar_t& c : out) {
        if (c == L'\t' || c == L'\r' || c == L'\n' || c < 0x20) {
            c = L' ';
        }
    }
    return out + L"…";
}

std::wstring Join(const std::vector<std::wstring>& items, const wchar_t* separator, size_t maximum) {
    std::wstring out;
    for (size_t i = 0; i < items.size() && i < maximum; ++i) {
        if (i != 0) {
            out += separator;
        }
        out += items[i];
    }
    return out;
}

uint64_t FileTimeValue(const FILETIME& time) noexcept {
    return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

std::wstring NowText() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return FormatDateTime(FileTimeValue(now));
}

uint64_t NowValue() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return FileTimeValue(now);
}

// English names of the autostart kinds, for the category filter a model is likely to use.
const wchar_t* AutostartKindName(sys::AutostartKind kind) noexcept {
    switch (kind) {
    case sys::AutostartKind::Run: return L"run";
    case sys::AutostartKind::StartupFolder: return L"startup folder";
    case sys::AutostartKind::LogonScript: return L"logon script";
    case sys::AutostartKind::AppInit: return L"appinit";
    case sys::AutostartKind::ImageHijack: return L"image hijack";
    case sys::AutostartKind::EnvironmentInject: return L"environment inject";
    case sys::AutostartKind::SilentProcessExit: return L"silent process exit";
    case sys::AutostartKind::Winlogon: return L"winlogon";
    case sys::AutostartKind::LsaPackage: return L"lsa package";
    case sys::AutostartKind::ActiveSetup: return L"active setup";
    case sys::AutostartKind::AppCertDll: return L"appcert dll";
    case sys::AutostartKind::BootExecute: return L"boot execute";
    case sys::AutostartKind::ComClass: return L"com class";
    case sys::AutostartKind::ShellObject: return L"shell object";
    case sys::AutostartKind::AppPaths: return L"app paths";
    case sys::AutostartKind::PrintMonitor: return L"print monitor";
    case sys::AutostartKind::NetshHelper: return L"netsh helper";
    case sys::AutostartKind::NetworkProvider: return L"network provider";
    case sys::AutostartKind::Screensaver: return L"screensaver";
    case sys::AutostartKind::CommandProcessor: return L"command processor";
    case sys::AutostartKind::SafeBoot: return L"safeboot";
    case sys::AutostartKind::CredentialProvider: return L"credential provider";
    }
    return L"";
}

std::wstring AutostartLocation(const sys::AutostartEntry& entry) { return entry.fileEntry ? entry.keyPath : sys::FullRegPath(entry); }

std::wstring AutostartName(const sys::AutostartEntry& entry) {
    if (entry.fileEntry || !entry.valueName.empty()) {
        return entry.name;
    }
    return entry.wholeKey ? L"(整个项)" : L"(默认值)";
}

const sys::AutostartEntry* FindAutostart(std::vector<sys::AutostartEntry>& entries, const std::wstring& location, const std::wstring& name) {
    for (auto& entry : entries) {
        if (!IEquals(AutostartLocation(entry), location)) {
            continue;
        }
        if (entry.fileEntry || IEquals(AutostartName(entry), name)) {
            return &entry;
        }
    }
    return nullptr;
}

const wchar_t* WmiConsumerName(int kind) noexcept {
    switch (kind) {
    case sys::kWmiConsumerCommand: return L"命令行";
    case sys::kWmiConsumerScript: return L"脚本";
    case sys::kWmiConsumerEventLog:
    case sys::kWmiConsumerNtLog: return L"写事件日志";
    case sys::kWmiConsumerSmtp: return L"发送邮件";
    case sys::kWmiConsumerLogFile: return L"写日志文件";
    default: return L"其他";
    }
}

// ---- system ------------------------------------------------------------------------------

ToolResult SystemInfo(const Json& /*input*/, CancellationToken& /*cancel*/) {
    std::vector<sys::SystemInfoItem> items;
    sys::HostSummary host;
    sys::QuerySystemInfo(items, &host);
    std::wstring out;
    AddLine(out, L"计算机名", host.computerName);
    AddLine(out, L"域/工作组", host.domainOrWorkgroup + (host.domainJoined ? L"（已加入域）" : L""));
    AddLine(out, L"操作系统", Format(L"%ls %ls (build %u.%u)", host.osName.c_str(), host.architecture.c_str(), host.build, host.ubr));
    AddLine(out, L"当前用户", host.currentUser + (host.elevated ? L"（管理员已提升）" : L"（标准用户，未提升：部分数据需要管理员权限）"));
    AddLine(out, L"启动时间", FormatDateTime(host.bootTime) + L"（已运行 " + UptimeText(host.uptimeSeconds) + L"）");
    AddLine(out, L"处理器", Format(L"%ls（%u 核 / %u 线程）", host.cpuName.c_str(), host.physicalCores, host.logicalProcessors));
    AddLine(out, L"内存", Format(L"已用 %ls / %ls", FormatSize(host.usedMemoryBytes).c_str(), FormatSize(host.totalMemoryBytes).c_str()));
    AddLine(out, L"虚拟化", host.virtualization);
    AddLine(out, L"时区", host.timeZone);
    AddLine(out, L"现在", NowText());

    Table table({L"级别", L"类别", L"项目", L"当前值", L"说明"});
    for (const auto& item : items) {
        if (item.level != sys::InfoLevel::Ok) {
            table.Row(RiskLabel(static_cast<ui::Risk>(static_cast<int>(item.level))), item.category, item.name, item.value, item.note);
        }
    }
    out += Format(L"\n存在风险的系统项：%u 项", static_cast<unsigned>(table.Rows()));
    if (table.Rows() > 0) {
        out += L"\n" + Finish(table.Build(), 8000);
    }
    return {Finish(out)};
}

ToolResult RiskOverview(const Json& /*input*/, CancellationToken& /*cancel*/) {
    std::vector<RiskFinding> findings;
    HtmlReportSummary summary;
    GenerateHtmlReport(&summary, nullptr, &findings);
    std::wstring out = Format(L"风险评估：高风险 %u，需关注 %u，提示 %u，未检查（需要管理员权限）%u。", summary.high, summary.medium,
                              summary.low, summary.unverified);
    if (summary.unverified > 0) {
        out += L"\n有项目未能检查：让用户以管理员身份重启 WinHunter 后再排查可以得到完整结果。";
    }
    Table table({L"级别", L"模块", L"对象", L"说明"});
    for (size_t i = 0; i < findings.size() && i < 80; ++i) {
        const RiskFinding& finding = findings[i];
        table.Row(RiskLabel(finding.level), finding.module, finding.subject, finding.detail);
    }
    out += Format(L"\n重点发现（高风险与需关注，按严重程度排序）：共 %u 条", static_cast<unsigned>(findings.size()));
    if (findings.size() > 80) {
        out += L"，下面只列出前 80 条，其余可用各 list_* 工具按模块查看";
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

// ---- processes -----------------------------------------------------------------------------

ToolResult ListProcesses(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring name = args.Lower(L"name_contains");
    const std::wstring pathFilter = args.Lower(L"path_contains");
    const bool flaggedOnly = args.Flag(L"flagged_only", false);
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 150, 1, 500));

    ProcessSet set;
    LoadProcessSet(set, cancel);
    VerifyProcessSignatures(set);
    struct Row {
        size_t index;
        ui::Risk risk;
    };
    std::vector<Row> rows;
    for (size_t i = 0; i < set.items.size(); ++i) {
        const ProcessItem& item = set.items[i];
        std::wstring reason;
        const ui::Risk risk = EvaluateProcessRisk(item, reason);
        if (flaggedOnly && risk == ui::Risk::None) {
            continue;
        }
        if (!name.empty() && !IContains(item.snap.imageName, name) && !IContains(paths::FileName(item.path), name)) {
            continue;
        }
        if (!pathFilter.empty() && !IContains(item.path, pathFilter) && !IContains(item.commandLine, pathFilter)) {
            continue;
        }
        rows.push_back({i, risk});
    }
    std::stable_sort(rows.begin(), rows.end(), [&set](const Row& a, const Row& b) {
        if (a.risk != b.risk) {
            return a.risk > b.risk;
        }
        return set.items[a.index].snap.createTime > set.items[b.index].snap.createTime;
    });

    Table table({L"PID", L"父PID", L"进程名", L"用户", L"启动时间", L"内存", L"风险", L"原因", L"映像路径", L"参数", L"签名"});
    size_t shown = 0;
    for (const Row& row : rows) {
        if (shown >= limit) {
            break;
        }
        ++shown;
        const ProcessItem& item = set.items[row.index];
        std::wstring reason;
        EvaluateProcessRisk(item, reason);
        // The path has its own column: only what the command line adds is shown here.
        std::wstring arguments = item.commandLine;
        if (arguments.size() >= item.path.size() + 2 && IStartsWith(arguments, L"\"" + item.path + L"\"")) {
            arguments = Trim(arguments.substr(item.path.size() + 2));
        } else if (IEquals(arguments, item.path)) {
            arguments.clear();
        }
        table.Row(PidOf(item.snap.pid), PidOf(item.snap.parentPid), item.snap.imageName, item.user, FormatDateTime(item.snap.createTime),
                  FormatSize(item.snap.workingSet), RiskLabel(row.risk), reason, item.path, arguments,
                  item.noFile ? std::wstring(L"（无映像文件）") : SignatureOf(item.file));
    }
    std::wstring out = Format(L"共 %u 个进程，符合条件的 %u 个，按风险和启动时间排序。", static_cast<unsigned>(set.items.size()),
                              static_cast<unsigned>(rows.size()));
    if (rows.size() > limit) {
        out += Format(L"下面只列出前 %u 个，其余请用 name_contains / path_contains / flagged_only 缩小范围。", static_cast<unsigned>(limit));
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ProcessDetail(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 1, 0xFFFFFFFF));
    ProcessSet set;
    LoadProcessSet(set, cancel);
    const auto found = set.byPid.find(pid);
    if (found == set.byPid.end()) {
        return Failure(Format(L"进程 %u 不存在（可能已经退出）。", pid));
    }
    ProcessItem item = set.items[found->second];  // a copy: the signature goes into it below
    if (!item.noFile) {
        item.file = sys::FileVerService::Get().Get(item.path);
    }
    const uint32_t parentPid = PidOf(item.snap.parentPid);
    const uint64_t now = NowValue();

    std::wstring out;
    AddLine(out, L"进程", Format(L"%ls (PID %u)", item.snap.imageName.c_str(), pid));
    if (parentPid == 0) {
        out += L"父进程: -\n";
    } else {
        const auto parent = set.byPid.find(parentPid);
        // A parent that started later than the child is another process that got the same PID.
        if (parent != set.byPid.end() && set.items[parent->second].snap.createTime <= item.snap.createTime) {
            const ProcessItem& parentItem = set.items[parent->second];
            AddLine(out, L"父进程", Format(L"PID %u %ls（仍在运行）", parentPid, parentItem.snap.imageName.c_str()));
            AddLine(out, L"父进程路径", parentItem.path);
            AddLine(out, L"父进程命令行", parentItem.commandLine);
        } else {
            out += Format(L"父进程: PID %u（已退出，或该 PID 已被别的进程复用）\n", parentPid);
        }
    }
    AddLine(out, L"启动时间",
            FormatDateTime(item.snap.createTime) + L"（已运行 " + UptimeText(item.snap.createTime < now ? (now - item.snap.createTime) / 10000000ull : 0) + L"）");
    AddLine(out, L"用户", item.user);
    AddLine(out, L"完整性", item.integrity);
    AddLine(out, L"保护", item.protection);
    out += Format(L"会话: %u\n", item.snap.sessionId);
    out += Format(L"线程: %u，句柄: %u，CPU 时间: %ls\n", item.snap.threadCount, item.snap.handleCount,
                  FormatCpuTime(item.snap.kernelTime + item.snap.userTime).c_str());
    out += Format(L"内存: 工作集 %ls，专用字节 %ls\n", FormatSize(item.snap.workingSet).c_str(), FormatSize(item.snap.privateBytes).c_str());
    AddLine(out, L"映像路径", item.path);
    AddLine(out, L"命令行", item.commandLine);
    std::wstring reason;
    const ui::Risk risk = EvaluateProcessRisk(item, reason);
    AddLine(out, L"风险", reason.empty() ? std::wstring(L"未发现异常") : std::wstring(RiskLabel(risk)) + L"：" + reason);

    // ---- the file behind the process
    if (item.noFile) {
        out += L"\n[文件] 进程没有用户态映像文件（系统关键进程）。\n";
    } else {
        out += L"\n[文件]\n";
        if (item.file != nullptr) {
            AddLine(out, L"公司", item.file->company);
            AddLine(out, L"描述", item.file->description);
            AddLine(out, L"产品", item.file->productName);
            AddLine(out, L"版本", item.file->fileVersion);
            AddLine(out, L"原始文件名", item.file->originalName);
            AddLine(out, L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
            AddLine(out, L"签名者", item.file->signer);
        }
        WIN32_FILE_ATTRIBUTE_DATA attributes{};
        if (GetFileAttributesExW(item.path.c_str(), GetFileExInfoStandard, &attributes)) {
            const uint64_t size = (static_cast<uint64_t>(attributes.nFileSizeHigh) << 32) | attributes.nFileSizeLow;
            out += Format(L"大小: %ls，创建: %ls，修改: %ls\n", FormatSize(size).c_str(),
                          FormatDateTime(FileTimeValue(attributes.ftCreationTime)).c_str(),
                          FormatDateTime(FileTimeValue(attributes.ftLastWriteTime)).c_str());
            if (size <= 256ull * 1024 * 1024) {
                sys::FileHashes hashes;
                if (sys::ComputeFileHashes(item.path, hashes).Ok()) {
                    AddLine(out, L"MD5", hashes.md5);
                    AddLine(out, L"SHA256", hashes.sha256);
                }
            }
        } else {
            out += Format(L"文件无法读取（错误 %lu）。\n", static_cast<unsigned long>(GetLastError()));
        }
    }

    // ---- processes it started
    Table children({L"PID", L"进程名", L"启动时间", L"映像路径"});
    unsigned childCount = 0;
    for (const auto& candidate : set.items) {
        if (PidOf(candidate.snap.parentPid) == pid && PidOf(candidate.snap.pid) != pid) {
            ++childCount;
            if (children.Rows() < 25) {
                children.Row(PidOf(candidate.snap.pid), candidate.snap.imageName, FormatDateTime(candidate.snap.createTime), candidate.path);
            }
        }
    }
    out += Format(L"\n[子进程] %u 个", childCount);
    if (children.Rows() > 0) {
        out += L"\n" + children.Build();
    }

    // ---- network
    std::vector<sys::Connection> connections;
    sys::QueryConnections(connections);
    Table network({L"协议", L"本地地址", L"远程地址", L"状态"});
    unsigned connectionCount = 0;
    for (const auto& connection : connections) {
        if (connection.processId == pid) {
            ++connectionCount;
            if (network.Rows() < 25) {
                network.Row(sys::ProtocolName(connection.protocol), connection.localAddress + L":" + std::to_wstring(connection.localPort),
                            connection.remotePort != 0 ? connection.remoteAddress + L":" + std::to_wstring(connection.remotePort) : L"-",
                            sys::IsUdp(connection) ? L"UDP" : sys::TcpStateName(connection.state));
            }
        }
    }
    out += Format(L"\n[网络连接] %u 条", connectionCount);
    if (network.Rows() > 0) {
        out += L"\n" + network.Build();
    }

    // ---- modules, hooks, threads, token
    std::vector<sys::ProcessModule> modules;
    if (sys::QueryProcessModules(pid, modules).Ok() && !modules.empty()) {
        SignatureVerifier verifier(40);
        Table outside({L"基址", L"模块路径", L"签名"});
        for (const auto& module : modules) {
            if (!module.path.empty() && !paths::IsUnder(module.path, paths::WindowsDirectory()) && outside.Rows() < 30) {
                std::shared_ptr<const sys::FileInfo> info;
                verifier.Verify(info, module.path, true);
                outside.Row(FormatPtr(module.base), module.path, SignatureOf(info));
            }
        }
        out += Format(L"\n[模块] 共 %u 个，位于 Windows 目录之外且显示在此的 %u 个", static_cast<unsigned>(modules.size()),
                      static_cast<unsigned>(outside.Rows()));
        if (outside.Rows() > 0) {
            out += L"\n" + outside.Build();
        }
        std::vector<sys::InlineHook> hooks;
        if (sys::ScanProcessHooks(pid, modules, hooks).Ok() && !hooks.empty()) {
            Table hookTable({L"函数", L"类型"});
            for (const auto& hook : hooks) {
                if (hookTable.Rows() < 20) {
                    hookTable.Row(hook.moduleName + L"!" + hook.functionName, hook.kind);
                }
            }
            out += Format(L"\n[内联 Hook] %u 个\n", static_cast<unsigned>(hooks.size())) + hookTable.Build();
        }
    }
    std::vector<sys::ProcessThread> threads;
    if (sys::QueryProcessThreads(pid, modules, threads).Ok() && !threads.empty()) {
        Table threadTable({L"线程ID", L"起始地址", L"说明"});
        for (const auto& thread : threads) {
            if ((thread.unbacked || thread.hideFromDebugger) && threadTable.Rows() < 15) {
                threadTable.Row(thread.tid, thread.startSymbol, thread.unbacked ? L"起始地址不在任何已加载模块内（无主代码）" : L"对调试器隐藏");
            }
        }
        out += Format(L"\n[线程] 共 %u 个，可疑的 %u 个", static_cast<unsigned>(threads.size()), static_cast<unsigned>(threadTable.Rows()));
        if (threadTable.Rows() > 0) {
            out += L"\n" + threadTable.Build();
        }
    }
    sys::ProcessTokenDetail token;
    if (sys::QueryProcessTokenDetail(pid, token).Ok()) {
        std::vector<std::wstring> privileges;
        for (const auto& privilege : token.privileges) {
            if (privilege.enabled) {
                privileges.push_back(privilege.name);
            }
        }
        AddLine(out, L"\n[令牌] 用户", token.user);
        AddLine(out, L"SID", token.sid);
        AddLine(out, L"完整性", token.integrity);
        AddLine(out, L"提升状态", token.elevation);
        AddLine(out, L"保护", token.protection);
        AddLine(out, L"已启用的特权", Join(privileges, L", ", 40));
    }

    // ---- persistence that points at this very file
    if (!item.path.empty()) {
        Table persistence({L"类型", L"名称", L"位置"});
        std::vector<sys::AutostartEntry> autostarts;
        std::wstring note;
        sys::QueryAutostarts(autostarts, note);
        for (const auto& entry : autostarts) {
            if (IEquals(entry.imagePath, item.path) && persistence.Rows() < 20) {
                persistence.Row(entry.category, entry.name, AutostartLocation(entry));
            }
        }
        std::vector<sys::TaskEntry> tasks;
        sys::QueryTasks(tasks, note);
        for (const auto& task : tasks) {
            if (IEquals(task.imagePath, item.path) && persistence.Rows() < 20) {
                persistence.Row(L"计划任务", task.name, task.path);
            }
        }
        std::vector<sys::ServiceEntry> services;
        sys::QueryServices(services);
        for (const auto& service : services) {
            if ((IEquals(service.imagePath, item.path) || IEquals(service.serviceDll, item.path)) && persistence.Rows() < 20) {
                persistence.Row(L"服务", service.name, service.imagePathRaw);
            }
        }
        out += Format(L"\n[引用该文件的启动项 / 计划任务 / 服务] %u 个", static_cast<unsigned>(persistence.Rows()));
        if (persistence.Rows() > 0) {
            out += L"\n" + persistence.Build();
        }
    }
    return {Finish(out, 24000)};
}

// ---- network ------------------------------------------------------------------------------

ToolResult ListConnections(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring state = args.Lower(L"state");
    const uint32_t pid = static_cast<uint32_t>(args.Int(L"pid", 0, 0, 0xFFFFFFFF));
    const std::wstring remote = args.Lower(L"remote_contains");
    const uint16_t port = static_cast<uint16_t>(args.Int(L"port", 0, 0, 65535));
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 150, 1, 600));

    std::vector<ConnectionItem> items;
    const std::wstring note = ConnectionView::LoadWithNote(items, cancel);
    SignatureVerifier verifier;
    for (auto& item : items) {
        const bool active = sys::IsEstablished(item.connection) || sys::IsListening(item.connection);
        verifier.Verify(item.file, item.processPath, active && !paths::IsSystemOwned(item.processPath));
    }

    struct Row {
        size_t index;
        ui::Risk risk;
        int rank;
    };
    std::vector<Row> rows;
    for (size_t i = 0; i < items.size(); ++i) {
        const ConnectionItem& item = items[i];
        const sys::Connection& connection = item.connection;
        const bool established = sys::IsEstablished(connection);
        const bool listening = sys::IsListening(connection);
        if (state == L"established" && !established) continue;
        if (state == L"listening" && !listening) continue;
        if (pid != 0 && connection.processId != pid) continue;
        if (!remote.empty() && !IContains(connection.remoteAddress, remote) && !IContains(item.hostName, remote)) continue;
        if (port != 0 && connection.localPort != port && connection.remotePort != port) continue;
        RiskAccumulator risk;
        EvaluateConnectionRisk(item, risk);
        rows.push_back({i, risk.Level(), established ? 0 : listening ? 1 : 2});
    }
    std::stable_sort(rows.begin(), rows.end(), [&items](const Row& a, const Row& b) {
        if (a.risk != b.risk) return a.risk > b.risk;
        if (a.rank != b.rank) return a.rank < b.rank;
        return items[a.index].connection.remoteAddress < items[b.index].connection.remoteAddress;
    });

    Table table({L"协议", L"本地地址", L"远程地址", L"状态", L"PID", L"进程", L"风险", L"原因", L"映像路径"});
    size_t shown = 0;
    for (const Row& row : rows) {
        if (shown >= limit) {
            break;
        }
        ++shown;
        const ConnectionItem& item = items[row.index];
        const sys::Connection& connection = item.connection;
        RiskAccumulator risk;
        EvaluateConnectionRisk(item, risk);
        table.Row(sys::ProtocolName(connection.protocol), connection.localAddress + L":" + std::to_wstring(connection.localPort),
                  connection.remotePort != 0 ? connection.remoteAddress + L":" + std::to_wstring(connection.remotePort) : L"-",
                  sys::IsUdp(connection) ? L"UDP" : sys::TcpStateName(connection.state), connection.processId, item.processName, RiskLabel(row.risk),
                  risk.Text(), item.processPath);
    }
    std::wstring out = Format(L"共 %u 个端点，符合条件的 %u 个，按风险排序（已建立的连接在前，然后是监听端口）。", static_cast<unsigned>(items.size()),
                              static_cast<unsigned>(rows.size()));
    if (rows.size() > limit) {
        out += Format(L"下面只列出前 %u 个，其余请用 state / pid / remote_contains / port 缩小范围。", static_cast<unsigned>(limit));
    }
    if (!note.empty()) {
        out += L"\n说明：" + note;
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ListDnsCache(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const std::wstring name = args.Lower(L"name_contains");
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 100, 1, 1000));
    std::vector<sys::DnsEntry> entries;
    std::wstring method;
    const Status status = sys::QueryDnsCache(entries, sys::IsElevated(), &method);
    if (status.Failed() && entries.empty()) {
        return Failure(L"无法读取系统 DNS 缓存：" + status.Message() + L"（需要管理员权限）");
    }
    Table table({L"域名", L"类型", L"记录", L"TTL", L"段"});
    size_t matched = 0;
    for (const auto& entry : entries) {
        if (!name.empty() && !IContains(entry.name, name)) {
            continue;
        }
        ++matched;
        if (table.Rows() >= limit) {
            continue;
        }
        std::vector<std::wstring> data;
        for (const auto& record : entry.records) data.push_back(record.data);
        table.Row(entry.name, sys::DnsTypeName(entry.type), Join(data, L", ", 8), entry.records.empty() ? std::wstring() : std::to_wstring(entry.records.front().ttl),
                  entry.records.empty() ? std::wstring() : entry.records.front().section);
    }
    std::wstring out = Format(L"DNS 缓存共 %u 条，符合条件的 %u 条。%ls%ls%ls", static_cast<unsigned>(entries.size()), static_cast<unsigned>(matched),
                              method.empty() ? L"" : L"读取方式：", method.c_str(), method.empty() ? L"" : L"。");
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

// ---- persistence --------------------------------------------------------------------------

ToolResult ListAutostarts(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring category = args.Lower(L"category_contains");
    const std::wstring target = args.Lower(L"target_contains");
    const bool flaggedOnly = args.Flag(L"flagged_only", false);
    const bool includeDisabled = args.Flag(L"include_disabled", true);
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 100, 1, 400));

    std::vector<AutostartItem> items;
    const std::wstring note = AutostartView::LoadWithNote(items, cancel);
    SignatureVerifier verifier;
    struct Row {
        size_t index;
        ui::Risk risk;
    };
    std::vector<Row> rows;
    for (size_t i = 0; i < items.size(); ++i) {
        AutostartItem& item = items[i];
        const sys::AutostartEntry& entry = item.entry;
        ui::Risk risk = AutostartTraits::RiskOf(item);
        verifier.Verify(item.file, entry.imagePath, risk != ui::Risk::None);
        if (IsDrivePath(entry.payload)) {
            verifier.Verify(item.payloadFile, entry.payload, risk != ui::Risk::None);
        }
        risk = AutostartTraits::RiskOf(item);
        if (flaggedOnly && risk == ui::Risk::None) continue;
        if (!includeDisabled && entry.disabled) continue;
        if (!category.empty() && !IContains(entry.category, category) && !IEquals(AutostartKindName(entry.kind), category)) {
            continue;
        }
        if (!target.empty() && !IContains(ToLower(entry.name + L" " + entry.command + L" " + entry.imagePath + L" " + entry.payload), target)) {
            continue;
        }
        rows.push_back({i, risk});
    }
    std::stable_sort(rows.begin(), rows.end(), [&items](const Row& a, const Row& b) {
        if (a.risk != b.risk) return a.risk > b.risk;
        return items[a.index].entry.lastWriteTime > items[b.index].entry.lastWriteTime;
    });

    Table table({L"风险", L"类别", L"名称", L"命令/映像", L"载荷", L"位置", L"用户", L"状态", L"修改时间", L"签名", L"原因"});
    size_t shown = 0;
    for (const Row& row : rows) {
        if (shown >= limit) break;
        ++shown;
        const AutostartItem& item = items[row.index];
        const sys::AutostartEntry& entry = item.entry;
        table.Row(RiskLabel(row.risk), entry.category, AutostartName(entry), entry.command.empty() ? entry.imagePath : entry.command, entry.payload,
                  AutostartLocation(entry), entry.perUser ? entry.user : std::wstring(L"所有用户"),
                  entry.disabled ? L"已禁用" : entry.active ? L"启用" : L"未生效", FormatDateTime(entry.lastWriteTime), SignatureOf(item.file),
                  AutostartRiskText(item));
    }
    std::wstring out = Format(L"共 %u 个启动项，符合条件的 %u 个，按风险排序。“位置 + 名称”用于 disable_autostart / delete_autostart。",
                              static_cast<unsigned>(items.size()), static_cast<unsigned>(rows.size()));
    if (rows.size() > limit) {
        out += Format(L"下面只列出前 %u 个，其余请用 category_contains / target_contains / flagged_only 缩小范围。", static_cast<unsigned>(limit));
    }
    if (!note.empty()) {
        out += L"\n说明：" + note;
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

std::wstring TaskActionSummary(const sys::TaskEntry& entry) {
    std::vector<std::wstring> actions;
    for (const auto& action : entry.actions) actions.push_back(sys::TaskActionText(action));
    return actions.empty() ? entry.imagePath : Join(actions, L" | ", 3);
}

ToolResult ListTasks(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring pathFilter = args.Lower(L"path_contains");
    const bool nonMicrosoftOnly = args.Flag(L"non_microsoft_only", true);
    const bool flaggedOnly = args.Flag(L"flagged_only", false);
    const bool includeDisabled = args.Flag(L"include_disabled", true);
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 100, 1, 400));

    std::vector<TaskItem> items;
    const std::wstring note = TaskView::LoadWithNote(items, cancel);
    SignatureVerifier verifier;
    struct Row {
        size_t index;
        ui::Risk risk;
    };
    std::vector<Row> rows;
    for (size_t i = 0; i < items.size(); ++i) {
        TaskItem& item = items[i];
        const sys::TaskEntry& entry = item.entry;
        ui::Risk risk = TaskTraits::RiskOf(item);
        verifier.Verify(item.file, entry.imagePath, risk != ui::Risk::None);
        if (IsDrivePath(entry.payload)) {
            verifier.Verify(item.payloadFile, entry.payload, risk != ui::Risk::None);
        }
        risk = TaskTraits::RiskOf(item);
        if (flaggedOnly && risk == ui::Risk::None) continue;
        if (!includeDisabled && !entry.enabled) continue;
        if (nonMicrosoftOnly && IStartsWith(entry.path, L"\\Microsoft\\") && risk == ui::Risk::None) continue;
        if (!pathFilter.empty() && !IContains(entry.path, pathFilter) && !IContains(entry.imagePath, pathFilter)) continue;
        rows.push_back({i, risk});
    }
    std::stable_sort(rows.begin(), rows.end(), [&items](const Row& a, const Row& b) {
        if (a.risk != b.risk) return a.risk > b.risk;
        return items[a.index].entry.date > items[b.index].entry.date;
    });

    Table table({L"风险", L"任务路径", L"操作", L"触发器", L"状态", L"运行身份", L"作者", L"上次运行", L"上次结果", L"注册时间", L"签名", L"原因"});
    size_t shown = 0;
    for (const Row& row : rows) {
        if (shown >= limit) break;
        ++shown;
        const TaskItem& item = items[row.index];
        const sys::TaskEntry& entry = item.entry;
        std::vector<std::wstring> triggers;
        for (const auto& trigger : entry.triggers) triggers.push_back(trigger.text);
        std::wstring status = sys::TaskStateName(entry.state);
        if (!entry.enabled) status += L"，已禁用";
        if (entry.hidden) status += L"，隐藏";
        table.Row(RiskLabel(row.risk), entry.path, TaskActionSummary(entry), Join(triggers, L"；", 3), status,
                  entry.user.empty() ? std::wstring(sys::TaskLogonTypeName(entry.logonType)) : entry.user, entry.author,
                  FormatDateTime(entry.lastRunTime), sys::TaskResultText(entry.lastResult), FormatDateTime(entry.date), SignatureOf(item.file),
                  TaskRiskText(item));
    }
    std::wstring out = Format(L"共 %u 个计划任务，符合条件的 %u 个，按风险排序。“任务路径”用于 disable/delete_scheduled_task。",
                              static_cast<unsigned>(items.size()), static_cast<unsigned>(rows.size()));
    if (rows.size() > limit) {
        out += Format(L"下面只列出前 %u 个，其余请用 path_contains / flagged_only 缩小范围。", static_cast<unsigned>(limit));
    }
    if (!note.empty()) {
        out += L"\n说明：" + note;
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ListWmi(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const bool flaggedOnly = args.Flag(L"flagged_only", false);
    std::vector<WmiItem> items;
    const std::wstring note = WmiView::LoadWithNote(items, cancel);
    SignatureVerifier verifier;
    Table table({L"风险", L"类别", L"名称", L"WQL / 命名空间", L"消费者", L"消费者类型", L"命令/脚本", L"程序", L"创建者", L"对象路径", L"原因"});
    unsigned subscriptions = 0;
    for (auto& item : items) {
        const bool provider = item.kind == WmiItem::Kind::Provider;
        ui::Risk risk = WmiTraits::RiskOf(item);
        verifier.Verify(item.file, provider ? item.provider.imagePath : item.sub.imagePath, risk != ui::Risk::None);
        risk = WmiTraits::RiskOf(item);
        if (risk == ui::Risk::None && (flaggedOnly || provider)) continue;
        if (!provider && item.kind == WmiItem::Kind::Subscription) ++subscriptions;
        const sys::WmiSubscription& sub = item.sub;
        const wchar_t* kind = provider                                     ? L"WMI 提供程序"
                              : item.kind == WmiItem::Kind::Subscription ? L"事件订阅"
                              : item.kind == WmiItem::Kind::Filter      ? L"筛选器（无绑定）"
                                                                     : L"消费者（无绑定）";
        table.Row(RiskLabel(risk), kind, provider ? item.provider.name : sub.filterName,
                  provider ? item.provider.namespacePath : sub.query + (sub.eventNamespace.empty() ? L"" : L"  @" + sub.eventNamespace),
                  sub.consumerName, WmiConsumerName(sub.consumerKind), sub.command, provider ? item.provider.imagePath : sub.imagePath,
                  provider ? std::wstring() : sub.creatorSid, Join(sub.paths, L"; "), WmiRiskText(item));
    }
    std::wstring out = Format(L"永久事件订阅 %u 个；符合条件的 WMI 对象 %u 个。“对象路径”用于 delete_wmi_persistence。", subscriptions,
                              static_cast<unsigned>(table.Rows()));
    if (!note.empty()) {
        out += L"\n说明：" + note;
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ListServices(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring name = args.Lower(L"name_contains");
    const bool flaggedOnly = args.Flag(L"flagged_only", false);
    const bool runningOnly = args.Flag(L"running_only", false);
    const bool includeDrivers = args.Flag(L"include_drivers", false);
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 150, 1, 800));

    std::vector<ServiceItem> items;
    ServiceView::LoadWithNote(items, cancel);
    SignatureVerifier verifier;
    struct Row {
        size_t index;
        ui::Risk risk;
    };
    std::vector<Row> rows;
    for (size_t i = 0; i < items.size(); ++i) {
        ServiceItem& item = items[i];
        const sys::ServiceEntry& service = item.service;
        ui::Risk risk = ServiceTraits::RiskOf(item);
        verifier.Verify(item.file, ServiceTraits::Path(item), risk != ui::Risk::None);
        risk = ServiceTraits::RiskOf(item);
        if (!includeDrivers && sys::IsDriverService(service.type)) continue;
        if (runningOnly && service.state != SERVICE_RUNNING) continue;
        if (flaggedOnly && risk == ui::Risk::None) continue;
        if (!name.empty() && !IContains(service.name, name) && !IContains(service.displayName, name) && !IContains(service.imagePath, name)) {
            continue;
        }
        rows.push_back({i, risk});
    }
    std::stable_sort(rows.begin(), rows.end(), [&items](const Row& a, const Row& b) {
        if (a.risk != b.risk) return a.risk > b.risk;
        return items[a.index].service.state < items[b.index].service.state;
    });

    Table table({L"风险", L"服务名", L"显示名", L"状态", L"启动类型", L"账户", L"PID", L"映像路径", L"服务DLL", L"修改时间", L"签名", L"原因"});
    size_t shown = 0;
    for (const Row& row : rows) {
        if (shown >= limit) break;
        ++shown;
        const ServiceItem& item = items[row.index];
        const sys::ServiceEntry& service = item.service;
        table.Row(RiskLabel(row.risk), service.name, service.displayName, sys::ServiceStateName(service.state), sys::ServiceStartName(service.startType),
                  service.account, service.processId, service.imagePathRaw, service.serviceDll, FormatDateTime(service.lastWriteTime),
                  SignatureOf(item.file), ServiceRiskText(item));
    }
    std::wstring out = Format(L"共 %u 个服务，符合条件的 %u 个，按风险排序。“服务名”用于 stop/disable/delete_service。", static_cast<unsigned>(items.size()),
                              static_cast<unsigned>(rows.size()));
    if (rows.size() > limit) {
        out += Format(L"下面只列出前 %u 个，其余请用 name_contains / flagged_only / running_only 缩小范围。", static_cast<unsigned>(limit));
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ListAccounts(const Json& /*input*/, CancellationToken& /*cancel*/) {
    std::vector<sys::AccountEntry> accounts;
    std::vector<sys::LocalGroup> groups;
    sys::AccountPolicy policy;
    std::wstring note;
    sys::QueryAccounts(accounts, groups, policy, note);
    Table table({L"风险", L"用户名", L"RID", L"状态", L"所属组", L"最后登录", L"登录次数", L"原因"});
    for (const auto& account : accounts) {
        std::wstring state = (account.flags & UF_ACCOUNTDISABLE) != 0 ? L"已禁用" : L"已启用";
        if (account.hiddenInSam) state += L"，SAM 中隐藏";
        if (account.hiddenAtLogon) state += L"，登录界面隐藏";
        table.Row(RiskLabel(AccountTraits::RiskOf(account)), account.name, account.rid, state, Join(account.groups, L"、"), FormatDateTime(account.lastLogon),
                  account.logonCount, AccountRiskText(account));
    }
    std::wstring out = Format(L"本地账户 %u 个，本地组 %u 个。密码策略：最短 %u 位，历史 %u 个；账户锁定阈值 %u（0 = 从不锁定），锁定时长 %u 秒。",
                              static_cast<unsigned>(accounts.size()), static_cast<unsigned>(groups.size()), policy.minPasswordLength,
                              policy.passwordHistory, policy.lockoutThreshold, policy.lockoutDurationSeconds);
    if (!note.empty()) {
        out += L"\n说明：" + note;
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult BaselineChecks(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const bool failedOnly = args.Flag(L"failed_only", true);
    std::vector<sys::CheckItem> checks;
    std::wstring note;
    sys::QueryBaseline(checks, note);
    Table table({L"结果", L"类别", L"检查项", L"当前值", L"说明"});
    unsigned failed = 0;
    for (const auto& check : checks) {
        const bool failedCheck = check.unverified || check.level != sys::CheckLevel::Ok;
        if (failedCheck) ++failed;
        if (failedOnly && !failedCheck) continue;
        const wchar_t* result = check.unverified ? L"未检查（需要管理员权限）"
                              : check.level == sys::CheckLevel::High ? L"高风险"
                              : check.level == sys::CheckLevel::Medium ? L"需关注"
                              : check.level == sys::CheckLevel::Low ? L"提示" : L"正常";
        table.Row(result, check.category, check.name, check.value, check.advice);
    }
    std::wstring out = Format(L"基线检查共 %u 项，未通过或未检查的 %u 项。", static_cast<unsigned>(checks.size()), failed);
    if (!note.empty()) {
        out += L"\n说明：" + note;
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult QueryEvents(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    sys::EventQueryOptions options;
    options.days = static_cast<uint32_t>(args.Int(L"days", 14, 1, 365));
    options.maxPerChannel = 500;
    const uint32_t eventId = static_cast<uint32_t>(args.Int(L"event_id", 0, 0, 65535));
    const std::wstring category = args.Lower(L"category_contains");
    const std::wstring user = args.Lower(L"user_contains");
    const std::wstring level = args.Lower(L"min_level");
    const int minimum = level == L"none" ? 0 : level == L"medium" ? 2 : level == L"high" ? 3 : 1;
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 80, 1, 300));

    std::vector<sys::EventRecord> events;
    sys::EventQueryStats stats;
    CancellationToken token;  // the query has its own time limits
    const Status status = sys::QueryTriageEvents(events, options, stats, token);
    Table table({L"时间", L"风险", L"渠道", L"事件ID", L"事件", L"用户", L"来源IP", L"摘要", L"原因"});
    size_t matched = 0;
    for (const auto& event : events) {
        if (static_cast<int>(event.level) < minimum) continue;
        if (eventId != 0 && event.eventId != eventId) continue;
        if (!category.empty() && !IContains(event.category, category) && !IContains(event.channel, category)) continue;
        if (!user.empty() && !IContains(event.user, user)) continue;
        ++matched;
        if (table.Rows() >= limit) continue;
        table.Row(FormatDateTime(event.timestamp), RiskLabel(static_cast<ui::Risk>(static_cast<int>(event.level))), event.channel, event.eventId,
                  event.eventName, event.user, event.sourceIp, event.summary, event.riskReason);
    }
    std::wstring out = Format(L"最近 %u 天的相关事件 %u 条（已过滤系统噪音，最新的在前），符合条件的 %u 条。", options.days,
                              static_cast<unsigned>(events.size()), static_cast<unsigned>(matched));
    if (status.Failed()) {
        out += L"\n读取日志时出现问题：" + status.Message();
    }
    if (stats.channelsAccessDenied > 0 || !stats.deniedChannels.empty()) {
        out += L"\n说明：以下日志需要管理员权限，未能读取：" + Join(stats.deniedChannels, L"、", 10);
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ListArtifacts(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const std::wstring source = args.Lower(L"source");
    const std::wstring target = args.Lower(L"target_contains");
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 100, 1, 600));
    std::vector<sys::ExecutionArtifact> artifacts;
    std::wstring note;
    sys::QueryExecutionArtifacts(artifacts, note);
    static const std::pair<const wchar_t*, sys::ArtifactSource> kSources[] = {
        {L"powershell_history", sys::ArtifactSource::PowerShellHistory}, {L"powershell_profile", sys::ArtifactSource::PowerShellProfile},
        {L"bam", sys::ArtifactSource::Bam}, {L"prefetch", sys::ArtifactSource::Prefetch},
        {L"userassist", sys::ArtifactSource::UserAssist}, {L"run_mru", sys::ArtifactSource::RunMru},
        {L"typed_paths", sys::ArtifactSource::TypedPaths}, {L"rdp_history", sys::ArtifactSource::RdpHistory},
        {L"muicache", sys::ArtifactSource::MuiCache}, {L"shimcache", sys::ArtifactSource::ShimCache},
    };
    sys::ArtifactSource wanted = sys::ArtifactSource::UserAssist;
    bool sourceGiven = false;
    for (const auto& candidate : kSources) {
        if (IEquals(source, candidate.first)) {
            wanted = candidate.second;
            sourceGiven = true;
        }
    }
    std::stable_sort(artifacts.begin(), artifacts.end(), [](const sys::ExecutionArtifact& a, const sys::ExecutionArtifact& b) { return a.timestamp > b.timestamp; });
    Table table({L"时间", L"来源", L"用户", L"次数", L"目标", L"文件", L"备注", L"风险", L"原因"});
    size_t matched = 0;
    for (const auto& artifact : artifacts) {
        if (sourceGiven && artifact.source != wanted) continue;
        if (!target.empty() && !IContains(ToLower(artifact.target), target)) continue;
        ++matched;
        if (table.Rows() >= limit) continue;
        const ui::Risk risk = ArtifactTraits::RiskOf(artifact);
        table.Row(FormatDateTime(artifact.timestamp), artifact.sourceName, artifact.user, artifact.runCount, artifact.target,
                  !artifact.hasLocalFile ? L"" : artifact.fileMissing ? L"已不存在" : L"存在", artifact.extra, RiskLabel(risk), ArtifactRiskText(artifact));
    }
    std::wstring out = Format(L"执行痕迹共 %u 条，符合条件的 %u 条，最新的在前。", static_cast<unsigned>(artifacts.size()), static_cast<unsigned>(matched));
    if (!note.empty()) {
        out += L"\n说明：" + note;
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ListInstalledApps(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    const std::wstring name = args.Lower(L"name_contains");
    const uint32_t withinDays = static_cast<uint32_t>(args.Int(L"installed_within_days", 0, 0, 3650));
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 100, 1, 1000));
    std::vector<sys::InstalledApp> apps;
    sys::QueryInstalledApps(apps, false);
    std::stable_sort(apps.begin(), apps.end(), [](const sys::InstalledApp& a, const sys::InstalledApp& b) { return a.sortTime > b.sortTime; });
    const uint64_t since = withinDays != 0 ? NowValue() - static_cast<uint64_t>(withinDays) * 86400ull * 10000000ull : 0;
    Table table({L"安装日期", L"名称", L"版本", L"发布者", L"范围", L"安装路径"});
    size_t matched = 0;
    for (const auto& app : apps) {
        if (!name.empty() && !IContains(ToLower(app.name), name) && !IContains(ToLower(app.publisher), name)) continue;
        if (since != 0 && (app.sortTime == 0 || app.sortTime < since)) continue;
        ++matched;
        if (table.Rows() >= limit) continue;
        table.Row(app.installDate, app.name, app.version, app.publisher, app.scope, app.installLocation);
    }
    std::wstring out = Format(L"已安装程序共 %u 个，符合条件的 %u 个，按安装时间从新到旧排列。", static_cast<unsigned>(apps.size()),
                              static_cast<unsigned>(matched));
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

// ---- files and registry -------------------------------------------------------------------

ToolResult FileInfo(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    std::wstring path = sys::ExpandEnvironment(args.Text(L"path"));
    if (path.empty()) {
        return Failure(L"path 不能为空。");
    }
    sys::FileAnalysis analysis;
    CancellationToken token;
    const Status status = sys::AnalyzeFile(path, false, analysis, token);
    if (status.Failed()) {
        return Failure(ActionFailure(L"分析文件", status) + L"\n路径：" + path);
    }
    std::wstring out;
    AddLine(out, L"路径", analysis.path);
    if (!analysis.exists) {
        out += L"存在: 否（文件不存在）\n";
        return {out};
    }
    out += Format(L"类型: %ls，属性: %ls\n", analysis.isDirectory ? L"目录" : L"文件", analysis.attributesText.c_str());
    out += Format(L"大小: %ls，创建: %ls，修改: %ls，访问: %ls\n", FormatSize(analysis.sizeBytes).c_str(), FormatDateTime(analysis.createTime).c_str(),
                  FormatDateTime(analysis.writeTime).c_str(), FormatDateTime(analysis.accessTime).c_str());
    if (analysis.fileInfo != nullptr) {
        AddLine(out, L"公司", analysis.fileInfo->company);
        AddLine(out, L"描述", analysis.fileInfo->description);
        AddLine(out, L"产品", analysis.fileInfo->productName);
        AddLine(out, L"版本", analysis.fileInfo->fileVersion);
        AddLine(out, L"原始文件名", analysis.fileInfo->originalName);
        AddLine(out, L"签名", analysis.fileInfo->SignatureText() + (analysis.fileInfo->fromCatalog ? L"（目录签名）" : L""));
        AddLine(out, L"签名者", analysis.fileInfo->signer);
    }
    AddLine(out, L"MD5", analysis.md5);
    AddLine(out, L"SHA1", analysis.sha1);
    AddLine(out, L"SHA256", analysis.sha256);
    AddLine(out, L"哈希说明", analysis.hashNote);
    if (!analysis.adsStreams.empty()) {
        out += L"\n[备用数据流]\n";
        for (const auto& stream : analysis.adsStreams) {
            out += Format(L"%ls\t%ls\n", stream.first.c_str(), FormatSize(stream.second).c_str());
        }
    }
    out += Format(L"\n[占用该文件的进程] %u 个", static_cast<unsigned>(analysis.lockers.size()));
    if (!analysis.lockers.empty()) {
        out += L"\nPID\t进程\t句柄\t访问\t来源\n";
        for (const auto& locker : analysis.lockers) {
            out += Format(L"%u\t%ls\t0x%llX\t0x%X\t%ls\n", locker.pid, locker.processPath.empty() ? locker.processName.c_str() : locker.processPath.c_str(),
                          static_cast<unsigned long long>(locker.handleValue), locker.access, locker.source.c_str());
        }
    }
    AddLine(out, L"占用说明", analysis.lockNote);
    if (analysis.scheduledRebootDelete) {
        out += L"注意：该文件已登记为下次重启时删除。\n";
    }
    return {Finish(out, 20000)};
}

ToolResult FileLockers(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    std::wstring path = sys::ExpandEnvironment(args.Text(L"path"));
    if (path.empty()) {
        return Failure(L"path 不能为空。");
    }
    const bool deep = args.Flag(L"deep", false);
    std::vector<sys::FileLocker> lockers;
    CancellationToken token;
    const Status status = deep ? sys::QueryFileLockersDeep(path, lockers, token) : sys::QueryFileLockersFast(path, lockers);
    if (status.Failed() && lockers.empty()) {
        return Failure(ActionFailure(L"查询文件占用", status) + L"\n路径：" + path);
    }
    Table table({L"PID", L"进程", L"映像路径", L"句柄", L"访问", L"来源", L"对象名"});
    for (const auto& locker : lockers) {
        table.Row(locker.pid, locker.processName, locker.processPath, locker.handleValue == 0 ? std::wstring() : FormatPtr(locker.handleValue),
                  FormatHex(locker.access), locker.source, locker.objectName);
    }
    std::wstring out = Format(L"%ls%ls被 %u 个进程占用。", path.c_str(), deep ? L"（深度扫描）" : L"", static_cast<unsigned>(lockers.size()));
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ReadRegistry(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    std::wstring path = sys::ExpandEnvironment(args.Text(L"path"));
    HKEY root = nullptr;
    std::wstring rootName;
    std::wstring subKey;
    if (path.empty() || !sys::ParseRegPath(path, root, rootName, subKey)) {
        return Failure(L"无法识别的注册表路径，请使用 HKLM\\SOFTWARE\\... 或 HKU\\S-1-5-...\\... 的形式。");
    }
    sys::RegKey key;
    Status status = key.Open(root, subKey.c_str(), KEY_READ);
    if (status.Failed()) {
        status = key.OpenForBackup(root, subKey.c_str());  // keys such as HKLM\SAM that deny normal access
    }
    if (status.Failed()) {
        return Failure(ActionFailure(L"打开注册表项", status) + L"\n路径：" + path);
    }
    const std::vector<sys::RegValue> values = key.Values();
    const std::vector<std::wstring> subKeys = key.SubKeyNames();
    std::wstring out = Format(L"%ls：%u 个值，%u 个子项。", path.c_str(), static_cast<unsigned>(values.size()), static_cast<unsigned>(subKeys.size()));
    if (!subKeys.empty()) {
        out += L"\n子项：" + Join(subKeys, L", ", 100) + (subKeys.size() > 100 ? L"…" : L"");
    }
    Table table({L"名称", L"类型", L"数据"});
    for (const auto& value : values) {
        table.Row(value.name.empty() ? std::wstring(L"(默认)") : value.name, sys::RegTypeName(value.type),
                  Clip(sys::FormatRegValue(value.type, value.data.data(), value.data.size()), 400));
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

// ---- kernel and firewall ------------------------------------------------------------------

ToolResult ListKernelModules(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const std::wstring name = args.Lower(L"name_contains");
    const bool outsideOnly = args.Flag(L"outside_windows_only", true);
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 100, 1, 600));
    std::vector<KernelModuleItem> items;
    KernelModuleView::LoadWithNote(items, cancel);
    SignatureVerifier verifier(200);
    struct Row {
        size_t index;
        ui::Risk risk;
    };
    std::vector<Row> rows;
    for (size_t i = 0; i < items.size(); ++i) {
        KernelModuleItem& item = items[i];
        const std::wstring path = item.module.path.empty() ? item.module.ntPath : item.module.path;
        ui::Risk risk = KernelModuleTraits::RiskOf(item);
        verifier.Verify(item.file, item.module.path, risk != ui::Risk::None || !paths::IsUnder(path, paths::WindowsDirectory()));
        risk = KernelModuleTraits::RiskOf(item);
        if (outsideOnly && risk == ui::Risk::None && paths::IsUnder(path, paths::WindowsDirectory())) continue;
        if (!name.empty() && !IContains(item.module.name, name) && !IContains(path, name)) continue;
        rows.push_back({i, risk});
    }
    Table table({L"风险", L"模块", L"路径", L"服务", L"公司", L"签名", L"原因"});
    size_t shown = 0;
    for (const Row& row : rows) {
        if (shown >= limit) break;
        ++shown;
        const KernelModuleItem& item = items[row.index];
        table.Row(RiskLabel(row.risk), item.module.name, item.module.path.empty() ? item.module.ntPath : item.module.path, item.serviceName,
                  item.file != nullptr ? item.file->company : std::wstring(), SignatureOf(item.file), KernelModuleRiskText(item));
    }
    std::wstring out = Format(L"已加载的内核模块共 %u 个，符合条件的 %u 个。", static_cast<unsigned>(items.size()), static_cast<unsigned>(rows.size()));
    if (rows.size() > limit) {
        out += Format(L"下面只列出前 %u 个。", static_cast<unsigned>(limit));
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult ListFirewallRules(const Json& input, CancellationToken& cancel) {
    const Args args(input);
    const bool enabledOnly = args.Flag(L"enabled_only", true);
    const std::wstring direction = args.Lower(L"direction");
    const std::wstring program = args.Lower(L"program_contains");
    const bool nonSystemOnly = args.Flag(L"non_system_only", true);
    const size_t limit = static_cast<size_t>(args.Int(L"limit", 100, 1, 600));
    std::vector<FirewallItem> items;
    FirewallView::LoadWithNote(items, cancel);
    sys::FirewallState state;
    sys::QueryFirewallState(state);

    std::wstring out;
    if (!state.profiles.empty()) {
        static const std::pair<uint32_t, const wchar_t*> kProfiles[] = {
            {sys::kFwProfileDomain, L"域网络"}, {sys::kFwProfilePrivate, L"专用网络"}, {sys::kFwProfilePublic, L"公用网络"},
        };
        for (const auto& profile : state.profiles) {
            const wchar_t* label = L"";
            for (const auto& known : kProfiles) {
                if (known.first == profile.type) label = known.second;
            }
            out += Format(L"%ls防火墙：%ls，默认入站%ls，默认出站%ls%ls\n", label, profile.enabled ? L"已开启" : L"已关闭",
                          profile.inboundBlocked ? L"阻止" : L"允许", profile.outboundBlocked ? L"阻止" : L"允许",
                          profile.fromPolicy ? L"（由组策略管理）" : L"");
        }
        out += Format(L"当前网络位置：%ls。\n", sys::FirewallProfileText(state.currentProfiles).c_str());
    } else if (!state.available) {
        out += L"防火墙服务未响应（可能已停止，或需要管理员权限）。\n";
    }

    Table table({L"风险", L"规则名", L"方向", L"操作", L"启用", L"协议", L"本地端口", L"远程端口", L"远程地址", L"程序", L"服务", L"规则组", L"原因"});
    size_t matched = 0;
    for (const FirewallItem& item : items) {
        const sys::FirewallRule& rule = item.rule;
        if (enabledOnly && !rule.enabled) continue;
        if (direction == L"inbound" && !rule.inbound) continue;
        if (direction == L"outbound" && rule.inbound) continue;
        if (!program.empty() && !IContains(rule.application, program) && !IContains(item.name, program)) continue;
        const ui::Risk risk = FirewallTraits::RiskOf(item);
        if (nonSystemOnly && risk == ui::Risk::None && rule.application != L"System" && paths::IsUnder(rule.application, paths::WindowsDirectory())) {
            continue;
        }
        ++matched;
        if (table.Rows() >= limit) continue;
        table.Row(RiskLabel(risk), item.name, rule.inbound ? L"入站" : L"出站", rule.allow ? L"允许" : L"阻止", rule.enabled,
                  sys::FirewallProtocolName(rule.protocol), rule.localPorts, rule.remotePorts, rule.remoteAddresses, rule.application, rule.service,
                  item.group, FirewallRiskText(item));
    }
    out += Format(L"防火墙规则共 %u 条，符合条件的 %u 条。", static_cast<unsigned>(items.size()), static_cast<unsigned>(matched));
    if (matched > limit) {
        out += Format(L"下面只列出前 %u 条，其余请用 direction / program_contains / enabled_only=false 缩小范围。", static_cast<unsigned>(limit));
    }
    if (table.Rows() > 0) {
        out += L"\n" + table.Build();
    }
    return {Finish(out)};
}

ToolResult KernelIntegrity(const Json& /*input*/, CancellationToken& /*cancel*/) {
    sys::DriverClient& driver = sys::DriverClient::Get();
    if (!driver.IsLoaded()) {
        // Loading the driver changes the machine: that is load_kernel_driver, which the user
        // approves (and which is offered only with the response actions switched on).
        return Failure(L"内核驱动 WinHunterDrv.sys 没有加载，读不到内核态数据。请让用户在工具栏点击「驱动」加载内核驱动；"
                       L"启用了响应处置操作时，可以调用 load_kernel_driver（需要用户确认）。");
    }
    std::wstring out;
    sys::SsdtSnapshot ssdt;
    const Status ssdtStatus = driver.QuerySsdt(ssdt);
    if (ssdtStatus.Failed()) {
        return Failure(ActionFailure(L"读取 SSDT", ssdtStatus));
    }
    unsigned hooked = 0;
    unsigned unbacked = 0;
    for (const auto& entry : ssdt.entries) {
        hooked += entry.hooked ? 1u : 0u;
        unbacked += entry.unbacked ? 1u : 0u;
    }
    out += Format(L"[SSDT] 系统服务 %u 个（win32k %u 个），被挂钩 %u 个，指向模块之外 %u 个。\n", ssdt.ntCount, ssdt.win32kCount, hooked, unbacked);
    Table hooks({L"系统调用", L"地址", L"模块"});
    for (const auto& entry : ssdt.entries) {
        if (entry.hooked && hooks.Rows() < 40) {
            hooks.Row(entry.syscallName, FormatPtr(entry.address), entry.moduleName + L"+" + FormatHex(entry.moduleOffset));
        }
    }
    if (hooks.Rows() > 0) {
        out += hooks.Build();
    }

    std::vector<sys::KernelCallbackInfo> callbacks;
    uint32_t probeMask = 0;
    const Status callbackStatus = driver.QueryCallbacks(callbacks, probeMask);
    if (callbackStatus.Failed()) {
        return {Finish(out + L"\n[内核回调] 读取失败：" + callbackStatus.Message()), true};
    }
    Table callbackTable({L"类型", L"地址", L"模块", L"说明"});
    unsigned callbackUnbacked = 0;
    for (const auto& callback : callbacks) {
        if (!callback.unbacked && !callback.moduleName.empty()) continue;
        ++callbackUnbacked;
        if (callbackTable.Rows() < 40) {
            callbackTable.Row(callback.typeName, FormatPtr(callback.address),
                              callback.moduleName.empty() ? std::wstring(L"（未知）") : callback.moduleName + L"+" + FormatHex(callback.moduleOffset),
                              callback.unbacked ? L"回调地址不在任何已知模块内" : L"无法定位所属模块");
        }
    }
    out += Format(L"\n[内核回调] 共 %u 个，不在已知模块内或无法归属的 %u 个。\n", static_cast<unsigned>(callbacks.size()), callbackUnbacked);
    if (callbackTable.Rows() > 0) {
        out += callbackTable.Build();
    }

    std::vector<sys::KernelProcessInfo> processes;
    const Status processStatus = driver.QueryKernelProcesses(processes);
    if (processStatus.Failed()) {
        return {Finish(out + L"\n[隐藏进程] 读取失败：" + processStatus.Message()), true};
    }
    Table hidden({L"PID", L"进程名", L"映像路径"});
    unsigned hiddenCount = 0;
    for (const auto& process : processes) {
        if (process.hiddenFromUserMode && !process.exiting) {
            ++hiddenCount;
            if (hidden.Rows() < 40) {
                hidden.Row(process.pid, process.name, process.path);
            }
        }
    }
    out += Format(L"\n[隐藏进程] 内核枚举到 %u 个进程，其中对用户态不可见的 %u 个。\n", static_cast<unsigned>(processes.size()), hiddenCount);
    if (hidden.Rows() > 0) {
        out += hidden.Build();
    }
    if (hooked == 0 && callbackUnbacked == 0 && hiddenCount == 0) {
        out += L"\n结论：未发现 SSDT 挂钩、可疑内核回调或隐藏进程。";
    }
    return {Finish(out)};
}

ToolResult ExportReport(const Json& input, CancellationToken& /*cancel*/) {
    const Args args(input);
    std::wstring path = sys::ExpandEnvironment(args.Text(L"path"));
    if (path.empty()) {
        path = sys::KnownFolder(FOLDERID_Desktop);
        if (path.empty()) {
            path = sys::KnownFolder(FOLDERID_Documents);
        }
        if (path.empty()) {
            wchar_t temp[MAX_PATH] = {};
            GetTempPathW(static_cast<DWORD>(std::size(temp)), temp);
            path = temp;
        }
        path += L"\\" + DefaultReportFileName();
    }
    HtmlReportSummary summary;
    if (!SaveHtmlReport(path, &summary)) {
        return Failure(L"无法写入报告文件：" + path);
    }
    return {Format(L"HTML 排查报告已保存：%ls\n高风险 %u 项，需关注 %u 项，提示 %u 项，未检查 %u 项，耗时 %u ms。", path.c_str(), summary.high,
                   summary.medium, summary.low, summary.unverified, summary.elapsedMs)};
}

}  // namespace aid

// ---- the registry ---------------------------------------------------------------------------

const std::vector<ToolDefinition>& AiTools() {
    using namespace aid;
    static const std::vector<ToolDefinition> tools = [] {
        std::vector<ToolDefinition> all = InformationTools();
        const std::vector<ToolDefinition> actions = ResponseTools();
        all.insert(all.end(), std::make_move_iterator(actions.begin()), std::make_move_iterator(actions.end()));
        return all;
    }();
    return tools;
}

std::vector<sys::AiToolSpec> AiToolSpecs(bool allowActions) {
    std::vector<sys::AiToolSpec> specs;
    for (const ToolDefinition& tool : AiTools()) {
        if (!allowActions && (tool.clazz == ToolClass::Confirm || tool.clazz == ToolClass::AlwaysConfirm)) {
            continue;
        }
        specs.push_back({tool.name, tool.description, tool.schema});
    }
    return specs;
}

namespace aid {

std::vector<ToolDefinition> InformationTools() {
    constexpr int64_t kAnyPid = 4294967295ll;
    return {
        Make(L"get_system_info",
             L"Host overview: computer name, OS, current user and privilege level, boot time, CPU, memory, and the system settings flagged as "
             L"risky. Call this first.",
             Schema({}), ToolClass::ReadOnly, SystemInfo),
        Make(L"get_risk_overview",
             L"One consolidated risk assessment of the whole host (processes, kernel drivers, persistence, accounts, network settings, event "
             L"logs): counts plus every high and medium finding. Takes a few seconds; call it once at the start and drill down afterwards with "
             L"the list_* tools.",
             Schema({}), ToolClass::ReadOnly, RiskOverview),
        Make(L"list_processes",
             L"Processes sorted by risk and start time (tab separated columns: PID, parent PID, name, user, start, memory, risk, reason, image "
             L"path, arguments, signature). Narrow with name_contains / path_contains; flagged_only=true returns just the suspicious ones.",
             Schema({{L"name_contains", Text(L"Substring of the process or image file name")},
                     {L"path_contains", Text(L"Substring of the image path or command line")},
                     {L"flagged_only", Flag(L"Only processes with a risk finding")},
                     {L"limit", Number(L"Maximum number of rows (default 150)", 1, 500)}}),
             ToolClass::ReadOnly, ListProcesses),
        Make(L"get_process_detail",
             L"Deep dive into one process: parent, user, integrity, image path, command line, signature, hashes, child processes, network "
             L"connections, modules outside the Windows directory, inline hooks, suspicious threads, token privileges, and the autostart / task / "
             L"service entries that reference its file.",
             Schema({{L"pid", Number(L"Process ID", 1, kAnyPid)}}, {L"pid"}), ToolClass::ReadOnly, ProcessDetail),
        Make(L"list_network_connections",
             L"TCP and UDP endpoints with the owning process and a risk evaluation. state=established|listening|all; filter by pid, "
             L"remote_contains (IP or cached host name) or port.",
             Schema({{L"state", Choice(L"Which endpoints", {L"all", L"established", L"listening"})},
                     {L"pid", Number(L"Only endpoints of this process", 0, kAnyPid)},
                     {L"remote_contains", Text(L"Substring of the remote address or host name")},
                     {L"port", Number(L"Local or remote port", 0, 65535)},
                     {L"limit", Number(L"Maximum number of rows (default 150)", 1, 600)}}),
             ToolClass::ReadOnly, ListConnections),
        Make(L"list_dns_cache", L"Contents of the system DNS resolver cache (names resolved recently); nothing is looked up on the network.",
             Schema({{L"name_contains", Text(L"Substring of the domain name")},
                     {L"limit", Number(L"Maximum number of rows (default 100)", 1, 1000)}}),
             ToolClass::ReadOnly, ListDnsCache),
        Make(L"list_autostarts",
             L"Autostart and persistence entries (Run keys, startup folders, logon scripts, COM hijacks, IFEO, Winlogon, LSA packages, ...) with "
             L"a risk evaluation. 'location' and 'name' identify an entry for disable_autostart / delete_autostart.",
             Schema({{L"category_contains", Text(L"Substring of the category, e.g. \"Run\", \"COM\", \"winlogon\"")},
                     {L"target_contains", Text(L"Substring of the name, command, image path or payload")},
                     {L"flagged_only", Flag(L"Only entries with a risk finding")},
                     {L"include_disabled", Flag(L"Include disabled entries (default true)")},
                     {L"limit", Number(L"Maximum number of rows (default 100)", 1, 400)}}),
             ToolClass::ReadOnly, ListAutostarts),
        Make(L"list_scheduled_tasks",
             L"Scheduled tasks with actions, triggers, state and a risk evaluation. By default only tasks outside \\Microsoft are listed. "
             L"'path' identifies a task for disable/delete_scheduled_task.",
             Schema({{L"path_contains", Text(L"Substring of the task path or its program")},
                     {L"non_microsoft_only", Flag(L"Leave out \\Microsoft tasks without a risk finding (default true)")},
                     {L"flagged_only", Flag(L"Only tasks with a risk finding")},
                     {L"include_disabled", Flag(L"Include disabled tasks (default true)")},
                     {L"limit", Number(L"Maximum number of rows (default 100)", 1, 400)}}),
             ToolClass::ReadOnly, ListTasks),
        Make(L"list_wmi_persistence",
             L"Permanent WMI event subscriptions with their filters and consumers (a common fileless persistence mechanism), plus filters or "
             L"consumers left without a binding. 'object paths' identify them for delete_wmi_persistence.",
             Schema({{L"flagged_only", Flag(L"Only objects with a risk finding")}}), ToolClass::ReadOnly, ListWmi),
        Make(L"list_services",
             L"Windows services with state, start type, account, binary, signature and a risk evaluation. The 'service name' is the key for "
             L"stop_service / disable_service / delete_service.",
             Schema({{L"name_contains", Text(L"Substring of the service name, display name or image path")},
                     {L"flagged_only", Flag(L"Only services with a risk finding")},
                     {L"running_only", Flag(L"Only running services")},
                     {L"include_drivers", Flag(L"Include kernel and file system drivers (default false)")},
                     {L"limit", Number(L"Maximum number of rows (default 150)", 1, 800)}}),
             ToolClass::ReadOnly, ListServices),
        Make(L"list_accounts", L"Local accounts with state, groups, last logon and a risk evaluation, plus the password and lockout policy.",
             Schema({}), ToolClass::ReadOnly, ListAccounts),
        Make(L"run_baseline_checks",
             L"Host configuration checks (remote access, RDP, SMB, audit policy, Defender, firewall, UAC, updates, ...). By default only the "
             L"failed and unverified checks are returned.",
             Schema({{L"failed_only", Flag(L"Only failed or unverified checks (default true)")}}), ToolClass::ReadOnly, BaselineChecks),
        Make(L"query_event_logs",
             L"Security-relevant Windows events (logons, account and group changes, service and task creation, PowerShell, Defender alerts, log "
             L"clearing, ...), newest first, already filtered for routine noise. Needs the administrator for the Security log.",
             Schema({{L"days", Number(L"How many days back (default 14)", 1, 365)},
                     {L"event_id", Number(L"Only this event ID (0 = any)", 0, 65535)},
                     {L"category_contains", Text(L"Substring of the event category or channel")},
                     {L"user_contains", Text(L"Substring of the account the event is about")},
                     {L"min_level", Choice(L"Lowest risk level to return", {L"low", L"medium", L"high", L"none"})},
                     {L"limit", Number(L"Maximum number of rows (default 80)", 1, 300)}}),
             ToolClass::ReadOnly, QueryEvents),
        Make(L"list_execution_artifacts",
             L"Execution traces: PowerShell history and profiles, BAM, Prefetch, UserAssist, RunMRU, typed paths, RDP client history, MuiCache, "
             L"ShimCache; newest first.",
             Schema({{L"source", Choice(L"One source (default: all)", {L"all", L"powershell_history", L"powershell_profile", L"bam", L"prefetch",
                                                                        L"userassist", L"run_mru", L"typed_paths", L"rdp_history", L"muicache",
                                                                        L"shimcache"})},
                     {L"target_contains", Text(L"Substring of the executed command or path")},
                     {L"limit", Number(L"Maximum number of rows (default 100)", 1, 600)}}),
             ToolClass::ReadOnly, ListArtifacts),
        Make(L"list_installed_apps",
             L"Installed programs, newest installation first. installed_within_days returns only recent installations.",
             Schema({{L"name_contains", Text(L"Substring of the program or publisher name")},
                     {L"installed_within_days", Number(L"Only installed within this many days (0 = any)", 0, 3650)},
                     {L"limit", Number(L"Maximum number of rows (default 100)", 1, 1000)}}),
             ToolClass::ReadOnly, ListInstalledApps),
        Make(L"get_file_info",
             L"Analyzes one file: size, timestamps, version info, digital signature, MD5/SHA1/SHA256, alternate data streams, and the processes "
             L"holding it open.",
             Schema({{L"path", Text(L"Full path of the file")}}, {L"path"}), ToolClass::ReadOnly, FileInfo),
        Make(L"find_file_lockers",
             L"Processes that hold a file open (handles, or mapped as a module). deep=true also scans the system-wide handle table and takes longer.",
             Schema({{L"path", Text(L"Full path of the file")}, {L"deep", Flag(L"Scan the system handle table (default false)")}}, {L"path"}),
             ToolClass::ReadOnly, FileLockers),
        Make(L"read_registry",
             L"Lists the values (name, type, data) and subkey names of one registry key.",
             Schema({{L"path", Text(L"Key path such as HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")}}, {L"path"}),
             ToolClass::ReadOnly, ReadRegistry),
        Make(L"list_kernel_modules",
             L"Loaded kernel drivers (.sys). By default only drivers outside the Windows directory and flagged ones are listed.",
             Schema({{L"name_contains", Text(L"Substring of the module or file name")},
                     {L"outside_windows_only", Flag(L"Only drivers outside the Windows directory plus flagged ones (default true)")},
                     {L"limit", Number(L"Maximum number of rows (default 100)", 1, 600)}}),
             ToolClass::ReadOnly, ListKernelModules),
        Make(L"list_firewall_rules",
             L"Windows Firewall state (per profile) and rules with a risk evaluation. Default: enabled rules whose program is not a Windows "
             L"component; widen with non_system_only=false / enabled_only=false.",
             Schema({{L"enabled_only", Flag(L"Only enabled rules (default true)")},
                     {L"direction", Choice(L"Rule direction", {L"all", L"inbound", L"outbound"})},
                     {L"program_contains", Text(L"Substring of the program path or rule name")},
                     {L"non_system_only", Flag(L"Leave out Windows components without a risk finding (default true)")},
                     {L"limit", Number(L"Maximum number of rows (default 100)", 1, 600)}}),
             ToolClass::ReadOnly, ListFirewallRules),
        Make(L"check_kernel_integrity",
             L"Kernel-side view through the WinHunter driver: SSDT hooks, kernel callbacks outside known modules, and processes hidden from "
             L"user mode. Works only while the driver is loaded; loading it (load_kernel_driver) needs the administrator and the user's approval.",
             Schema({}), ToolClass::ReadOnly, KernelIntegrity),
        Make(L"export_html_report",
             L"Writes the complete HTML incident report to a file and returns its path with the summary counts, when the user asks for a "
             L"report file. Default location: the user's Desktop.",
             Schema({{L"path", Text(L"Where to write the .html file (default: Desktop)")}}), ToolClass::Safe, ExportReport),
    };
}

// Is 'value' acceptable for a parameter of schema type 'type'?
bool TypeMatches(const std::wstring& type, const Json& value) {
    if (type == L"string") {
        return value.IsString() || value.IsNumber() || value.IsBool();
    }
    if (type == L"integer") {
        if (value.IsNumber()) {
            return value.AsNumber() == static_cast<double>(value.AsInt());
        }
        if (value.IsString()) {
            const std::wstring text = Trim(value.AsString());
            return !text.empty() && text.size() <= 18 &&
                   std::all_of(text.begin(), text.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
        }
        return false;
    }
    if (type == L"boolean") {
        if (value.IsBool()) {
            return true;
        }
        return (value.IsNumber() && (value.AsInt() == 0 || value.AsInt() == 1)) ||
               (value.IsString() && (IEquals(value.AsString(), L"true") || IEquals(value.AsString(), L"false")));
    }
    if (type == L"array") {
        if (!value.IsArray()) {
            return false;
        }
        for (const Json& item : value.Items()) {
            if (!item.IsString()) {
                return false;
            }
        }
    }
    return true;
}

}  // namespace aid

bool ValidateToolInput(const Json& schema, const Json& input, std::wstring& problem) {
    problem.clear();
    if (!input.IsObject()) {
        problem = L"参数必须是一个 JSON 对象";
        return false;
    }
    const Json& properties = schema.Get(L"properties");
    for (const Json& name : schema.Get(L"required").Items()) {
        const std::wstring wanted = name.AsString();
        const Json& value = input.Get(wanted.c_str());
        if (value.IsNull() || (value.IsString() && Trim(value.AsString()).empty())) {
            problem += L"缺少必填参数 " + wanted + L"；";
        }
    }
    for (const auto& member : input.Entries()) {
        const Json& property = properties.Get(member.first.c_str());
        if (!property.IsObject()) {
            problem += L"未知参数 " + member.first + L"；";
            continue;
        }
        const Json& value = member.second;
        if (value.IsNull()) {
            continue;  // an optional parameter given as null counts as absent
        }
        const std::wstring type = property.Get(L"type").AsString();
        if (!aid::TypeMatches(type, value)) {
            problem += L"参数 " + member.first + L" 应为 " + (type == L"integer" ? std::wstring(L"整数") : type == L"boolean" ? std::wstring(L"布尔值") : type == L"array" ? std::wstring(L"数组") : std::wstring(L"字符串")) + L"；";
        } else if (property.Has(L"enum")) {
            std::wstring joined;
            for (const Json& allowed : property.Get(L"enum").Items()) {
                joined += (joined.empty() ? std::wstring() : std::wstring(L" / ")) + allowed.AsString();
                if (IEquals(allowed.AsString(), value.AsText())) {
                    joined.clear();
                    break;
                }
            }
            if (!joined.empty()) {
                problem += L"参数 " + member.first + L" 只能是 " + joined + L"；";
            }
        } else if (type == L"integer") {
            const int64_t number = value.IsNumber() ? value.AsInt() : std::stoll(Trim(value.AsString()));
            if (property.Has(L"minimum") && number < property.Get(L"minimum").AsInt()) {
                problem += L"参数 " + member.first + L" 不能小于 " + property.Get(L"minimum").AsText() + L"；";
            } else if (property.Has(L"maximum") && number > property.Get(L"maximum").AsInt()) {
                problem += L"参数 " + member.first + L" 不能大于 " + property.Get(L"maximum").AsText() + L"；";
            }
        } else if (value.AsText().size() > 2000) {
            problem += L"参数 " + member.first + L" 过长；";
        }
    }
    return problem.empty();
}

}  // namespace wh::views
