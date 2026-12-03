#include "pch.h"
#include "views/html_report.h"

#include <lm.h>

#include "base/cancel.h"
#include "base/string_util.h"
#include "sys/accounts.h"
#include "sys/artifacts.h"
#include "sys/autostart.h"
#include "sys/baseline.h"
#include "sys/eventlog.h"
#include "sys/firewall.h"
#include "sys/kernel.h"
#include "sys/network.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "sys/process.h"
#include "sys/services.h"
#include "sys/sysinfo.h"
#include "sys/tasks.h"
#include "sys/wmi.h"
#include "ui/ui.h"
#include "ui/util.h"
#include "views/common.h"

namespace wh::views {

namespace {

std::wstring HtmlEscape(const std::wstring& raw) {
    std::wstring out;
    out.reserve(raw.size() + 16);
    for (wchar_t c : raw) {
        switch (c) {
        case L'&': out += L"&amp;"; break;
        case L'<': out += L"&lt;"; break;
        case L'>': out += L"&gt;"; break;
        case L'"': out += L"&quot;"; break;
        case L'\'': out += L"&#39;"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

const wchar_t* RiskClass(ui::Risk risk) {
    switch (risk) {
    case ui::Risk::High: return L"r-high";
    case ui::Risk::Medium: return L"r-med";
    case ui::Risk::Low: return L"r-low";
    default: return L"r-ok";
    }
}

const wchar_t* RiskBadge(ui::Risk risk, bool unverified = false) {
    if (unverified) {
        return L"<span class=\"badge b-na\">未检查</span>";
    }
    switch (risk) {
    case ui::Risk::High: return L"<span class=\"badge b-high\">高风险</span>";
    case ui::Risk::Medium: return L"<span class=\"badge b-med\">需关注</span>";
    case ui::Risk::Low: return L"<span class=\"badge b-low\">提示</span>";
    default: return L"<span class=\"badge b-ok\">正常</span>";
    }
}

using Finding = RiskFinding;

void AppendRow(std::wstring& html, ui::Risk risk, const std::vector<std::wstring>& cells, bool rawFirstCell = false,
               bool unverified = false) {
    html += L"<tr class=\"";
    html += unverified ? L"r-na" : RiskClass(risk);
    html += L"\" data-risk=\"";
    html += unverified ? L"0" : std::to_wstring(static_cast<int>(risk));
    html += L"\">";
    for (size_t i = 0; i < cells.size(); ++i) {
        html += L"<td>";
        html += (i == 0 && rawFirstCell) ? cells[i] : HtmlEscape(cells[i]);
        html += L"</td>";
    }
    html += L"</tr>\n";
}

std::wstring JoinStrings(const std::vector<std::wstring>& list, const wchar_t* sep) {
    std::wstring out;
    for (size_t i = 0; i < list.size(); ++i) {
        if (i != 0) out += sep;
        out += list[i];
    }
    return out;
}

std::wstring FormatUptimeShort(uint64_t seconds) {
    const uint64_t days = seconds / 86400;
    const uint64_t hours = (seconds % 86400) / 3600;
    const uint64_t mins = (seconds % 3600) / 60;
    if (days > 0) return Format(L"%llu 天 %llu 小时 %llu 分钟", days, hours, mins);
    if (hours > 0) return Format(L"%llu 小时 %llu 分钟", hours, mins);
    return Format(L"%llu 分钟", mins);
}

void BeginSection(std::wstring& html, const wchar_t* id, const wchar_t* title, const std::wstring& badge, bool openByDefault) {
    html += Format(L"<details id=\"%ls\" class=\"card\"%ls><summary><span class=\"sec-title\">%ls</span><span class=\"sec-meta\">%ls</span></summary><div class=\"sec-body\">\n",
                   id, openByDefault ? L" open" : L"", title, HtmlEscape(badge).c_str());
}

void EndSection(std::wstring& html) { html += L"</div></details>\n"; }

void BeginTable(std::wstring& html, const std::vector<const wchar_t*>& headers) {
    html += L"<div class=\"tbl-wrap\"><table><thead><tr>";
    for (const wchar_t* h : headers) {
        html += L"<th>";
        html += h;
        html += L"</th>";
    }
    html += L"</tr></thead><tbody>\n";
}

void EndTable(std::wstring& html) { html += L"</tbody></table></div>\n"; }

}  // namespace

std::wstring DefaultReportFileName() {
    wchar_t host[128] = {};
    DWORD len = static_cast<DWORD>(std::size(host));
    if (!GetComputerNameW(host, &len)) {
        wcscpy_s(host, L"HOST");
    }
    SYSTEMTIME st{};
    GetLocalTime(&st);
    return Format(L"WinHunter-应急报告-%ls-%04u%02u%02u-%02u%02u%02u.html", host, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                  st.wSecond);
}

std::wstring GenerateHtmlReport(HtmlReportSummary* summaryOut, const std::function<void(const std::wstring&)>& progress,
                                std::vector<RiskFinding>* findingsOut) {
    const ULONGLONG startTick = GetTickCount64();
    const auto reportProgress = [&](const wchar_t* msg) {
        if (progress) {
            progress(msg);
        }
    };

    // ---- 1. Collect live data across modules -----------------------------------------------
    reportProgress(L"正在生成 HTML 报告：采集系统信息与主机基线…");
    sys::HostSummary host;
    std::vector<sys::SystemInfoItem> sysItems;
    sys::QuerySystemInfo(sysItems, &host);

    std::vector<sys::CheckItem> baseline;
    std::wstring baselineNote;
    sys::QueryBaseline(baseline, baselineNote);

    reportProgress(L"正在生成 HTML 报告：采集进程、内核驱动与网络状态…");
    sys::ProcessIndex procIndex;
    std::vector<sys::KernelModule> drivers;
    sys::QueryKernelModules(drivers);

    std::vector<sys::Connection> connections;
    sys::QueryConnections(connections);
    std::vector<sys::Adapter> adapters;
    sys::QueryAdapters(adapters);
    std::vector<sys::Share> shares;
    sys::QueryShares(shares);
    sys::FirewallState fwState;
    sys::QueryFirewallState(fwState);
    std::vector<sys::FirewallRule> fwRules;
    sys::QueryFirewallRules(fwRules);

    reportProgress(L"正在生成 HTML 报告：采集持久化（启动项 / 计划任务 / WMI / 服务 / 账户）…");
    std::vector<sys::AutostartEntry> autostarts;
    std::wstring autoNote;
    sys::QueryAutostarts(autostarts, autoNote);

    std::vector<sys::TaskEntry> tasks;
    std::wstring taskNote;
    sys::QueryTasks(tasks, taskNote);

    std::vector<sys::WmiSubscription> wmiSubs;
    std::wstring wmiNote;
    sys::QueryWmiSubscriptions(wmiSubs, wmiNote);

    std::vector<sys::ServiceEntry> services;
    sys::QueryServices(services);

    std::vector<sys::AccountEntry> accounts;
    std::vector<sys::LocalGroup> groups;
    sys::AccountPolicy policy;
    std::wstring accountNote;
    sys::QueryAccounts(accounts, groups, policy, accountNote);

    reportProgress(L"正在生成 HTML 报告：采集安全日志、执行痕迹与已安装程序…");
    std::vector<sys::EventRecord> events;
    sys::EventQueryOptions evtOpts;
    evtOpts.days = 30;
    evtOpts.maxPerChannel = 200;
    sys::EventQueryStats evtStats;
    CancellationToken cancel;
    sys::QueryTriageEvents(events, evtOpts, evtStats, cancel);

    std::vector<sys::ExecutionArtifact> artifacts;
    std::wstring artNote;
    sys::QueryExecutionArtifacts(artifacts, artNote);

    std::vector<sys::InstalledApp> apps;
    sys::QueryInstalledApps(apps, false);
    std::stable_sort(apps.begin(), apps.end(), [](const sys::InstalledApp& a, const sys::InstalledApp& b) {
        return a.sortTime != b.sortTime ? a.sortTime > b.sortTime : NaturalLess(a.name, b.name);
    });

    reportProgress(L"正在生成 HTML 报告：汇总风险项并渲染页面…");

    // ---- 2. Evaluate consolidated risk findings --------------------------------------------
    std::vector<Finding> findings;
    HtmlReportSummary stats;
    std::vector<std::wstring> limitations;
    if (!host.elevated) {
        limitations.push_back(L"当前为标准用户权限（未提升），以下内容受限：Security 日志、BAM/Prefetch、SAM 隐藏账户核对、LSA 远程登录权限、审核策略及驱动对象");
    }
    if (!baselineNote.empty()) limitations.push_back(L"主机基线：" + baselineNote);
    if (!autoNote.empty()) limitations.push_back(L"启动项：" + autoNote);
    if (!accountNote.empty()) limitations.push_back(L"账户：" + accountNote);
    if (!artNote.empty()) limitations.push_back(L"执行痕迹：" + artNote);
    if (!evtStats.deniedChannels.empty()) {
        limitations.push_back(L"安全日志：" + JoinStrings(evtStats.deniedChannels, L"、") + L" 需要管理员权限");
    }

    auto recordFinding = [&](ui::Risk level, const wchar_t* module, const std::wstring& subject, const std::wstring& detail) {
        if (level == ui::Risk::None) return;
        switch (level) {
        case ui::Risk::High: ++stats.high; break;
        case ui::Risk::Medium: ++stats.medium; break;
        case ui::Risk::Low: ++stats.low; break;
        default: break;
        }
        if (level >= ui::Risk::Medium) {
            findings.push_back({level, module, subject, detail});
        }
    };

    // Baseline findings
    for (const auto& item : baseline) {
        if (item.unverified) {
            ++stats.unverified;
        } else if (item.level != sys::CheckLevel::Ok) {
            recordFinding(static_cast<ui::Risk>(static_cast<int>(item.level)), L"主机基线",
                          item.category + L" / " + item.name + L"（" + item.value + L"）", item.advice);
        }
    }

    // SystemInfo findings
    for (const auto& item : sysItems) {
        if (item.level != sys::InfoLevel::Ok) {
            recordFinding(static_cast<ui::Risk>(static_cast<int>(item.level)), L"系统信息",
                          item.category + L" / " + item.name, item.note + L"：" + item.value);
        }
    }

    // Process evaluation
    struct ProcRow {
        uint32_t pid = 0;
        uint32_t ppid = 0;
        std::wstring name;
        std::wstring path;
        std::wstring cmd;
        std::wstring user;
        uint64_t mem = 0;
        ui::Risk risk = ui::Risk::None;
        std::wstring reason;
    };
    std::vector<ProcRow> procRows;
    procRows.reserve(procIndex.All().size());
    for (const auto& p : procIndex.All()) {
        ProcRow row;
        row.pid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(p.pid));
        row.ppid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(p.parentPid));
        row.name = p.imageName;
        row.mem = p.workingSet;
        if (const sys::ProcessBasic* b = procIndex.Basic(row.pid)) {
            row.path = b->path;
            row.cmd = b->commandLine;
            row.user = b->user;
        }
        RiskAccumulator risk;
        if (!row.path.empty()) {
            if (FileMissing(row.path)) {
                risk.Add(ui::Risk::High, L"进程映像文件在磁盘上已不存在");
            } else if (IContains(row.path, L"\\temp\\") || IContains(row.path, L"\\tmp\\") || IContains(row.path, L"\\users\\public\\")) {
                risk.Add(ui::Risk::Medium, L"进程运行于临时或公共目录");
            }
        }
        if (!row.cmd.empty()) {
            std::wstring cmdReason;
            const ui::Risk cmdRisk = CommandLineRisk(row.cmd, cmdReason);
            if (cmdRisk != ui::Risk::None) {
                risk.Add(cmdRisk, cmdReason);
            }
        }
        row.risk = risk.Level();
        row.reason = risk.Text();
        recordFinding(row.risk, L"进程", Format(L"%ls (PID %u)", row.name.c_str(), row.pid),
                      row.reason + (row.cmd.empty() ? L"" : L" | " + row.cmd));
        procRows.push_back(std::move(row));
    }
    std::stable_sort(procRows.begin(), procRows.end(), [](const ProcRow& a, const ProcRow& b) {
        if (a.risk != b.risk) return a.risk > b.risk;
        return a.mem > b.mem;
    });

    // Kernel driver evaluation
    struct DrvRow {
        const sys::KernelModule* mod = nullptr;
        ui::Risk risk = ui::Risk::None;
        std::wstring reason;
    };
    std::vector<DrvRow> drvRows;
    for (const auto& d : drivers) {
        DrvRow r{&d, ui::Risk::None, L""};
        const std::wstring& p = d.path.empty() ? d.ntPath : d.path;
        if (d.dumpStack) {
            r.reason = L"崩溃转储驱动副本（系统在内存中生成的副本，磁盘上没有同名文件）";
        } else if (!d.path.empty() && FileMissing(d.path)) {
            r.risk = ui::Risk::High;
            r.reason = L"驱动文件在磁盘上不存在（可能已删除或隐藏加载）";
        } else if (!d.path.empty() && (IContains(p, L"\\temp\\") || IContains(p, L"\\users\\"))) {
            r.risk = ui::Risk::High;
            r.reason = L"内核驱动位于用户或临时目录";
        } else if (!d.path.empty() && !paths::IsUnder(d.path, paths::WindowsDirectory())) {
            r.risk = ui::Risk::Medium;
            r.reason = L"内核驱动位于 Windows 目录之外";
        }
        recordFinding(r.risk, L"内核驱动", d.name, r.reason + L"：" + p);
        drvRows.push_back(std::move(r));
    }
    std::stable_sort(drvRows.begin(), drvRows.end(), [](const DrvRow& a, const DrvRow& b) { return a.risk > b.risk; });

    // Autostart evaluation
    struct AutoRow {
        const sys::AutostartEntry* entry = nullptr;
        ui::Risk risk = ui::Risk::None;
        std::wstring reason;
    };
    std::vector<AutoRow> autoRows;
    for (const auto& a : autostarts) {
        RiskAccumulator risk;
        if (a.kind == sys::AutostartKind::ImageHijack || a.kind == sys::AutostartKind::EnvironmentInject ||
            a.kind == sys::AutostartKind::AppInit || a.kind == sys::AutostartKind::AppCertDll) {
            risk.Add(ui::Risk::High, std::wstring(a.category) + L"（高危注入或劫持位置）");
        } else if (a.kind == sys::AutostartKind::ComClass && a.shadowsMachine) {
            risk.Add(ui::Risk::High, L"用户级 COM 注册覆盖计算机级组件（COM 劫持特征）");
        } else if (a.kind == sys::AutostartKind::SilentProcessExit || a.kind == sys::AutostartKind::CommandProcessor) {
            risk.Add(ui::Risk::Medium, std::wstring(a.category));
        }
        if (!a.command.empty()) {
            std::wstring cmdReason;
            const ui::Risk cmdRisk = CommandLineRisk(a.command, cmdReason);
            if (cmdRisk != ui::Risk::None) {
                risk.Add(cmdRisk, cmdReason);
            }
        }
        if (!a.imagePath.empty() && (IContains(a.imagePath, L"\\temp\\") || IContains(a.imagePath, L"\\users\\public\\"))) {
            risk.Add(ui::Risk::High, L"启动目标位于临时或公共目录");
        }
        if (a.disabled) {
            risk.Cap(ui::Risk::Low, L"已禁用");
        }
        if (risk.Flagged()) {
            recordFinding(risk.Level(), L"启动项", Format(L"[%ls] %ls", a.category, a.name.c_str()),
                          risk.Text() + L" → " + (a.command.empty() ? a.imagePath : a.command));
        }
        autoRows.push_back({&a, risk.Level(), risk.Text()});
    }
    std::stable_sort(autoRows.begin(), autoRows.end(), [](const AutoRow& a, const AutoRow& b) { return a.risk > b.risk; });

    // WMI subscriptions
    for (const auto& sub : wmiSubs) {
        const bool isBuiltin = IEquals(sub.filterName, L"SCM Event Log Filter") || IEquals(sub.consumerName, L"SCM Event Log Consumer");
        if (!isBuiltin) {
            const ui::Risk lvl = (sub.consumerKind == sys::kWmiConsumerCommand || sub.consumerKind == sys::kWmiConsumerScript)
                                     ? ui::Risk::High
                                     : ui::Risk::Medium;
            recordFinding(lvl, L"WMI 持久化", sub.filterName + L" → " + sub.consumerName,
                          L"非系统默认 WMI 永久事件订阅：" + (sub.command.empty() ? sub.query : sub.command));
        }
    }

    // Scheduled tasks (notable / flagged)
    struct TaskRow {
        const sys::TaskEntry* task = nullptr;
        ui::Risk risk = ui::Risk::None;
        std::wstring reason;
    };
    std::vector<TaskRow> taskRows;
    for (const auto& t : tasks) {
        RiskAccumulator risk;
        const std::wstring actionText = t.actions.empty() ? t.imagePath : sys::TaskActionText(t.actions[0]);
        if (!actionText.empty()) {
            std::wstring cmdReason;
            const ui::Risk cmdRisk = CommandLineRisk(actionText, cmdReason);
            if (cmdRisk != ui::Risk::None) {
                risk.Add(cmdRisk, cmdReason);
            }
        }
        if (!t.imagePath.empty() && (IContains(t.imagePath, L"\\temp\\") || IContains(t.imagePath, L"\\users\\public\\"))) {
            risk.Add(ui::Risk::High, L"计划任务程序位于临时或公共目录");
        } else if (!t.imagePath.empty() && paths::IsUserWritableLocation(t.imagePath) && t.enabled) {
            risk.Add(ui::Risk::Low, L"计划任务程序位于用户可写目录");
        }
        if (!t.enabled) {
            risk.Cap(ui::Risk::Low, L"已禁用");
        }
        if (risk.Flagged()) {
            recordFinding(risk.Level(), L"计划任务", t.path, risk.Text() + L" → " + actionText);
        }
        if (risk.Flagged() || !IStartsWith(t.path, L"\\Microsoft\\Windows\\")) {
            taskRows.push_back({&t, risk.Level(), risk.Text()});
        }
    }
    std::stable_sort(taskRows.begin(), taskRows.end(), [](const TaskRow& a, const TaskRow& b) { return a.risk > b.risk; });

    // Accounts
    for (const auto& a : accounts) {
        if (a.hiddenInSam) {
            recordFinding(ui::Risk::High, L"账户", a.name, L"SAM 中存在隐藏账户（典型克隆/影子后门账号特征）");
        }
        if (a.hiddenAtLogon && (a.flags & UF_ACCOUNTDISABLE) == 0) {
            recordFinding(ui::Risk::Medium, L"账户", a.name, L"启用的账户被 SpecialAccounts\\UserList 隐藏不在登录界面显示");
        }
        if (a.rid == 501 && (a.flags & UF_ACCOUNTDISABLE) == 0) {
            recordFinding(ui::Risk::Medium, L"账户", a.name, L"来宾账户 (Guest) 处于启用状态");
        }
    }

    // Event logs
    for (const auto& e : events) {
        if (e.level != sys::EventLevel::Ok) {
            const ui::Risk r = static_cast<ui::Risk>(static_cast<int>(e.level));
            recordFinding(r, L"安全日志", Format(L"[%ls #%u] %ls", e.channel.c_str(), e.eventId, e.eventName.c_str()),
                          e.riskReason + L" | " + e.summary);
        }
    }

    std::stable_sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) { return a.level > b.level; });
    if (findingsOut != nullptr) {
        *findingsOut = findings;  // the same list the summary section is built from
    }

    // ---- 3. Render standalone offline HTML5 report -----------------------------------------
    SYSTEMTIME now{};
    GetLocalTime(&now);
    const std::wstring genTime =
        Format(L"%04u-%02u-%02u %02u:%02u:%02u", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);

    std::wstring html;
    html.reserve(256 * 1024);
    html += L"<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n";
    html += L"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n";
    html += Format(L"<title>WinHunter 应急排查报告 — %ls (%ls)</title>\n", HtmlEscape(host.computerName).c_str(), genTime.c_str());
    html += LR"CSS(<style>
:root{--bg:#f5f7fa;--card:#fff;--ink:#1e293b;--muted:#64748b;--line:#e2e8f0;--high:#b91c1c;--high-bg:#fef2f2;--med:#b45309;--med-bg:#fffbeb;--low:#4d7c0f;--low-bg:#f7fee7;--ok:#15803d;--ok-bg:#f0fdf4;--accent:#1d4ed8}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:13px/1.55 "Microsoft YaHei UI","Segoe UI",sans-serif}
.wrap{max-width:1440px;margin:0 auto;padding:20px 24px 48px}
header{background:linear-gradient(135deg,#0f172a,#1e3a5f);color:#fff;border-radius:10px;padding:20px 24px;margin-bottom:16px}
header h1{margin:0 0 6px;font-size:20px;font-weight:600}
.sub{font-size:12px;color:#cbd5e1;display:flex;flex-wrap:wrap;gap:14px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}
.kpi .num{font-size:26px;font-weight:700;line-height:1.1}
.kpi .lbl{font-size:12px;color:var(--muted);margin-top:4px}
.kpi.k-high .num{color:var(--high)} .kpi.k-med .num{color:var(--med)} .kpi.k-low .num{color:var(--low)} .kpi.k-na .num{color:#475569}
.banner{background:#fff7ed;border:1px solid #fed7aa;color:#9a3412;border-radius:8px;padding:10px 14px;margin-bottom:14px;font-size:12px}
.banner ul{margin:4px 0 0 18px;padding:0}
.toolbar{position:sticky;top:0;z-index:10;background:var(--bg);padding:8px 0 12px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.toolbar input[type=search]{flex:1;min-width:220px;padding:7px 12px;border:1px solid #cbd5e1;border-radius:6px;font-size:13px;background:#fff}
.toolbar label{display:inline-flex;align-items:center;gap:6px;background:#fff;border:1px solid #cbd5e1;border-radius:6px;padding:6px 10px;cursor:pointer;user-select:none}
.toolbar button{padding:6px 12px;border:1px solid #cbd5e1;border-radius:6px;background:#fff;cursor:pointer;font-size:12px;color:var(--ink)}
.toolbar button:hover{background:#f1f5f9}
.nav{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px}
.nav a{text-decoration:none;font-size:12px;color:var(--accent);background:#eff6ff;border:1px solid #bfdbfe;padding:3px 9px;border-radius:999px}
.nav a:hover{background:#dbeafe}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:14px;overflow:hidden}
.card>summary{list-style:none;cursor:pointer;padding:12px 16px;background:#f8fafc;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px}
.card>summary::-webkit-details-marker{display:none}
.sec-title{font-size:14px;font-weight:600}
.sec-meta{font-size:12px;color:var(--muted)}
.sec-body{padding:0}
.host-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1px;background:var(--line)}
.host-cell{background:#fff;padding:10px 14px}
.host-cell .k{font-size:11px;color:var(--muted)}
.host-cell .v{font-size:13px;font-weight:500;word-break:break-all}
.tbl-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:12px}
th{text-align:left;background:#f8fafc;color:#475569;font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid #f1f5f9;vertical-align:top;word-break:break-word;max-width:460px}
tr.r-high{background:var(--high-bg)} tr.r-high td:first-child{color:var(--high);font-weight:600}
tr.r-med{background:var(--med-bg)}
tr.r-low{background:var(--low-bg)}
.badge{display:inline-block;padding:1px 7px;border-radius:999px;font-size:11px;font-weight:600;white-space:nowrap}
.b-high{background:#fee2e2;color:var(--high)} .b-med{background:#fef3c7;color:var(--med)}
.b-low{background:#ecfccb;color:var(--low)} .b-ok{background:var(--ok-bg);color:var(--ok)}
.b-na{background:#f1f5f9;color:#475569}
.empty{padding:16px;color:var(--muted);text-align:center}
footer{margin-top:20px;text-align:center;font-size:11px;color:var(--muted)}
@media print{.toolbar,.nav{display:none} .card{break-inside:avoid}}
</style>
</head>
<body>
<div class="wrap">
)CSS";

    // Header
    html += L"<header><h1>WinHunter Windows 应急响应排查报告</h1><div class=\"sub\">";
    html += Format(L"<span>主机：%ls</span><span>系统：%ls</span><span>生成时间：%ls (%ls)</span><span>采集权限：%ls (%ls)</span>",
                   HtmlEscape(host.computerName).c_str(), HtmlEscape(host.osName).c_str(), genTime.c_str(),
                   HtmlEscape(host.timeZone).c_str(), HtmlEscape(host.currentUser).c_str(),
                   host.elevated ? L"管理员已提升" : L"标准用户");
    html += L"</div></header>\n";

    // KPI Cards
    html += L"<div class=\"kpis\">";
    html += Format(L"<div class=\"kpi k-high\"><div class=\"num\">%u</div><div class=\"lbl\">高风险项</div></div>", stats.high);
    html += Format(L"<div class=\"kpi k-med\"><div class=\"num\">%u</div><div class=\"lbl\">需关注 / 可疑项</div></div>", stats.medium);
    html += Format(L"<div class=\"kpi k-low\"><div class=\"num\">%u</div><div class=\"lbl\">提示项</div></div>", stats.low);
    html += Format(L"<div class=\"kpi k-na\"><div class=\"num\">%u</div><div class=\"lbl\">未检查（需管理员）</div></div>", stats.unverified);
    html += Format(L"<div class=\"kpi\"><div class=\"num\">%u</div><div class=\"lbl\">运行进程 / 驱动 %u</div></div>",
                   static_cast<unsigned>(procRows.size()), static_cast<unsigned>(drvRows.size()));
    html += Format(L"<div class=\"kpi\"><div class=\"num\">%u</div><div class=\"lbl\">近期事件（30 天）</div></div>",
                   static_cast<unsigned>(events.size()));
    html += L"</div>\n";

    if (!limitations.empty()) {
        html += L"<div class=\"banner\"><strong>采集范围提示：</strong><ul>";
        for (const auto& l : limitations) {
            html += L"<li>" + HtmlEscape(l) + L"</li>";
        }
        html += L"</ul></div>\n";
    }

    // Toolbar + section anchors
    html += LR"HTML(<div class="toolbar">
<input id="q" type="search" placeholder="筛选报告中的任意关键字（主机、IP、路径、进程名、事件 ID…）" oninput="applyFilter()">
<label><input id="onlyRisk" type="checkbox" onchange="applyFilter()"> 仅显示有风险 / 提示项</label>
<button type="button" onclick="toggleAll(true)">全部展开</button>
<button type="button" onclick="toggleAll(false)">全部折叠</button>
<button type="button" onclick="window.print()">打印 / 存为 PDF</button>
</div>
<div class="nav">
<a href="#sec-findings">风险汇总</a>
<a href="#sec-host">主机概览</a>
<a href="#sec-baseline">主机基线</a>
<a href="#sec-proc">进程</a>
<a href="#sec-drv">内核驱动</a>
<a href="#sec-net">网络与防火墙</a>
<a href="#sec-persist">持久化</a>
<a href="#sec-acct">账户</a>
<a href="#sec-evt">安全日志</a>
<a href="#sec-art">执行痕迹</a>
<a href="#sec-apps">已安装程序</a>
</div>
)HTML";

    // ---- Section 0: Consolidated High & Medium Findings ------------------------------------
    BeginSection(html, L"sec-findings", L"一、高风险与需关注发现汇总",
                 Format(L"共 %u 条重点发现（高风险 %u、需关注 %u）", static_cast<unsigned>(findings.size()), stats.high, stats.medium),
                 true);
    if (findings.empty()) {
        html += L"<div class=\"empty\">未发现高风险或需关注项。</div>\n";
    } else {
        BeginTable(html, {L"级别", L"模块", L"对象", L"风险说明"});
        for (size_t i = 0; i < findings.size() && i < 200; ++i) {
            const auto& f = findings[i];
            AppendRow(html, f.level, {RiskBadge(f.level), f.module, f.subject, f.detail}, true);
        }
        EndTable(html);
    }
    EndSection(html);

    // ---- Section 1: Host Overview ----------------------------------------------------------
    std::vector<std::wstring> activeIps;
    for (const auto& ad : adapters) {
        if (ad.up && !ad.addresses.empty()) {
            activeIps.push_back(ad.name + L": " + JoinStrings(ad.addresses, L", "));
        }
    }
    BeginSection(html, L"sec-host", L"二、主机概览", host.osName, true);
    html += L"<div class=\"host-grid\">";
    const std::pair<const wchar_t*, std::wstring> hostCells[] = {
        {L"计算机名", host.computerName},
        {L"域 / 工作组", host.domainOrWorkgroup},
        {L"操作系统", host.osName},
        {L"系统架构", host.architecture},
        {L"启动时间 / 已运行", FormatDateTime(host.bootTime) + L"（" + FormatUptimeShort(host.uptimeSeconds) + L"）"},
        {L"当前用户与权限", host.currentUser + (host.elevated ? L"（管理员已提升）" : L"（标准用户）")},
        {L"处理器 (CPU)", Format(L"%ls（%u 核 / %u 线程）", host.cpuName.c_str(), host.physicalCores, host.logicalProcessors)},
        {L"物理内存", Format(L"已用 %ls / %ls", FormatSize(host.usedMemoryBytes).c_str(), FormatSize(host.totalMemoryBytes).c_str())},
        {L"虚拟化环境", host.virtualization},
        {L"时区", host.timeZone},
        {L"活跃网络地址", activeIps.empty() ? L"无" : JoinStrings(activeIps, L"；")},
    };
    for (const auto& cell : hostCells) {
        html += Format(L"<div class=\"host-cell\"><div class=\"k\">%ls</div><div class=\"v\">%ls</div></div>", cell.first,
                       HtmlEscape(cell.second).c_str());
    }
    html += L"</div>\n";
    EndSection(html);

    // ---- Section 2: Host Baseline ----------------------------------------------------------
    std::vector<const sys::CheckItem*> sortedBase;
    for (const auto& item : baseline) sortedBase.push_back(&item);
    std::stable_sort(sortedBase.begin(), sortedBase.end(), [](const sys::CheckItem* a, const sys::CheckItem* b) {
        const int ra = a->unverified ? -1 : static_cast<int>(a->level);
        const int rb = b->unverified ? -1 : static_cast<int>(b->level);
        return ra > rb;
    });
    BeginSection(html, L"sec-baseline", L"三、主机基线检查", Format(L"%u 项检查", static_cast<unsigned>(baseline.size())), true);
    BeginTable(html, {L"结论", L"类别", L"检查项", L"当前值", L"说明"});
    for (const sys::CheckItem* item : sortedBase) {
        const ui::Risk r = item->unverified ? ui::Risk::None : static_cast<ui::Risk>(static_cast<int>(item->level));
        AppendRow(html, r, {RiskBadge(r, item->unverified), item->category, item->name, item->value, item->advice}, true,
                  item->unverified);
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 3: Processes --------------------------------------------------------------
    unsigned flaggedProcs = 0;
    for (const auto& r : procRows) flaggedProcs += (r.risk != ui::Risk::None);
    BeginSection(html, L"sec-proc", L"四、进程排查",
                 Format(L"共 %u 个进程，标记 %u 个", static_cast<unsigned>(procRows.size()), flaggedProcs), flaggedProcs > 0);
    BeginTable(html, {L"风险", L"PID / PPID", L"进程名", L"用户", L"内存", L"映像路径与命令行", L"说明"});
    for (size_t i = 0; i < procRows.size() && i < 160; ++i) {
        const auto& r = procRows[i];
        AppendRow(html, r.risk,
                  {RiskBadge(r.risk), Format(L"%u / %u", r.pid, r.ppid), r.name, r.user, FormatSize(r.mem),
                   r.cmd.empty() ? r.path : r.cmd, r.reason},
                  true);
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 4: Kernel Modules ---------------------------------------------------------
    unsigned flaggedDrv = 0;
    for (const auto& d : drvRows) flaggedDrv += (d.risk != ui::Risk::None);
    BeginSection(html, L"sec-drv", L"五、内核驱动模块",
                 Format(L"共 %u 个驱动，非标准位置 %u 个", static_cast<unsigned>(drvRows.size()), flaggedDrv), flaggedDrv > 0);
    BeginTable(html, {L"风险", L"模块名", L"基址", L"大小", L"路径", L"说明"});
    for (size_t i = 0; i < drvRows.size() && i < 120; ++i) {
        const auto& d = drvRows[i];
        AppendRow(html, d.risk,
                  {RiskBadge(d.risk), d.mod->name, FormatPtr(d.mod->base), FormatSize(d.mod->size),
                   d.mod->path.empty() ? d.mod->ntPath : d.mod->path, d.reason},
                  true);
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 5: Network, Shares & Firewall ---------------------------------------------
    unsigned listening = 0, established = 0;
    for (const auto& c : connections) {
        listening += sys::IsListening(c);
        established += sys::IsEstablished(c);
    }
    BeginSection(html, L"sec-net", L"六、网络监听、外联与共享",
                 Format(L"监听 %u、已建立 %u、共享 %u、防火墙规则 %u 条", listening, established, static_cast<unsigned>(shares.size()),
                        static_cast<unsigned>(fwRules.size())),
                 false);
    BeginTable(html, {L"状态", L"协议", L"本地地址", L"远程地址", L"进程"});
    unsigned netRows = 0;
    for (const auto& c : connections) {
        if (!sys::IsListening(c) && !sys::IsEstablished(c)) continue;
        if (++netRows > 150) break;
        const sys::ProcessSnapshot* ps = procIndex.Find(c.processId);
        const std::wstring procLabel =
            ps != nullptr ? Format(L"%ls (PID %u)", ps->imageName.c_str(), c.processId) : Format(L"PID %u", c.processId);
        const std::wstring local = Format(L"%ls:%u", c.localAddress.c_str(), c.localPort);
        const std::wstring remote = c.remotePort != 0 ? Format(L"%ls:%u", c.remoteAddress.c_str(), c.remotePort) : L"—";
        const bool publicListen = sys::IsListening(c) && sys::IsPublicEndpoint(c);
        AppendRow(html, publicListen ? ui::Risk::Low : ui::Risk::None,
                  {sys::TcpStateName(c.state), sys::ProtocolName(c.protocol), local, remote, procLabel});
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 6: Persistence (Autostarts, Tasks, WMI, Services) -------------------------
    unsigned flaggedAuto = 0;
    for (const auto& a : autoRows) flaggedAuto += (a.risk != ui::Risk::None);
    BeginSection(html, L"sec-persist", L"七、持久化排查（启动项 / 计划任务 / WMI / 服务）",
                 Format(L"启动项 %u（标记 %u）、计划任务 %u、WMI 订阅 %u、服务 %u", static_cast<unsigned>(autostarts.size()), flaggedAuto,
                        static_cast<unsigned>(tasks.size()), static_cast<unsigned>(wmiSubs.size()), static_cast<unsigned>(services.size())),
                 flaggedAuto > 0 || wmiSubs.size() > 1);
    BeginTable(html, {L"风险", L"来源", L"名称 / 路径", L"目标命令", L"说明"});
    for (const auto& sub : wmiSubs) {
        const bool builtin = IEquals(sub.filterName, L"SCM Event Log Filter") || IEquals(sub.consumerName, L"SCM Event Log Consumer");
        const ui::Risk r = builtin ? ui::Risk::None : ui::Risk::High;
        AppendRow(html, r,
                  {RiskBadge(r), L"WMI 永久订阅", sub.filterName + L" → " + sub.consumerName,
                   sub.command.empty() ? sub.query : sub.command, builtin ? L"系统默认" : L"非默认 WMI 订阅"},
                  true);
    }
    unsigned persistedShown = 0;
    for (const auto& a : autoRows) {
        if (a.risk == ui::Risk::None && persistedShown >= 60) continue;
        if (++persistedShown > 150) break;
        AppendRow(html, a.risk,
                  {RiskBadge(a.risk), a.entry->category, a.entry->name,
                   a.entry->command.empty() ? a.entry->imagePath : a.entry->command, a.reason},
                  true);
    }
    for (size_t i = 0; i < taskRows.size() && i < 60; ++i) {
        const auto& tr = taskRows[i];
        const std::wstring act = tr.task->actions.empty() ? tr.task->imagePath : sys::TaskActionText(tr.task->actions[0]);
        AppendRow(html, tr.risk, {RiskBadge(tr.risk), L"计划任务", tr.task->path, act, tr.reason}, true);
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 7: Accounts ---------------------------------------------------------------
    BeginSection(html, L"sec-acct", L"八、本地账户与密码策略",
                 Format(L"%u 个本地账户，最短密码 %u 位，锁定阈值 %u", static_cast<unsigned>(accounts.size()), policy.minPasswordLength,
                        policy.lockoutThreshold),
                 false);
    BeginTable(html, {L"风险", L"用户名", L"RID", L"状态", L"所属组", L"最后登录", L"登录次数"});
    for (const auto& a : accounts) {
        const bool disabled = (a.flags & UF_ACCOUNTDISABLE) != 0;
        ui::Risk r = ui::Risk::None;
        if (a.hiddenInSam) r = ui::Risk::High;
        else if ((a.hiddenAtLogon || a.rid == 501) && !disabled) r = ui::Risk::Medium;
        std::wstring state = disabled ? L"已禁用" : L"已启用";
        if (a.hiddenInSam) state += L" / SAM 隐藏";
        if (a.hiddenAtLogon) state += L" / 登录界面隐藏";
        AppendRow(html, r,
                  {RiskBadge(r), a.name, std::to_wstring(a.rid), state, JoinStrings(a.groups, L"、"), FormatDateTime(a.lastLogon),
                   std::to_wstring(a.logonCount)},
                  true);
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 8: Event Logs -------------------------------------------------------------
    std::vector<const sys::EventRecord*> sortedEvents;
    for (const auto& e : events) sortedEvents.push_back(&e);
    std::stable_sort(sortedEvents.begin(), sortedEvents.end(), [](const sys::EventRecord* a, const sys::EventRecord* b) {
        if (a->level != b->level) return a->level > b->level;
        return a->timestamp > b->timestamp;
    });
    BeginSection(html, L"sec-evt", L"九、安全日志排查（最近 30 天）", Format(L"共 %u 条相关事件", static_cast<unsigned>(events.size())),
                 true);
    BeginTable(html, {L"风险", L"时间", L"渠道 / ID", L"事件", L"用户 / 来源 IP", L"摘要", L"说明"});
    for (size_t i = 0; i < sortedEvents.size() && i < 160; ++i) {
        const sys::EventRecord* e = sortedEvents[i];
        const ui::Risk r = static_cast<ui::Risk>(static_cast<int>(e->level));
        const std::wstring who = e->sourceIp.empty() ? e->user : (e->user + L" (" + e->sourceIp + L")");
        AppendRow(html, r,
                  {RiskBadge(r), FormatDateTime(e->timestamp), Format(L"%ls #%u", e->channel.c_str(), e->eventId), e->eventName, who,
                   e->summary, e->riskReason},
                  true);
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 9: Execution Artifacts ----------------------------------------------------
    BeginSection(html, L"sec-art", L"十、执行痕迹与 PowerShell 历史",
                 Format(L"共 %u 条（展示前 150 条）", static_cast<unsigned>(artifacts.size())), false);
    BeginTable(html, {L"时间", L"来源", L"用户", L"次数", L"存在", L"目标 / 命令", L"备注"});
    for (size_t i = 0; i < artifacts.size() && i < 150; ++i) {
        const auto& a = artifacts[i];
        const ui::Risk r = a.fileMissing && (IContains(a.target, L"\\temp\\") || IContains(a.target, L"\\users\\public\\"))
                               ? ui::Risk::Low
                               : ui::Risk::None;
        AppendRow(html, r,
                  {a.timestamp != 0 ? FormatDateTime(a.timestamp) : L"—", a.sourceName, a.user,
                   a.runCount != 0 ? std::to_wstring(a.runCount) : L"",
                   !a.hasLocalFile ? L"" : a.fileMissing ? L"已删" : L"存在", a.target, a.extra});
    }
    EndTable(html);
    EndSection(html);

    // ---- Section 10: Installed Software ----------------------------------------------------
    BeginSection(html, L"sec-apps", L"十一、已安装程序（按最近安装排序）",
                 Format(L"共 %u 个程序", static_cast<unsigned>(apps.size())), false);
    BeginTable(html, {L"程序名称", L"版本", L"发布者", L"安装日期", L"范围", L"安装路径"});
    for (size_t i = 0; i < apps.size() && i < 150; ++i) {
        const auto& a = apps[i];
        AppendRow(html, ui::Risk::None, {a.name, a.version, a.publisher, a.installDate, a.scope, a.installLocation});
    }
    EndTable(html);
    EndSection(html);

    // Footer + inline offline JS
    html += Format(L"<footer>WinHunter 本地离线应急响应报告 · 本报告仅由本机数据生成，未联网 · 耗时 %u ms</footer>\n",
                   static_cast<unsigned>(GetTickCount64() - startTick));
    html += LR"JS(</div>
<script>
function applyFilter(){
  var q=(document.getElementById('q').value||'').trim().toLowerCase();
  var tokens=q?q.split(/\s+/):[];
  var onlyRisk=document.getElementById('onlyRisk').checked;
  var rows=document.querySelectorAll('tbody tr');
  for(var i=0;i<rows.length;i++){
    var tr=rows[i];
    var r=parseInt(tr.getAttribute('data-risk')||'0',10);
    var ok=!onlyRisk||r>0;
    if(ok&&tokens.length){
      var txt=(tr.textContent||'').toLowerCase();
      for(var j=0;j<tokens.length;j++){if(txt.indexOf(tokens[j])===-1){ok=false;break;}}
    }
    tr.style.display=ok?'':'none';
  }
}
function toggleAll(open){
  var ds=document.querySelectorAll('details.card');
  for(var i=0;i<ds.length;i++){ds[i].open=open;}
}
</script>
</body>
</html>
)JS";

    stats.elapsedMs = static_cast<unsigned>(GetTickCount64() - startTick);
    stats.htmlChars = html.size();
    if (summaryOut != nullptr) {
        *summaryOut = stats;
    }
    return html;
}

bool SaveHtmlReport(const std::wstring& path, HtmlReportSummary* summary,
                    const std::function<void(const std::wstring&)>& progress) {
    const std::wstring html = GenerateHtmlReport(summary, progress);
    return !html.empty() && ui::WriteUtf8File(path, html);
}

void HtmlReportSelfTest(std::wstring& report, const std::wstring& outputDirectory) {
    HtmlReportSummary summary;
    std::wstring path;
    bool ok = false;
    if (!outputDirectory.empty()) {
        path = outputDirectory + L"\\report.html";
        ok = SaveHtmlReport(path, &summary);
    } else {
        const std::wstring html = GenerateHtmlReport(&summary);
        ok = !html.empty() && html.find(L"</html>") != std::wstring::npos;
    }
    report += Format(L"[html-report] ok=%u chars=%u high=%u medium=%u low=%u unverified=%u time=%ums%ls%ls\n", ok ? 1 : 0,
                     static_cast<unsigned>(summary.htmlChars), summary.high, summary.medium, summary.low, summary.unverified,
                     summary.elapsedMs, path.empty() ? L"" : L" path=", path.c_str());
}

}  // namespace wh::views
