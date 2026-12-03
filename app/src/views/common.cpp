#include "pch.h"
#include "views/common.h"

#include "app.h"
#include "base/handle.h"
#include "base/string_util.h"
#include "sys/path_util.h"

#include <thread>

namespace wh::views {

HWND OwnerWindow() {
    const ui::MainWindow* window = App::Get().main();
    return window != nullptr ? window->hwnd() : nullptr;
}

void DetailText::Add(const wchar_t* label, const std::wstring& value) {
    if (value.empty()) {
        return;
    }
    text_ += label;
    text_ += L": ";
    text_ += value;
    text_ += L"\r\n";
}

void DetailText::AddList(const wchar_t* label, const std::vector<std::wstring>& values, const wchar_t* separator) {
    if (values.empty()) {
        return;
    }
    std::wstring joined;
    for (const auto& value : values) {
        if (!joined.empty()) {
            joined += separator;
        }
        joined += value;
    }
    Add(label, joined);
}

void RiskAccumulator::Add(ui::Risk level, const std::wstring& reason) {
    if (level == ui::Risk::None) {
        return;
    }
    if (level > level_) {
        level_ = level;
    }
    if (std::find(reasons_.begin(), reasons_.end(), reason) == reasons_.end()) {
        reasons_.push_back(reason);
    }
}

std::wstring RiskAccumulator::Text() const {
    if (!Flagged()) {
        return std::wstring();
    }
    static const wchar_t* const kLevels[] = {L"", L"提示", L"可疑", L"高风险"};
    std::wstring text = Format(L"[%s] ", kLevels[static_cast<size_t>(level_)]);
    for (size_t i = 0; i < reasons_.size(); ++i) {
        if (i != 0) {
            text += L"；";
        }
        text += reasons_[i];
    }
    return text;
}

void RiskAccumulator::Cap(ui::Risk maximum, const wchar_t* note) {
    if (level_ <= maximum) {
        return;
    }
    static const wchar_t* const kLevels[] = {L"", L"提示", L"可疑", L"高风险"};
    std::vector<std::wstring> reasons;
    reasons.push_back(Format(L"%ls（启用后的风险等级：%s）", note, kLevels[static_cast<size_t>(level_)]));
    reasons.insert(reasons.end(), reasons_.begin(), reasons_.end());
    reasons_ = std::move(reasons);
    level_ = maximum;
}

void RiskAccumulator::Describe(DetailText& details) const {
    if (Flagged()) {
        details.Add(L"风险", Text());
    }
}

void AddSignatureRisk(RiskAccumulator& risk, const sys::FileInfo* file, const std::wstring& path, bool missing,
                      bool signatureExpected) {
    if (missing) {
        risk.Add(ui::Risk::High, L"文件不存在（已被删除、改名，或路径无法访问）");
        return;
    }
    if (file == nullptr) {
        return;
    }
    switch (file->signature) {
    case sys::SignatureStatus::Corrupted: risk.Add(ui::Risk::High, L"数字签名校验失败（文件被篡改）"); break;
    case sys::SignatureStatus::UntrustedRoot: risk.Add(ui::Risk::High, L"签名根证书不受信任"); break;
    case sys::SignatureStatus::Revoked: risk.Add(ui::Risk::High, L"签名证书已被吊销"); break;
    case sys::SignatureStatus::Failed:
        risk.Add(ui::Risk::High, L"签名验证失败" + (file->signatureNote.empty() ? std::wstring() : L"（" + file->signatureNote + L"）"));
        break;
    case sys::SignatureStatus::Expired: risk.Add(ui::Risk::Low, L"数字签名已过期"); break;
    case sys::SignatureStatus::NotSigned:
        if (paths::IsUnder(path, paths::ProgramFilesDirectory() + L"\\WindowsApps")) {
            break;  // Store apps are signed as a package, not file by file
        }
        if (paths::IsUserWritableLocation(path)) {
            risk.Add(ui::Risk::High, L"无数字签名，且位于用户可写目录");
        } else if (signatureExpected) {
            risk.Add(ui::Risk::Medium, L"无数字签名");
        } else if (paths::IsUnder(path, paths::WindowsDirectory())) {
            risk.Add(ui::Risk::Medium, L"位于 Windows 目录但无数字签名");
        } else {
            risk.Add(ui::Risk::Low, L"无数字签名");
        }
        break;
    default: break;
    }
}

bool FileMissing(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return false;
    }
    if (GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_PATH_NOT_FOUND) {
        return false;  // exists but is not visible to this account
    }
    // Paths outside the drive/UNC namespace (raw NT paths, for instance) cannot be judged.
    const bool drivePath = path.size() >= 3 && path[1] == L':';
    const bool uncPath = path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\';
    if (!drivePath && !uncPath) {
        return false;
    }
    UniqueHandle handle(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    return !handle;
}

std::wstring CommandLineProgram(const std::wstring& commandLine) {
    const std::wstring text = Trim(commandLine);
    if (text.empty()) {
        return std::wstring();
    }
    std::wstring program;
    if (text[0] == L'"') {
        const size_t close = text.find(L'"', 1);
        program = close == std::wstring::npos ? text.substr(1) : text.substr(1, close - 1);
    } else {
        const size_t end = IFind(text, L".exe");
        if (end != std::wstring::npos) {
            const size_t space = text.find_first_of(L" \t", end);
            program = text.substr(0, space == std::wstring::npos ? text.size() : space);
        } else {
            program = text.substr(0, text.find_first_of(L" \t"));
        }
    }
    return ToLower(paths::FileName(Trim(program)));
}

namespace {

struct Pattern {
    const wchar_t* needle;  // lower case
    ui::Risk risk;
    const wchar_t* reason;
};

// A pattern that only applies to one program.
struct ProgramPattern {
    const wchar_t* program;  // lower case executable file name
    Pattern pattern;
};

// Matches in every command line, whatever the program is.
const Pattern kGlobalPatterns[] = {
    {L"-encodedcommand", ui::Risk::High, L"PowerShell 编码命令（疑似规避检测）"},
    {L"frombase64string", ui::Risk::High, L"命令行含 Base64 解码"},
    {L"downloadstring", ui::Risk::High, L"命令行含下载执行特征"},
    {L"downloaddata", ui::Risk::High, L"命令行含下载执行特征"},
    {L"downloadfile", ui::Risk::High, L"命令行含下载执行特征"},
    {L"invoke-expression", ui::Risk::High, L"命令行含动态执行特征"},
    {L"invoke-webrequest", ui::Risk::Medium, L"命令行含网络下载请求"},
    {L"javascript:", ui::Risk::High, L"命令行含脚本协议"},
    {L"vbscript:", ui::Risk::High, L"命令行含脚本协议"},
    {L"shadowcopy delete", ui::Risk::High, L"删除卷影副本（勒索软件行为）"},
    {L"delete shadows", ui::Risk::High, L"删除卷影副本（勒索软件行为）"},
    {L"wbadmin delete", ui::Risk::High, L"删除备份目录"},
    {L"recoveryenabled no", ui::Risk::High, L"禁用系统恢复"},
    {L"testsigning on", ui::Risk::Medium, L"启用测试签名模式"},
    {L"nointegritychecks on", ui::Risk::High, L"关闭系统完整性检查"},
    {L"debugcfg dbg", ui::Risk::High, L"启用内核调试"},
};

// Matches only when the command line starts with the given program.
const ProgramPattern kProgramPatterns[] = {
    {L"powershell.exe", {L"-enc ", ui::Risk::High, L"PowerShell 编码命令（疑似规避检测）"}},
    {L"powershell.exe", {L"-ec ", ui::Risk::High, L"PowerShell 编码命令（疑似规避检测）"}},
    {L"powershell.exe", {L"-w hidden", ui::Risk::Medium, L"PowerShell 隐藏窗口运行"}},
    {L"powershell.exe", {L"-windowstyle hidden", ui::Risk::Medium, L"PowerShell 隐藏窗口运行"}},
    {L"powershell.exe", {L"-w 1 ", ui::Risk::Medium, L"PowerShell 隐藏窗口运行"}},
    {L"powershell.exe", {L"-windowstyle 1 ", ui::Risk::Medium, L"PowerShell 隐藏窗口运行"}},
    {L"powershell.exe", {L"-ep bypass", ui::Risk::Low, L"绕过 PowerShell 执行策略"}},
    {L"powershell.exe", {L"-executionpolicy bypass", ui::Risk::Low, L"绕过 PowerShell 执行策略"}},
    {L"powershell.exe", {L"-exec bypass", ui::Risk::Low, L"绕过 PowerShell 执行策略"}},
    {L"powershell.exe", {L"-noni -w", ui::Risk::Medium, L"PowerShell 无交互隐藏运行"}},
    {L"powershell.exe", {L"iex(", ui::Risk::High, L"PowerShell 动态执行 (IEX)"}},
    {L"powershell.exe", {L"iex ", ui::Risk::High, L"PowerShell 动态执行 (IEX)"}},
    {L"powershell.exe", {L"| iex", ui::Risk::High, L"PowerShell 动态执行 (IEX)"}},
    {L"powershell.exe", {L"iwr ", ui::Risk::Medium, L"PowerShell 网络下载请求"}},
    {L"powershell.exe", {L"invoke-command", ui::Risk::Medium, L"PowerShell 远程命令"}},
    {L"pwsh.exe", {L"-enc ", ui::Risk::High, L"PowerShell 编码命令（疑似规避检测）"}},
    {L"pwsh.exe", {L"-w hidden", ui::Risk::Medium, L"PowerShell 隐藏窗口运行"}},
    {L"pwsh.exe", {L"iex(", ui::Risk::High, L"PowerShell 动态执行 (IEX)"}},
    {L"mshta.exe", {L"http", ui::Risk::High, L"MSHTA 加载远程脚本"}},
    {L"mshta.exe", {L"javascript:", ui::Risk::High, L"MSHTA 加载脚本"}},
    {L"mshta.exe", {L"vbscript:", ui::Risk::High, L"MSHTA 加载脚本"}},
    {L"regsvr32.exe", {L"/i:http", ui::Risk::High, L"RegSvr32 加载远程脚本"}},
    {L"regsvr32.exe", {L"/i:https", ui::Risk::High, L"RegSvr32 加载远程脚本"}},
    {L"regsvr32.exe", {L"scrobj.dll", ui::Risk::High, L"RegSvr32 执行远程脚本 (Squiblydoo)"}},
    {L"certutil.exe", {L"-urlcache", ui::Risk::High, L"CertUtil 下载文件"}},
    {L"certutil.exe", {L"-decode", ui::Risk::High, L"CertUtil 解码文件"}},
    {L"certutil.exe", {L"-encode", ui::Risk::Medium, L"CertUtil 编码文件"}},
    {L"bitsadmin.exe", {L"/transfer", ui::Risk::High, L"BitsAdmin 下载文件"}},
    {L"bitsadmin.exe", {L"/addfile", ui::Risk::High, L"BitsAdmin 下载文件"}},
    {L"bitsadmin.exe", {L"/create", ui::Risk::Medium, L"BitsAdmin 创建任务"}},
    {L"rundll32.exe", {L"javascript:", ui::Risk::High, L"Rundll32 加载脚本"}},
    {L"rundll32.exe", {L"runhtmlapplication", ui::Risk::High, L"Rundll32 加载 HTML 应用"}},
    {L"rundll32.exe", {L"launchinfsection", ui::Risk::Medium, L"Rundll32 安装 INF 区段"}},
    {L"wscript.exe", {L"//b", ui::Risk::Medium, L"脚本以无界面模式运行"}},
    {L"cscript.exe", {L"//b", ui::Risk::Medium, L"脚本以无界面模式运行"}},
    {L"msiexec.exe", {L"/q", ui::Risk::Low, L"MSI 静默安装"}},
    {L"msiexec.exe", {L"/quiet", ui::Risk::Low, L"MSI 静默安装"}},
    {L"msiexec.exe", {L"http", ui::Risk::High, L"MSI 从网络安装"}},
    {L"schtasks.exe", {L"/create", ui::Risk::Medium, L"创建计划任务"}},
    {L"schtasks.exe", {L"/change", ui::Risk::Medium, L"修改计划任务"}},
    {L"reg.exe", {L"\\run", ui::Risk::Medium, L"命令行写入启动项 (Run)"}},
    {L"reg.exe", {L"winlogon", ui::Risk::Medium, L"命令行修改 Winlogon"}},
    {L"reg.exe", {L"image file execution options", ui::Risk::High, L"命令行修改映像劫持 (IFEO)"}},
    {L"reg.exe", {L"silentprocessexit", ui::Risk::High, L"命令行修改进程退出监视器"}},
    {L"net.exe", {L"/add", ui::Risk::High, L"命令行创建账户"}},
    {L"net1.exe", {L"/add", ui::Risk::High, L"命令行创建账户"}},
    {L"net.exe", {L"localgroup", ui::Risk::Medium, L"命令行修改本地组"}},
    {L"net1.exe", {L"localgroup", ui::Risk::Medium, L"命令行修改本地组"}},
    {L"wevtutil.exe", {L"cl ", ui::Risk::High, L"清除事件日志"}},
    {L"vssadmin.exe", {L"delete", ui::Risk::High, L"删除卷影副本"}},
    {L"bcdedit.exe", {L"/set", ui::Risk::Medium, L"修改启动配置"}},
    {L"sc.exe", {L"create", ui::Risk::Medium, L"创建服务"}},
    {L"wmic.exe", {L"process call create", ui::Risk::Medium, L"WMI 创建进程"}},
    {L"wmic.exe", {L"shadowcopy", ui::Risk::High, L"WMI 操作卷影副本"}},
    {L"installutil.exe", {L"/logfile", ui::Risk::Medium, L"InstallUtil 执行程序集"}},
    {L"installutil.exe", {L"/uninstall", ui::Risk::Medium, L"InstallUtil 执行程序集"}},
    {L"regsvcs.exe", {L"/appbase", ui::Risk::Medium, L"RegSvcs 执行程序集"}},
    {L"regasm.exe", {L"/codebase", ui::Risk::Medium, L"RegAsm 注册程序集"}},
    {L"cmd.exe", {L"mshta", ui::Risk::High, L"命令行启动 MSHTA"}},
    {L"cmd.exe", {L"certutil", ui::Risk::Medium, L"命令行调用 CertUtil"}},
    {L"cmd.exe", {L"bitsadmin", ui::Risk::Medium, L"命令行调用 BitsAdmin"}},
    {L"cmd.exe", {L"curl ", ui::Risk::Medium, L"命令行使用 curl 下载"}},
};

}  // namespace

ui::Risk CommandLineRisk(const std::wstring& commandLine, std::wstring& reason) {
    reason.clear();
    if (commandLine.empty()) {
        return ui::Risk::None;
    }
    const std::wstring lower = ToLower(commandLine);
    const std::wstring program = CommandLineProgram(lower);
    RiskAccumulator risk;
    for (const auto& pattern : kGlobalPatterns) {
        if (IContains(lower, pattern.needle)) {
            risk.Add(pattern.risk, pattern.reason);
        }
    }
    if (!program.empty()) {
        for (const auto& entry : kProgramPatterns) {
            if (program == entry.program && IContains(lower, entry.pattern.needle)) {
                risk.Add(entry.pattern.risk, entry.pattern.reason);
            }
        }
        // PowerShell with any URL in the command line.
        if ((program == L"powershell.exe" || program == L"pwsh.exe") &&
            (IContains(lower, L"http://") || IContains(lower, L"https://"))) {
            risk.Add(ui::Risk::Medium, L"PowerShell 命令行含 URL");
        }
    }
    reason = risk.Text();
    return risk.Level();
}

void RunOffUiThread(const wchar_t* errorTitle, std::function<std::wstring()> command) {
    const HWND window = OwnerWindow();
    std::thread([window, errorTitle, command = std::move(command)]() mutable {
        const std::wstring error = command();  // empty when the command succeeded
        ui::TaskHost::Get().Post([window, errorTitle, error] {
            if (!error.empty()) {
                App::ShowError(window, errorTitle, error);
            }
            App::Get().RefreshActiveViewLater(500);
        });
    }).detach();
}

}  // namespace wh::views
