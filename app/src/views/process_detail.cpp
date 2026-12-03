#include "pch.h"
#include "views/process_detail.h"

#include "app.h"
#include "base/string_util.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "sys/process_detail.h"
#include "ui/list_model.h"
#include "ui/list_view.h"
#include "ui/ui.h"
#include "ui/util.h"
#include "views/common.h"

namespace wh::views {

namespace {

constexpr int kIdTab = 100;
constexpr int kIdRefresh = 101;
constexpr int kIdExport = 102;
constexpr int kIdFilter = 103;
constexpr int kIdSummaryEdit = 110;
constexpr int kIdThreadList = 111;
constexpr int kIdModuleList = 112;
constexpr int kIdHandleList = 113;
constexpr int kIdWindowList = 114;
constexpr int kIdMemHookList = 115;
constexpr int kIdStatus = 120;

enum ThreadCmd { CmdThreadSuspend = kCmdUser + 0, CmdThreadResume, CmdThreadTerminate };

bool IsJitHostProcess(const std::wstring& imageName) {
    static const wchar_t* const kHosts[] = {
        L"msedge.exe", L"chrome.exe",     L"firefox.exe", L"msedgewebview2.exe", L"code.exe", L"node.exe",
        L"pwsh.exe",   L"powershell.exe", L"java.exe",    L"javaw.exe",          L"dotnet.exe", L"devenv.exe",
    };
    for (const wchar_t* h : kHosts) {
        if (IEquals(imageName, h)) return true;
    }
    return false;
}

// ---- Tab list traits -----------------------------------------------------------------------

struct ThreadTraits {
    using Model = ui::TListModel<sys::ProcessThread, ThreadTraits>;
    static std::wstring Text(const sys::ProcessThread& t, int col, const Model&) {
        switch (col) {
        case 0: return std::to_wstring(t.tid);
        case 1: return sys::ThreadStateText(t.state, t.waitReason);
        case 2: return Format(L"%d (%d)", t.priority, t.basePriority);
        case 3: return t.startSymbol;
        case 4: return FormatCpuTime(t.cpuTime);
        case 5: return FormatDateTime(t.createTime);
        case 6: return t.modulePath;
        default: return std::wstring();
        }
    }
    static ui::Risk RiskOf(const sys::ProcessThread& t) {
        if (t.unbacked || t.hideFromDebugger) return ui::Risk::High;
        if (!t.modulePath.empty() && (IContains(t.modulePath, L"\\temp\\") || IContains(t.modulePath, L"\\users\\public\\"))) {
            return ui::Risk::Medium;
        }
        return ui::Risk::None;
    }
    static std::wstring Details(const sys::ProcessThread& t, const Model&) {
        DetailText d;
        if (t.unbacked) d.Add(L"风险", L"线程起始地址不在任何已加载模块中，疑似 Shellcode 或反射注入");
        if (t.hideFromDebugger) d.Add(L"反调试", L"线程设置了 ThreadHideFromDebugger 标志");
        d.Add(L"TID", std::to_wstring(t.tid));
        d.Add(L"起始地址", t.startSymbol);
        d.Add(L"所属模块", t.modulePath);
        return d.Build();
    }
    static bool LessThan(size_t a, size_t b, int col, const Model& m) {
        switch (col) {
        case 0: return m.Item(a).tid < m.Item(b).tid;
        case 2: return m.Item(a).priority < m.Item(b).priority;
        case 4: return m.Item(a).cpuTime < m.Item(b).cpuTime;
        case 5: return m.Item(a).createTime < m.Item(b).createTime;
        default: return ui::NaturalCellLess(m, a, b, col);
        }
    }
    static void FillContextMenu(HMENU, const Model& m, const std::vector<size_t>& rows) {
        ui::ContextMenu& menu = m.Menu();
        const auto& t = m.Item(rows[0]);
        menu.Add(CmdThreadSuspend, L"挂起线程");
        menu.Add(CmdThreadResume, L"恢复线程");
        menu.Add(CmdThreadTerminate, L"结束线程…");
        menu.Separator();
        if (!t.modulePath.empty()) {
            menu.AddOpenLocation(t.modulePath);
        }
        menu.AddCopy(L"起始地址", t.startSymbol);
    }
    static bool InvokeCommand(int cmd, Model& m, const std::vector<size_t>& rows) {
        const uint32_t tid = m.Item(rows[0]).tid;
        const HWND owner = OwnerWindow();
        switch (cmd) {
        case CmdThreadSuspend: {
            const Status st = sys::SuspendThreadById(tid);
            if (st.Failed()) App::ShowError(owner, L"挂起线程", Format(L"无法挂起线程 %u：%ls", tid, st.Message().c_str()));
            return true;
        }
        case CmdThreadResume: {
            const Status st = sys::ResumeThreadById(tid);
            if (st.Failed()) App::ShowError(owner, L"恢复线程", Format(L"无法恢复线程 %u：%ls", tid, st.Message().c_str()));
            return true;
        }
        case CmdThreadTerminate:
            if (App::Confirm(owner, Format(L"确定要结束线程 TID %u 吗？这可能导致目标进程崩溃。", tid), L"结束线程")) {
                const Status st = sys::TerminateThreadById(tid);
                if (st.Failed()) App::ShowError(owner, L"结束线程", Format(L"无法结束线程 %u：%ls", tid, st.Message().c_str()));
            }
            return true;
        default: return false;
        }
    }
};

struct ModuleTraits {
    using Model = ui::TListModel<sys::ProcessModule, ModuleTraits>;
    static std::wstring Text(const sys::ProcessModule& mod, int col, const Model&) {
        switch (col) {
        case 0: return mod.name;
        case 1: return FormatPtr(mod.base);
        case 2: return FormatSize(mod.size);
        case 3: return mod.path;
        default: return std::wstring();
        }
    }
    static ui::Risk RiskOf(const sys::ProcessModule& mod) {
        if (mod.path.empty()) return ui::Risk::None;
        if (FileMissing(mod.path)) return ui::Risk::High;
        if (IContains(mod.path, L"\\temp\\") || IContains(mod.path, L"\\tmp\\") || IContains(mod.path, L"\\users\\public\\")) {
            return ui::Risk::Medium;
        }
        if (paths::IsUserWritableLocation(mod.path)) return ui::Risk::Low;
        return ui::Risk::None;
    }
    static std::wstring Details(const sys::ProcessModule& mod, const Model&) {
        return mod.name + L" (" + FormatPtr(mod.base) + L") — " + mod.path;
    }
    static bool LessThan(size_t a, size_t b, int col, const Model& m) {
        switch (col) {
        case 1: return m.Item(a).base < m.Item(b).base;
        case 2: return m.Item(a).size < m.Item(b).size;
        default: return ui::NaturalCellLess(m, a, b, col);
        }
    }
    static void FillContextMenu(HMENU, const Model& m, const std::vector<size_t>& rows) {
        ui::ContextMenu& menu = m.Menu();
        const auto& mod = m.Item(rows[0]);
        if (!mod.path.empty()) {
            menu.AddOpenLocation(mod.path);
            menu.AddFileProperties(mod.path);
            menu.Separator();
        }
        menu.AddCopy(L"模块路径", mod.path);
        menu.AddCopy(L"基址", FormatPtr(mod.base));
    }
};

struct HandleTraits {
    using Model = ui::TListModel<sys::ProcessHandle, HandleTraits>;
    static std::wstring Text(const sys::ProcessHandle& h, int col, const Model&) {
        switch (col) {
        case 0: return Format(L"0x%llX", h.value);
        case 1: return h.typeName.empty() ? Format(L"#%u", h.typeIndex) : h.typeName;
        case 2: return Format(L"0x%08X", h.access);
        case 3: return h.objectName;
        default: return std::wstring();
        }
    }
    static ui::Risk RiskOf(const sys::ProcessHandle&) { return ui::Risk::None; }
    static std::wstring Details(const sys::ProcessHandle& h, const Model&) { return h.typeName + L": " + h.objectName; }
    static bool LessThan(size_t a, size_t b, int col, const Model& m) {
        if (col == 0) return m.Item(a).value < m.Item(b).value;
        if (col == 2) return m.Item(a).access < m.Item(b).access;
        return ui::NaturalCellLess(m, a, b, col);
    }
    static void FillContextMenu(HMENU, const Model& m, const std::vector<size_t>& rows) {
        ui::ContextMenu& menu = m.Menu();
        const auto& h = m.Item(rows[0]);
        if (IEquals(h.typeName, L"File") && h.objectName.size() > 3 && h.objectName[1] == L':') {
            menu.AddOpenLocation(h.objectName);
            menu.Separator();
        }
        menu.AddCopy(L"对象名称", h.objectName);
        menu.AddCopy(L"句柄值", Format(L"0x%llX", h.value));
    }
};

struct WindowTraits {
    using Model = ui::TListModel<sys::ProcessWindow, WindowTraits>;
    static std::wstring Text(const sys::ProcessWindow& w, int col, const Model&) {
        switch (col) {
        case 0: return Format(L"0x%llX", w.hwnd);
        case 1: return w.title;
        case 2: return w.className;
        case 3: return Format(L"%ls / %ls", w.visible ? L"可见" : L"隐藏", w.enabled ? L"启用" : L"禁用");
        case 4: return Format(L"(%d,%d) %dx%d", w.left, w.top, w.width, w.height);
        default: return std::wstring();
        }
    }
    static ui::Risk RiskOf(const sys::ProcessWindow&) { return ui::Risk::None; }
    static std::wstring Details(const sys::ProcessWindow& w, const Model&) { return w.title + L" [" + w.className + L"]"; }
    static void FillContextMenu(HMENU, const Model& m, const std::vector<size_t>& rows) {
        ui::ContextMenu& menu = m.Menu();
        const auto& w = m.Item(rows[0]);
        menu.AddCopy(L"窗口标题", w.title);
        menu.AddCopy(L"窗口类名", w.className);
    }
};

struct MemHookRow {
    bool isHook = false;
    uint64_t address = 0;
    uint64_t size = 0;
    std::wstring kind;
    std::wstring target;
    std::wstring protectOrModule;
    std::wstring detail;
    ui::Risk risk = ui::Risk::None;
};

struct MemHookTraits {
    using Model = ui::TListModel<MemHookRow, MemHookTraits>;
    static std::wstring Text(const MemHookRow& r, int col, const Model&) {
        switch (col) {
        case 0: return r.kind;
        case 1: return FormatPtr(r.address);
        case 2: return r.isHook ? r.target : FormatSize(r.size);
        case 3: return r.protectOrModule;
        case 4: return r.detail;
        default: return std::wstring();
        }
    }
    static ui::Risk RiskOf(const MemHookRow& r) { return r.risk; }
    static std::wstring Details(const MemHookRow& r, const Model&) { return r.kind + L": " + r.detail; }
    static bool LessThan(size_t a, size_t b, int col, const Model& m) {
        if (col == 1) return m.Item(a).address < m.Item(b).address;
        if (col == 2 && !m.Item(a).isHook && !m.Item(b).isHook) return m.Item(a).size < m.Item(b).size;
        return ui::NaturalCellLess(m, a, b, col);
    }
    static void FillContextMenu(HMENU, const Model& m, const std::vector<size_t>& rows) {
        ui::ContextMenu& menu = m.Menu();
        const auto& r = m.Item(rows[0]);
        menu.AddCopy(L"地址", FormatPtr(r.address));
        menu.AddCopy(L"详情", r.detail);
    }
};

// ---- Tabbed modeless inspector window ------------------------------------------------------

std::vector<std::unique_ptr<ui::Window>>& OpenInspectors() {
    static std::vector<std::unique_ptr<ui::Window>> windows;
    return windows;
}

class ProcessDetailWindow final : public ui::View {
public:
    ProcessDetailWindow(uint32_t pid, std::wstring imageName, std::wstring path, std::wstring cmdLine)
        : pid_(pid), imageName_(std::move(imageName)), path_(std::move(path)), cmdLine_(std::move(cmdLine)) {}

    bool Open(HWND owner) {
        int x = CW_USEDEFAULT, y = CW_USEDEFAULT;
        int w = Scale(980), h = Scale(640);
        RECT rc{};
        if (owner != nullptr && GetWindowRect(owner, &rc)) {
            w = ui::ScaleForWindow(owner, 980);
            h = ui::ScaleForWindow(owner, 640);
            x = rc.left + ((rc.right - rc.left) - w) / 2;
            y = rc.top + ((rc.bottom - rc.top) - h) / 2;
        }
        if (!Create(nullptr, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, x, y, w, h, nullptr)) {
            return false;
        }
        SetWindowTextW(hwnd_, Format(L"进程详情 — %ls (PID %u)", imageName_.c_str(), pid_).c_str());
        if (owner != nullptr) {
            SetWindowLongPtrW(hwnd_, GWLP_HWNDPARENT, reinterpret_cast<LONG_PTR>(owner));
        }
        ShowWindow(hwnd_, SW_SHOW);
        UpdateWindow(hwnd_);
        Refresh();
        return true;
    }

    void Refresh() override {
        SetStatusText(L"正在采集线程、模块、句柄、窗口、内存与 Inline Hook…");
        struct Bundle {
            sys::ProcessBasic basic;
            sys::ProcessTokenDetail token;
            sys::FileHashes hashes;
            bool hashOk = false;
            std::vector<sys::ProcessModule> modules;
            std::vector<sys::ProcessThread> threads;
            std::vector<sys::ProcessHandle> handles;
            std::vector<sys::ProcessWindow> windows;
            std::vector<sys::MemoryRegion> regions;
            std::vector<sys::InlineHook> hooks;
            Status modStatus, thrStatus, hdlStatus, memStatus, hookStatus;
        };
        auto data = std::make_shared<Bundle>();
        const uint32_t pid = pid_;
        const std::wstring knownPath = path_;
        RunAsync(
            [data, pid, knownPath](CancellationToken&) {
                sys::QueryProcessBasic(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid)), data->basic);
                sys::QueryProcessTokenDetail(pid, data->token);
                const std::wstring imgPath = !knownPath.empty() ? knownPath : data->basic.path;
                if (!imgPath.empty()) {
                    data->hashOk = sys::ComputeFileHashes(imgPath, data->hashes).Ok();
                }
                data->modStatus = sys::QueryProcessModules(pid, data->modules);
                data->thrStatus = sys::QueryProcessThreads(pid, data->modules, data->threads);
                data->hdlStatus = sys::QueryProcessHandles(pid, data->handles, 600);
                sys::QueryProcessWindows(pid, data->windows);
                data->memStatus = sys::QueryProcessMemory(pid, data->regions, 800);
                data->hookStatus = sys::ScanProcessHooks(pid, data->modules, data->hooks);
            },
            [this, data] {
                ApplyBundle(*data);
            });
    }

protected:
    void OnCreated() override {
        refreshBtn_ = CreateWindowExW(0, L"BUTTON", L"刷新", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdRefresh)), ui::Instance(), nullptr);
        exportBtn_ = CreateWindowExW(0, L"BUTTON", L"导出当前页", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                                     reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdExport)), ui::Instance(), nullptr);
        filterEdit_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 0, 0,
                                      hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdFilter)), ui::Instance(), nullptr);
        Edit_SetCueBannerText(filterEdit_, L"筛选当前标签内容…");
        ui::StyleButton(refreshBtn_);
        ui::StyleButton(exportBtn_);
        ui::StyleEdit(filterEdit_);

        tab_ = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                               reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdTab)), ui::Instance(), nullptr);
        SendMessageW(tab_, WM_SETFONT, reinterpret_cast<WPARAM>(ui::UiFont()), TRUE);
        const wchar_t* titles[] = {L"概要与令牌", L"线程", L"模块", L"句柄", L"窗口", L"内存与 Hook"};
        for (int i = 0; i < 6; ++i) {
            TCITEMW item{};
            item.mask = TCIF_TEXT;
            item.pszText = const_cast<LPWSTR>(titles[i]);
            TabCtrl_InsertItem(tab_, i, &item);
        }

        summaryEdit_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"正在加载…",
                                       WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY |
                                           ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_NOHIDESEL,
                                       0, 0, 10, 10, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSummaryEdit)), ui::Instance(),
                                       nullptr);
        ui::StyleEdit(summaryEdit_);
        SendMessageW(summaryEdit_, EM_SETLIMITTEXT, 0x7FFFFFFE, 0);
        SendMessageW(summaryEdit_, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                     MAKELPARAM(static_cast<WORD>(Scale(6)), static_cast<WORD>(Scale(6))));

        threads_.Create(this, kIdThreadList);
        threads_.SetColumns({{L"TID", 64, LVCFMT_RIGHT}, {L"状态", 95}, {L"优先级", 72}, {L"起始地址 / 符号", 210},
                             {L"CPU 时间", 92}, {L"创建时间", 136}, {L"所属模块路径", 260}});

        modules_.Create(this, kIdModuleList);
        modules_.SetColumns({{L"模块名", 180}, {L"基址", 132}, {L"大小", 82, LVCFMT_RIGHT}, {L"路径", 520}});

        handles_.Create(this, kIdHandleList);
        handles_.SetColumns({{L"句柄值", 78}, {L"类型", 110}, {L"访问权限", 92}, {L"对象名称", 630}});

        windows_.Create(this, kIdWindowList);
        windows_.SetColumns({{L"HWND", 108}, {L"窗口标题", 260}, {L"类名", 190}, {L"状态", 95}, {L"位置与大小", 180}});

        memHooks_.Create(this, kIdMemHookList);
        memHooks_.SetColumns({{L"类别", 105}, {L"地址", 132}, {L"大小 / 函数", 170}, {L"保护 / 模块", 115}, {L"说明 / 映射文件", 390}});

        status_ = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, hwnd_,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdStatus)), ui::Instance(), nullptr);

        SwitchTab(0);
    }

    void OnLayout(int width, int height) override {
        if (tab_ == nullptr || status_ == nullptr) return;
        SendMessageW(status_, WM_SIZE, 0, 0);
        RECT sr{};
        GetWindowRect(status_, &sr);
        const int statusH = sr.bottom - sr.top;
        const int topH = Scale(36);
        const int btnH = Scale(26);
        const int btnY = (topH - btnH) / 2;

        int x = Scale(8);
        Move(refreshBtn_, x, btnY, Scale(70), btnH);
        x += Scale(76);
        Move(exportBtn_, x, btnY, Scale(96), btnH);
        x += Scale(104);
        Move(filterEdit_, x, btnY, (std::max)(Scale(140), width - x - Scale(8)), btnH);

        const int tabY = topH;
        RECT itemRc{};
        const int stripH = TabCtrl_GetItemRect(tab_, 0, &itemRc) ? static_cast<int>(itemRc.bottom - itemRc.top) + Scale(4) : Scale(26);
        Move(tab_, Scale(6), tabY, (std::max)(0, width - Scale(12)), stripH);

        const int px = Scale(6);
        const int py = tabY + stripH;
        const int pw = (std::max)(0, width - Scale(12));
        const int ph = (std::max)(0, height - py - statusH - Scale(4));

        Move(summaryEdit_, px, py, pw, ph);
        Move(threads_.hwnd(), px, py, pw, ph);
        Move(modules_.hwnd(), px, py, pw, ph);
        Move(handles_.hwnd(), px, py, pw, ph);
        Move(windows_.hwnd(), px, py, pw, ph);
        Move(memHooks_.hwnd(), px, py, pw, ph);
    }

    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override {
        switch (message) {
        case WM_GETMINMAXINFO: {
            auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
            info->ptMinTrackSize.x = Scale(640);
            info->ptMinTrackSize.y = Scale(400);
            handled = true;
            return 0;
        }
        case WM_NOTIFY: {
            const auto* hdr = reinterpret_cast<const NMHDR*>(lParam);
            if (hdr != nullptr && hdr->hwndFrom == tab_ && hdr->code == TCN_SELCHANGE) {
                SwitchTab(TabCtrl_GetCurSel(tab_));
                handled = true;
                return 0;
            }
            break;
        }
        case WM_COMMAND: {
            const int id = LOWORD(wParam);
            if (lParam != 0) {
                if (id == kIdRefresh) {
                    Refresh();
                    handled = true;
                    return 0;
                }
                if (id == kIdExport) {
                    ExportActiveTab();
                    handled = true;
                    return 0;
                }
                if (id == kIdFilter && HIWORD(wParam) == EN_CHANGE) {
                    ApplyFilter();
                    handled = true;
                    return 0;
                }
            } else if (ui::ListView* active = ActiveList(); active != nullptr && active->HandleCommand(id)) {
                handled = true;
                return 0;
            }
            break;
        }
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) {
                DestroyWindow(hwnd_);
                handled = true;
                return 0;
            }
            if (wParam == VK_F5) {
                Refresh();
                handled = true;
                return 0;
            }
            break;
        case WM_NCDESTROY: {
            LRESULT res = View::HandleMessage(message, wParam, lParam, handled);
            auto& list = OpenInspectors();
            list.erase(std::remove_if(list.begin(), list.end(), [this](const auto& p) { return p.get() == this; }), list.end());
            return res;
        }
        default: break;
        }
        return View::HandleMessage(message, wParam, lParam, handled);
    }

private:
    template <typename Bundle>
    void ApplyBundle(const Bundle& b) {
        const std::wstring imgPath = !path_.empty() ? path_ : b.basic.path;
        const std::wstring cmdLine = !cmdLine_.empty() ? cmdLine_ : b.basic.commandLine;

        // 1. Summary & Token text
        std::wstring summary;
        summary += Format(L"进程：%ls (PID %u)\r\n", imageName_.c_str(), pid_);
        summary += Format(L"映像路径：%ls\r\n", imgPath.empty() ? L"（无法访问）" : imgPath.c_str());
        summary += Format(L"命令行：%ls\r\n", cmdLine.empty() ? L"（无法读取）" : cmdLine.c_str());
        if (b.hashOk) {
            summary += Format(L"文件大小：%ls (%llu 字节)\r\n", FormatSize(b.hashes.sizeBytes).c_str(), b.hashes.sizeBytes);
            summary += Format(L"SHA-256：%ls\r\n", b.hashes.sha256.c_str());
            summary += Format(L"SHA-1  ：%ls\r\n", b.hashes.sha1.c_str());
            summary += Format(L"MD5    ：%ls\r\n", b.hashes.md5.c_str());
        }
        summary += L"\r\n[安全令牌]\r\n";
        summary += Format(L"  用户：%ls (%ls)\r\n", b.token.user.empty() ? b.basic.user.c_str() : b.token.user.c_str(),
                          b.token.sid.c_str());
        summary += Format(L"  完整性级别：%ls\r\n", b.token.integrity.empty() ? b.basic.integrity.c_str() : b.token.integrity.c_str());
        summary += Format(L"  UAC 提升：%ls\r\n", b.token.elevation.c_str());
        if (!b.basic.protection.empty()) {
            summary += Format(L"  进程保护：%ls\r\n", b.basic.protection.c_str());
        }
        if (!b.token.privileges.empty()) {
            summary += Format(L"\r\n[令牌特权 (%u)]\r\n", static_cast<unsigned>(b.token.privileges.size()));
            for (const auto& p : b.token.privileges) {
                summary += Format(L"  %-34ls  %ls\r\n", p.name.c_str(), p.enabled ? L"[已启用]" : L"未启用");
            }
        }
        if (!b.token.groups.empty()) {
            summary += Format(L"\r\n[令牌所属组 (%u)]\r\n", static_cast<unsigned>(b.token.groups.size()));
            for (const auto& g : b.token.groups) {
                summary += L"  " + g + L"\r\n";
            }
        }
        summary += Format(L"\r\n[排查摘要]\r\n  线程 %u / 模块 %u / 句柄 %u / 窗口 %u / 内存区域 %u / 检出 Hook %u\r\n",
                          static_cast<unsigned>(b.threads.size()), static_cast<unsigned>(b.modules.size()),
                          static_cast<unsigned>(b.handles.size()), static_cast<unsigned>(b.windows.size()),
                          static_cast<unsigned>(b.regions.size()), static_cast<unsigned>(b.hooks.size()));
        SetWindowTextW(summaryEdit_, summary.c_str());

        // 2. Lists
        threads_.SetModel(std::make_shared<ThreadTraits::Model>(b.threads));
        modules_.SetModel(std::make_shared<ModuleTraits::Model>(b.modules));
        handles_.SetModel(std::make_shared<HandleTraits::Model>(b.handles));
        windows_.SetModel(std::make_shared<WindowTraits::Model>(b.windows));

        const bool jitHost = IsJitHostProcess(imageName_);
        std::vector<MemHookRow> memRows;
        memRows.reserve(b.hooks.size() + b.regions.size());
        for (const auto& hk : b.hooks) {
            MemHookRow r;
            r.isHook = true;
            r.address = hk.address;
            r.kind = L"Inline Hook";
            r.target = hk.functionName;
            r.protectOrModule = hk.moduleName;
            r.detail = Format(L"%ls（磁盘：%ls → 内存：%ls）", hk.kind.c_str(), hk.diskBytes.c_str(), hk.memoryBytes.c_str());
            r.risk = ui::Risk::High;
            memRows.push_back(std::move(r));
        }
        for (const auto& reg : b.regions) {
            MemHookRow r;
            r.isHook = false;
            r.address = reg.base;
            r.size = reg.size;
            r.kind = sys::MemoryTypeText(reg.type);
            r.protectOrModule = sys::MemoryProtectText(reg.protect);
            if (reg.isRwx) {
                r.risk = jitHost ? ui::Risk::Low : ui::Risk::High;
                r.detail = jitHost ? L"可读可写可执行 (RWX，JIT 进程常见)" : L"可读可写可执行 (RWX)，高度疑似 Shellcode 或内存注入";
            } else if (reg.isPrivateExec) {
                r.risk = jitHost ? ui::Risk::Low : ui::Risk::Medium;
                r.detail = jitHost ? L"私有可执行内存 (JIT 代码页)" : L"无映像文件背书的私有可执行内存，疑似反射加载或注入";
            } else {
                r.detail = reg.mappedFile;
            }
            memRows.push_back(std::move(r));
        }
        memHooks_.SetModel(std::make_shared<MemHookTraits::Model>(std::move(memRows)));

        // Update tab labels with live counts.
        auto setTabTitle = [&](int idx, const std::wstring& title) {
            TCITEMW item{};
            item.mask = TCIF_TEXT;
            item.pszText = const_cast<LPWSTR>(title.c_str());
            TabCtrl_SetItem(tab_, idx, &item);
        };
        setTabTitle(1, Format(L"线程 (%u)", static_cast<unsigned>(b.threads.size())));
        setTabTitle(2, Format(L"模块 (%u)", static_cast<unsigned>(b.modules.size())));
        setTabTitle(3, Format(L"句柄 (%u)", static_cast<unsigned>(b.handles.size())));
        setTabTitle(4, Format(L"窗口 (%u)", static_cast<unsigned>(b.windows.size())));
        setTabTitle(5, Format(L"内存与 Hook (%u/%u)", static_cast<unsigned>(b.hooks.size()), static_cast<unsigned>(b.regions.size())));

        std::wstring status = Format(L"PID %u — 线程 %u，模块 %u，句柄 %u，窗口 %u，Hook %u", pid_,
                                     static_cast<unsigned>(b.threads.size()), static_cast<unsigned>(b.modules.size()),
                                     static_cast<unsigned>(b.handles.size()), static_cast<unsigned>(b.windows.size()),
                                     static_cast<unsigned>(b.hooks.size()));
        if (b.modStatus.Failed() || b.memStatus.Failed()) {
            status += L"（部分信息受权限或 PPL 保护限制）";
        }
        SetStatusText(status);
        ApplyFilter();
    }

    void SwitchTab(int tab) {
        activeTab_ = tab;
        ShowWindow(summaryEdit_, tab == 0 ? SW_SHOW : SW_HIDE);
        ShowWindow(threads_.hwnd(), tab == 1 ? SW_SHOW : SW_HIDE);
        ShowWindow(modules_.hwnd(), tab == 2 ? SW_SHOW : SW_HIDE);
        ShowWindow(handles_.hwnd(), tab == 3 ? SW_SHOW : SW_HIDE);
        ShowWindow(windows_.hwnd(), tab == 4 ? SW_SHOW : SW_HIDE);
        ShowWindow(memHooks_.hwnd(), tab == 5 ? SW_SHOW : SW_HIDE);
        HWND activeHwnd = tab == 0 ? summaryEdit_ : ActiveList() != nullptr ? ActiveList()->hwnd() : nullptr;
        if (activeHwnd != nullptr) {
            SetWindowPos(activeHwnd, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            InvalidateRect(activeHwnd, nullptr, TRUE);
        }
        EnableWindow(filterEdit_, tab != 0);
        ApplyFilter();
    }

    ui::ListView* ActiveList() {
        switch (activeTab_) {
        case 1: return &threads_;
        case 2: return &modules_;
        case 3: return &handles_;
        case 4: return &windows_;
        case 5: return &memHooks_;
        default: return nullptr;
        }
    }

    void ApplyFilter() {
        ui::ListView* lv = ActiveList();
        if (lv == nullptr || filterEdit_ == nullptr) return;
        const int len = GetWindowTextLengthW(filterEdit_);
        std::wstring text(static_cast<size_t>(len) + 1, L'\0');
        GetWindowTextW(filterEdit_, text.data(), len + 1);
        text.resize(static_cast<size_t>(len));
        lv->SetFilterText(text);
        lv->Refilter();
    }

    void ExportActiveTab() {
        std::wstring content;
        if (activeTab_ == 0) {
            const int len = GetWindowTextLengthW(summaryEdit_);
            content.resize(static_cast<size_t>(len) + 1);
            GetWindowTextW(summaryEdit_, content.data(), len + 1);
            content.resize(static_cast<size_t>(len));
        } else if (ui::ListView* lv = ActiveList()) {
            content = lv->ExportVisibleTsv();
        }
        if (content.empty()) return;
        const std::wstring path = ui::SaveFileDialog(hwnd_, L"文本文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0", L"txt",
                                                     Format(L"WinHunter-pid%u-tab%d.txt", pid_, activeTab_));
        if (!path.empty()) {
            ui::WriteUtf8File(path, content);
        }
    }

    void SetStatusText(const std::wstring& text) {
        if (status_ != nullptr) {
            SendMessageW(status_, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }
    }

    uint32_t pid_ = 0;
    std::wstring imageName_;
    std::wstring path_;
    std::wstring cmdLine_;
    int activeTab_ = 0;
    HWND tab_ = nullptr;
    HWND refreshBtn_ = nullptr;
    HWND exportBtn_ = nullptr;
    HWND filterEdit_ = nullptr;
    HWND summaryEdit_ = nullptr;
    HWND status_ = nullptr;
    ui::ListView threads_;
    ui::ListView modules_;
    ui::ListView handles_;
    ui::ListView windows_;
    ui::ListView memHooks_;
};

}  // namespace

void ShowProcessDetail(HWND owner, uint32_t pid, const std::wstring& imageName, const std::wstring& path,
                       const std::wstring& commandLine) {
    auto win = std::make_unique<ProcessDetailWindow>(pid, imageName, path, commandLine);
    if (win->Open(owner)) {
        OpenInspectors().push_back(std::move(win));
    }
}

void ProcessDetailSelfTest(std::wstring& report, const std::wstring& shotDirectory) {
    const ULONGLONG start = GetTickCount64();
    const uint32_t pid = GetCurrentProcessId();
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(std::size(exePath)));

    sys::FileHashes hashes;
    const Status hashSt = sys::ComputeFileHashes(exePath, hashes);
    std::vector<sys::ProcessModule> mods;
    const Status modSt = sys::QueryProcessModules(pid, mods);
    std::vector<sys::ProcessThread> threads;
    const Status thrSt = sys::QueryProcessThreads(pid, mods, threads);
    std::vector<sys::ProcessHandle> handles;
    const Status hdlSt = sys::QueryProcessHandles(pid, handles, 400);
    std::vector<sys::ProcessWindow> windows;
    sys::QueryProcessWindows(pid, windows);
    std::vector<sys::MemoryRegion> regions;
    const Status memSt = sys::QueryProcessMemory(pid, regions, 600);
    std::vector<sys::InlineHook> hooks;
    const Status hkSt = sys::ScanProcessHooks(pid, mods, hooks);
    sys::ProcessTokenDetail token;
    const Status tokSt = sys::QueryProcessTokenDetail(pid, token);

    report += Format(
        L"[process-detail] pid=%u hash=%ls(sha256=%ls..) mods=%u(%ls) threads=%u(%ls) handles=%u(%ls) wins=%u mem=%u(%ls) "
        L"hooks=%u(%ls) privs=%u(%ls) time=%ums\n",
        pid, hashSt.Hex().c_str(), hashes.sha256.size() >= 12 ? hashes.sha256.substr(0, 12).c_str() : L"",
        static_cast<unsigned>(mods.size()), modSt.Hex().c_str(), static_cast<unsigned>(threads.size()), thrSt.Hex().c_str(),
        static_cast<unsigned>(handles.size()), hdlSt.Hex().c_str(), static_cast<unsigned>(windows.size()),
        static_cast<unsigned>(regions.size()), memSt.Hex().c_str(), static_cast<unsigned>(hooks.size()), hkSt.Hex().c_str(),
        static_cast<unsigned>(token.privileges.size()), tokSt.Hex().c_str(), static_cast<unsigned>(GetTickCount64() - start));
    for (const auto& hk : hooks) {
        report += Format(L"  HOOK %ls!%ls @ %ls (%ls): disk=[%ls] mem=[%ls]\n", hk.moduleName.c_str(), hk.functionName.c_str(),
                         FormatPtr(hk.address).c_str(), hk.kind.c_str(), hk.diskBytes.c_str(), hk.memoryBytes.c_str());
    }

    if (!shotDirectory.empty()) {
        ShowProcessDetail(nullptr, pid, L"WinHunter.exe", exePath, GetCommandLineW());
        // Pump messages briefly so the async load completes and paints.
        const ULONGLONG deadline = GetTickCount64() + 1500;
        MSG msg{};
        while (GetTickCount64() < deadline) {
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Sleep(25);
        }
        if (!OpenInspectors().empty() && OpenInspectors().back()->hwnd() != nullptr) {
            HWND edit = GetDlgItem(OpenInspectors().back()->hwnd(), kIdSummaryEdit);
            const int editLen = edit != nullptr ? GetWindowTextLengthW(edit) : -1;
            const int editLines = edit != nullptr ? static_cast<int>(SendMessageW(edit, EM_GETLINECOUNT, 0, 0)) : -1;
            report += Format(L"  [process-detail-ui] summaryLen=%d summaryLines=%d\n", editLen, editLines);
            ui::SaveWindowImagePng(OpenInspectors().back()->hwnd(), shotDirectory + L"\\process_detail.png");
            DestroyWindow(OpenInspectors().back()->hwnd());
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

}  // namespace wh::views
