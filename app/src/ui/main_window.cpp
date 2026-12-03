#include "pch.h"
#include "ui/main_window.h"

#include "resource.h"
#include "base/string_util.h"
#include "sys/driver_client.h"
#include "sys/native.h"
#include "sys/privilege.h"
#include "ui/testsign_dialog.h"
#include "ui/text_view.h"
#include "ui/util.h"
#include "views/ai_dialogs.h"
#include "views/html_report.h"
#include "views/views.h"

namespace wh::ui {

namespace {

constexpr wchar_t kSettingsKey[] = L"Software\\WinHunter";
constexpr UINT_PTR kFilterTimer = 1;
constexpr UINT_PTR kRefreshTimer = 2;
constexpr UINT_PTR kTourTimer = 3;
constexpr INT_PTR kTreeId = 100;
constexpr INT_PTR kRefreshId = 101;
constexpr INT_PTR kFilterId = 102;
constexpr INT_PTR kExportId = 103;
constexpr INT_PTR kDriverId = 104;
constexpr INT_PTR kStatusId = 105;
constexpr INT_PTR kDetailsId = 106;
constexpr INT_PTR kReportId = 107;
constexpr INT_PTR kAssistantId = 108;

// Converts tab-separated text (ExportVisibleTsv) into RFC-4180 CSV so Excel opens Chinese cells cleanly.
std::wstring TsvToCsv(const std::wstring& tsv) {
    std::wstring out;
    out.reserve(tsv.size() + tsv.size() / 8);
    size_t pos = 0;
    while (pos < tsv.size()) {
        const size_t eol = tsv.find(L'\n', pos);
        size_t lineEnd = eol == std::wstring::npos ? tsv.size() : eol;
        if (lineEnd > pos && tsv[lineEnd - 1] == L'\r') {
            --lineEnd;
        }
        const std::wstring_view line(tsv.data() + pos, lineEnd - pos);
        size_t cellStart = 0;
        bool first = true;
        while (cellStart <= line.size()) {
            const size_t tab = line.find(L'\t', cellStart);
            const size_t cellEnd = tab == std::wstring_view::npos ? line.size() : tab;
            const std::wstring_view cell = line.substr(cellStart, cellEnd - cellStart);
            if (!first) {
                out.push_back(L',');
            }
            first = false;
            const bool needQuotes = cell.find_first_of(L",\"\r\n") != std::wstring_view::npos;
            if (needQuotes) {
                out.push_back(L'"');
                for (wchar_t c : cell) {
                    if (c == L'"') out.push_back(L'"');
                    out.push_back(c);
                }
                out.push_back(L'"');
            } else {
                out.append(cell);
            }
            if (tab == std::wstring_view::npos) break;
            cellStart = tab + 1;
        }
        out += L"\r\n";
        if (eol == std::wstring::npos) break;
        pos = eol + 1;
    }
    return out;
}

// Vertical bar between the navigation tree and the view; draggable with the mouse.
class SplitterBar final : public Window {
public:
    std::function<void(int)> onDrag;

protected:
    LRESULT HandleMessage(UINT message, WPARAM, LPARAM lParam, bool& handled) override {
        switch (message) {
        case WM_SETCURSOR:
            SetCursor(LoadCursorW(nullptr, IDC_SIZEWE));
            handled = true;
            return TRUE;
        case WM_LBUTTONDOWN:
            dragging_ = true;
            SetCapture(hwnd_);
            handled = true;
            return 0;
        case WM_LBUTTONUP:
            if (dragging_) {
                dragging_ = false;
                ReleaseCapture();
            }
            handled = true;
            return 0;
        case WM_MOUSEMOVE:
            if (dragging_ && onDrag) {
                POINT point;
                point.x = GET_X_LPARAM(lParam);
                point.y = GET_Y_LPARAM(lParam);
                MapWindowPoints(hwnd_, GetParent(hwnd_), &point, 1);
                onDrag(point.x);
            }
            handled = true;
            return 0;
        case WM_ERASEBKGND:
            handled = true;
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT paint;
            HDC dc = BeginPaint(hwnd_, &paint);
            FillRect(dc, &paint.rcPaint, GetSysColorBrush(COLOR_BTNFACE));
            const int middle = (paint.rcPaint.left + paint.rcPaint.right) / 2;
            RECT line{middle - 1, paint.rcPaint.top, middle + 1, paint.rcPaint.bottom};
            FillRect(dc, &line, GetSysColorBrush(COLOR_BTNSHADOW));
            EndPaint(hwnd_, &paint);
            handled = true;
            return 0;
        }
        default:
            return 0;
        }
    }

private:
    bool dragging_ = false;
};

DWORD ReadSetting(HKEY key, const wchar_t* name, DWORD fallback) {
    DWORD value = 0;
    DWORD size = sizeof(value);
    if (RegQueryValueExW(key, name, nullptr, nullptr, reinterpret_cast<LPBYTE>(&value), &size) != ERROR_SUCCESS) {
        return fallback;
    }
    return value;
}

void WriteSetting(HKEY key, const wchar_t* name, DWORD value) {
    RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const LPBYTE>(&value), sizeof(value));
}

void Place(HWND child, int x, int y, int width, int height) {
    if (child != nullptr) {
        SetWindowPos(child, nullptr, x, y, (std::max)(width, 0), (std::max)(height, 0), SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

std::wstring SafeFileName(const std::wstring& text) {
    std::wstring out;
    for (wchar_t c : text) {
        if (c < 0x20 || wcschr(L"\\/:*?\"<>|", c) != nullptr) {
            c = L'_';
        }
        out.push_back(c);
    }
    return out;
}

}  // namespace

MainWindow::~MainWindow() {
    alive_->store(false, std::memory_order_relaxed);
    // Pages own child windows; tear them down while their parent still exists.
    if (view_ != nullptr) {
        view_->Destroy();
    }
    Destroy();
}

bool MainWindow::Create(int showCommand) {
    RECT rect{80, 60, 80 + Scale(1240), 60 + Scale(760)};
    HKEY settings;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kSettingsKey, 0, KEY_READ, &settings) == ERROR_SUCCESS) {
        treeWidth_ = static_cast<int>(ReadSetting(settings, L"TreeWidth", 240));
        showDetails_ = ReadSetting(settings, L"Details", 1) != 0;
        topMost_ = ReadSetting(settings, L"TopMost", 0) != 0;
        const DWORD left = ReadSetting(settings, L"Left", 0xFFFFFFFF);
        if (left != 0xFFFFFFFF) {
            rect.left = static_cast<LONG>(left);
            rect.top = static_cast<LONG>(ReadSetting(settings, L"Top", 60));
            rect.right = rect.left + static_cast<LONG>(ReadSetting(settings, L"Width", 1240));
            rect.bottom = rect.top + static_cast<LONG>(ReadSetting(settings, L"Height", 760));
        }
        RegCloseKey(settings);
    }
    // Keep the window on a visible monitor even after the desktop layout changed.
    HMONITOR monitor = MonitorFromRect(&rect, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO monitorInfo;
    monitorInfo.cbSize = sizeof(monitorInfo);
    if (GetMonitorInfoW(monitor, &monitorInfo)) {
        const int width = (std::min)(static_cast<int>(rect.right - rect.left), static_cast<int>(monitorInfo.rcWork.right - monitorInfo.rcWork.left));
        const int height = (std::min)(static_cast<int>(rect.bottom - rect.top), static_cast<int>(monitorInfo.rcWork.bottom - monitorInfo.rcWork.top));
        rect.left = (std::max)(rect.left, static_cast<LONG>(monitorInfo.rcWork.left));
        rect.top = (std::max)(rect.top, static_cast<LONG>(monitorInfo.rcWork.top));
        rect.right = (std::min)(static_cast<LONG>(rect.left + width), monitorInfo.rcWork.right);
        rect.bottom = (std::min)(static_cast<LONG>(rect.top + height), monitorInfo.rcWork.bottom);
    }

    const DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    const DWORD exStyle = topMost_ ? WS_EX_TOPMOST : 0;
    if (!Window::Create(nullptr, style, exStyle, rect, nullptr)) {
        return false;
    }
    SetWindowTextW(hwnd_, L"WinHunter - 应急响应工具");
    HICON iconBig = static_cast<HICON>(LoadImageW(Instance(), MAKEINTRESOURCEW(IDI_WH_APP), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE));
    if (iconBig != nullptr) {
        SendMessageW(hwnd_, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(iconBig));
    }
    HICON iconSmall = static_cast<HICON>(LoadImageW(Instance(), MAKEINTRESOURCEW(IDI_WH_APP), IMAGE_ICON,
                                                    GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0));
    if (iconSmall != nullptr) {
        SendMessageW(hwnd_, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(iconSmall));
    }
    ShowWindow(hwnd_, showCommand);
    UpdateWindow(hwnd_);
    return true;
}

void MainWindow::OnCreated() {
    BuildMenu();

    refreshButton_ = CreateWindowExW(0, L"BUTTON", L"刷新 (F5)", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                                     reinterpret_cast<HMENU>(kRefreshId), Instance(), nullptr);
    exportButton_ = CreateWindowExW(0, L"BUTTON", L"导出 (Ctrl+E)", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                                    reinterpret_cast<HMENU>(kExportId), Instance(), nullptr);
    reportButton_ = CreateWindowExW(0, L"BUTTON", L"HTML 报告 (Ctrl+R)", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                                    reinterpret_cast<HMENU>(kReportId), Instance(), nullptr);
    driverButton_ = CreateWindowExW(0, L"BUTTON", driverText_.c_str(), WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                                    reinterpret_cast<HMENU>(kDriverId), Instance(), nullptr);
    assistantButton_ = CreateWindowExW(0, L"BUTTON", L"AI 排查助手 (Ctrl+I)", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, hwnd_,
                                       reinterpret_cast<HMENU>(kAssistantId), Instance(), nullptr);
    filterEdit_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 0, 0,
                                  hwnd_, reinterpret_cast<HMENU>(kFilterId), Instance(), nullptr);
    Edit_SetCueBannerText(filterEdit_, L"筛选当前列表（多个关键字用空格分隔）");
    StyleButton(refreshButton_);
    StyleButton(exportButton_);
    StyleButton(reportButton_);
    StyleButton(driverButton_);
    StyleButton(assistantButton_);
    StyleEdit(filterEdit_);

    tree_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_TREEVIEWW, L"",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT |
                                TVS_SHOWSELALWAYS | TVS_FULLROWSELECT,
                            0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(kTreeId), Instance(), nullptr);
    SetWindowTheme(tree_, L"Explorer", nullptr);
    SendMessageW(tree_, WM_SETFONT, reinterpret_cast<WPARAM>(UiFont()), TRUE);

    splitter_ = std::make_unique<SplitterBar>();
    splitter_->Create(hwnd_, WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, 0);
    static_cast<SplitterBar*>(splitter_.get())->onDrag = [this](int x) {
        const int width = ClientRect().right;
        treeWidth_ = (std::max)(Scale(140), (std::min)(x, width - Scale(320)));
        Layout();
    };

    status_ = CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, hwnd_,
                              reinterpret_cast<HMENU>(kStatusId), Instance(), nullptr);
    details_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                               WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL,
                               0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(kDetailsId), Instance(), nullptr);
    StyleEdit(details_);

    PopulateTree();
    SetStatus(statusText_);
    SetDriverStatus(sys::DriverClient::Get().StatusBadge());
    Layout();

    // The first page is the process list; the assistant sits above it in the tree.
    if (const HTREEITEM first = FindTreeItem(views::NodeId::Processes); first != nullptr) {
        TreeView_SelectItem(tree_, first);
    }
}

void MainWindow::BuildMenu() {
    HMENU file = CreatePopupMenu();
    AppendMenuW(file, MF_STRING, ID_SAVE_REPORT, L"一键生成 HTML 排查报告…\tCtrl+R");
    AppendMenuW(file, MF_STRING, ID_EXPORT, L"导出当前列表 (CSV / TSV)…\tCtrl+E");
    AppendMenuW(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file, MF_STRING | (sys::IsElevated() ? MF_GRAYED : 0), ID_ELEVATE,
                sys::IsElevated() ? L"当前已以管理员身份运行" : L"以管理员身份重启…");
    AppendMenuW(file, MF_STRING, ID_OPEN_LOG, L"打开日志文件");
    AppendMenuW(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file, MF_STRING, ID_EXIT, L"退出\tAlt+F4");

    HMENU action = CreatePopupMenu();
    AppendMenuW(action, MF_STRING, ID_REFRESH, L"刷新\tF5");
    AppendMenuW(action, MF_STRING, ID_FOCUS_FILTER, L"筛选\tCtrl+F");
    AppendMenuW(action, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(action, MF_STRING | (showDetails_ ? MF_CHECKED : MF_UNCHECKED), ID_TOGGLE_DETAILS, L"详情栏\tCtrl+D");
    AppendMenuW(action, MF_STRING, ID_TOGGLE_RISKONLY, L"仅显示有风险的项\tCtrl+Shift+L");
    AppendMenuW(action, MF_STRING | (topMost_ ? MF_CHECKED : MF_UNCHECKED), ID_TOGGLE_TOPMOST, L"窗口置顶");

    HMENU assistant = CreatePopupMenu();
    AppendMenuW(assistant, MF_STRING, ID_AI_ASSISTANT, L"打开 AI 排查助手\tCtrl+I");
    AppendMenuW(assistant, MF_STRING, ID_AI_SETTINGS, L"模型设置…");

    HMENU driver = CreatePopupMenu();
    AppendMenuW(driver, MF_STRING, ID_DRIVER_LOAD, L"加载驱动");
    AppendMenuW(driver, MF_STRING, ID_DRIVER_UNLOAD, L"卸载驱动");
    AppendMenuW(driver, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(driver, MF_STRING, ID_MANAGE_TESTSIGN, L"测试签名设置…");

    HMENU help = CreatePopupMenu();
    AppendMenuW(help, MF_STRING, ID_ABOUT, L"关于 WinHunter");

    HMENU menuBar = CreateMenu();
    AppendMenuW(menuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(file), L"文件(&F)");
    AppendMenuW(menuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(action), L"操作(&O)");
    AppendMenuW(menuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(assistant), L"AI 助手(&A)");
    AppendMenuW(menuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(driver), L"驱动(&K)");
    AppendMenuW(menuBar, MF_POPUP, reinterpret_cast<UINT_PTR>(help), L"帮助(&H)");
    SetMenu(hwnd_, menuBar);
}

void MainWindow::PopulateTree() {
    std::unordered_map<int, HTREEITEM> handles;
    for (const auto& node : views::Nodes()) {
        const auto parent = handles.find(static_cast<int>(node.parent));
        TVINSERTSTRUCTW insert;
        ZeroMemory(&insert, sizeof(insert));
        insert.hParent = parent == handles.end() ? TVI_ROOT : parent->second;
        insert.hInsertAfter = TVI_LAST;
        insert.item.mask = TVIF_TEXT | TVIF_PARAM;
        insert.item.pszText = const_cast<LPWSTR>(node.title);
        insert.item.lParam = static_cast<LPARAM>(node.id);
        handles[static_cast<int>(node.id)] = TreeView_InsertItem(tree_, &insert);
    }
    // Groups start expanded so every page is one click away.
    for (const auto& node : views::Nodes()) {
        if (node.create == nullptr) {
            TreeView_Expand(tree_, handles[static_cast<int>(node.id)], TVE_EXPAND);
        }
    }
}

// Group nodes have no page of their own: they lead to their first child.
views::NodeId PageForNode(views::NodeId node) {
    for (const auto& def : views::Nodes()) {
        if (def.id == node && def.create == nullptr) {
            for (const auto& child : views::Nodes()) {
                if (child.parent == node && child.create != nullptr) {
                    return child.id;
                }
            }
            return views::NodeId::None;
        }
    }
    return node;
}

void MainWindow::Layout() {
    // SetMenu() in OnCreated() already produces a WM_SIZE, before the children exist.
    if (status_ == nullptr || splitter_ == nullptr || splitter_->hwnd() == nullptr) {
        return;
    }
    const RECT client = ClientRect();
    const int width = client.right;
    const int height = client.bottom;
    if (width <= 0 || height <= 0) {
        return;
    }
    RECT statusRect;
    GetWindowRect(status_, &statusRect);
    const int statusHeight = statusRect.bottom - statusRect.top;
    const int topHeight = Scale(38);
    const int barWidth = Scale(6);
    const int detailsHeight = showDetails_ ? Scale(76) : 0;
    const int bodyHeight = (std::max)(0, height - topHeight - statusHeight - detailsHeight);

    Place(tree_, 0, topHeight, treeWidth_, bodyHeight);
    Place(splitter_->hwnd(), treeWidth_, topHeight, barWidth, bodyHeight);
    Place(view_ ? view_->hwnd() : nullptr, treeWidth_ + barWidth, topHeight, (std::max)(0, width - treeWidth_ - barWidth), bodyHeight);
    Place(details_, 0, topHeight + bodyHeight, width, detailsHeight);
    Place(status_, 0, topHeight + bodyHeight + detailsHeight, width, statusHeight);
    int parts[3];
    parts[0] = (std::max)(100, width - Scale(230) - Scale(210));
    parts[1] = (std::max)(parts[0] + 10, width - Scale(210));
    parts[2] = -1;
    SendMessageW(status_, SB_SETPARTS, _countof(parts), reinterpret_cast<LPARAM>(parts));
    SetStatus(statusText_);
    SetCount(countText_);
    SetDriverStatus(driverText_);

    const int buttonHeight = Scale(26);
    const int buttonTop = (topHeight - buttonHeight) / 2;
    int x = Scale(8);
    Place(refreshButton_, x, buttonTop, Scale(82), buttonHeight);
    x += Scale(82) + Scale(6);
    Place(exportButton_, x, buttonTop, Scale(102), buttonHeight);
    x += Scale(102) + Scale(6);
    Place(reportButton_, x, buttonTop, Scale(138), buttonHeight);
    x += Scale(138) + Scale(6);
    Place(driverButton_, x, buttonTop, Scale(136), buttonHeight);
    x += Scale(136) + Scale(6);
    Place(assistantButton_, x, buttonTop, Scale(140), buttonHeight);
    x += Scale(140) + Scale(10);
    Place(filterEdit_, x, buttonTop, (std::max)(Scale(120), width - x - Scale(8)), buttonHeight);
}

void MainWindow::ShowNode(views::NodeId node) {
    if (view_ != nullptr) {
        view_->Destroy();
        view_.reset();
    }
    activeNode_ = node;
    filterText_.clear();
    SetWindowTextW(filterEdit_, L"");
    const views::NodeId page = PageForNode(node);
    for (const auto& def : views::Nodes()) {
        if (def.id == page && def.create != nullptr) {
            view_ = def.create(hwnd_);
            break;
        }
    }
    Layout();
    if (view_ != nullptr) {
        if (tourRiskOnly_) {
            view_->SetFlaggedOnly(true);
        }
        view_->Refresh();
    } else {
        SetStatus(L"无法创建视图");
    }
    UpdateRiskOnlyCheck();
}

// The menu check mark follows the page: each page keeps its own setting.
void MainWindow::UpdateRiskOnlyCheck() {
    CheckMenuItem(GetMenu(hwnd_), ID_TOGGLE_RISKONLY,
                  MF_BYCOMMAND | (view_ != nullptr && view_->FlaggedOnly() ? MF_CHECKED : MF_UNCHECKED));
}

HTREEITEM MainWindow::FindTreeItem(views::NodeId node) const {
    std::vector<HTREEITEM> stack;
    for (HTREEITEM item = TreeView_GetRoot(tree_); item != nullptr; item = TreeView_GetNextSibling(tree_, item)) {
        stack.push_back(item);
    }
    while (!stack.empty()) {
        const HTREEITEM item = stack.back();
        stack.pop_back();
        TVITEMW current;
        ZeroMemory(&current, sizeof(current));
        current.mask = TVIF_PARAM | TVIF_HANDLE;
        current.hItem = item;
        if (TreeView_GetItem(tree_, &current) && static_cast<views::NodeId>(current.lParam) == node) {
            return item;
        }
        for (HTREEITEM child = TreeView_GetChild(tree_, item); child != nullptr; child = TreeView_GetNextSibling(tree_, child)) {
            stack.push_back(child);
        }
    }
    return nullptr;
}

void MainWindow::NavigateTo(views::NodeId node, const std::wstring& argument) {
    const HTREEITEM item = FindTreeItem(node);
    if (item == nullptr) {
        return;
    }
    // Expand the parent chain so the selection is visible.
    HTREEITEM parent = TreeView_GetParent(tree_, item);
    while (parent != nullptr) {
        TreeView_Expand(tree_, parent, TVE_EXPAND);
        parent = TreeView_GetParent(tree_, parent);
    }
    TreeView_SelectItem(tree_, item);  // creates the page and starts its first load
    if (view_ != nullptr) {
        view_->Navigate(argument);
    }
}

void MainWindow::RefreshActiveView() {
    if (view_ != nullptr) {
        view_->Refresh();
    }
}

void MainWindow::RefreshActiveViewLater(UINT delayMilliseconds) {
    SetTimer(hwnd_, kRefreshTimer, delayMilliseconds, nullptr);
}

void MainWindow::ApplyFilter() {
    filterText_.clear();
    const int length = GetWindowTextLengthW(filterEdit_);
    filterText_.resize(static_cast<size_t>(length) + 1);
    GetWindowTextW(filterEdit_, filterText_.data(), length + 1);
    filterText_.resize(static_cast<size_t>(length));
    if (view_ != nullptr) {
        view_->SetFilter(filterText_);
    }
}

void MainWindow::ExportCurrent() {
    const std::wstring text = view_ != nullptr ? view_->ExportText() : std::wstring();
    if (text.empty()) {
        MessageBoxW(hwnd_, L"当前视图没有可导出的数据。", L"导出", MB_ICONINFORMATION);
        return;
    }
    const std::wstring path =
        SaveFileDialog(hwnd_, L"CSV 表格 (Excel 兼容)(*.csv)\0*.csv\0制表符分隔文本 (*.tsv;*.txt)\0*.tsv;*.txt\0所有文件 (*.*)\0*.*\0",
                       L"csv", L"WinHunter-export.csv");
    if (path.empty()) {
        return;
    }
    const std::wstring payload = IEndsWith(path, L".csv") ? TsvToCsv(text) : text;
    if (!WriteUtf8File(path, payload)) {
        MessageBoxW(hwnd_, L"写入文件失败。", L"导出", MB_ICONERROR);
    } else {
        SetStatus(L"已导出到：" + path);
    }
}

void MainWindow::GenerateReport() {
    if (reportBusy_) {
        MessageBoxW(hwnd_, L"正在生成报告，请稍候完成。", L"生成 HTML 排查报告", MB_ICONINFORMATION);
        return;
    }
    const std::wstring path = SaveFileDialog(hwnd_, L"HTML 应急排查报告 (*.html)\0*.html\0所有文件 (*.*)\0*.*\0", L"html",
                                             views::DefaultReportFileName());
    if (path.empty()) {
        return;
    }
    reportBusy_ = true;
    EnableWindow(reportButton_, FALSE);
    SetStatus(L"正在生成 HTML 应急排查报告…");
    const auto alive = alive_;
    std::thread([this, alive, path] {
        views::HtmlReportSummary summary;
        const bool ok = views::SaveHtmlReport(path, &summary, [this, alive](const std::wstring& msg) {
            TaskHost::Get().Post([this, alive, msg] {
                if (alive->load(std::memory_order_relaxed)) {
                    SetStatus(msg);
                }
            });
        });
        TaskHost::Get().Post([this, alive, path, ok, summary] {
            if (!alive->load(std::memory_order_relaxed)) {
                return;
            }
            reportBusy_ = false;
            EnableWindow(reportButton_, TRUE);
            if (!ok) {
                SetStatus(L"生成 HTML 报告失败");
                MessageBoxW(hwnd_, L"写入 HTML 排查报告失败，请检查目标路径是否可写。", L"生成 HTML 排查报告", MB_ICONERROR);
                return;
            }
            SetStatus(Format(L"HTML 排查报告已生成（高风险 %u、需关注 %u、耗时 %u ms）：%ls", summary.high, summary.medium,
                             summary.elapsedMs, path.c_str()));
            const std::wstring prompt =
                Format(L"HTML 应急排查报告已生成（耗时 %u ms）：\n%ls\n\n统计：高风险 %u 项、需关注 %u 项、提示 %u 项。\n\n是否立即在浏览器中打开查看？",
                       summary.elapsedMs, path.c_str(), summary.high, summary.medium, summary.low);
            if (MessageBoxW(hwnd_, prompt.c_str(), L"生成 HTML 排查报告", MB_ICONINFORMATION | MB_YESNO) == IDYES) {
                ShellExecuteW(hwnd_, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
        });
    }).detach();
}

void MainWindow::RestartElevated() {
    if (sys::IsElevated()) {
        return;
    }
    wchar_t exePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(std::size(exePath))) == 0) {
        return;
    }
    const HINSTANCE res = ShellExecuteW(hwnd_, L"runas", exePath, nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(res) > 32) {
        PostMessageW(hwnd_, WM_CLOSE, 0, 0);
    }
}

void MainWindow::ManageTestSigning() {
    ShowTestSignDialog(hwnd_);
    SetDriverStatus(sys::DriverClient::Get().StatusBadge());
}

// The assistant page keeps its conversation: opening it again only brings it back.
void MainWindow::ShowAssistant() {
    if (activeNode_ == views::NodeId::AiAssistant && view_ != nullptr) {
        view_->HandleCommand(ID_AI_ASSISTANT);  // back to the input box
        return;
    }
    NavigateTo(views::NodeId::AiAssistant);
}

void MainWindow::ShowDriverMenu() {
    POINT position;
    GetCursorPos(&position);
    const bool loaded = sys::DriverClient::Get().IsLoaded();
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING | (loaded ? MF_GRAYED : 0), ID_DRIVER_LOAD,
                loaded ? L"内核驱动已加载" : L"加载内核驱动…");
    AppendMenuW(menu, MF_STRING | (loaded ? 0 : MF_GRAYED), ID_DRIVER_UNLOAD, L"卸载内核驱动");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, ID_MANAGE_TESTSIGN, L"如何启用测试签名…");
    TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | TPM_LEFTALIGN, position.x, position.y, hwnd_, nullptr);
    DestroyMenu(menu);
}

void MainWindow::LoadDriver() {
    SetStatus(L"正在加载内核驱动 WinHunterDrv.sys…");
    std::wstring detail;
    const Status st = sys::DriverClient::Get().Load(detail);
    SetDriverStatus(sys::DriverClient::Get().StatusBadge());
    if (st.Ok()) {
        SetStatus(detail);
        RefreshActiveView();
    } else {
        SetStatus(L"内核驱动加载失败");
        ShowTextView(hwnd_, L"内核驱动加载说明", detail);
    }
}

void MainWindow::UnloadDriver() {
    const Status st = sys::DriverClient::Get().Unload();
    SetDriverStatus(sys::DriverClient::Get().StatusBadge());
    if (st.Ok()) {
        SetStatus(L"已卸载内核驱动 WinHunterDrv.sys");
        RefreshActiveView();
    } else {
        MessageBoxW(hwnd_, st.Message().c_str(), L"卸载驱动失败", MB_ICONERROR);
    }
}

void MainWindow::ShowAbout() {
    MessageBoxW(hwnd_,
                L"WinHunter - Windows 应急响应工具\n\n用于授权范围内的安全评估与应急响应。\n"
                "各功能只分析本机数据，不联网、不上传。例外是可选的 AI 排查助手：只有在你使用它时，"
                "工具查询到的本机信息才会发送到你自己配置的模型服务。",
                L"关于 WinHunter", MB_ICONINFORMATION);
}

void MainWindow::ShowDetails(const std::wstring& text) { SetWindowTextW(details_, text.c_str()); }

void MainWindow::SetStatus(const std::wstring& text) {
    statusText_ = text;
    SendMessageW(status_, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(text.c_str()));
}

void MainWindow::SetCount(const std::wstring& text) {
    countText_ = text;
    SendMessageW(status_, SB_SETTEXTW, 1, reinterpret_cast<LPARAM>(text.c_str()));
}

void MainWindow::SetDriverStatus(const std::wstring& text) {
    driverText_ = text;
    SendMessageW(status_, SB_SETTEXTW, 2, reinterpret_cast<LPARAM>(text.c_str()));
    SetWindowTextW(driverButton_, text.c_str());
}

void MainWindow::SaveSettings() {
    HKEY settings;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kSettingsKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &settings, nullptr) != ERROR_SUCCESS) {
        return;
    }
    WINDOWPLACEMENT placement;
    placement.length = sizeof(placement);
    if (GetWindowPlacement(hwnd_, &placement)) {
        const RECT& rect = placement.rcNormalPosition;
        WriteSetting(settings, L"Left", static_cast<DWORD>(rect.left));
        WriteSetting(settings, L"Top", static_cast<DWORD>(rect.top));
        WriteSetting(settings, L"Width", static_cast<DWORD>(rect.right - rect.left));
        WriteSetting(settings, L"Height", static_cast<DWORD>(rect.bottom - rect.top));
    }
    WriteSetting(settings, L"TreeWidth", static_cast<DWORD>(treeWidth_));
    WriteSetting(settings, L"Details", showDetails_ ? 1 : 0);
    WriteSetting(settings, L"TopMost", topMost_ ? 1 : 0);
    RegCloseKey(settings);
}

void MainWindow::StartScreenshotTour(const std::wstring& directory, bool riskOnly) {
    tourDirectory_ = directory;
    tourRiskOnly_ = riskOnly;
    tourIndex_ = 0;
    tourTicks_ = 0;
    SetTimer(hwnd_, kTourTimer, 300, nullptr);
}

void MainWindow::OnTourTick() {
    const auto& nodes = views::Nodes();
    while (tourIndex_ < nodes.size() && nodes[tourIndex_].create == nullptr) {
        ++tourIndex_;  // group nodes have no page
    }
    if (tourIndex_ >= nodes.size()) {
        KillTimer(hwnd_, kTourTimer);
        PostMessageW(hwnd_, WM_CLOSE, 0, 0);
        return;
    }
    if (tourTicks_ == 0) {
        const HTREEITEM item = FindTreeItem(nodes[tourIndex_].id);
        if (item != nullptr) {
            TreeView_SelectItem(tree_, item);  // same path as a user click
        } else {
            ShowNode(nodes[tourIndex_].id);
        }
    }
    ++tourTicks_;
    // Give each page at least 1.8 s (enough for signature checks) and wait until its work is done.
    const bool settled = view_ != nullptr && !view_->IsBusy();
    if (tourTicks_ < 6 && (settled || tourTicks_ < 2)) {
        return;
    }
    if (tourTicks_ >= 60 || (settled && tourTicks_ >= 6)) {
        const std::wstring file = Format(L"%s\\%02zu_%s.png", tourDirectory_.c_str(), tourIndex_ + 1,
                                         SafeFileName(nodes[tourIndex_].title).c_str());
        SaveWindowImagePng(hwnd_, file);
        ++tourIndex_;
        tourTicks_ = 0;
    }
}

LRESULT MainWindow::HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) {
    switch (message) {
    case WM_CLOSE:
        handled = true;
        SaveSettings();
        DestroyWindow(hwnd_);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) {
            Layout();
        }
        handled = true;
        return 0;
    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
        info->ptMinTrackSize.x = Scale(720);
        info->ptMinTrackSize.y = Scale(420);
        handled = true;
        return 0;
    }
    case WM_DPICHANGED:
        Layout();
        handled = true;
        return 0;
    case WM_INITMENU:  // a page's context menu can switch the mode as well
        UpdateRiskOnlyCheck();
        handled = true;
        return 0;
    case WM_TIMER:
        handled = true;
        if (wParam == kFilterTimer) {
            KillTimer(hwnd_, kFilterTimer);
            ApplyFilter();
        } else if (wParam == kRefreshTimer) {
            KillTimer(hwnd_, kRefreshTimer);
            RefreshActiveView();
        } else if (wParam == kTourTimer) {
            OnTourTick();
        }
        return 0;
    case WM_NOTIFY: {
        if (reinterpret_cast<NMHDR*>(lParam)->hwndFrom == tree_ && reinterpret_cast<NMHDR*>(lParam)->code == TVN_SELCHANGEDW) {
            ShowNode(static_cast<views::NodeId>(reinterpret_cast<NMTREEVIEW*>(lParam)->itemNew.lParam));
            handled = true;
            return 0;
        }
        return 0;
    }
    case WM_COMMAND: {
        const WORD id = LOWORD(wParam);
        if (lParam != 0) {  // from a child control
            if (reinterpret_cast<HWND>(lParam) == filterEdit_ && HIWORD(wParam) == EN_CHANGE) {
                SetTimer(hwnd_, kFilterTimer, 250, nullptr);
            } else if (id == kRefreshId) {
                RefreshActiveView();
            } else if (id == kExportId) {
                ExportCurrent();
            } else if (id == kReportId) {
                GenerateReport();
            } else if (id == kDriverId) {
                ShowDriverMenu();
            } else if (id == kAssistantId) {
                ShowAssistant();
            }
            handled = true;
            return 0;
        }
        switch (id) {
        case ID_REFRESH: RefreshActiveView(); break;
        case ID_EXPORT: ExportCurrent(); break;
        case ID_SAVE_REPORT: GenerateReport(); break;
        case ID_ELEVATE: RestartElevated(); break;
        case ID_FOCUS_FILTER:
            // A page that has a use for the key (the assistant's input box) keeps it.
            if (view_ != nullptr && view_->HandleCommand(ID_FOCUS_FILTER)) {
                break;
            }
            SetFocus(filterEdit_);
            SendMessageW(filterEdit_, EM_SETSEL, 0, -1);
            break;
        case ID_AI_ASSISTANT:
            ShowAssistant();
            break;
        case ID_AI_SETTINGS:
            views::ShowAiSettingsDialog(hwnd_);
            break;
        case ID_TOGGLE_DETAILS:
            showDetails_ = !showDetails_;
            CheckMenuItem(GetMenu(hwnd_), ID_TOGGLE_DETAILS, MF_BYCOMMAND | (showDetails_ ? MF_CHECKED : MF_UNCHECKED));
            Layout();
            break;
        case ID_TOGGLE_RISKONLY:
            if (view_ != nullptr) {
                view_->SetFlaggedOnly(!view_->FlaggedOnly());
                UpdateRiskOnlyCheck();
            }
            break;
        case ID_TOGGLE_TOPMOST:
            topMost_ = !topMost_;
            SetWindowPos(hwnd_, topMost_ ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            CheckMenuItem(GetMenu(hwnd_), ID_TOGGLE_TOPMOST, MF_BYCOMMAND | (topMost_ ? MF_CHECKED : MF_UNCHECKED));
            break;
        case ID_DRIVER_LOAD: LoadDriver(); break;
        case ID_DRIVER_UNLOAD: UnloadDriver(); break;
        case ID_MANAGE_TESTSIGN: ManageTestSigning(); break;
        case ID_OPEN_LOG: {
            wchar_t directory[MAX_PATH];
            GetTempPathW(_countof(directory), directory);
            ShellExecuteW(hwnd_, L"open", (std::wstring(directory) + L"WinHunter.log").c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            break;
        }
        case ID_ABOUT: ShowAbout(); break;
        case ID_EXIT: PostMessageW(hwnd_, WM_CLOSE, 0, 0); break;
        default: return 0;
        }
        handled = true;
        return 0;
    }
    default:
        return 0;
    }
}

}  // namespace wh::ui
