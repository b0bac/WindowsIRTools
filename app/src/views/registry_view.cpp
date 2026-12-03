#include "pch.h"
#include "views/registry_view.h"

#include <uxtheme.h>

#include "app.h"
#include "base/string_util.h"
#include "sys/command.h"
#include "sys/path_util.h"
#include "ui/context_menu.h"
#include "ui/list_model.h"
#include "ui/prompt.h"
#include "ui/text_view.h"
#include "ui/util.h"
#include "views/common.h"

namespace wh::views {

namespace {

enum RegCtrlId : int {
    kAddrEditId = 4201,
    kGoBtnId = 4202,
    kBookmarkBtnId = 4203,
    kNewValBtnId = 4204,
    kNewKeyBtnId = 4205,
    kExportBtnId = 4206,
    kTreeId = 4207,
    kValueListId = 4208,
};

enum RegListCmd : int {
    CmdEditValue = kCmdUser,
    CmdViewFullValue,
    CmdDeleteValue,
    CmdNewSz,
    CmdNewExpandSz,
    CmdNewDword,
    CmdNewQword,
    CmdCopyValName,
    CmdCopyValData,
    CmdCopyFullValPath,
};

enum RegTreeCmd : int {
    CmdTreeRefresh = 4300,
    CmdTreeNewKey,
    CmdTreeDeleteKey,
    CmdTreeExport,
    CmdTreeCopyPath,
};

struct Bookmark {
    const wchar_t* label;
    const wchar_t* path;
};

const Bookmark kBookmarks[] = {
    {L"系统启动项 (HKLM\\...\\Run)", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
    {L"系统单次启动项 (HKLM\\...\\RunOnce)", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
    {L"32 位启动项 (WOW6432Node\\...\\Run)", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"},
    {L"当前用户启动项 (HKCU\\...\\Run)", L"HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
    {L"Winlogon 登录劫持点", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"},
    {L"映像劫持 (Image File Execution Options)", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"},
    {L"AppInit_DLLs (Windows)", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows"},
    {L"系统服务 (Services)", L"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services"},
    {L"LSA 安全配置 (Control\\Lsa)", L"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa"},
    {L"Session Manager (BootExecute / 待删队列)", L"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager"},
    {L"计划任务缓存 (TaskCache\\Tree)", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree"},
    {L"Windows Defender 排除项", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions"},
    {L"远程桌面设置 (Terminal Server)", L"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server"},
    {L"静默进程退出监控 (SilentProcessExit)", L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit"},
};

bool HasControlChars(const std::wstring& s) {
    for (wchar_t ch : s) {
        if (ch == L'\0' || (ch < 0x20 && ch != L'\t')) {
            return true;
        }
    }
    return false;
}

bool ContainsCi(const std::wstring& haystack, const wchar_t* needle) {
    return ToLower(haystack).find(ToLower(needle)) != std::wstring::npos;
}

ui::Risk EvaluateRegValueRisk(const std::wstring& keyPath, const std::wstring& valueName, uint32_t type,
                              const std::wstring& displayValue, std::wstring& reason) {
    RiskAccumulator risk;
    if (HasControlChars(valueName)) {
        risk.Add(ui::Risk::High, L"值名包含不可见控制字符（疑似隐藏键/值技巧）");
    }

    const std::wstring lowerKey = ToLower(keyPath);
    const std::wstring lowerName = ToLower(valueName);

    if (lowerKey.find(L"\\image file execution options\\") != std::wstring::npos) {
        if (lowerName == L"debugger" || lowerName == L"monitorprocess" || lowerName == L"verifierdlls") {
            risk.Add(ui::Risk::High, L"IFEO 映像劫持 / 调试器持久化键值");
        } else if (lowerName == L"environment" && ContainsCi(displayValue, L"cor_profiler")) {
            risk.Add(ui::Risk::High, L"IFEO 环境变量 .NET Profiler 注入");
        } else if (lowerName == L"globalflag") {
            risk.Add(ui::Risk::Medium, L"IFEO GlobalFlag 配置（可与 SilentProcessExit 配合持久化）");
        }
    }

    if (lowerKey.find(L"\\windows defender\\exclusions\\") != std::wstring::npos && !valueName.empty()) {
        risk.Add(ui::Risk::Medium, L"Defender 排除项（防病毒跳过扫描）");
    }

    const bool isRunLike = lowerKey.find(L"\\currentversion\\run") != std::wstring::npos ||
                           lowerKey.find(L"\\winlogon") != std::wstring::npos ||
                           lowerKey.find(L"\\currentversion\\windows") != std::wstring::npos ||
                           lowerKey.find(L"\\services\\") != std::wstring::npos ||
                           lowerKey.find(L"\\silentprocessexit\\") != std::wstring::npos;

    if (isRunLike && (type == REG_SZ || type == REG_EXPAND_SZ) && !displayValue.empty()) {
        std::wstring cmdReason;
        const ui::Risk cmdRisk = CommandLineRisk(displayValue, cmdReason);
        if (cmdRisk != ui::Risk::None) {
            risk.Add(cmdRisk, cmdReason);
        } else if (lowerKey.find(L"\\currentversion\\run") != std::wstring::npos) {
            std::wstring program;
            std::wstring args;
            if (sys::SplitCommandLine(displayValue, program, args) && !program.empty()) {
                if (paths::IsUserWritableLocation(program)) {
                    risk.Add(ui::Risk::Low, L"启动项指向用户可写目录");
                }
            }
        }
    }

    if (lowerKey.find(L"\\currentversion\\windows") != std::wstring::npos &&
        lowerName == L"appinit_dlls" && !Trim(displayValue).empty()) {
        risk.Add(ui::Risk::High, L"非空 AppInit_DLLs 注入项");
    }

    if (lowerKey.find(L"\\control\\lsa") != std::wstring::npos && lowerName == L"runasppl" &&
        displayValue == L"0") {
        risk.Add(ui::Risk::Low, L"LSA 保护 (RunAsPPL) 已关闭");
    }

    reason = risk.Text();
    return risk.Level();
}

std::wstring ReadEditText(HWND edit) {
    const int len = GetWindowTextLengthW(edit);
    if (len <= 0) {
        return {};
    }
    std::wstring text(static_cast<size_t>(len), L'\0');
    GetWindowTextW(edit, text.data(), len + 1);
    return Trim(text);
}

bool ParseUint64Input(const std::wstring& input, uint64_t& out) {
    const std::wstring s = Trim(input);
    if (s.empty()) {
        return false;
    }
    wchar_t* end = nullptr;
    errno = 0;
    const int base = (IStartsWith(s, L"0x") ? 16 : 10);
    const unsigned long long v = wcstoull(s.c_str(), &end, base);
    if (errno != 0 || end == s.c_str() || *end != L'\0') {
        return false;
    }
    out = static_cast<uint64_t>(v);
    return true;
}

}  // namespace

struct RegValueTraits {
    using Item = RegistryView::ValueEntry;
    using Model = ui::TListModel<Item, RegValueTraits>;

    static std::wstring Text(const Item& item, int column, const Model&) {
        switch (column) {
            case 0: return item.name.empty() ? L"(默认)" : item.name;
            case 1: return sys::RegTypeName(item.type);
            case 2: return FormatSize(item.data.size());
            case 3: return item.displayValue;
            default: return {};
        }
    }

    static ui::Risk RiskOf(const Item& item) {
        std::wstring reason;
        return EvaluateRegValueRisk(item.keyPath, item.name, item.type, item.displayValue, reason);
    }

    static std::wstring Details(const Item& item, const Model&) {
        return BuildDetails(item);
    }

    static std::wstring BuildDetails(const Item& item) {
        DetailText d;
        std::wstring reason;
        const ui::Risk risk = EvaluateRegValueRisk(item.keyPath, item.name, item.type, item.displayValue, reason);
        if (risk != ui::Risk::None && !reason.empty()) {
            d.Add(L"风险提示", reason);
        }
        d.Add(L"键路径", item.keyPath);
        d.Add(L"值名称", item.name.empty() ? L"(默认)" : item.name);
        d.Add(L"类型", Format(L"%ls (%u)", sys::RegTypeName(item.type), item.type));
        d.Add(L"大小", Format(L"%ls (%u 字节)", FormatSize(item.data.size()).c_str(),
                              static_cast<unsigned>(item.data.size())));
        if (item.keyLastWrite != 0) {
            d.Add(L"键最后修改", FormatDateTime(item.keyLastWrite));
        }
        if (item.type == REG_DWORD && item.data.size() >= sizeof(uint32_t)) {
            uint32_t v = 0;
            memcpy(&v, item.data.data(), sizeof(v));
            d.Add(L"数值", Format(L"%u (0x%08X)", v, v));
        } else if (item.type == REG_QWORD && item.data.size() >= sizeof(uint64_t)) {
            uint64_t v = 0;
            memcpy(&v, item.data.data(), sizeof(v));
            d.Add(L"数值", Format(L"%llu (0x%016llX)", v, v));
        } else if (item.type == REG_BINARY || item.type == REG_NONE) {
            d.Add(L"十六进制", sys::FormatRegHexDump(item.data.data(), item.data.size(), 256));
        } else {
            d.Add(L"数据", item.displayValue);
        }
        if (!item.filePath.empty()) {
            d.Add(L"关联文件", item.filePath);
        }
        return d.Build();
    }

    static bool LessThan(size_t a, size_t b, int column, const Model& model) {
        if (column == 2) {
            return model.Item(a).data.size() < model.Item(b).data.size();
        }
        return ui::NaturalCellLess(model, a, b, column);
    }

    static std::wstring Key(const Item& item) { return item.name; }
};

using RegValueModel = ui::TListModel<RegistryView::ValueEntry, RegValueTraits>;

RegistryView::RegistryView() = default;

RegistryView::~RegistryView() {
    Destroy();
}

void RegistryView::OnCreated() {
    addressEdit_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                   WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                   0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<intptr_t>(kAddrEditId)),
                                   ui::Instance(), nullptr);
    ui::StyleEdit(addressEdit_);
    SendMessageW(addressEdit_, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"输入注册表路径（支持 HKLM\\... 或 HKEY_LOCAL_MACHINE\\...）后按回车跳转"));
    SetWindowSubclass(addressEdit_, AddressEditProc, 1, reinterpret_cast<DWORD_PTR>(this));

    auto makeBtn = [this](int id, const wchar_t* label) {
        HWND btn = CreateWindowExW(0, L"BUTTON", label, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                   0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)),
                                   ui::Instance(), nullptr);
        ui::StyleButton(btn);
        return btn;
    };
    goBtn_ = makeBtn(kGoBtnId, L"跳转");
    bookmarkBtn_ = makeBtn(kBookmarkBtnId, L"常用排查项 ▾");
    newValBtn_ = makeBtn(kNewValBtnId, L"新建值 ▾");
    newKeyBtn_ = makeBtn(kNewKeyBtnId, L"新建子键…");
    exportBtn_ = makeBtn(kExportBtnId, L"导出 .reg…");

    tree_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_TREEVIEWW, L"",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | TVS_HASLINES | TVS_LINESATROOT |
                                TVS_HASBUTTONS | TVS_SHOWSELALWAYS,
                            0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<intptr_t>(kTreeId)),
                            ui::Instance(), nullptr);
    SetWindowTheme(tree_, L"Explorer", nullptr);
    SendMessageW(tree_, WM_SETFONT, reinterpret_cast<WPARAM>(ui::UiFont()), TRUE);

    list_.Create(this, kValueListId, /*multiSelect=*/true);
    list_.SetColumns({
        {L"值名称", 190, LVCFMT_LEFT},
        {L"类型", 118, LVCFMT_LEFT},
        {L"大小", 72, LVCFMT_RIGHT},
        {L"数据", 420, LVCFMT_LEFT},
    });
    list_.SetEmptyText(L"此键下没有值，或当前权限无法读取");
    list_.SetSelectionHandler([this](const std::vector<size_t>& rows) { OnSelection(rows); });
    list_.SetActivateHandler([this](size_t row) {
        if (row < values_.size()) {
            const uint32_t t = values_[row].type;
            if (t == REG_SZ || t == REG_EXPAND_SZ || t == REG_DWORD || t == REG_QWORD) {
                EditSelectedValue(row);
            } else {
                ViewFullValue(row);
            }
            return true;
        }
        return false;
    });
    list_.SetMenuExtender([this](HMENU menu, const std::vector<size_t>& rows) { ExtendListMenu(menu, rows); });
    list_.SetCommandHandler([this](int id, const std::vector<size_t>& rows) { return InvokeListCommand(id, rows); });
    list_.SetFilterChangedHandler([this] { UpdateChrome(); });
    list_.SetModel(std::make_shared<RegValueModel>(std::vector<ValueEntry>{}));

    PopulateRoots();
    SetFocusTarget(tree_);
}

LRESULT CALLBACK RegistryView::AddressEditProc(HWND edit, UINT message, WPARAM wParam, LPARAM lParam,
                                               UINT_PTR id, DWORD_PTR reference) {
    auto* self = reinterpret_cast<RegistryView*>(reference);
    if (message == WM_KEYDOWN && wParam == VK_RETURN && self != nullptr) {
        const std::wstring target = ReadEditText(edit);
        if (!target.empty() && !self->NavigateToPath(target)) {
            App::Get().SetStatus(Format(L"无法打开注册表路径：%ls", target.c_str()));
        }
        return 0;
    }
    if (message == WM_NCDESTROY) {
        RemoveWindowSubclass(edit, AddressEditProc, id);
    }
    return DefSubclassProc(edit, message, wParam, lParam);
}

void RegistryView::OnLayout(int width, int height) {
    const int pad = Scale(6);
    const int barH = Scale(26);
    const int gap = Scale(4);
    const int wGo = Scale(52);
    const int wBook = Scale(98);
    const int wNewVal = Scale(78);
    const int wNewKey = Scale(82);
    const int wExport = Scale(84);
    const int totalBtns = wGo + wBook + wNewVal + wNewKey + wExport + gap * 5;
    const int editW = (std::max)(Scale(120), width - pad * 2 - totalBtns);

    int x = pad;
    Move(addressEdit_, x, pad, editW, barH);
    x += editW + gap;
    Move(goBtn_, x, pad, wGo, barH);
    x += wGo + gap;
    Move(bookmarkBtn_, x, pad, wBook, barH);
    x += wBook + gap;
    Move(newValBtn_, x, pad, wNewVal, barH);
    x += wNewVal + gap;
    Move(newKeyBtn_, x, pad, wNewKey, barH);
    x += wNewKey + gap;
    Move(exportBtn_, x, pad, wExport, barH);

    const int bodyTop = pad * 2 + barH;
    const int bodyH = (std::max)(0, height - bodyTop);
    const int treeW = (std::min)(Scale(420), (std::max)(Scale(220), width * 32 / 100));
    const int splitGap = Scale(4);
    Move(tree_, 0, bodyTop, treeW, bodyH);
    Move(list_.hwnd(), treeW + splitGap, bodyTop, (std::max)(0, width - treeW - splitGap), bodyH);
}

void RegistryView::OnDpiChanged() {
    list_.ApplyColumnWidths();
    const RECT rc = ClientRect();
    OnLayout(rc.right - rc.left, rc.bottom - rc.top);
}

void RegistryView::PopulateRoots() {
    TreeView_DeleteAllItems(tree_);
    nodes_.clear();
    struct RootDef { HKEY key; const wchar_t* name; };
    const RootDef roots[] = {
        {HKEY_CLASSES_ROOT, L"HKEY_CLASSES_ROOT"},
        {HKEY_CURRENT_USER, L"HKEY_CURRENT_USER"},
        {HKEY_LOCAL_MACHINE, L"HKEY_LOCAL_MACHINE"},
        {HKEY_USERS, L"HKEY_USERS"},
        {HKEY_CURRENT_CONFIG, L"HKEY_CURRENT_CONFIG"},
    };
    for (const auto& r : roots) {
        InsertNode(TVI_ROOT, r.name, r.key, r.name, L"", /*addDummy=*/true);
    }
}

HTREEITEM RegistryView::InsertNode(HTREEITEM parent, const std::wstring& label, HKEY root,
                                   const std::wstring& fullRootName, const std::wstring& subPath, bool addDummy) {
    auto node = std::make_unique<TreeNode>();
    node->root = root;
    node->fullRootName = fullRootName;
    node->subPath = subPath;
    node->childrenLoaded = !addDummy;
    TreeNode* raw = node.get();
    nodes_.push_back(std::move(node));

    TVINSERTSTRUCTW tvi;
    ZeroMemory(&tvi, sizeof(tvi));
    tvi.hParent = parent;
    tvi.hInsertAfter = TVI_LAST;
    tvi.item.mask = TVIF_TEXT | TVIF_PARAM;
    tvi.item.pszText = const_cast<LPWSTR>(label.c_str());
    tvi.item.lParam = reinterpret_cast<LPARAM>(raw);
    HTREEITEM item = TreeView_InsertItem(tree_, &tvi);

    if (item != nullptr && addDummy) {
        TVINSERTSTRUCTW dummy;
        ZeroMemory(&dummy, sizeof(dummy));
        dummy.hParent = item;
        dummy.hInsertAfter = TVI_LAST;
        dummy.item.mask = TVIF_TEXT | TVIF_PARAM;
        dummy.item.pszText = const_cast<LPWSTR>(L"…");
        dummy.item.lParam = 0;
        TreeView_InsertItem(tree_, &dummy);
    }
    return item;
}

RegistryView::TreeNode* RegistryView::NodeOf(HTREEITEM item) const {
    if (item == nullptr) {
        return nullptr;
    }
    TVITEMW tvi;
    ZeroMemory(&tvi, sizeof(tvi));
    tvi.mask = TVIF_PARAM;
    tvi.hItem = item;
    if (!TreeView_GetItem(tree_, &tvi)) {
        return nullptr;
    }
    return reinterpret_cast<TreeNode*>(tvi.lParam);
}

std::wstring RegistryView::FullKeyPath(const TreeNode* node) const {
    if (node == nullptr) {
        return {};
    }
    return node->subPath.empty() ? node->fullRootName : (node->fullRootName + L"\\" + node->subPath);
}

void RegistryView::EnsureChildrenLoaded(HTREEITEM item) {
    TreeNode* node = NodeOf(item);
    if (node == nullptr || node->childrenLoaded) {
        return;
    }
    node->childrenLoaded = true;

    // Remove dummy placeholder(s).
    HTREEITEM child = TreeView_GetChild(tree_, item);
    while (child != nullptr) {
        HTREEITEM next = TreeView_GetNextSibling(tree_, child);
        TreeView_DeleteItem(tree_, child);
        child = next;
    }

    sys::RegKey key;
    Status st = key.Open(node->root, node->subPath.c_str(), KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE);
    if (st.Failed() && st.code == ERROR_ACCESS_DENIED) {
        st = key.OpenForBackup(node->root, node->subPath.c_str());
    }
    if (st.Failed()) {
        return;
    }

    std::vector<std::wstring> subs = key.SubKeyNames();
    std::sort(subs.begin(), subs.end(), [](const std::wstring& a, const std::wstring& b) {
        return NaturalCompare(a, b) < 0;
    });

    const bool probeChildren = subs.size() <= 200;
    SendMessageW(tree_, WM_SETREDRAW, FALSE, 0);
    for (const auto& name : subs) {
        const std::wstring childPath = node->subPath.empty() ? name : (node->subPath + L"\\" + name);
        bool hasSub = true;
        if (probeChildren) {
            sys::RegKey sub;
            if (sub.Open(node->root, childPath.c_str(), KEY_QUERY_VALUE).Ok()) {
                sys::RegKeyInfo info;
                if (sub.QueryInfo(info)) {
                    hasSub = info.subKeys > 0;
                }
            }
        }
        InsertNode(item, name, node->root, node->fullRootName, childPath, hasSub);
    }
    SendMessageW(tree_, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(tree_, nullptr, TRUE);
}

void RegistryView::ReloadSubtree(HTREEITEM item) {
    TreeNode* node = NodeOf(item);
    if (node == nullptr) {
        return;
    }
    node->childrenLoaded = false;
    EnsureChildrenLoaded(item);
    if (item == currentItem_) {
        SelectNode(item);
    }
}

void RegistryView::SelectNode(HTREEITEM item) {
    currentItem_ = item;
    TreeNode* node = NodeOf(item);
    values_.clear();
    currentInfo_ = sys::RegKeyInfo{};
    currentOpenStatus_ = Status::None();

    if (node == nullptr) {
        list_.SetModel(std::make_shared<RegValueModel>(values_));
        UpdateChrome();
        return;
    }

    const std::wstring fullPath = FullKeyPath(node);
    SetWindowTextW(addressEdit_, fullPath.c_str());

    sys::RegKey key;
    currentOpenStatus_ = key.Open(node->root, node->subPath.c_str(), KEY_READ);
    if (currentOpenStatus_.Failed() && currentOpenStatus_.code == ERROR_ACCESS_DENIED) {
        currentOpenStatus_ = key.OpenForBackup(node->root, node->subPath.c_str());
    }
    if (currentOpenStatus_.Ok()) {
        key.QueryInfo(currentInfo_);
        auto rawValues = key.Values();
        std::sort(rawValues.begin(), rawValues.end(), [](const sys::RegValue& a, const sys::RegValue& b) {
            if (a.name.empty() != b.name.empty()) {
                return a.name.empty();
            }
            return NaturalCompare(a.name, b.name) < 0;
        });
        values_.reserve(rawValues.size());
        for (auto& rv : rawValues) {
            ValueEntry e;
            e.keyPath = fullPath;
            e.name = std::move(rv.name);
            e.type = rv.type;
            e.data = std::move(rv.data);
            e.displayValue = sys::FormatRegValue(e.type, e.data.data(), e.data.size());
            e.keyLastWrite = currentInfo_.lastWriteTime;
            if ((e.type == REG_SZ || e.type == REG_EXPAND_SZ) && !e.displayValue.empty()) {
                std::wstring prog;
                std::wstring args;
                if (sys::SplitCommandLine(e.displayValue, prog, args) && !prog.empty() && sys::FileExists(prog)) {
                    e.filePath = std::move(prog);
                }
            }
            values_.push_back(std::move(e));
        }
    }

    list_.SetModel(std::make_shared<RegValueModel>(values_));
    if (!values_.empty()) {
        list_.SelectRow(0, false);
        OnSelection({0});
    } else {
        DetailText d;
        d.Add(L"键路径", fullPath);
        if (currentOpenStatus_.Failed()) {
            d.Add(L"读取失败", currentOpenStatus_.Message());
        } else {
            d.Add(L"子键数", std::to_wstring(currentInfo_.subKeys));
            d.Add(L"值数量", std::to_wstring(currentInfo_.values));
            if (currentInfo_.lastWriteTime != 0) {
                d.Add(L"最后修改", FormatDateTime(currentInfo_.lastWriteTime));
            }
        }
        App::Get().ShowDetails(d.Build());
    }
    UpdateChrome();
}

bool RegistryView::NavigateToPath(const std::wstring& fullPath) {
    HKEY root = nullptr;
    std::wstring fullRootName;
    std::wstring subPath;
    if (!sys::ParseRegPath(fullPath, root, fullRootName, subPath)) {
        return false;
    }

    // Find matching root tree item.
    HTREEITEM cur = TreeView_GetRoot(tree_);
    while (cur != nullptr) {
        TreeNode* n = NodeOf(cur);
        if (n != nullptr && n->root == root) {
            break;
        }
        cur = TreeView_GetNextSibling(tree_, cur);
    }
    if (cur == nullptr) {
        return false;
    }

    // Walk segments down the tree.
    if (!subPath.empty()) {
        size_t pos = 0;
        while (pos < subPath.size()) {
            const size_t nextSlash = subPath.find(L'\\', pos);
            const std::wstring seg = (nextSlash == std::wstring::npos)
                                         ? subPath.substr(pos)
                                         : subPath.substr(pos, nextSlash - pos);
            pos = (nextSlash == std::wstring::npos) ? subPath.size() : (nextSlash + 1);
            if (seg.empty()) {
                continue;
            }
            EnsureChildrenLoaded(cur);
            TreeView_Expand(tree_, cur, TVE_EXPAND);
            HTREEITEM found = nullptr;
            wchar_t labelBuf[512];
            for (HTREEITEM c = TreeView_GetChild(tree_, cur); c != nullptr; c = TreeView_GetNextSibling(tree_, c)) {
                TVITEMW tvi;
                ZeroMemory(&tvi, sizeof(tvi));
                tvi.mask = TVIF_TEXT;
                tvi.hItem = c;
                tvi.pszText = labelBuf;
                tvi.cchTextMax = _countof(labelBuf);
                if (TreeView_GetItem(tree_, &tvi) && IEquals(labelBuf, seg)) {
                    found = c;
                    break;
                }
            }
            if (found == nullptr) {
                // Stop at the deepest existing ancestor.
                break;
            }
            cur = found;
        }
    }

    TreeView_SelectItem(tree_, cur);
    TreeView_EnsureVisible(tree_, cur);
    SelectNode(cur);
    return true;
}

void RegistryView::Refresh() {
    if (!navigatedOnce_) {
        navigatedOnce_ = true;
        NavigateToPath(L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
        return;
    }
    if (currentItem_ != nullptr) {
        ReloadSubtree(currentItem_);
    }
}

void RegistryView::Navigate(const std::wstring& argument) {
    if (argument.empty()) {
        return;
    }
    navigatedOnce_ = true;
    if (!NavigateToPath(argument)) {
        App::Get().SetStatus(Format(L"未找到注册表键：%ls", argument.c_str()));
    }
}

void RegistryView::SetFilter(const std::wstring& text) {
    list_.SetFilterText(text);
    list_.Refilter();
    UpdateChrome();
}

bool RegistryView::HandleCommand(int id) {
    return list_.HandleCommand(id);
}

LRESULT RegistryView::HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) {
    if (message == WM_NOTIFY) {
        auto* hdr = reinterpret_cast<NMHDR*>(lParam);
        if (hdr != nullptr && hdr->hwndFrom == tree_) {
            if (hdr->code == TVN_ITEMEXPANDINGW) {
                auto* tv = reinterpret_cast<NMTREEVIEWW*>(lParam);
                if ((tv->action & TVE_EXPAND) != 0) {
                    EnsureChildrenLoaded(tv->itemNew.hItem);
                }
                handled = true;
                return 0;
            }
            if (hdr->code == TVN_SELCHANGEDW) {
                auto* tv = reinterpret_cast<NMTREEVIEWW*>(lParam);
                SelectNode(tv->itemNew.hItem);
                handled = true;
                return 0;
            }
            if (hdr->code == NM_RCLICK) {
                POINT pt;
                GetCursorPos(&pt);
                POINT client = pt;
                ScreenToClient(tree_, &client);
                TVHITTESTINFO ht{};
                ht.pt = client;
                HTREEITEM hit = TreeView_HitTest(tree_, &ht);
                if (hit != nullptr) {
                    TreeView_SelectItem(tree_, hit);
                    ShowTreeContextMenu(pt, hit);
                }
                handled = true;
                return 0;
            }
        }
    }
    if (message == WM_CONTEXTMENU && reinterpret_cast<HWND>(wParam) == tree_) {
        HTREEITEM sel = TreeView_GetSelection(tree_);
        if (sel != nullptr) {
            POINT pt{static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam))};
            if (pt.x == -1 && pt.y == -1) {
                RECT rc{};
                TreeView_GetItemRect(tree_, sel, &rc, TRUE);
                pt.x = rc.left;
                pt.y = rc.bottom;
                ClientToScreen(tree_, &pt);
            }
            ShowTreeContextMenu(pt, sel);
            handled = true;
            return 0;
        }
    }
    if (message == WM_COMMAND && HIWORD(wParam) == BN_CLICKED) {
        const int id = LOWORD(wParam);
        if (id == kGoBtnId) {
            const std::wstring target = ReadEditText(addressEdit_);
            if (!target.empty() && !NavigateToPath(target)) {
                App::Get().SetStatus(Format(L"无法打开注册表路径：%ls", target.c_str()));
            }
            handled = true;
            return 0;
        }
        if (id == kBookmarkBtnId) {
            ShowBookmarksMenu();
            handled = true;
            return 0;
        }
        if (id == kNewValBtnId) {
            ShowNewValueMenu();
            handled = true;
            return 0;
        }
        if (id == kNewKeyBtnId) {
            if (currentItem_ != nullptr) {
                CreateSubKey(currentItem_);
            }
            handled = true;
            return 0;
        }
        if (id == kExportBtnId) {
            if (currentItem_ != nullptr) {
                ExportKey(currentItem_);
            }
            handled = true;
            return 0;
        }
    }
    return View::HandleMessage(message, wParam, lParam, handled);
}

void RegistryView::ShowBookmarksMenu() {
    HMENU menu = CreatePopupMenu();
    for (size_t i = 0; i < _countof(kBookmarks); ++i) {
        AppendMenuW(menu, MF_STRING, 100 + i, kBookmarks[i].label);
    }
    RECT rc{};
    GetWindowRect(bookmarkBtn_, &rc);
    const int chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, rc.left, rc.bottom, 0, hwnd_, nullptr);
    DestroyMenu(menu);
    if (chosen >= 100 && chosen < 100 + static_cast<int>(_countof(kBookmarks))) {
        NavigateToPath(kBookmarks[chosen - 100].path);
    }
}

void RegistryView::ShowNewValueMenu() {
    if (currentItem_ == nullptr) {
        return;
    }
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, CmdNewSz, L"字符串值 (REG_SZ)…");
    AppendMenuW(menu, MF_STRING, CmdNewExpandSz, L"可扩展字符串值 (REG_EXPAND_SZ)…");
    AppendMenuW(menu, MF_STRING, CmdNewDword, L"DWORD (32 位) 值…");
    AppendMenuW(menu, MF_STRING, CmdNewQword, L"QWORD (64 位) 值…");
    RECT rc{};
    GetWindowRect(newValBtn_, &rc);
    const int chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, rc.left, rc.bottom, 0, hwnd_, nullptr);
    DestroyMenu(menu);
    if (chosen == CmdNewSz) CreateValue(REG_SZ);
    else if (chosen == CmdNewExpandSz) CreateValue(REG_EXPAND_SZ);
    else if (chosen == CmdNewDword) CreateValue(REG_DWORD);
    else if (chosen == CmdNewQword) CreateValue(REG_QWORD);
}

void RegistryView::ShowTreeContextMenu(POINT screenPos, HTREEITEM item) {
    TreeNode* node = NodeOf(item);
    if (node == nullptr) {
        return;
    }
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, CmdTreeRefresh, L"刷新此键");
    AppendMenuW(menu, MF_STRING, CmdTreeNewKey, L"新建子键…");
    AppendMenuW(menu, MF_STRING | (node->subPath.empty() ? MF_GRAYED : 0), CmdTreeDeleteKey, L"删除此键（含所有子键）…");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, CmdTreeExport, L"导出此键为 .reg…");
    AppendMenuW(menu, MF_STRING, CmdTreeCopyPath, L"复制完整键路径");
    const int chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, screenPos.x, screenPos.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);

    switch (chosen) {
        case CmdTreeRefresh:
            ReloadSubtree(item);
            break;
        case CmdTreeNewKey:
            CreateSubKey(item);
            break;
        case CmdTreeDeleteKey:
            DeleteSubKey(item);
            break;
        case CmdTreeExport:
            ExportKey(item);
            break;
        case CmdTreeCopyPath:
            ui::CopyTextToClipboard(hwnd_, FullKeyPath(node));
            break;
        default:
            break;
    }
}

void RegistryView::CreateSubKey(HTREEITEM parentItem) {
    TreeNode* node = NodeOf(parentItem);
    if (node == nullptr) {
        return;
    }
    std::wstring name;
    if (!ui::PromptText(hwnd_, L"新建子键", L"子键名称（位于 " + FullKeyPath(node) + L" 下）：", false, L"", name)) {
        return;
    }
    name = Trim(name);
    if (name.empty() || name.find(L'\\') != std::wstring::npos) {
        App::ShowError(hwnd_, L"新建子键", L"子键名称不能为空，且不能包含反斜杠。");
        return;
    }
    const std::wstring childPath = node->subPath.empty() ? name : (node->subPath + L"\\" + name);
    sys::RegKey created;
    const Status st = created.Create(node->root, childPath.c_str(), KEY_READ | KEY_WRITE);
    if (st.Failed()) {
        App::ShowError(hwnd_, L"新建子键失败", st.Message());
        return;
    }
    ReloadSubtree(parentItem);
    TreeView_Expand(tree_, parentItem, TVE_EXPAND);
    NavigateToPath(node->fullRootName + L"\\" + childPath);
}

void RegistryView::DeleteSubKey(HTREEITEM item) {
    TreeNode* node = NodeOf(item);
    if (node == nullptr || node->subPath.empty()) {
        return;
    }
    const std::wstring fullPath = FullKeyPath(node);
    if (!App::Confirm(hwnd_, L"确定要永久删除以下注册表键及其所有子键和值吗？\r\n\r\n" + fullPath, L"删除注册表键")) {
        return;
    }
    const Status st = sys::DeleteRegKeyTree(node->root, node->subPath.c_str());
    if (st.Failed()) {
        App::ShowError(hwnd_, L"删除注册表键失败", st.Message());
        return;
    }
    HTREEITEM parent = TreeView_GetParent(tree_, item);
    TreeView_DeleteItem(tree_, item);
    if (parent != nullptr) {
        TreeView_SelectItem(tree_, parent);
        SelectNode(parent);
    }
    App::Get().SetStatus(L"已删除键：" + fullPath);
}

void RegistryView::ExportKey(HTREEITEM item) {
    TreeNode* node = NodeOf(item);
    if (node == nullptr) {
        return;
    }
    std::wstring suggested = node->subPath.empty() ? node->fullRootName : paths::FileName(node->subPath);
    if (suggested.empty()) {
        suggested = L"export";
    }
    suggested += L".reg";
    const std::wstring target = ui::SaveFileDialog(hwnd_, L"注册表文件 (*.reg)\0*.reg\0所有文件 (*.*)\0*.*\0", L"reg", suggested);
    if (target.empty()) {
        return;
    }
    std::wstring regText;
    const Status st = sys::ExportRegKeyToText(node->root, node->fullRootName, node->subPath, regText);
    if (st.Failed()) {
        App::ShowError(hwnd_, L"导出 .reg 失败", st.Message());
        return;
    }
    if (!ui::WriteUtf16File(target, regText)) {
        App::ShowError(hwnd_, L"导出 .reg 失败", L"无法写入目标文件：" + target);
        return;
    }
    App::Get().SetStatus(L"已导出注册表文件：" + target);
}

void RegistryView::CreateValue(uint32_t type) {
    TreeNode* node = NodeOf(currentItem_);
    if (node == nullptr) {
        return;
    }
    std::wstring name;
    if (!ui::PromptText(hwnd_, Format(L"新建 %ls 值", sys::RegTypeName(type)), L"值名称（留空表示默认值）：", false, L"", name)) {
        return;
    }
    std::wstring valStr;
    const std::wstring hint = (type == REG_DWORD || type == REG_QWORD)
                                  ? L"数值（支持十进制或 0x 开头十六进制）："
                                  : L"字符串数据：";
    if (!ui::PromptText(hwnd_, Format(L"设置 %ls 数据", sys::RegTypeName(type)), hint, false,
                        (type == REG_DWORD || type == REG_QWORD) ? L"0" : L"", valStr)) {
        return;
    }

    sys::RegKey key;
    Status st = key.Open(node->root, node->subPath.c_str(), KEY_SET_VALUE);
    if (st.Failed()) {
        App::ShowError(hwnd_, L"无法写入键", st.Message());
        return;
    }
    if (type == REG_DWORD) {
        uint64_t parsed = 0;
        if (!ParseUint64Input(valStr, parsed) || parsed > 0xFFFFFFFFULL) {
            App::ShowError(hwnd_, L"数值无效", L"请输入有效的 32 位无符号整数（十进制或 0x 十六进制）。");
            return;
        }
        st = key.WriteDword(name.c_str(), static_cast<uint32_t>(parsed));
    } else if (type == REG_QWORD) {
        uint64_t parsed = 0;
        if (!ParseUint64Input(valStr, parsed)) {
            App::ShowError(hwnd_, L"数值无效", L"请输入有效的 64 位无符号整数（十进制或 0x 十六进制）。");
            return;
        }
        st = key.WriteBinary(name.c_str(), REG_QWORD, &parsed, sizeof(parsed));
    } else {
        st = key.WriteString(name.c_str(), valStr, type);
    }
    if (st.Failed()) {
        App::ShowError(hwnd_, L"写入注册表值失败", st.Message());
        return;
    }
    SelectNode(currentItem_);
}

void RegistryView::EditSelectedValue(size_t row) {
    TreeNode* node = NodeOf(currentItem_);
    if (node == nullptr || row >= values_.size()) {
        return;
    }
    const auto& v = values_[row];
    if (v.type != REG_SZ && v.type != REG_EXPAND_SZ && v.type != REG_DWORD && v.type != REG_QWORD) {
        ViewFullValue(row);
        return;
    }
    std::wstring initial = v.displayValue;
    if (v.type == REG_DWORD && v.data.size() >= sizeof(uint32_t)) {
        uint32_t num = 0;
        memcpy(&num, v.data.data(), sizeof(num));
        initial = std::to_wstring(num);
    } else if (v.type == REG_QWORD && v.data.size() >= sizeof(uint64_t)) {
        uint64_t num = 0;
        memcpy(&num, v.data.data(), sizeof(num));
        initial = std::to_wstring(num);
    }
    std::wstring next;
    const std::wstring label = Format(L"值「%ls」(%ls) 的新数据：",
                                      v.name.empty() ? L"(默认)" : v.name.c_str(), sys::RegTypeName(v.type));
    if (!ui::PromptText(hwnd_, L"修改注册表值", label, false, initial, next)) {
        return;
    }

    sys::RegKey key;
    Status st = key.Open(node->root, node->subPath.c_str(), KEY_SET_VALUE);
    if (st.Failed()) {
        App::ShowError(hwnd_, L"修改失败", st.Message());
        return;
    }
    if (v.type == REG_DWORD) {
        uint64_t parsed = 0;
        if (!ParseUint64Input(next, parsed) || parsed > 0xFFFFFFFFULL) {
            App::ShowError(hwnd_, L"数值无效", L"请输入有效的 32 位无符号整数（十进制或 0x 十六进制）。");
            return;
        }
        st = key.WriteDword(v.name.c_str(), static_cast<uint32_t>(parsed));
    } else if (v.type == REG_QWORD) {
        uint64_t parsed = 0;
        if (!ParseUint64Input(next, parsed)) {
            App::ShowError(hwnd_, L"数值无效", L"请输入有效的 64 位无符号整数（十进制或 0x 十六进制）。");
            return;
        }
        st = key.WriteBinary(v.name.c_str(), REG_QWORD, &parsed, sizeof(parsed));
    } else {
        st = key.WriteString(v.name.c_str(), next, v.type);
    }
    if (st.Failed()) {
        App::ShowError(hwnd_, L"写入注册表值失败", st.Message());
        return;
    }
    SelectNode(currentItem_);
}

void RegistryView::ViewFullValue(size_t row) {
    if (row >= values_.size()) {
        return;
    }
    const auto& v = values_[row];
    std::wstring body = Format(L"键路径：%ls\r\n值名称：%ls\r\n类  型：%ls\r\n大  小：%u 字节\r\n\r\n",
                               v.keyPath.c_str(), v.name.empty() ? L"(默认)" : v.name.c_str(),
                               sys::RegTypeName(v.type), static_cast<unsigned>(v.data.size()));
    if (v.type == REG_BINARY || v.type == REG_NONE || v.type == REG_RESOURCE_LIST ||
        v.type == REG_FULL_RESOURCE_DESCRIPTOR || v.type == REG_RESOURCE_REQUIREMENTS_LIST) {
        body += sys::FormatRegHexDump(v.data.data(), v.data.size(), 65536);
    } else if (v.type == REG_MULTI_SZ) {
        size_t pos = 0;
        unsigned idx = 0;
        while (pos < v.data.size()) {
            const auto* first = reinterpret_cast<const wchar_t*>(v.data.data() + pos);
            const size_t cap = (v.data.size() - pos) / sizeof(wchar_t);
            const size_t len = wcsnlen(first, cap);
            if (len == 0) {
                pos += sizeof(wchar_t);
                if (pos >= v.data.size()) break;
                body += Format(L"[%u] (空)\r\n", ++idx);
                continue;
            }
            body += Format(L"[%u] %.*ls\r\n", ++idx, static_cast<int>(len), first);
            pos += (len + 1) * sizeof(wchar_t);
        }
    } else {
        body += v.displayValue;
    }
    ui::ShowTextView(hwnd_, Format(L"注册表值：%ls", v.name.empty() ? L"(默认)" : v.name.c_str()), body, L"reg_value.txt");
}

void RegistryView::DeleteSelectedValues(const std::vector<size_t>& rows) {
    TreeNode* node = NodeOf(currentItem_);
    if (node == nullptr || rows.empty()) {
        return;
    }
    std::wstring names;
    for (size_t r : rows) {
        if (r < values_.size()) {
            names += L"  • " + (values_[r].name.empty() ? std::wstring(L"(默认)") : values_[r].name) + L"\r\n";
        }
    }
    if (!App::Confirm(hwnd_, L"确定要从 " + FullKeyPath(node) + L" 删除以下值吗？\r\n\r\n" + names, L"删除注册表值")) {
        return;
    }
    sys::RegKey key;
    Status st = key.Open(node->root, node->subPath.c_str(), KEY_SET_VALUE);
    if (st.Failed()) {
        App::ShowError(hwnd_, L"删除失败", st.Message());
        return;
    }
    unsigned fail = 0;
    std::wstring lastErr;
    for (size_t r : rows) {
        if (r >= values_.size()) continue;
        const Status ds = key.DeleteValue(values_[r].name.c_str());
        if (ds.Failed()) {
            ++fail;
            lastErr = ds.Message();
        }
    }
    if (fail > 0) {
        App::ShowError(hwnd_, L"部分值删除失败", Format(L"失败 %u 项：%ls", fail, lastErr.c_str()));
    }
    SelectNode(currentItem_);
}

void RegistryView::UpdateChrome() {
    const size_t total = values_.size();
    const size_t visible = list_.VisibleCount();
    App::Get().SetCount(visible == total
                            ? Format(L"%u 个值", static_cast<unsigned>(total))
                            : Format(L"%u / %u 个值", static_cast<unsigned>(visible), static_cast<unsigned>(total)));
    TreeNode* node = NodeOf(currentItem_);
    if (node == nullptr) {
        App::Get().SetStatus(L"就绪");
        return;
    }
    if (currentOpenStatus_.Failed()) {
        App::Get().SetStatus(Format(L"%ls — 无法读取 (%ls)", FullKeyPath(node).c_str(),
                                    currentOpenStatus_.Message().c_str()));
        return;
    }
    std::wstring st = Format(L"%u 个子键，%u 个值", currentInfo_.subKeys, currentInfo_.values);
    if (currentInfo_.lastWriteTime != 0) {
        st += L"，最后修改：" + FormatDateTime(currentInfo_.lastWriteTime);
    }
    App::Get().SetStatus(st);
}

void RegistryView::OnSelection(const std::vector<size_t>& rows) {
    if (rows.empty() || rows.front() >= values_.size()) {
        return;
    }
    App::Get().ShowDetails(RegValueTraits::BuildDetails(values_[rows.front()]));
}

void RegistryView::ExtendListMenu(HMENU menu, const std::vector<size_t>& rows) {
    if (list_.Model() == nullptr) {
        return;
    }
    ui::ContextMenu& m = list_.Model()->Menu();
    m.Reset(menu);
    if (!rows.empty() && rows.front() < values_.size()) {
        const auto& v = values_[rows.front()];
        const bool editable = v.type == REG_SZ || v.type == REG_EXPAND_SZ || v.type == REG_DWORD || v.type == REG_QWORD;
        if (editable) {
            m.Add(CmdEditValue, L"修改值数据…");
        }
        m.Add(CmdViewFullValue, L"查看完整数据 / 十六进制…");
        m.Add(CmdDeleteValue, L"删除选中的值…");
        m.Separator();
        m.Add(CmdCopyValName, L"复制值名称");
        m.Add(CmdCopyValData, L"复制值数据");
        m.Add(CmdCopyFullValPath, L"复制完整路径");
        if (!v.filePath.empty()) {
            m.Separator();
            m.AddOpenLocation(v.filePath);
            m.AddFileProperties(v.filePath);
        }
        m.Separator();
    }
    m.Add(CmdNewSz, L"新建字符串值 (REG_SZ)…");
    m.Add(CmdNewExpandSz, L"新建可扩展字符串 (REG_EXPAND_SZ)…");
    m.Add(CmdNewDword, L"新建 DWORD (32 位) 值…");
    m.Add(CmdNewQword, L"新建 QWORD (64 位) 值…");
}

bool RegistryView::InvokeListCommand(int id, const std::vector<size_t>& rows) {
    switch (id) {
        case CmdEditValue:
            if (!rows.empty()) EditSelectedValue(rows.front());
            return true;
        case CmdViewFullValue:
            if (!rows.empty()) ViewFullValue(rows.front());
            return true;
        case CmdDeleteValue:
            DeleteSelectedValues(rows);
            return true;
        case CmdNewSz:
            CreateValue(REG_SZ);
            return true;
        case CmdNewExpandSz:
            CreateValue(REG_EXPAND_SZ);
            return true;
        case CmdNewDword:
            CreateValue(REG_DWORD);
            return true;
        case CmdNewQword:
            CreateValue(REG_QWORD);
            return true;
        case CmdCopyValName:
            if (!rows.empty() && rows.front() < values_.size()) {
                ui::CopyTextToClipboard(hwnd_, values_[rows.front()].name);
            }
            return true;
        case CmdCopyValData:
            if (!rows.empty() && rows.front() < values_.size()) {
                ui::CopyTextToClipboard(hwnd_, values_[rows.front()].displayValue);
            }
            return true;
        case CmdCopyFullValPath:
            if (!rows.empty() && rows.front() < values_.size()) {
                const auto& v = values_[rows.front()];
                ui::CopyTextToClipboard(hwnd_, v.keyPath + L"\\" + (v.name.empty() ? L"(默认)" : v.name));
            }
            return true;
        default:
            return false;
    }
}

void RegistrySelfTest(std::wstring& report) {
    const ULONGLONG t0 = GetTickCount64();
    HKEY root = nullptr;
    std::wstring rootName;
    std::wstring subPath;
    const bool parsed = sys::ParseRegPath(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                                          root, rootName, subPath) &&
                        root == HKEY_LOCAL_MACHINE &&
                        subPath == L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";

    sys::RegKey runKey;
    unsigned runValues = 0;
    if (runKey.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_READ).Ok()) {
        runValues = static_cast<unsigned>(runKey.Values().size());
    }

    // Isolated write/read/export/delete round-trip under HKCU\SOFTWARE\WinHunterSelfTest.
    const wchar_t* testSub = L"SOFTWARE\\WinHunterSelfTest\\RegEditorTest";
    bool writeOk = false;
    bool exportOk = false;
    bool deleteOk = false;
    {
        sys::RegKey k;
        if (k.Create(HKEY_CURRENT_USER, testSub, KEY_READ | KEY_WRITE).Ok()) {
            const Status s1 = k.WriteString(L"SampleStr", L"Hello\\WinHunter");
            const Status s2 = k.WriteDword(L"SampleDword", 0x1234ABCDu);
            uint32_t readDw = 0;
            const auto readStr = k.ReadString(L"SampleStr");
            writeOk = s1.Ok() && s2.Ok() && readStr && *readStr == L"Hello\\WinHunter" &&
                      k.ReadDword(L"SampleDword", readDw) && readDw == 0x1234ABCDu;
            k.Close();

            std::wstring regText;
            if (sys::ExportRegKeyToText(HKEY_CURRENT_USER, L"HKEY_CURRENT_USER", testSub, regText).Ok()) {
                exportOk = regText.find(L"Windows Registry Editor Version 5.00") != std::wstring::npos &&
                           regText.find(L"\"SampleStr\"=\"Hello\\\\WinHunter\"") != std::wstring::npos &&
                           regText.find(L"\"SampleDword\"=dword:1234abcd") != std::wstring::npos;
            }
            const Status ds = sys::DeleteRegKeyTree(HKEY_CURRENT_USER, L"SOFTWARE\\WinHunterSelfTest");
            sys::RegKey verify;
            deleteOk = ds.Ok() && verify.Open(HKEY_CURRENT_USER, L"SOFTWARE\\WinHunterSelfTest", KEY_READ).Failed();
        }
    }

    const ULONGLONG elapsed = GetTickCount64() - t0;
    report += Format(L"[registry] parse=%u hklmRunValues=%u writeRead=%u export=%u delete=%u time=%llums\r\n",
                     parsed ? 1u : 0u, runValues, writeOk ? 1u : 0u, exportOk ? 1u : 0u, deleteOk ? 1u : 0u, elapsed);
}

}  // namespace wh::views
