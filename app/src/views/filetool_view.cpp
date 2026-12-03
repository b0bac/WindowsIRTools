#include "pch.h"
#include "views/filetool_view.h"

#include "app.h"
#include "base/handle.h"
#include "base/string_util.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "sys/process_detail.h"
#include "ui/context_menu.h"
#include "ui/text_view.h"
#include "ui/util.h"
#include "views/common.h"
#include "views/views.h"

namespace wh::views {

namespace {

enum FileToolCtrlId : int {
    kPathEditId = 4001,
    kAnalyzeBtnId = 4002,
    kAddBtnId = 4003,
    kDeepBtnId = 4004,
    kDeleteBtnId = 4005,
    kClearBtnId = 4006,
    kListId = 4007,
};

enum FileToolCmd : int {
    CmdDeepScan = kCmdUser,
    CmdCloseHandles,
    CmdTerminateLockers,
    CmdJumpFirstLocker,
    CmdClearAttrs,
    CmdForceDelete,
    CmdRebootDelete,
    CmdRehash,
    CmdCopySha256,
    CmdCopyMd5,
    CmdPendingList,
    CmdRemove,
};

bool HasNonZoneAds(const sys::FileAnalysis& item) {
    for (const auto& s : item.adsStreams) {
        if (!IEquals(s.first, L":Zone.Identifier:$DATA")) {
            return true;
        }
    }
    return false;
}

bool IsExecutableExt(const std::wstring& path) {
    const size_t dot = path.rfind(L'.');
    if (dot == std::wstring::npos) {
        return false;
    }
    const std::wstring ext = ToLower(path.substr(dot));
    return ext == L".exe" || ext == L".dll" || ext == L".sys" || ext == L".ocx" ||
           ext == L".scr" || ext == L".cpl" || ext == L".com" || ext == L".msi" ||
           ext == L".ps1" || ext == L".bat" || ext == L".cmd" || ext == L".vbs" || ext == L".js";
}

std::wstring ReadZoneIdentifierPreview(const std::wstring& path) {
    const std::wstring streamPath = path + L":Zone.Identifier";
    HANDLE raw = CreateFileW(streamPath.c_str(), GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        return {};
    }
    const UniqueHandle f(raw);
    char buf[1024];
    DWORD read = 0;
    if (!ReadFile(f.Get(), buf, sizeof(buf) - 1, &read, nullptr) || read == 0) {
        return {};
    }
    buf[read] = '\0';
    return Trim(Utf8ToWide(std::string(buf, read)));
}

std::wstring LockSummary(const sys::FileAnalysis& item) {
    if (!item.exists) {
        return item.scheduledRebootDelete ? L"不存在（待重启删队列）" : L"文件不存在";
    }
    if (item.lockers.empty()) {
        return item.deepScanned ? L"未发现占用" : L"未占用（快速）";
    }
    // Count distinct PIDs.
    std::vector<uint32_t> pids;
    for (const auto& l : item.lockers) {
        if (std::find(pids.begin(), pids.end(), l.pid) == pids.end()) {
            pids.push_back(l.pid);
        }
    }
    const auto& first = item.lockers.front();
    if (pids.size() == 1) {
        return Format(L"%ls [%u] (%u 项)", first.processName.c_str(), first.pid,
                      static_cast<unsigned>(item.lockers.size()));
    }
    return Format(L"%u 个进程 (%ls 等)", static_cast<unsigned>(pids.size()), first.processName.c_str());
}

std::wstring SignatureColumnText(const sys::FileAnalysis& item) {
    if (!item.exists) {
        return L"—";
    }
    if (item.isDirectory) {
        return L"目录";
    }
    return item.fileInfo ? item.fileInfo->SignatureText() : L"未校验";
}

ui::Risk EvaluateFileRisk(const sys::FileAnalysis& item, std::wstring& reason) {
    RiskAccumulator risk;
    if (!item.exists) {
        if (item.scheduledRebootDelete) {
            risk.Add(ui::Risk::Low, L"位于重启待删队列");
        }
        reason = risk.Text();
        return risk.Level();
    }
    if (HasNonZoneAds(item)) {
        risk.Add(ui::Risk::High, L"存在非 Zone.Identifier 的隐藏 NTFS 备用数据流 (ADS)");
    }
    if (item.fileInfo != nullptr) {
        const auto sig = item.fileInfo->signature;
        if (sig == sys::SignatureStatus::Corrupted || sig == sys::SignatureStatus::Revoked) {
            risk.Add(ui::Risk::High, Format(L"数字签名异常: %ls", item.fileInfo->SignatureText().c_str()));
        } else if (sig == sys::SignatureStatus::UntrustedRoot || sig == sys::SignatureStatus::Expired ||
                   sig == sys::SignatureStatus::Failed) {
            risk.Add(ui::Risk::Medium, Format(L"数字签名不可信: %ls", item.fileInfo->SignatureText().c_str()));
        } else if (sig == sys::SignatureStatus::NotSigned && IsExecutableExt(item.path) &&
                   paths::IsUserWritableLocation(item.path)) {
            risk.Add(ui::Risk::Medium, L"位于用户可写目录的无签名可执行/脚本文件");
        }
    }
    if ((item.attributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) ==
            (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) &&
        paths::IsUserWritableLocation(item.path)) {
        risk.Add(ui::Risk::Medium, L"用户可写路径下同时具有隐藏与系统属性 (H+S)");
    }
    if (item.scheduledRebootDelete) {
        risk.Add(ui::Risk::Low, L"已加入重启待删队列");
    }
    if (!item.lockers.empty()) {
        risk.Add(ui::Risk::Low, Format(L"正被 %u 项进程/句柄占用", static_cast<unsigned>(item.lockers.size())));
    } else if (!item.adsStreams.empty() && !HasNonZoneAds(item)) {
        risk.Add(ui::Risk::Low, L"带有互联网下载标记 (Zone.Identifier)");
    }
    reason = risk.Text();
    return risk.Level();
}

struct FileTraits {
    using Model = ui::TListModel<sys::FileAnalysis, FileTraits>;

    static std::wstring Text(const sys::FileAnalysis& item, int column, const Model&) {
        switch (column) {
            case 0: return item.name;
            case 1: return (!item.exists || item.isDirectory) ? L"—" : FormatSize(item.sizeBytes);
            case 2: return item.attributesText;
            case 3: return SignatureColumnText(item);
            case 4: return LockSummary(item);
            case 5: return item.adsStreams.empty() ? L"" : std::to_wstring(item.adsStreams.size());
            case 6: return item.sha256.empty() ? L"—" : item.sha256;
            case 7: return item.path;
            default: return {};
        }
    }

    static ui::Risk RiskOf(const sys::FileAnalysis& item) {
        std::wstring reason;
        return EvaluateFileRisk(item, reason);
    }

    static std::wstring Details(const sys::FileAnalysis& item, const Model&) {
        return BuildFileDetails(item);
    }

    static bool LessThan(size_t a, size_t b, int column, const Model& model) {
        const auto& ia = model.Item(a);
        const auto& ib = model.Item(b);
        switch (column) {
            case 1: return ia.sizeBytes < ib.sizeBytes;
            case 4: return ia.lockers.size() < ib.lockers.size();
            case 5: return ia.adsStreams.size() < ib.adsStreams.size();
            default: return ui::NaturalCellLess(model, a, b, column);
        }
    }

    static std::wstring Key(const sys::FileAnalysis& item) { return item.path; }

    static std::wstring BuildFileDetails(const sys::FileAnalysis& item) {
        DetailText d;
        std::wstring riskReason;
        const ui::Risk risk = EvaluateFileRisk(item, riskReason);
        if (risk != ui::Risk::None && !riskReason.empty()) {
            d.Add(L"风险提示", riskReason);
        }
        d.Add(L"完整路径", item.path);
        d.Add(L"状态", item.exists ? (item.isDirectory ? L"目录" : L"文件") : L"不存在（可能已删除）");
        if (item.exists) {
            if (!item.isDirectory) {
                d.Add(L"大小", Format(L"%ls (%llu 字节)", FormatSize(item.sizeBytes).c_str(), item.sizeBytes));
            }
            d.Add(L"属性", Format(L"%ls (0x%08X)", item.attributesText.c_str(), item.attributes));
            d.Add(L"创建时间", FormatDateTime(item.createTime));
            d.Add(L"修改时间", FormatDateTime(item.writeTime));
            d.Add(L"访问时间", FormatDateTime(item.accessTime));
        }
        if (item.scheduledRebootDelete) {
            d.Add(L"重启删除", L"已列入 PendingFileRenameOperations 队列");
        }
        if (!item.md5.empty()) {
            d.Add(L"MD5", item.md5);
            d.Add(L"SHA-1", item.sha1);
            d.Add(L"SHA-256", item.sha256);
        } else if (!item.hashNote.empty()) {
            d.Add(L"哈希", item.hashNote);
        }
        if (item.fileInfo != nullptr) {
            d.Add(L"数字签名", item.fileInfo->SignatureText());
            if (!item.fileInfo->signer.empty()) {
                d.Add(L"签名者", item.fileInfo->signer);
            }
            if (!item.fileInfo->company.empty()) {
                d.Add(L"公司", item.fileInfo->company);
            }
            if (!item.fileInfo->description.empty()) {
                d.Add(L"描述", item.fileInfo->description);
            }
            if (!item.fileInfo->fileVersion.empty()) {
                d.Add(L"版本", item.fileInfo->fileVersion);
            }
            if (!item.fileInfo->originalName.empty()) {
                d.Add(L"原始文件名", item.fileInfo->originalName);
            }
        }
        if (!item.adsStreams.empty()) {
            std::wstring ads;
            for (const auto& s : item.adsStreams) {
                if (!ads.empty()) ads += L"\r\n";
                ads += Format(L"%ls (%ls)", s.first.c_str(), FormatSize(s.second).c_str());
                if (IEquals(s.first, L":Zone.Identifier:$DATA")) {
                    const std::wstring preview = ReadZoneIdentifierPreview(item.path);
                    if (!preview.empty()) {
                        ads += L"\r\n  " + preview;
                    }
                }
            }
            d.Add(L"NTFS 备用流", ads);
        }
        d.Add(L"占用扫描", item.lockNote.empty() ? L"—" : item.lockNote);
        if (!item.lockers.empty()) {
            std::wstring lockText;
            for (const auto& l : item.lockers) {
                if (!lockText.empty()) lockText += L"\r\n";
                lockText += Format(L"PID %-6u %-24ls [%ls]", l.pid, l.processName.c_str(), l.source.c_str());
                if (l.handleValue != 0) {
                    lockText += Format(L" 句柄=0x%llX 权限=0x%08X", l.handleValue, l.access);
                }
                if (!l.processPath.empty()) {
                    lockText += L"  " + l.processPath;
                }
                if (!l.objectName.empty()) {
                    lockText += L"  (" + l.objectName + L")";
                }
            }
            d.Add(L"占用详情", lockText);
        }
        return d.Build();
    }
};

using FileModel = ui::TListModel<sys::FileAnalysis, FileTraits>;

std::wstring ReadEditText(HWND edit) {
    const int len = GetWindowTextLengthW(edit);
    if (len <= 0) {
        return {};
    }
    std::wstring text(static_cast<size_t>(len), L'\0');
    GetWindowTextW(edit, text.data(), len + 1);
    return Trim(text);
}

}  // namespace

FileToolView::FileToolView() = default;

FileToolView::~FileToolView() {
    Destroy();
}

void FileToolView::OnCreated() {
    pathEdit_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<intptr_t>(kPathEditId)),
                                ui::Instance(), nullptr);
    ui::StyleEdit(pathEdit_);
    SendMessageW(pathEdit_, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"输入文件或目录路径，或直接将文件拖放到下方列表…"));

    auto makeBtn = [this](int id, const wchar_t* label) {
        HWND btn = CreateWindowExW(0, L"BUTTON", label, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                   0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)),
                                   ui::Instance(), nullptr);
        ui::StyleButton(btn);
        return btn;
    };
    analyzeBtn_ = makeBtn(kAnalyzeBtnId, L"分析路径");
    addBtn_ = makeBtn(kAddBtnId, L"添加文件…");
    deepBtn_ = makeBtn(kDeepBtnId, L"深度查占用");
    deleteBtn_ = makeBtn(kDeleteBtnId, L"强制删除…");
    clearBtn_ = makeBtn(kClearBtnId, L"清空");

    list_.Create(this, kListId, /*multiSelect=*/true);
    list_.SetColumns({
        {L"文件名", 165, LVCFMT_LEFT},
        {L"大小", 78, LVCFMT_RIGHT},
        {L"属性", 55, LVCFMT_LEFT},
        {L"数字签名", 145, LVCFMT_LEFT},
        {L"占用情况", 165, LVCFMT_LEFT},
        {L"ADS", 44, LVCFMT_RIGHT},
        {L"SHA-256", 185, LVCFMT_LEFT},
        {L"完整路径", 280, LVCFMT_LEFT},
    });
    list_.SetEmptyText(L"将文件拖放到此处，或在上方输入路径 / 点击「添加文件…」进行哈希计算、占用排查与强制删除");
    list_.SetSelectionHandler([this](const std::vector<size_t>& rows) { OnSelection(rows); });
    list_.SetMenuExtender([this](HMENU menu, const std::vector<size_t>& rows) { ExtendMenu(menu, rows); });
    list_.SetCommandHandler([this](int id, const std::vector<size_t>& rows) { return InvokeCommand(id, rows); });
    list_.SetFilterChangedHandler([this] { UpdateChrome(); });
    list_.SetDropHandler([this](const std::vector<std::wstring>& paths) { AddPaths(paths, false); });
    list_.SetModel(std::make_shared<FileModel>(std::vector<sys::FileAnalysis>{}));

    SetFocusTarget(list_.hwnd());
    UpdateChrome();
}

void FileToolView::OnLayout(int width, int height) {
    const int pad = Scale(6);
    const int barH = Scale(26);
    const int btnGap = Scale(4);
    const int wAnalyze = Scale(74);
    const int wAdd = Scale(84);
    const int wDeep = Scale(86);
    const int wDel = Scale(84);
    const int wClear = Scale(52);
    const int totalBtns = wAnalyze + wAdd + wDeep + wDel + wClear + btnGap * 5;
    const int editW = (std::max)(Scale(120), width - pad * 2 - totalBtns);

    int x = pad;
    Move(pathEdit_, x, pad, editW, barH);
    x += editW + btnGap;
    Move(analyzeBtn_, x, pad, wAnalyze, barH);
    x += wAnalyze + btnGap;
    Move(addBtn_, x, pad, wAdd, barH);
    x += wAdd + btnGap;
    Move(deepBtn_, x, pad, wDeep, barH);
    x += wDeep + btnGap;
    Move(deleteBtn_, x, pad, wDel, barH);
    x += wDel + btnGap;
    Move(clearBtn_, x, pad, wClear, barH);

    const int listTop = pad * 2 + barH;
    Move(list_.hwnd(), 0, listTop, width, (std::max)(0, height - listTop));
}

void FileToolView::OnDpiChanged() {
    list_.ApplyColumnWidths();
    const RECT rc = ClientRect();
    OnLayout(rc.right - rc.left, rc.bottom - rc.top);
}

LRESULT FileToolView::HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) {
    if (message == WM_COMMAND && HIWORD(wParam) == BN_CLICKED) {
        const int id = LOWORD(wParam);
        if (id == kAnalyzeBtnId) {
            const std::wstring text = ReadEditText(pathEdit_);
            if (!text.empty()) {
                AddPaths({text}, false);
            }
            handled = true;
            return 0;
        }
        if (id == kAddBtnId) {
            const auto files = ui::OpenFileDialogs(hwnd_, L"所有文件 (*.*)\0*.*\0可执行文件 (*.exe;*.dll;*.sys)\0*.exe;*.dll;*.sys\0");
            if (!files.empty()) {
                AddPaths(files, false);
            }
            handled = true;
            return 0;
        }
        if (id == kDeepBtnId) {
            std::vector<size_t> rows = list_.SelectedRows();
            if (rows.empty()) {
                for (size_t i = 0; i < items_.size(); ++i) {
                    rows.push_back(i);
                }
            }
            if (rows.empty()) {
                const std::wstring text = ReadEditText(pathEdit_);
                if (!text.empty()) {
                    AddPaths({text}, true);
                } else {
                    App::Get().SetStatus(L"请先添加文件或输入路径再执行深度查占用");
                }
            } else {
                ReanalyzeIndices(rows, true);
            }
            handled = true;
            return 0;
        }
        if (id == kDeleteBtnId) {
            const auto rows = list_.SelectedRows();
            if (rows.empty()) {
                App::Get().SetStatus(L"请先在列表中选中要删除的文件");
            } else {
                ForceDeleteSelection(rows);
            }
            handled = true;
            return 0;
        }
        if (id == kClearBtnId) {
            ClearAll();
            handled = true;
            return 0;
        }
    }
    return View::HandleMessage(message, wParam, lParam, handled);
}

void FileToolView::Refresh() {
    if (items_.empty()) {
        UpdateChrome();
        return;
    }
    std::vector<size_t> all(items_.size());
    for (size_t i = 0; i < items_.size(); ++i) {
        all[i] = i;
    }
    ReanalyzeIndices(all, false);
}

void FileToolView::SetFilter(const std::wstring& text) {
    list_.SetFilterText(text);
    list_.Refilter();
    UpdateChrome();
}

bool FileToolView::HandleCommand(int id) {
    return list_.HandleCommand(id);
}

void FileToolView::Navigate(const std::wstring& argument) {
    if (argument.empty()) {
        return;
    }
    SetWindowTextW(pathEdit_, argument.c_str());
    AddPaths({argument}, false);
}

void FileToolView::AddPaths(const std::vector<std::wstring>& paths, bool deepScan) {
    if (paths.empty()) {
        return;
    }
    App::Get().SetStatus(Format(L"正在分析 %u 个文件%ls…", static_cast<unsigned>(paths.size()),
                                deepScan ? L"（含深度占用句柄扫描）" : L""));
    auto out = std::make_shared<std::vector<sys::FileAnalysis>>();
    RunAsync(
        [paths, deepScan, out](CancellationToken& cancel) {
            out->reserve(paths.size());
            for (const auto& p : paths) {
                if (cancel.Cancelled()) {
                    break;
                }
                sys::FileAnalysis item;
                sys::AnalyzeFile(p, deepScan, item, cancel);
                if (!item.path.empty()) {
                    out->push_back(std::move(item));
                }
            }
        },
        [this, out] {
            ApplyResults(std::move(*out), /*replaceAll=*/false);
        });
}

void FileToolView::ReanalyzeIndices(const std::vector<size_t>& rows, bool deepScan) {
    std::vector<std::wstring> paths;
    paths.reserve(rows.size());
    for (size_t r : rows) {
        if (r < items_.size()) {
            paths.push_back(items_[r].path);
        }
    }
    AddPaths(paths, deepScan);
}

void FileToolView::ApplyResults(std::vector<sys::FileAnalysis> results, bool replaceAll) {
    if (replaceAll) {
        items_ = std::move(results);
    } else {
        for (auto& item : results) {
            bool updated = false;
            for (auto& existing : items_) {
                if (IEquals(existing.path, item.path)) {
                    existing = std::move(item);
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                items_.push_back(std::move(item));
            }
        }
    }
    list_.SetModel(std::make_shared<FileModel>(items_));
    if (!items_.empty() && list_.SelectedRows().empty()) {
        list_.SelectRow(items_.size() - 1, true);
    }
    OnSelection(list_.SelectedRows());
    UpdateChrome();
}

void FileToolView::UpdateChrome() {
    const size_t total = items_.size();
    const size_t visible = list_.VisibleCount();
    if (total == 0) {
        App::Get().SetCount(L"0 个文件");
        const auto pending = sys::QueryPendingRebootDeletes();
        if (pending.empty()) {
            App::Get().SetStatus(L"就绪：可拖放文件或点击「添加文件…」进行分析、查占用与强制删除");
        } else {
            App::Get().SetStatus(Format(L"就绪（系统重启待删队列当前有 %u 项，右键可查看）",
                                        static_cast<unsigned>(pending.size())));
        }
        return;
    }
    App::Get().SetCount(visible == total
                            ? Format(L"%u 个文件", static_cast<unsigned>(total))
                            : Format(L"%u / %u 个文件", static_cast<unsigned>(visible), static_cast<unsigned>(total)));
    unsigned locked = 0;
    unsigned flagged = 0;
    for (const auto& item : items_) {
        if (!item.lockers.empty()) {
            ++locked;
        }
        if (FileTraits::RiskOf(item) != ui::Risk::None) {
            ++flagged;
        }
    }
    App::Get().SetStatus(Format(L"已分析 %u 个文件，其中 %u 个被占用、%u 个有风险标记",
                                static_cast<unsigned>(total), locked, flagged));
}

void FileToolView::OnSelection(const std::vector<size_t>& rows) {
    if (rows.empty() || rows.front() >= items_.size()) {
        App::Get().ShowDetails(L"");
        return;
    }
    App::Get().ShowDetails(FileTraits::BuildFileDetails(items_[rows.front()]));
}

void FileToolView::ExtendMenu(HMENU menu, const std::vector<size_t>& rows) {
    if (list_.Model() == nullptr) {
        return;
    }
    ui::ContextMenu& m = list_.Model()->Menu();
    m.Reset(menu);
    if (!rows.empty() && rows.front() < items_.size()) {
        const auto& item = items_[rows.front()];
        bool hasClosableHandle = false;
        bool hasLockerPid = false;
        for (size_t r : rows) {
            if (r >= items_.size()) continue;
            for (const auto& l : items_[r].lockers) {
                hasLockerPid = true;
                if (l.handleValue != 0) {
                    hasClosableHandle = true;
                }
            }
        }
        m.Add(CmdDeepScan, L"深度扫描占用句柄（含映射模块）");
        if (hasClosableHandle) {
            m.Add(CmdCloseHandles, L"关闭占用句柄…");
        } else {
            m.AddDisabled(L"关闭占用句柄（请先执行深度扫描）");
        }
        if (hasLockerPid) {
            m.Add(CmdTerminateLockers, L"结束占用此文件的进程…");
            if (!item.lockers.empty()) {
                m.Add(CmdJumpFirstLocker,
                      Format(L"定位占用进程 %ls [%u]", item.lockers.front().processName.c_str(),
                             item.lockers.front().pid).c_str());
            }
        }
        m.Separator();
        m.Add(CmdClearAttrs, L"清除只读 / 隐藏 / 系统属性");
        m.Add(CmdForceDelete, L"强制删除文件（先关闭占用句柄）…");
        m.Add(CmdRebootDelete, L"安排重启时删除（需要管理员）…");
        m.Add(CmdRehash, L"重新计算哈希 (MD5 / SHA-1 / SHA-256)");
        m.Separator();
        if (!item.sha256.empty()) {
            m.Add(CmdCopySha256, L"复制 SHA-256");
            m.Add(CmdCopyMd5, L"复制 MD5");
        }
        m.AddOpenLocation(item.path);
        m.AddFileProperties(item.path);
        m.Separator();
        m.Add(CmdRemove, L"从列表中移除");
    }
    m.Separator();
    m.Add(CmdPendingList, L"查看系统重启待删队列 (PendingFileRenameOperations)…");
}

bool FileToolView::InvokeCommand(int id, const std::vector<size_t>& rows) {
    switch (id) {
        case CmdDeepScan:
            ReanalyzeIndices(rows, true);
            return true;
        case CmdCloseHandles:
            CloseLockersForSelection(rows);
            return true;
        case CmdTerminateLockers:
            TerminateLockersForSelection(rows);
            return true;
        case CmdJumpFirstLocker:
            if (!rows.empty() && rows.front() < items_.size() && !items_[rows.front()].lockers.empty()) {
                App::Get().main()->NavigateTo(NodeId::Processes,
                                              std::to_wstring(items_[rows.front()].lockers.front().pid));
            }
            return true;
        case CmdClearAttrs:
            ClearAttributesForSelection(rows);
            return true;
        case CmdForceDelete:
            ForceDeleteSelection(rows);
            return true;
        case CmdRebootDelete:
            ScheduleRebootDeleteSelection(rows);
            return true;
        case CmdRehash:
            ComputeHashesForSelection(rows);
            return true;
        case CmdCopySha256:
            if (!rows.empty() && rows.front() < items_.size()) {
                ui::CopyTextToClipboard(hwnd_, items_[rows.front()].sha256);
            }
            return true;
        case CmdCopyMd5:
            if (!rows.empty() && rows.front() < items_.size()) {
                ui::CopyTextToClipboard(hwnd_, items_[rows.front()].md5);
            }
            return true;
        case CmdPendingList:
            ShowPendingRebootDeletes();
            return true;
        case CmdRemove:
            RemoveSelection(rows);
            return true;
        default:
            return false;
    }
}

void FileToolView::ShowPendingRebootDeletes() {
    const auto list = sys::QueryPendingRebootDeletes();
    std::wstring text;
    if (list.empty()) {
        text = L"当前 HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\PendingFileRenameOperations 中没有待重启删除的文件。";
    } else {
        text = Format(L"待重启删除的文件共 %u 项：\r\n\r\n", static_cast<unsigned>(list.size()));
        for (size_t i = 0; i < list.size(); ++i) {
            text += Format(L"%3u. %ls\r\n", static_cast<unsigned>(i + 1), list[i].c_str());
        }
    }
    ui::ShowTextView(hwnd_, L"系统重启待删队列 (PendingFileRenameOperations)", text, L"pending_reboot_deletes.txt");
}

void FileToolView::CloseLockersForSelection(const std::vector<size_t>& rows) {
    struct Target { uint32_t pid; uint64_t handle; std::wstring proc; };
    std::vector<Target> targets;
    for (size_t r : rows) {
        if (r >= items_.size()) continue;
        for (const auto& l : items_[r].lockers) {
            if (l.handleValue != 0) {
                targets.push_back({l.pid, l.handleValue, l.processName});
            }
        }
    }
    if (targets.empty()) {
        App::Get().SetStatus(L"所选文件没有可关闭的文件句柄（映射模块需结束进程或重启删除）");
        return;
    }
    const std::wstring msg = Format(L"确定要强行关闭 %u 个远程文件句柄吗？\r\n警告：强制关闭目标进程的句柄可能导致目标程序不稳定或数据丢失。",
                                    static_cast<unsigned>(targets.size()));
    if (!App::Confirm(hwnd_, msg, L"关闭占用句柄")) {
        return;
    }
    unsigned ok = 0;
    unsigned fail = 0;
    std::wstring lastErr;
    for (const auto& t : targets) {
        const Status st = sys::CloseRemoteHandle(t.pid, t.handle);
        if (st.Ok()) {
            ++ok;
        } else {
            ++fail;
            lastErr = st.Message();
        }
    }
    if (fail > 0) {
        App::ShowError(hwnd_, L"关闭占用句柄",
                       Format(L"成功关闭 %u 个句柄，失败 %u 个。\r\n最后错误: %ls", ok, fail, lastErr.c_str()));
    } else {
        App::Get().SetStatus(Format(L"已关闭 %u 个占用句柄，正在重新扫描…", ok));
    }
    ReanalyzeIndices(rows, true);
}

void FileToolView::TerminateLockersForSelection(const std::vector<size_t>& rows) {
    std::vector<std::pair<uint32_t, std::wstring>> procs;
    const uint32_t selfPid = GetCurrentProcessId();
    for (size_t r : rows) {
        if (r >= items_.size()) continue;
        for (const auto& l : items_[r].lockers) {
            if (l.pid == 0 || l.pid == 4 || l.pid == selfPid) continue;
            bool seen = false;
            for (const auto& p : procs) {
                if (p.first == l.pid) { seen = true; break; }
            }
            if (!seen) {
                procs.emplace_back(l.pid, l.processName);
            }
        }
    }
    if (procs.empty()) {
        App::Get().SetStatus(L"没有可结束的外部占用进程");
        return;
    }
    std::wstring list;
    for (const auto& p : procs) {
        list += Format(L"  • %ls (PID %u)\r\n", p.second.c_str(), p.first);
    }
    if (!App::Confirm(hwnd_, L"确定要结束以下占用进程吗？\r\n\r\n" + list, L"结束占用进程")) {
        return;
    }
    unsigned ok = 0;
    unsigned fail = 0;
    std::wstring lastErr;
    for (const auto& p : procs) {
        HANDLE raw = OpenProcess(PROCESS_TERMINATE, FALSE, p.first);
        Status st = Status::None();
        if (raw == nullptr) {
            st = Status::FromWin32(GetLastError());
        } else {
            const UniqueHandle h(raw);
            if (!TerminateProcess(h.Get(), 1)) {
                st = Status::FromWin32(GetLastError());
            }
        }
        if (st.Ok()) {
            ++ok;
        } else {
            ++fail;
            lastErr = st.Message();
        }
    }
    if (fail > 0) {
        App::ShowError(hwnd_, L"结束占用进程",
                       Format(L"成功结束 %u 个进程，失败 %u 个。\r\n最后错误: %ls", ok, fail, lastErr.c_str()));
    } else {
        App::Get().SetStatus(Format(L"已结束 %u 个占用进程", ok));
    }
    ReanalyzeIndices(rows, true);
}

void FileToolView::ClearAttributesForSelection(const std::vector<size_t>& rows) {
    unsigned ok = 0;
    unsigned fail = 0;
    std::wstring lastErr;
    for (size_t r : rows) {
        if (r >= items_.size()) continue;
        const Status st = sys::ClearFileAttributes(items_[r].path);
        if (st.Ok()) {
            ++ok;
        } else {
            ++fail;
            lastErr = st.Message();
        }
    }
    if (fail > 0) {
        App::ShowError(hwnd_, L"清除文件属性",
                       Format(L"成功 %u 个，失败 %u 个。\r\n最后错误: %ls", ok, fail, lastErr.c_str()));
    } else {
        App::Get().SetStatus(Format(L"已清除 %u 个文件的只读/隐藏/系统属性", ok));
    }
    ReanalyzeIndices(rows, false);
}

void FileToolView::ForceDeleteSelection(const std::vector<size_t>& rows) {
    std::vector<std::wstring> paths;
    std::wstring preview;
    for (size_t r : rows) {
        if (r >= items_.size()) continue;
        paths.push_back(items_[r].path);
        if (paths.size() <= 8) {
            preview += L"  • " + items_[r].path + L"\r\n";
        }
    }
    if (paths.empty()) {
        return;
    }
    if (paths.size() > 8) {
        preview += Format(L"  … 以及另外 %u 项\r\n", static_cast<unsigned>(paths.size() - 8));
    }
    const std::wstring msg =
        L"确定要永久强制删除以下文件吗？（不经过回收站，如被占用将尝试关闭占用句柄与 POSIX 强制删除）\r\n\r\n" + preview;
    if (!App::Confirm(hwnd_, msg, L"强制删除文件")) {
        return;
    }

    App::Get().SetStatus(L"正在执行强制删除…");
    struct Result { std::wstring path; Status status; std::wstring method; };
    auto results = std::make_shared<std::vector<Result>>();
    RunAsync(
        [paths, results](CancellationToken& cancel) {
            for (const auto& p : paths) {
                std::wstring method;
                const Status st = sys::ForceDeleteFile(p, /*closeHandlesFirst=*/true, method, cancel);
                results->push_back({p, st, std::move(method)});
            }
        },
        [this, results, rows] {
            unsigned ok = 0;
            std::vector<std::wstring> failedPaths;
            std::wstring summary;
            for (const auto& r : *results) {
                if (r.status.Ok()) {
                    ++ok;
                    summary += Format(L"✓ %ls（%ls）\r\n", r.path.c_str(), r.method.c_str());
                } else {
                    failedPaths.push_back(r.path);
                    summary += Format(L"✗ %ls：%ls\r\n", r.path.c_str(), r.status.Message().c_str());
                }
            }
            if (!failedPaths.empty()) {
                const std::wstring prompt =
                    summary + L"\r\n是否将删除失败的文件加入「重启时删除」队列（需要管理员权限）？";
                if (App::Confirm(hwnd_, prompt, L"部分文件删除失败")) {
                    unsigned queued = 0;
                    std::wstring err;
                    for (const auto& p : failedPaths) {
                        const Status st = sys::ScheduleDeleteOnReboot(p);
                        if (st.Ok()) {
                            ++queued;
                        } else {
                            err = st.Message();
                        }
                    }
                    if (queued < failedPaths.size()) {
                        App::ShowError(hwnd_, L"重启时删除",
                                       Format(L"已加入 %u / %u 项。错误: %ls",
                                              queued, static_cast<unsigned>(failedPaths.size()), err.c_str()));
                    } else {
                        App::Get().SetStatus(Format(L"已将 %u 个文件加入重启待删队列", queued));
                    }
                }
            } else {
                App::Get().SetStatus(Format(L"成功强制删除 %u 个文件", ok));
            }
            ReanalyzeIndices(rows, false);
        });
}

void FileToolView::ScheduleRebootDeleteSelection(const std::vector<size_t>& rows) {
    std::vector<std::wstring> paths;
    for (size_t r : rows) {
        if (r < items_.size()) {
            paths.push_back(items_[r].path);
        }
    }
    if (paths.empty()) {
        return;
    }
    const std::wstring msg = Format(L"确定要将 %u 个文件安排在下次重启时删除吗？（写入 PendingFileRenameOperations，需要管理员权限）",
                                    static_cast<unsigned>(paths.size()));
    if (!App::Confirm(hwnd_, msg, L"安排重启时删除")) {
        return;
    }
    unsigned ok = 0;
    unsigned fail = 0;
    std::wstring lastErr;
    for (const auto& p : paths) {
        const Status st = sys::ScheduleDeleteOnReboot(p);
        if (st.Ok()) {
            ++ok;
        } else {
            ++fail;
            lastErr = st.Message();
        }
    }
    if (fail > 0) {
        App::ShowError(hwnd_, L"安排重启时删除",
                       Format(L"成功 %u 项，失败 %u 项。\r\n最后错误: %ls", ok, fail, lastErr.c_str()));
    } else {
        App::Get().SetStatus(Format(L"已将 %u 个文件加入重启待删队列", ok));
    }
    ReanalyzeIndices(rows, false);
}

void FileToolView::ComputeHashesForSelection(const std::vector<size_t>& rows) {
    std::vector<std::wstring> paths;
    for (size_t r : rows) {
        if (r < items_.size() && items_[r].exists && !items_[r].isDirectory) {
            paths.push_back(items_[r].path);
        }
    }
    if (paths.empty()) {
        return;
    }
    App::Get().SetStatus(Format(L"正在计算 %u 个文件的 MD5 / SHA-1 / SHA-256…", static_cast<unsigned>(paths.size())));
    auto computed = std::make_shared<std::vector<std::pair<std::wstring, sys::FileHashes>>>();
    RunAsync(
        [paths, computed](CancellationToken& cancel) {
            for (const auto& p : paths) {
                if (cancel.Cancelled()) break;
                sys::FileHashes h;
                if (sys::ComputeFileHashes(p, h).Ok()) {
                    computed->emplace_back(p, std::move(h));
                }
            }
        },
        [this, computed] {
            for (const auto& pair : *computed) {
                for (auto& item : items_) {
                    if (IEquals(item.path, pair.first)) {
                        item.md5 = pair.second.md5;
                        item.sha1 = pair.second.sha1;
                        item.sha256 = pair.second.sha256;
                        item.hashNote.clear();
                    }
                }
            }
            list_.SetModel(std::make_shared<FileModel>(items_));
            OnSelection(list_.SelectedRows());
            App::Get().SetStatus(Format(L"已完成 %u 个文件的哈希计算", static_cast<unsigned>(computed->size())));
        });
}

void FileToolView::RemoveSelection(const std::vector<size_t>& rows) {
    if (rows.empty()) {
        return;
    }
    std::vector<size_t> sorted = rows;
    std::sort(sorted.begin(), sorted.end(), std::greater<size_t>());
    for (size_t r : sorted) {
        if (r < items_.size()) {
            items_.erase(items_.begin() + static_cast<ptrdiff_t>(r));
        }
    }
    list_.SetModel(std::make_shared<FileModel>(items_));
    OnSelection(list_.SelectedRows());
    UpdateChrome();
}

void FileToolView::ClearAll() {
    items_.clear();
    list_.SetModel(std::make_shared<FileModel>(items_));
    App::Get().ShowDetails(L"");
    UpdateChrome();
}

void FileToolSelfTest(std::wstring& report) {
    const ULONGLONG t0 = GetTickCount64();
    wchar_t tempDir[MAX_PATH];
    const DWORD dirLen = GetTempPathW(_countof(tempDir), tempDir);
    if (dirLen == 0 || dirLen >= _countof(tempDir)) {
        report += L"[filetools] tempDir failed\r\n";
        return;
    }
    const std::wstring testPath = Format(L"%lsWinHunter_filetool_%u.tmp", tempDir, GetCurrentProcessId());
    // Create the temp file and write a known payload.
    {
        HANDLE raw = CreateFileW(testPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            report += Format(L"[filetools] create failed err=%lu\r\n", GetLastError());
            return;
        }
        const UniqueHandle f(raw);
        const char payload[] = "WinHunterFileToolSelfTestPayload";
        DWORD written = 0;
        WriteFile(f.Get(), payload, sizeof(payload) - 1, &written, nullptr);
    }

    // Hold an open handle WITHOUT FILE_SHARE_DELETE so normal DeleteFile fails and deep scan detects it.
    HANDLE lockHandle = CreateFileW(testPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CancellationToken cancel;
    sys::FileAnalysis analysis;
    const Status analyzeSt = sys::AnalyzeFile(testPath, /*deepHandleScan=*/true, analysis, cancel);

    bool foundSelfRm = false;
    bool foundSelfHandle = false;
    uint64_t detectedHandle = 0;
    const uint32_t selfPid = GetCurrentProcessId();
    for (const auto& l : analysis.lockers) {
        if (l.pid == selfPid) {
            if (l.handleValue != 0) {
                foundSelfHandle = true;
                detectedHandle = l.handleValue;
            } else {
                foundSelfRm = true;
            }
        }
    }

    // Close the lock handle via CloseRemoteHandle (when found) so we test remote handle closure too,
    // without double-closing lockHandle afterward.
    bool closedRemote = false;
    if (foundSelfHandle && detectedHandle == reinterpret_cast<uint64_t>(lockHandle)) {
        if (sys::CloseRemoteHandle(selfPid, detectedHandle).Ok()) {
            closedRemote = true;
            lockHandle = INVALID_HANDLE_VALUE;
        }
    }
    if (lockHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(lockHandle);
        lockHandle = INVALID_HANDLE_VALUE;
    }

    std::wstring delMethod;
    const Status delSt = sys::ForceDeleteFile(testPath, /*closeHandlesFirst=*/false, delMethod, cancel);
    const bool gone = GetFileAttributesW(testPath.c_str()) == INVALID_FILE_ATTRIBUTES;
    if (!gone) {
        DeleteFileW(testPath.c_str());
    }

    const auto pending = sys::QueryPendingRebootDeletes();
    const ULONGLONG elapsed = GetTickCount64() - t0;
    report += Format(L"[filetools] analyze=%ls hash=%u lockers=%u selfRm=%u selfHandle=%u closedRemote=%u delete=%ls(%ls) gone=%u pending=%u time=%llums\r\n",
                     analyzeSt.Ok() ? L"ok" : analyzeSt.Hex().c_str(),
                     analysis.sha256.size() == 64 ? 1u : 0u,
                     static_cast<unsigned>(analysis.lockers.size()),
                     foundSelfRm ? 1u : 0u,
                     foundSelfHandle ? 1u : 0u,
                     closedRemote ? 1u : 0u,
                     delSt.Ok() ? L"ok" : delSt.Hex().c_str(),
                     delMethod.c_str(),
                     gone ? 1u : 0u,
                     static_cast<unsigned>(pending.size()),
                     elapsed);
}

}  // namespace wh::views
