#include "pch.h"
#include "views/ai_view.h"

#include <imm.h>
#include <ole2.h>
#include <richedit.h>
#include <richole.h>

#include "app.h"
#include "base/log.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/driver_client.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "ui/util.h"
#include "views/ai_dialogs.h"

namespace wh::views {

namespace {

constexpr WORD kIdTranscript = 201;
constexpr WORD kIdInput = 202;
constexpr WORD kIdSend = 203;
constexpr WORD kIdStop = 204;
constexpr WORD kIdNew = 205;
constexpr WORD kIdSettings = 206;
constexpr WORD kIdTools = 207;
constexpr WORD kIdStatus = 208;
constexpr WORD kIdCopy = 301;
constexpr WORD kIdSelectAll = 302;
constexpr WORD kIdCopyAll = 303;
constexpr UINT_PTR kClockTimer = 12;
constexpr size_t kMaxShownChars = 3 * 1024 * 1024;  // transcript text shown at once
constexpr size_t kPreviewLines = 4;                 // result lines shown under a tool call
constexpr size_t kFailureLines = 6;
constexpr size_t kPreviewChars = 240;               // one shown line is cut here
constexpr size_t kMaxMarkdown = 4000;               // longer lines are shown as they are

// The question being typed outlives the page: navigating away and back keeps it.
std::wstring draft;

enum class Ink : uint8_t { Answer, Question, Tool, Result, Failure, Note, Link };

COLORREF ColorOf(Ink ink) noexcept {
    switch (ink) {
    case Ink::Question: return RGB(0x1F, 0x3F, 0x8F);
    case Ink::Tool: return RGB(0x5A, 0x5A, 0x5A);
    case Ink::Result: return RGB(0x44, 0x44, 0x44);
    case Ink::Failure: return RGB(0xB4, 0x1B, 0x1B);
    case Ink::Note: return RGB(0x5F, 0x5F, 0x5F);
    case Ink::Link: return RGB(0x0B, 0x57, 0xD0);
    case Ink::Answer: break;
    }
    return GetSysColor(COLOR_WINDOWTEXT);
}

std::wstring ClipLine(const std::wstring& line, size_t maximum) {
    return line.size() <= maximum ? line : line.substr(0, maximum) + L"…";
}

// The light Markdown models write, as plain text: **emphasis** (its ranges are returned),
// "#" headings, "- " bullets and "---" rules.
std::wstring Render(const std::wstring& text, bool& heading, std::vector<std::pair<LONG, LONG>>& emphasis) {
    heading = false;
    emphasis.clear();
    std::wstring out = text;
    size_t marks = 0;
    while (marks < out.size() && out[marks] == L'#') {
        ++marks;
    }
    if (marks > 0 && marks <= 6 && marks < out.size() && out[marks] == L' ') {
        out.erase(0, marks + 1);
        heading = true;
    }
    if (out.size() >= 2 && (out[0] == L'-' || out[0] == L'*') && out[1] == L' ') {
        out[0] = L'\x2022';  // a bullet
    }
    bool rule = out.size() >= 3;
    for (const wchar_t c : out) {
        rule = rule && (c == L'-' || c == L'*' || c == L'_');
    }
    if (rule) {
        heading = true;
        return std::wstring(12, L'\x2015');
    }
    if (out.size() > kMaxMarkdown) {
        return out;
    }
    std::wstring plain;
    plain.reserve(out.size());
    for (size_t i = 0; i < out.size();) {
        if (i + 1 < out.size() && out[i] == L'*' && out[i + 1] == L'*') {
            const size_t close = out.find(L"**", i + 2);
            if (close != std::wstring::npos) {
                const size_t begin = plain.size();
                plain.append(out, i + 2, close - i - 2);
                emphasis.emplace_back(static_cast<LONG>(begin), static_cast<LONG>(plain.size()));
                i = close + 2;
                continue;
            }
            i += 2;  // a marker without an end: still streaming, or a stray one
            continue;
        }
        plain.push_back(out[i++]);
    }
    return plain;
}

// RichEdit reports clicks on marked text (EN_LINK) only to a host that gave it an OLE
// callback. Nothing of OLE is used here, so everything else is refused.
class LinkCallback final : public IRichEditOleCallback {
public:
    static IRichEditOleCallback& Instance() {
        static LinkCallback callback;
        return callback;
    }

    IFACEMETHODIMP QueryInterface(REFIID id, void** object) override {
        if (IsEqualIID(id, IID_IUnknown) || IsEqualIID(id, IID_IRichEditOleCallback)) {
            *object = static_cast<IRichEditOleCallback*>(this);
            return S_OK;
        }
        *object = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return 1; }  // one instance for the whole process
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP GetNewStorage(IStorage**) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetInPlaceContext(IOleInPlaceFrame**, IOleInPlaceUIWindow**, OLEINPLACEFRAMEINFO*) override { return E_NOTIMPL; }
    IFACEMETHODIMP ShowContainerUI(BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP QueryInsertObject(CLSID*, IStorage*, LONG) override { return E_NOTIMPL; }
    IFACEMETHODIMP DeleteObject(IOleObject*) override { return E_NOTIMPL; }
    IFACEMETHODIMP QueryAcceptData(IDataObject*, CLIPFORMAT*, DWORD, BOOL, HGLOBAL) override { return E_NOTIMPL; }
    IFACEMETHODIMP ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetClipboardData(CHARRANGE*, DWORD, IDataObject**) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetDragDropEffect(BOOL, DWORD, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetContextMenu(WORD, IOleObject*, CHARRANGE*, HMENU*) override { return E_NOTIMPL; }
};

// RichEdit 4.1 ships with Windows since XP; the older DLL stands in where it is missing.
const wchar_t* RichEditClass() {
    struct Candidate {
        const wchar_t* library;
        const wchar_t* windowClass;
    };
    static const Candidate candidates[] = {
        {L"Msftedit.dll", L"RICHEDIT50W"}, {L"Riched20.dll", L"RICHEDIT50W"}, {L"Riched20.dll", L"RICHEDIT20W"}};
    for (const Candidate& candidate : candidates) {
        if (GetModuleHandleW(candidate.library) != nullptr || LoadLibraryW(candidate.library) != nullptr) {
            return candidate.windowClass;
        }
    }
    return nullptr;
}

}  // namespace

struct ChatLink {
    LONG begin = 0;
    LONG end = 0;
    size_t target = 0;
};

// The transcript window. Text is only ever appended at the end; the paragraph the model is
// writing is replaced with every piece, so finished Markdown is rendered as it arrives.
class AiChatBox final {
public:
    AiChatBox() = default;
    AiChatBox(const AiChatBox&) = delete;
    AiChatBox& operator=(const AiChatBox&) = delete;

    ~AiChatBox() {
        if (box_ != nullptr) {
            RemoveWindowSubclass(box_, &AiChatBox::Proc, 1);
        }
    }

    // Returns false when no control could be created; every other member is then a no-op.
    bool Create(HWND parent, WORD id) {
        const DWORD style = WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL;
        const wchar_t* rich = RichEditClass();
        if (rich != nullptr) {
            box_ = CreateWindowExW(WS_EX_CLIENTEDGE, rich, L"", style, 0, 0, 10, 10, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                   ui::Instance(), nullptr);
        }
        if (box_ == nullptr) {  // without a RichEdit the transcript is plain text
            box_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", style, 0, 0, 10, 10, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                   ui::Instance(), nullptr);
            if (box_ == nullptr) {
                return false;
            }
            mark_ = L"\r\n";
        } else {
            rich_ = true;
            mark_ = L"\r";
            SendMessageW(box_, EM_SETEVENTMASK, 0, ENM_LINK);
            SendMessageW(box_, EM_AUTOURLDETECT, FALSE, 0);
            SendMessageW(box_, EM_SETOLECALLBACK, 0, reinterpret_cast<LPARAM>(&LinkCallback::Instance()));
        }
        SendMessageW(box_, WM_SETFONT, reinterpret_cast<WPARAM>(ui::UiFont()), FALSE);
        SendMessageW(box_, EM_SETLIMITTEXT, 64 * 1024 * 1024, 0);
        SetWindowSubclass(box_, &AiChatBox::Proc, 1, reinterpret_cast<DWORD_PTR>(this));
        return true;
    }

    HWND hwnd() const noexcept { return box_; }
    // Length of the text in the control, as this class counts it (paragraph marks included).
    LONG Length() const noexcept { return end_; }
    // The whole text; paragraph marks are single '\r'.
    std::wstring Text() const {
        const int length = GetWindowTextLengthW(box_);
        std::wstring text(static_cast<size_t>(length) + 1, L'\0');
        text.resize(static_cast<size_t>(SendMessageW(box_, WM_GETTEXT, length + 1, reinterpret_cast<LPARAM>(text.data()))));
        size_t carriage = text.find(L"\r\n");
        while (carriage != std::wstring::npos) {
            text.erase(carriage + 1, 1);
            carriage = text.find(L"\r\n", carriage);
        }
        return text;
    }
    std::vector<ChatLink> Links() const { return links_; }

    void Clear() {
        SetWindowTextW(box_, L"");
        end_ = 0;
        tailStart_ = 0;
        tailLength_ = 0;
        tail_.clear();
        open_ = false;
        links_.clear();
        endKnown_ = false;
        following_ = true;
    }

    // Text in one style at the end of the transcript; returns where it starts.
    LONG Put(const std::wstring& text, Ink ink) {
        if (open_) {
            EndAnswer();  // what the model wrote ends where something else begins
        }
        const bool keep = Before(end_);
        Redraw(!keep);
        const LONG begin = end_;
        if (!text.empty()) {
            Select(end_, end_);
            SendMessageW(box_, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(text.c_str()));
            end_ += static_cast<LONG>(text.size());
            Format(begin, end_, ink, false);
        }
        After(keep);
        return begin;
    }

    // The text written since MarkLink() is a link to entry 'target' of the page's list.
    void MarkLink() { linkFrom_ = end_; }
    void Link(size_t target) {
        if (end_ > linkFrom_) {
            links_.push_back({linkFrom_, end_, target});
            Format(linkFrom_, end_, Ink::Link, false);
        }
    }

    void EndLine() { Newline(); }

    // The model's text as it streams in.
    void AppendAnswer(const std::wstring& delta) {
        size_t begin = 0;
        while (begin < delta.size()) {
            if (!open_) {
                tailStart_ = end_;
                tailLength_ = 0;
                tail_.clear();
                open_ = true;
            }
            const size_t newline = delta.find(L'\n', begin);
            if (newline == std::wstring::npos) {
                tail_.append(delta, begin, delta.size() - begin);
                WriteTail();
                return;
            }
            tail_.append(delta, begin, newline - begin);
            WriteTail();
            Newline();  // the paragraph is complete
            open_ = false;
            begin = newline + 1;
        }
    }

    // Ends the paragraph being written; returns false when none was open.
    bool EndAnswer() {
        if (!open_) {
            return false;
        }
        Newline();
        open_ = false;
        return true;
    }

    // Follows the end of the text from now on.
    void ScrollToEnd() {
        FollowCaret();
        following_ = true;
    }

    void Redraw(bool on) {
        SendMessageW(box_, WM_SETREDRAW, on ? TRUE : FALSE, 0);
        if (on) {
            InvalidateRect(box_, nullptr, TRUE);
        }
    }

    // True when the end of the text is in view. The scroll bar and the wheel stop a few pixels
    // short of where the caret goes, so "at the end" is within a line of it.
    bool AtBottom() {
        if (!rich_) {
            return true;  // the plain edit control always follows
        }
        POINT current{};
        GetScroll(current);
        if (!endKnown_ || (endStale_ && current.y >= endScroll_.y - slack_)) {
            MeasureEnd();  // where the end is now
        }
        return current.y >= endScroll_.y - slack_;
    }

    // Moves the view up by 'pixels', as a reader does with the wheel.
    void ScrollUp(int pixels) {
        POINT position{};
        GetScroll(position);
        position.y = (std::max)(0L, position.y - pixels);
        SetScroll(position);
    }

    long ScrollY() const {
        POINT position{};
        GetScroll(position);
        return position.y;
    }

    bool OnLink(NMHDR* header) {
        const auto* link = reinterpret_cast<const ENLINK*>(header);
        if (link->msg != WM_LBUTTONDOWN) {
            return false;
        }
        for (const ChatLink& known : links_) {
            if (known.begin == link->chrg.cpMin && known.end == link->chrg.cpMax) {
                onLink(known.target);
                return true;
            }
        }
        return false;
    }

    std::function<void(size_t)> onLink;
    std::function<void(POINT)> onContextMenu;

private:
    static LRESULT CALLBACK Proc(HWND box, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR reference) {
        auto* self = reinterpret_cast<AiChatBox*>(reference);
        switch (message) {
        case WM_UNDO:
            return 0;  // the transcript is a record, not an editing session
        case WM_CONTEXTMENU:
            if (self->onContextMenu) {
                POINT position{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
                self->onContextMenu(position);
                return 0;
            }
            break;
        case WM_KEYDOWN:
            if (wParam == 'A' && (GetKeyState(VK_CONTROL) & 0x8000) != 0) {
                SendMessageW(box, EM_SETSEL, 0, -1);  // the control only does this itself since Windows 8.1
                return 0;
            }
            break;
        case WM_CHAR:
            if (wParam == 1) {
                return 0;  // Ctrl+A would otherwise be a control character
            }
            break;
        case WM_SIZE: {
            const LRESULT result = DefSubclassProc(box, message, wParam, lParam);
            self->Resized();
            return result;
        }
        default:
            break;
        }
        return DefSubclassProc(box, message, wParam, lParam);
    }

    void GetScroll(POINT& position) const { SendMessageW(box_, EM_GETSCROLLPOS, 0, reinterpret_cast<LPARAM>(&position)); }

    void SetScroll(const POINT& position) const { SendMessageW(box_, EM_SETSCROLLPOS, 0, reinterpret_cast<LPARAM>(&position)); }

    // Scrolls the caret into view at the end of the text and reads where that is.
    void FollowCaret() {
        Select(end_, end_);
        SendMessageW(box_, EM_SCROLLCARET, 0, 0);
        GetScroll(endScroll_);
        endKnown_ = true;
        endStale_ = false;
    }

    void Select(LONG begin, LONG end) const {
        SendMessageW(box_, EM_SETSEL, static_cast<WPARAM>(begin), static_cast<LPARAM>(end));
    }

    // Before a change at 'from'. Returns true when the reader is not at the end of the text:
    // the view then stays where it is (and the position is remembered for After()). What the
    // reader selected further up is remembered too.
    bool Before(LONG from) {
        if (rich_ && from > 0) {
            SendMessageW(box_, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&selection_));
            selectionKept_ = selection_.cpMin != selection_.cpMax && selection_.cpMax <= from;
        }
        const bool keep = rich_ && !AtBottom();
        if (keep) {
            GetScroll(scroll_);
        }
        return keep;
    }

    void After(bool keep) {
        following_ = !keep;
        if (!keep) {
            ScrollToEnd();  // follow the end
            return;
        }
        // The text went in below the view. The view stays where it is, and what the reader
        // selected stays selected; otherwise the caret goes to the first visible line.
        endStale_ = true;
        SetScroll(scroll_);
        if (selectionKept_) {
            selectionKept_ = false;
            SendMessageW(box_, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&selection_));
        } else {
            ParkCaret();
        }
        Redraw(true);
        SetScroll(scroll_);  // showing a selection, or the caret, moves the view to it
    }

    // Where the end of the text is: the view goes there and back without redrawing. The
    // selection is shown again on the way, because showing one scrolls too.
    void MeasureEnd() {
        Redraw(false);
        POINT current{};
        GetScroll(current);
        CHARRANGE selection{};
        SendMessageW(box_, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&selection));
        const POINT top{0, 0};
        SetScroll(top);  // so that following the caret has to move the view
        FollowCaret();
        slack_ = LineHeight() + 2;
        SendMessageW(box_, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&selection));
        SetScroll(current);
        Redraw(true);
    }

    // Height of a line, from where two consecutive lines begin.
    long LineHeight() const {
        const LRESULT top = SendMessageW(box_, EM_GETFIRSTVISIBLELINE, 0, 0);
        const LRESULT next = SendMessageW(box_, EM_LINEINDEX, static_cast<WPARAM>(top + 1), 0);
        POINTL first{};
        POINTL second{};
        SendMessageW(box_, EM_POSFROMCHAR, reinterpret_cast<WPARAM>(&first),
                     static_cast<LPARAM>(SendMessageW(box_, EM_LINEINDEX, static_cast<WPARAM>(top), 0)));
        if (next >= 0) {
            SendMessageW(box_, EM_POSFROMCHAR, reinterpret_cast<WPARAM>(&second), static_cast<LPARAM>(next));
        }
        return next >= 0 && second.y > first.y ? second.y - first.y : 20;
    }

    // The caret on the first visible line, which is in view: nothing needs to scroll to it.
    void ParkCaret() {
        const LRESULT line = SendMessageW(box_, EM_GETFIRSTVISIBLELINE, 0, 0);
        CHARRANGE caret{};
        caret.cpMin = caret.cpMax = line >= 0 ? static_cast<LONG>(SendMessageW(box_, EM_LINEINDEX, static_cast<WPARAM>(line), 0)) : -1;
        if (caret.cpMin >= 0) {
            SendMessageW(box_, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&caret));
        }
    }

    // The control was resized: the end of the text moved.
    void Resized() {
        if (!rich_) {
            return;
        }
        endKnown_ = false;
        AtBottom();  // finds the end again
        if (following_) {
            POINT bottom{};
            GetScroll(bottom);
            bottom.y = endScroll_.y;
            SetScroll(bottom);
        }
    }

    void Newline() {
        const bool keep = Before(end_);
        Redraw(!keep);  // the new line below the view must not flash by
        Select(end_, end_);
        SendMessageW(box_, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(mark_.c_str()));
        end_ += static_cast<LONG>(mark_.size());
        After(keep);
    }

    void WriteTail() {
        const bool keep = Before(tailStart_);
        Redraw(!keep);
        bool heading = false;
        std::vector<std::pair<LONG, LONG>> emphasis;
        const std::wstring text = Render(tail_, heading, emphasis);
        Select(tailStart_, tailStart_ + tailLength_);
        SendMessageW(box_, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(text.c_str()));
        tailLength_ = static_cast<LONG>(text.size());
        end_ = tailStart_ + tailLength_;
        Format(tailStart_, end_, Ink::Answer, heading);
        for (const auto& range : emphasis) {
            Format(tailStart_ + range.first, tailStart_ + range.second, Ink::Answer, true);
        }
        After(keep);
    }

    void Format(LONG begin, LONG end, Ink ink, bool bold) const {
        if (!rich_ || end <= begin) {
            return;
        }
        CHARFORMAT2W format;
        ZeroMemory(&format, sizeof(format));
        format.cbSize = sizeof(format);
        format.dwMask = CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_COLOR | CFM_LINK;
        format.dwEffects = (bold ? CFE_BOLD : 0) | (ink == Ink::Note ? CFE_ITALIC : 0) | (ink == Ink::Link ? CFE_LINK | CFE_UNDERLINE : 0);
        format.crTextColor = ColorOf(ink);
        Select(begin, end);
        SendMessageW(box_, EM_SETCHARFORMAT, SCF_SELECTION, reinterpret_cast<LPARAM>(&format));
    }

    HWND box_ = nullptr;
    std::wstring mark_ = L"\r";
    CHARRANGE selection_{0, 0};
    POINT scroll_{0, 0};        // where the reader is while text is appended below
    POINT endScroll_{0, 0};           // scroll position of the end of the text, when endKnown_
    LONG slack_ = 20;           // how close to the end "at the end" is
    bool rich_ = false;
    bool open_ = false;         // the paragraph being streamed is in the control and gets replaced
    bool selectionKept_ = false;  // the user's selection lies before the change and is restored
    bool endKnown_ = false;        // end_ was measured for the text as it is
    bool endStale_ = false;        // text went in below the view since the end was measured
    bool following_ = true;        // the view is at the end of the text
    LONG end_ = 0;              // length of the text in the control
    LONG tailStart_ = 0;        // where the streaming paragraph starts
    LONG tailLength_ = 0;
    LONG linkFrom_ = 0;         // where the text of the next link starts
    std::wstring tail_;
    std::vector<ChatLink> links_;
};

namespace {

bool ImeComposing(HWND input) {
    const HIMC context = ImmGetContext(input);
    if (context == nullptr) {
        return false;
    }
    const LONG composing = ImmGetCompositionStringW(context, GCS_COMPSTR, nullptr, 0);
    ImmReleaseContext(input, context);
    return composing > 0;
}

std::wstring ControlText(HWND control) {
    const int length = GetWindowTextLengthW(control);
    std::wstring text(static_cast<size_t>(length) + 1, L'\0');
    text.resize(static_cast<size_t>(GetWindowTextW(control, text.data(), length + 1)));
    return text;
}

HWND MakeButton(HWND parent, const wchar_t* text, WORD id) {
    const HWND button = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 0, 0, 10, 10, parent,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ui::Instance(), nullptr);
    ui::StyleButton(button);
    return button;
}

}  // namespace

// Defined here, where the transcript window is a complete type.
AiAssistantView::AiAssistantView() = default;

AiAssistantView::~AiAssistantView() {
    // The assistant calls into the observer from tasks that may still be queued.
    AiAssistant::Get().SetObserver({});
}

void AiAssistantView::OnCreated() {
    box_ = std::make_unique<AiChatBox>();
    box_->Create(hwnd_, kIdTranscript);
    Track(this, box_->hwnd());
    box_->onLink = [this](size_t index) { OpenLink(index); };
    box_->onContextMenu = [this](POINT position) { OnContextMenu(position, box_->hwnd()); };

    input_ = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", draft.c_str(),
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | ES_NOHIDESEL, 0, 0,
                             10, 10, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdInput)), ui::Instance(), nullptr);
    SendMessageW(input_, EM_SETLIMITTEXT, 32000, 0);
    SetWindowSubclass(input_, &AiAssistantView::InputProc, 1, reinterpret_cast<DWORD_PTR>(this));

    sendButton_ = MakeButton(hwnd_, L"发送", kIdSend);
    stopButton_ = MakeButton(hwnd_, L"停止", kIdStop);
    newButton_ = MakeButton(hwnd_, L"新建对话", kIdNew);
    settingsButton_ = MakeButton(hwnd_, L"模型设置…", kIdSettings);
    toolsButton_ = MakeButton(hwnd_, L"工具详情", kIdTools);
    statusLabel_ = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS | SS_CENTERIMAGE, 0, 0, 10, 10, hwnd_,
                                   reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdStatus)), ui::Instance(), nullptr);
    ui::StyleEdit(statusLabel_);
    for (const HWND button : {sendButton_, stopButton_, newButton_, settingsButton_, toolsButton_}) {
        Track(this, button);
    }
    SetFocusTarget(input_);

    AiAssistant& assistant = AiAssistant::Get();
    assistant.Welcome();
    AiAssistant::Observer observer;
    observer.changed = [this] { OnChanged(); };
    // The dialog is owned by the main window: the page cannot be navigated away from under it.
    observer.confirm = [this](const AiActionRequest& request) { return ShowAiActionDialog(Root(), request); };
    assistant.SetObserver(std::move(observer));
    (void)assistant.TakeEntries();
    configured_ = assistant.Configured();
    Rebuild();
    UpdateState();
    ShowStatus();
}

void AiAssistantView::OnDestroyed() {
    AiAssistant::Get().SetObserver({});
    if (input_ != nullptr) {
        RemoveWindowSubclass(input_, &AiAssistantView::InputProc, 1);
        draft = ControlText(input_);  // the unfinished question
    }
    KillTimer(hwnd_, kClockTimer);
    ui::View::OnDestroyed();
}

HWND AiAssistantView::Root() const noexcept {
    const HWND root = GetAncestor(hwnd_, GA_ROOT);
    return root != nullptr ? root : hwnd_;
}

void AiAssistantView::OnLayout(int width, int height) {
    const int margin = Scale(8);
    const int gap = Scale(6);
    const int barHeight = Scale(26);
    const int inputHeight = Scale(64);
    const int sendWidth = Scale(84);
    const int textHeight = (std::max)(Scale(60), height - 2 * margin - 2 * gap - barHeight - inputHeight);
    Move(box_->hwnd(), margin, margin, width - 2 * margin, textHeight);
    const int barTop = margin + textHeight + gap;
    int x = margin;
    Move(settingsButton_, x, barTop, Scale(100), barHeight);
    x += Scale(100) + gap;
    Move(toolsButton_, x, barTop, Scale(88), barHeight);
    x += Scale(88) + gap;
    Move(newButton_, x, barTop, Scale(96), barHeight);
    x += Scale(96) + gap;
    Move(statusLabel_, x, barTop, (std::max)(0, width - margin - x), barHeight);
    const int inputTop = barTop + barHeight + gap;
    Move(input_, margin, inputTop, (std::max)(0, width - 2 * margin - gap - sendWidth), inputHeight);
    const int half = (inputHeight - Scale(4)) / 2;
    Move(sendButton_, width - margin - sendWidth, inputTop, sendWidth, half);
    Move(stopButton_, width - margin - sendWidth, inputTop + half + Scale(4), sendWidth, inputHeight - half - Scale(4));
}

void AiAssistantView::Append(const AiEntry& entry) {
    AiChatBox& box = *box_;
    switch (entry.kind) {
    case AiEntryKind::Notice:
    case AiEntryKind::User:
    case AiEntryKind::Error:
        box.Put(entry.kind == AiEntryKind::User ? L"你：" + entry.text : entry.text,
                entry.kind == AiEntryKind::User ? Ink::Question : entry.kind == AiEntryKind::Error ? Ink::Failure : Ink::Note);
        box.EndLine();
        box.EndLine();
        break;
    case AiEntryKind::Assistant:
        box.AppendAnswer(entry.text);
        break;
    case AiEntryKind::ToolCall: {
        const size_t index = details_.size();
        details_.emplace_back(entry.text + L"：调用参数", entry.detail);
        box.Put(L"\x25B8 ", Ink::Tool);  // ▸
        box.MarkLink();
        box.Put(entry.text, Ink::Tool);
        box.Link(index);
        if (!entry.detail.empty()) {
            box.Put(L" " + ClipLine(entry.detail, 400), Ink::Tool);
        }
        box.EndLine();
        break;
    }
    case AiEntryKind::ToolResult: {
        const size_t index = details_.size();
        details_.emplace_back(entry.text + L"：返回结果", entry.detail);
        const Ink ink = entry.failed ? Ink::Failure : Ink::Result;
        const std::vector<std::wstring> lines = Split(entry.detail, L'\n');
        const size_t shown = entry.failed ? kFailureLines : kPreviewLines;
        box.Put(L"\x21B3 " + entry.text, Ink::Tool);  // ↳
        box.Put(entry.failed ? L"：出错 " : Format(L" · %u 行 · %ls 字符", static_cast<unsigned>(lines.size()),
                                                   FormatNumber(static_cast<int64_t>(entry.detail.size())).c_str()),
                ink);
        box.Put(L" ", ink);
        box.MarkLink();
        box.Put(L"查看", ink);
        box.Link(index);
        box.EndLine();
        for (size_t i = 0; i < lines.size() && i < shown; ++i) {
            box.Put(L"    " + ClipLine(lines[i], kPreviewChars), ink);
            box.EndLine();
        }
        if (lines.size() > shown) {
            box.Put(Format(L"    …（共 %u 行）", static_cast<unsigned>(lines.size())), ink);
            box.EndLine();
        }
        box.EndLine();
        break;
    }
    }
}

void AiAssistantView::Rebuild() {
    AiAssistant& assistant = AiAssistant::Get();
    const std::vector<AiEntry> entries = assistant.Transcript();
    details_.clear();
    box_->Redraw(false);
    box_->Clear();
    // A very long conversation shows its recent part; the export has all of it.
    size_t first = 0;
    size_t size = 0;
    for (size_t i = entries.size(); i-- > 0;) {
        size += entries[i].text.size() + entries[i].detail.size();
        if (size > kMaxShownChars) {
            first = i + 1;
            break;
        }
    }
    if (first != 0) {
        box_->Put(L"（对话较长，这里只显示最近的部分；按 Ctrl+E 导出完整记录）", Ink::Note);
        box_->EndLine();
    }
    for (size_t i = first; i < entries.size(); ++i) {
        Append(entries[i]);
    }
    if (!assistant.Busy()) {
        box_->EndAnswer();
    }
    box_->ScrollToEnd();
    box_->Redraw(true);
}

void AiAssistantView::OnChanged() {
    AiAssistant& assistant = AiAssistant::Get();
    const std::vector<AiEntry> entries = assistant.TakeEntries();
    std::wstring answer;  // the pieces of one burst are written together
    for (const AiEntry& entry : entries) {
        if (entry.kind == AiEntryKind::Assistant) {
            answer += entry.text;
            continue;
        }
        if (!answer.empty()) {
            box_->AppendAnswer(answer);
            answer.clear();
        }
        Append(entry);
    }
    if (!answer.empty()) {
        box_->AppendAnswer(answer);
    }
    UpdateState();
}

void AiAssistantView::ShowStatus() {
    AiAssistant& assistant = AiAssistant::Get();
    std::wstring text;
    if (!configured_) {
        text = L"尚未配置模型服务：点击「模型设置」填写 API 地址、Key 和模型";
    } else {
        text = assistant.StatusText();
    }
    SetWindowTextW(statusLabel_, text.c_str());
}

void AiAssistantView::UpdateState() {
    AiAssistant& assistant = AiAssistant::Get();
    const bool busy = assistant.Busy();
    EnableWindow(sendButton_, !busy);
    EnableWindow(stopButton_, busy);
    EnableWindow(newButton_, !busy);
    if (busy != busyShown_) {
        busyShown_ = busy;
        if (busy) {
            SetTimer(hwnd_, kClockTimer, 1000, nullptr);
        } else {
            KillTimer(hwnd_, kClockTimer);
            if (box_->EndAnswer()) {
                box_->EndLine();
            }
            // Tools may have loaded or unloaded the kernel driver.
            App::Get().SetDriverStatus(sys::DriverClient::Get().StatusBadge());
        }
        configured_ = assistant.Configured();
    }
    ShowStatus();
}

void AiAssistantView::Refresh() {
    configured_ = AiAssistant::Get().Configured();
    Rebuild();
    UpdateState();
}

void AiAssistantView::Send() {
    AiAssistant& assistant = AiAssistant::Get();
    if (assistant.Busy()) {
        return;
    }
    const std::wstring question = Trim(ControlText(input_));
    if (question.empty()) {
        return;
    }
    configured_ = assistant.Configured();
    if (!configured_ && !ShowAiSettingsDialog(Root())) {
        ShowStatus();
        return;
    }
    configured_ = assistant.Configured();
    draft.clear();
    SetWindowTextW(input_, L"");
    assistant.Send(question);
    OnChanged();  // the user's message shows at once; the answer arrives through the observer
}

void AiAssistantView::NewConversation() {
    AiAssistant& assistant = AiAssistant::Get();
    if (assistant.Busy()) {
        return;
    }
    bool asked = false;
    for (const AiEntry& entry : assistant.Transcript()) {
        asked = asked || entry.kind == AiEntryKind::User;
    }
    if (!asked || App::Get().Confirm(Root(), L"清空当前对话并开始新的对话？", L"新建对话")) {
        assistant.NewConversation();
        assistant.Welcome();
        OnChanged();
        SetFocus(input_);
    }
}

void AiAssistantView::OpenLink(size_t index) {
    if (index < details_.size()) {
        ui::ShowTextView(Root(), details_[index].first, details_[index].second);
    }
}

void AiAssistantView::ShowToolDetails() {
    std::wstring text;
    unsigned number = 0;
    for (const AiEntry& entry : AiAssistant::Get().Transcript()) {
        if (entry.kind == AiEntryKind::ToolCall) {
            text += Format(L"[%u] 调用 %ls\n%ls\n\n", ++number, entry.text.c_str(), entry.detail.c_str());
        } else if (entry.kind == AiEntryKind::ToolResult) {
            text += Format(L"[%u] %ls %ls 返回：\n%ls\n\n", number, entry.failed ? L"（出错）" : L"", entry.text.c_str(), entry.detail.c_str());
        }
    }
    if (text.empty()) {
        text = L"本次对话中还没有调用过工具。\n\n模型可以调用的只读工具：\n";
        for (const ToolDefinition& tool : AiTools()) {
            text += Format(L"- %ls：%ls\n", tool.name.c_str(), tool.description.c_str());
        }
    }
    ui::ShowTextView(Root(), L"AI 助手：工具调用详情", text);
}

void AiAssistantView::Navigate(const std::wstring& argument) {
    if (!argument.empty()) {
        draft = argument;
        SetWindowTextW(input_, argument.c_str());
    }
    SetFocus(input_);
}

std::wstring AiAssistantView::ExportText() {
    // Tabs would turn a CSV export into columns.
    std::wstring text = AiAssistant::Get().TranscriptText();
    std::replace(text.begin(), text.end(), L'\t', L' ');
    return text;
}

bool AiAssistantView::HandleCommand(int id) {
    if (id == ID_AI_ASSISTANT || id == ID_FOCUS_FILTER) {
        Navigate(std::wstring());
        return true;
    }
    return false;
}

bool AiAssistantView::KeepKey(const MSG& message) {
    if (message.message != WM_KEYDOWN || message.hwnd == nullptr || !IsChild(hwnd_, message.hwnd)) {
        return false;
    }
    const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
    const bool control = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    if (message.wParam == VK_ESCAPE && !shift && !control) {
        // Esc stops the running turn; otherwise it returns to the input box.
        if (AiAssistant::Get().Busy()) {
            AiAssistant::Get().Stop();
        } else {
            SetFocus(input_);
        }
        return true;
    }
    return false;
}

LRESULT AiAssistantView::HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) {
    if (message == WM_TIMER && wParam == kClockTimer) {
        ShowStatus();  // the running time of the turn
        handled = true;
        return 0;
    }
    return ui::View::HandleMessage(message, wParam, lParam, handled);
}

LRESULT AiAssistantView::OnNotify(NMHDR* header, bool& handled) {
    if (header->hwndFrom == box_->hwnd() && header->code == EN_LINK) {
        handled = true;
        box_->OnLink(header);
        return 1;
    }
    return 0;
}

bool AiAssistantView::OnCommand(WORD id, WORD notification, HWND) {
    if (notification != BN_CLICKED) {
        return false;
    }
    switch (id) {
    case kIdSend: Send(); return true;
    case kIdStop: AiAssistant::Get().Stop(); return true;
    case kIdNew: NewConversation(); return true;
    case kIdSettings:
        ShowAiSettingsDialog(Root());
        configured_ = AiAssistant::Get().Configured();
        ShowStatus();
        return true;
    case kIdTools: ShowToolDetails(); return true;
    default: return false;
    }
}

void AiAssistantView::OnContextMenu(POINT position, HWND control) {
    if (control != box_->hwnd()) {
        return;
    }
    if (position.x == -1 && position.y == -1) {
        GetCursorPos(&position);
    }
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, kIdCopy, L"复制\tCtrl+C");
    AppendMenuW(menu, MF_STRING, kIdSelectAll, L"全选\tCtrl+A");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kIdCopyAll, L"复制全部对话");
    SetForegroundWindow(hwnd_);
    const int command =
        TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_LEFTALIGN, position.x, position.y, hwnd_, nullptr);
    DestroyMenu(menu);
    if (command == kIdCopy) {
        SendMessageW(box_->hwnd(), WM_COPY, 0, 0);
    } else if (command == kIdSelectAll) {
        SendMessageW(box_->hwnd(), EM_SETSEL, 0, -1);
    } else if (command == kIdCopyAll) {
        ui::CopyTextToClipboard(hwnd_, AiAssistant::Get().TranscriptText());
    }
}

LRESULT CALLBACK AiAssistantView::InputProc(HWND input, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR reference) {
    auto* self = reinterpret_cast<AiAssistantView*>(reference);
    if (message == WM_KEYDOWN) {
        if (wParam == VK_RETURN && (GetKeyState(VK_SHIFT) & 0x8000) == 0 && !ImeComposing(input)) {
            self->swallowEnter_ = true;  // the character of this key would start a new line
            self->Send();
            return 0;
        }
        self->swallowEnter_ = false;
    } else if (message == WM_CHAR && wParam == L'\r' && self->swallowEnter_) {
        self->swallowEnter_ = false;
        return 0;
    }
    return DefSubclassProc(input, message, wParam, lParam);
}

// ---- self-test ------------------------------------------------------------------------------

namespace {

// Lets windows create themselves, paint and process what was posted to them.
void PumpFor(DWORD milliseconds) {
    const ULONGLONG until = GetTickCount64() + milliseconds;
    MSG message;
    while (GetTickCount64() < until) {
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(15);
    }
}

}  // namespace

// Character effects of a range of a rich edit control.
DWORD Effects(HWND box, LONG begin, LONG end) {
    CHARRANGE range{begin, end};
    SendMessageW(box, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&range));
    CHARFORMAT2W format;
    ZeroMemory(&format, sizeof(format));
    format.cbSize = sizeof(format);
    SendMessageW(box, EM_GETCHARFORMAT, SCF_SELECTION, reinterpret_cast<LPARAM>(&format));
    return format.dwEffects;
}

bool AiAssistantViewSelfTest(const std::wstring& shotDirectory, std::wstring& report) {
    // ---- the transcript window on its own: text, Markdown, a link, the scroll memory
    const std::wstring boxTitle = L"WinHunter 自检：对话记录";
    HWND host = CreateWindowExW(0, L"STATIC", boxTitle.c_str(), WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 680, 460, nullptr, nullptr,
                                ui::Instance(), nullptr);
    bool ok = host != nullptr;
    bool rendered = false;
    bool positioned = false;
    size_t clicked = 0;
    bool atEnd = false;
    bool away = false;
    bool kept = false;
    bool shrunk = false;
    bool followed = false;
    bool back = false;
    bool styled = false;
    if (host != nullptr) {
        AiChatBox box;
        box.Create(host, 901);
        MoveWindow(box.hwnd(), 0, 0, 660, 420, TRUE);
        box.onLink = [&clicked](size_t index) { clicked = index + 1; };
        box.Put(L"你：这台电脑有没有可疑项？", Ink::Question);
        box.EndLine();
        box.EndLine();
        box.AppendAnswer(L"## 结论\n未发现**明");
        box.AppendAnswer(L"显**恶意项**。\n- 第一条\n- 第二条\n---\n**最后**一行");
        ok = ok && box.EndAnswer();
        box.Put(L"\x21B3 ", Ink::Tool);
        box.MarkLink();
        box.Put(L"list_processes", Ink::Tool);
        box.Link(7);
        box.EndLine();
        PumpFor(150);
        const std::wstring text = box.Text();
        rendered = text == L"你：这台电脑有没有可疑项？\r\r结论\r未发现明显恶意项。\r• 第一条\r• 第二条\r\x2015\x2015\x2015\x2015\x2015\x2015"
                              L"\x2015\x2015\x2015\x2015\x2015\x2015\r最后一行\r\x21B3 list_processes\r";
        positioned = box.Length() == static_cast<LONG>(text.size());
        const std::vector<ChatLink> links = box.Links();
        // A heading is bold, the body of the answer is plain, a link is a link.
        const size_t heading = text.find(L"结论");
        const size_t body = text.find(L"未发现");
        styled = heading != std::wstring::npos && body != std::wstring::npos && (Effects(box.hwnd(), static_cast<LONG>(heading),
                 static_cast<LONG>(heading + 2)) & CFE_BOLD) != 0 &&
                 (Effects(box.hwnd(), static_cast<LONG>(body), static_cast<LONG>(body + 3)) & (CFE_BOLD | CFE_ITALIC | CFE_UNDERLINE)) == 0 &&
                 links.size() == 1 && (Effects(box.hwnd(), links[0].begin, links[0].end) & CFE_LINK) != 0;
        if (links.size() == 1) {
            ENLINK link{};
            link.nmhdr.hwndFrom = box.hwnd();
            link.nmhdr.code = EN_LINK;
            link.chrg.cpMin = links[0].begin;
            link.chrg.cpMax = links[0].end;
            link.msg = WM_LBUTTONDOWN;
            box.OnLink(&link.nmhdr);
        }
        // Scrolled away from the end, appended text does not move the view.
        for (int i = 0; i < 120; ++i) {
            box.Put(Format(L"第 %d 行", i), Ink::Result);
            box.EndLine();
        }
        box.ScrollToEnd();
        PumpFor(50);
        atEnd = box.AtBottom();
        const long endY = box.ScrollY();
        box.ScrollUp(600);
        away = !box.AtBottom();
        const long before = box.ScrollY();
        box.Put(L"追加的一行", Ink::Answer);
        box.EndLine();
        PumpFor(150);  // nothing deferred moves the view afterwards either
        const long afterPut = box.ScrollY();
        kept = afterPut == before && !box.AtBottom();
        // Resized while reading further up: the view stays. Resized at the end: the end is followed.
        MoveWindow(box.hwnd(), 0, 0, 660, 300, TRUE);
        PumpFor(50);
        const long afterShrink = box.ScrollY();
        shrunk = afterShrink == before && !box.AtBottom();
        MoveWindow(box.hwnd(), 0, 0, 660, 420, TRUE);
        PumpFor(50);
        box.ScrollToEnd();
        const long followedFrom = box.ScrollY();
        MoveWindow(box.hwnd(), 0, 0, 660, 300, TRUE);
        PumpFor(50);
        const long followedTo = box.ScrollY();
        followed = box.AtBottom() && followedTo > followedFrom + 60;  // the window is 120 pixels shorter
        MoveWindow(box.hwnd(), 0, 0, 660, 420, TRUE);
        PumpFor(50);
        box.ScrollToEnd();
        back = box.AtBottom();
        Log(L"[ai-view] scroll: end=%ld up=%ld kept=%ld shrunk=%ld followed=%ld->%ld restored=%ld", endY, before, afterPut, afterShrink,
            followedFrom, followedTo, box.ScrollY());
        ok = ok && links.size() == 1;
    }
    DestroyWindow(host);
    ok = ok && rendered && positioned && styled && clicked == 8 && atEnd && away && kept && shrunk && followed && back;

    // ---- the page with the conversation of the self-test
    const std::wstring pageTitle = L"WinHunter 自检：AI 排查助手";
    HWND frame = CreateWindowExW(0, L"STATIC", pageTitle.c_str(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE, 80, 60, 1000, 720, nullptr,
                                 nullptr, ui::Instance(), nullptr);
    bool filled = false;
    bool toolsShown = false;
    if (frame != nullptr) {
        {
            AiAssistantView view;
            if (view.CreatePage(frame)) {
                RECT client{};
                GetClientRect(frame, &client);
                MoveWindow(view.hwnd(), 0, 0, client.right, client.bottom, TRUE);
                PumpFor(900);
                if (!shotDirectory.empty()) {
                    ui::SaveWindowImagePng(frame, shotDirectory + L"\\ai_assistant.png");
                }
                const HWND transcript = FindWindowExW(view.hwnd(), nullptr, L"RICHEDIT50W", nullptr);
                const int length = transcript != nullptr ? GetWindowTextLengthW(transcript) : -1;
                filled = length > 200;
                // The tool details open their own window, which closes again.
                if (const HWND button = GetDlgItem(view.hwnd(), kIdTools); button != nullptr) {
                    PostMessageW(view.hwnd(), WM_COMMAND, MAKEWPARAM(kIdTools, BN_CLICKED), reinterpret_cast<LPARAM>(button));
                }
                PumpFor(500);
                const HWND tools = FindWindowW(nullptr, L"AI 助手：工具调用详情");
                toolsShown = tools != nullptr;
                if (tools != nullptr) {
                    SendMessageW(tools, WM_CLOSE, 0, 0);
                    PumpFor(200);
                }
            }
        }  // the page goes away here and clears the observer
        DestroyWindow(frame);
    }
    draft.clear();
    report += Format(L"[ai-view] markdown=%u positions=%u link=%u styled=%u scroll=%u/%u/%u/%u/%u/%u page=%u tools=%u\r\n", rendered ? 1u : 0u,
                     positioned ? 1u : 0u, static_cast<unsigned>(clicked), atEnd ? 1u : 0u, away ? 1u : 0u, kept ? 1u : 0u, shrunk ? 1u : 0u,
                     styled ? 1u : 0u, followed ? 1u : 0u, back ? 1u : 0u, filled ? 1u : 0u, toolsShown ? 1u : 0u);
    return ok && filled && toolsShown;
}

}  // namespace wh::views
