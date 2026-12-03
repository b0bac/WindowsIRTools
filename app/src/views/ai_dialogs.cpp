#include "pch.h"
#include "views/ai_dialogs.h"

#include <thread>

#include "base/string_util.h"
#include "ui/dialog.h"
#include "ui/ui.h"
#include "ui/util.h"

namespace wh::views {

namespace {

constexpr int kLabel = 136;  // width of the label column

constexpr WORD kIdProtocol = 401;
constexpr WORD kIdPreset = 402;
constexpr WORD kIdBaseUrl = 403;
constexpr WORD kIdModel = 404;
constexpr WORD kIdKey = 405;
constexpr WORD kIdShowKey = 406;
constexpr WORD kIdMaxTokens = 407;
constexpr WORD kIdEffort = 408;
constexpr WORD kIdTemperature = 409;
constexpr WORD kIdTimeout = 410;
constexpr WORD kIdProxy = 411;
constexpr WORD kIdHeaders = 412;
constexpr WORD kIdStream = 413;
constexpr WORD kIdAllowActions = 414;
constexpr WORD kIdConfirmActions = 415;
constexpr WORD kIdHistoryTokens = 416;
constexpr WORD kIdStatus = 417;
constexpr WORD kIdTest = 418;
constexpr WORD kIdActionText = 419;
constexpr WORD kIdNote = 420;

constexpr INT_PTR kIdAllow = 501;  // result of the action dialog: the user allowed the operation

constexpr UINT kMeasureSettings = WM_APP + 0x78;  // self-test: reports the state of the dialog

constexpr const wchar_t* kProxySystem = L"使用系统代理设置";
constexpr const wchar_t* kProxyDirect = L"不使用代理";

std::wstring ControlText(HWND control) {
    const int length = GetWindowTextLengthW(control);
    std::wstring text(static_cast<size_t>(length) + 1, L'\0');
    text.resize(static_cast<size_t>(GetWindowTextW(control, text.data(), length + 1)));
    return text;
}

void SetText(HWND control, const std::wstring& text) { SetWindowTextW(control, text.c_str()); }

bool Checked(HWND button) { return (SendMessageW(button, BM_GETCHECK, 0, 0) & BST_CHECKED) != 0; }

void Check(HWND button, bool checked) { SendMessageW(button, BM_SETCHECK, checked ? BST_CHECKED : BST_UNCHECKED, 0); }

void ComboAdd(HWND combo, const wchar_t* text) { SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text)); }

int ComboSelection(HWND combo) { return static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0)); }

void ComboSelect(HWND combo, int index) { SendMessageW(combo, CB_SETCURSEL, static_cast<WPARAM>(index), 0); }

bool Visible(HWND control) { return (GetWindowLongPtrW(control, GWL_STYLE) & WS_VISIBLE) != 0; }

// The number in an edit box; 0 when it is not one, which the check then reports.
uint32_t Number(HWND edit) {
    uint64_t value = 0;
    return ParseUint(Trim(ControlText(edit)), value) && value <= UINT32_MAX ? static_cast<uint32_t>(value) : 0;
}

std::wstring WithoutTrailingSlash(std::wstring url) {
    while (url.size() > 1 && url.back() == L'/') {
        url.pop_back();
    }
    return url;
}

// ---- the operation the model asked for -----------------------------------------------------

std::wstring Describe(const AiActionRequest& request) {
    // An edit control breaks lines at CR LF only.
    std::wstring out = L"AI 模型请求在这台电脑上执行下面的操作。请核对对象是否正确，再决定是否允许。\r\n\r\n";
    out += L"操作：" + (request.title.empty() ? std::wstring(L"（未说明）") : request.title) + L"\r\n";
    for (const auto& argument : request.arguments) {
        out += L"    " + argument.first + L"：" + argument.second + L"\r\n";
    }
    out += L"\r\n模型的理由（这是模型的说法，请自行判断）：" + request.reason + L"\r\n";
    if (!request.warning.empty()) {
        out += L"\r\n注意：" + request.warning + L"\r\n";
    }
    return out;
}

// Lines the text takes at the width of the dialog.
int LinesOf(const std::wstring& text) {
    int lines = 1;
    size_t begin = 0;
    while (true) {
        const size_t end = text.find(L'\n', begin);
        const size_t length = (end == std::wstring::npos ? text.size() : end) - begin;
        lines += static_cast<int>((length + 56) / 57);
        if (end == std::wstring::npos) {
            return lines;
        }
        begin = end + 1;
    }
}

// Enter, Esc and the close button all decline: allowing is the deliberate click on 「允许」.
class AiActionDialog final : public ui::DialogWindow {
public:
    explicit AiActionDialog(const AiActionRequest& request) : request_(request) {}

protected:
    void OnCreated() override {
        const std::wstring text = Describe(request_);
        note_ = MakeEdit(text.c_str(), kIdActionText, true, false, true);
        AddRow({{note_, 0, (std::min)((std::max)(LinesOf(text) * 18 + 12, 120), 420)}});
        AddGap(10);
        AddRow({{nullptr, 0}, {MakeButton(L"拒绝", IDCANCEL, true), 88}, {MakeButton(L"允许", kIdAllow, false), 88}});
    }

    void OnCommand(WORD id, WORD notification) override {
        if (notification == BN_CLICKED && id == kIdAllow) {
            End(kIdAllow);
        }
    }

private:
    const AiActionRequest& request_;
    HWND note_ = nullptr;
};

// ---- model settings -----------------------------------------------------------------------

class AiSettingsDialog final : public ui::DialogWindow {
public:
    // 'save' stores the settings when the dialog is accepted; the self-test leaves them alone.
    AiSettingsDialog(sys::AiSettings initial, bool save) : settings_(std::move(initial)), save_(save) {}

    ~AiSettingsDialog() override {
        alive_->store(false);
        if (cancel_) {
            cancel_->Cancel();  // a connection test still running ends by itself
        }
    }

protected:
    void OnCreated() override {
        protocol_ = MakeCombo(L"", kIdProtocol, false);
        AddRow({{MakeLabel(L"接口协议(&P)："), kLabel}, {protocol_, 0}});
        preset_ = MakeCombo(L"", kIdPreset, false);
        AddRow({{MakeLabel(L"服务商(&V)："), kLabel}, {preset_, 0}});
        baseUrl_ = MakeEdit(L"", kIdBaseUrl, false, false, false);
        AddRow({{MakeLabel(L"API 地址(&U)："), kLabel}, {baseUrl_, 0}});
        urlHint_ = MakeLabel(L"");
        AddRow({{nullptr, kLabel}, {urlHint_, 0}});
        model_ = MakeCombo(L"", kIdModel, true);
        AddRow({{MakeLabel(L"模型(&M)："), kLabel}, {model_, 0}});
        key_ = MakeEdit(L"", kIdKey, false, true, false);
        showKey_ = MakeButton(L"显示", kIdShowKey, false);
        AddRow({{MakeLabel(L"API Key(&K)："), kLabel}, {key_, 0}, {showKey_, 64}});
        maxTokens_ = MakeEdit(L"", kIdMaxTokens, false, false, false);
        effortLabel_ = MakeLabel(L"推理强度：");
        effort_ = MakeCombo(L"", kIdEffort, false);
        temperatureLabel_ = MakeLabel(L"温度：");
        temperature_ = MakeEdit(L"", kIdTemperature, false, false, false);
        AddRow({{MakeLabel(L"最大输出 tokens(&T)："), kLabel}, {maxTokens_, 110}, {effortLabel_, 88}, {effort_, 150}, {temperatureLabel_, 88},
                {temperature_, 110}});
        timeout_ = MakeEdit(L"", kIdTimeout, false, false, false);
        proxy_ = MakeCombo(L"", kIdProxy, true);
        AddRow({{MakeLabel(L"请求超时（秒）："), kLabel}, {timeout_, 110}, {MakeLabel(L"网络代理："), 88}, {proxy_, 0}});
        headers_ = MakeEdit(L"", kIdHeaders, true, false, false);
        AddRow({{MakeLabel(L"自定义请求头(&H)："), kLabel}, {headers_, 0, 52}});
        AddRow({{nullptr, kLabel}, {MakeLabel(L"每行一个，格式「名称: 值」，例如 X-Api-Version: 1。可留空。"), 0}});
        AddGap(4);
        stream_ = MakeCheck(L"流式输出（边生成边显示）", kIdStream);
        AddRow({{stream_, 0}});
        // A long title wraps (BS_MULTILINE): the rows give it the height it needs.
        allowActions_ = MakeCheck(L"允许模型执行响应处置操作（结束或挂起进程、禁用或删除启动项 / 计划任务 / 服务、禁用账户、删除文件、封禁地址、加载内核驱动、执行命令）",
                                  kIdAllowActions);
        SetWindowLongPtrW(allowActions_, GWL_STYLE, GetWindowLongPtrW(allowActions_, GWL_STYLE) | BS_MULTILINE);
        AddRow({{allowActions_, 0}});
        confirmActions_ = MakeCheck(L"每次处置操作前弹出确认，由我决定是否执行（建议保持勾选）", kIdConfirmActions);
        AddRow({{confirmActions_, 0}});
        historyTokens_ = MakeEdit(L"", kIdHistoryTokens, false, false, false);
        AddRow({{MakeLabel(L"上下文上限（tokens）："), kLabel}, {historyTokens_, 110}});
        AddGap(6);
        note_ = MakeEdit(
            L"· API Key 经 Windows DPAPI 加密后保存在当前用户的注册表中，只有当前 Windows 账户能解密。\r\n"
            L"· 只有使用「AI 排查助手」时，工具查询到的本机信息才会发送到这里配置的模型服务；其余功能不联网。\r\n"
            L"· 「测试连接」会发送一个很小的请求，服务商可能计入少量费用。\r\n"
            L"· 启用响应处置后，模型可以提出结束进程、删除文件、封禁地址等操作，每次都会弹窗让你确认。\r\n"
            L"· 对话超过「上下文上限」时会先压缩成一份摘要再继续，聊天窗口里的内容不受影响。\r\n"
            L"· Anthropic 官方接口：请求被安全策略拒绝时，由服务端自动换用其他模型重试（已默认开启）。",
            kIdNote, true, false, true);
        AddRow({{note_, 0, 126}});
        AddGap(6);
        status_ = MakeEdit(L"", kIdStatus, true, false, true);
        AddRow({{status_, 0, 50}});
        AddGap(8);
        testButton_ = MakeButton(L"测试连接(&C)", kIdTest, false);
        okButton_ = MakeButton(L"确定", IDOK, true);
        AddRow({{nullptr, 0}, {testButton_, 104}, {okButton_, 80}, {MakeButton(L"取消", IDCANCEL, false), 80}});
        ShowSettings();
    }

    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override {
        if (message == kMeasureSettings) {
            handled = true;
            return static_cast<LRESULT>(Measure(wParam));
        }
        if (message == WM_COMMAND && LOWORD(wParam) == IDOK) {
            // Enter and the OK button: only a configuration that can work closes the dialog.
            handled = true;
            Accept();
            return 0;
        }
        return ui::DialogWindow::HandleMessage(message, wParam, lParam, handled);
    }

    void OnCommand(WORD id, WORD notification) override {
        switch (id) {
        case kIdProtocol:
            if (notification == CBN_SELCHANGE) {
                OnProtocolChange();
            }
            break;
        case kIdPreset:
            if (notification == CBN_SELCHANGE) {
                OnPresetChange();
            }
            break;
        case kIdBaseUrl:
            if (notification == EN_CHANGE) {
                OnAddressChange();
            }
            break;
        case kIdAllowActions:
            if (notification == BN_CLICKED) {
                EnableWindow(confirmActions_, Checked(allowActions_));
            }
            break;
        case kIdShowKey:
            if (notification == BN_CLICKED) {
                keyVisible_ = !keyVisible_;
                SendMessageW(key_, EM_SETPASSWORDCHAR, keyVisible_ ? 0 : L'*', 0);
                InvalidateRect(key_, nullptr, TRUE);
                SetText(showKey_, keyVisible_ ? L"隐藏" : L"显示");
            }
            break;
        case kIdTest:
            if (notification == BN_CLICKED) {
                Test();
            }
            break;
        default:
            break;
        }
    }

private:
    struct Inside {
        HWND dialog;
        int comboLine;  // height of the closed part of a combo box
        unsigned total = 0;
        unsigned inside = 0;
    };

    static BOOL CALLBACK CountControl(HWND control, LPARAM reference) {
        auto& state = *reinterpret_cast<Inside*>(reference);
        if (Visible(control)) {
            wchar_t className[32] = {};
            RealGetWindowClassW(control, className, static_cast<int>(std::size(className)));
            RECT rect{};
            GetWindowRect(control, &rect);
            MapWindowPoints(nullptr, state.dialog, reinterpret_cast<POINT*>(&rect), 2);
            if (IEquals(className, WC_COMBOBOXW)) {
                rect.bottom = rect.top + state.comboLine;  // the window is taller for its list
            }
            RECT client{};
            GetClientRect(state.dialog, &client);
            ++state.total;
            state.inside += rect.left >= 0 && rect.top >= 0 && rect.right <= client.right && rect.bottom <= client.bottom ? 1u : 0u;
        }
        return TRUE;
    }

    unsigned ControlsInside() const {
        Inside state{hwnd_, Scale(23)};
        EnumChildWindows(hwnd_, &AiSettingsDialog::CountControl, reinterpret_cast<LPARAM>(&state));
        return (state.inside << 8) | state.total;
    }

    // What the self-test asks for; see AiDialogSelfTest().
    unsigned Measure(WPARAM mode) const {
        if (mode == 1) {
            const unsigned counts = ControlsInside();
            const bool inside = (counts >> 8) == (counts & 0xFF) && (counts & 0xFF) >= 20;
            return (Visible(effort_) ? 1u : 0u) | (Visible(temperature_) ? 2u : 0u) | (inside ? 4u : 0u);
        }
        const int index = ComboSelection(preset_);
        const bool known = index >= 0 && static_cast<size_t>(index) < customIndex_;
        const bool address = known && IEquals(Trim(ControlText(baseUrl_)), presets_[index].baseUrl);
        const std::vector<std::wstring> models = known ? Split(presets_[index].models, L' ') : std::vector<std::wstring>();
        const bool model = !models.empty() && IEquals(Trim(ControlText(model_)), models[0]);
        return (address ? 1u : 0u) | (model ? 2u : 0u) | (ComboSelection(protocol_) == 1 ? 4u : 0u);
    }

    // The entry of the preset list whose address is in the edit box; 「自定义」 when it is none.
    int MatchPreset() const {
        const std::wstring address = WithoutTrailingSlash(Trim(ControlText(baseUrl_)));
        for (size_t i = 0; i < customIndex_; ++i) {
            if (IEquals(address, WithoutTrailingSlash(presets_[i].baseUrl))) {
                return static_cast<int>(i);
            }
        }
        return static_cast<int>(customIndex_);
    }

    void FillPresets() {
        SendMessageW(preset_, CB_RESETCONTENT, 0, 0);
        size_t count = 0;
        presets_ = sys::AiPresets(settings_.protocol, count);
        customIndex_ = count;
        for (size_t i = 0; i < count; ++i) {
            ComboAdd(preset_, presets_[i].name);
        }
        ComboAdd(preset_, L"自定义");
    }

    void FillModels() {
        SendMessageW(model_, CB_RESETCONTENT, 0, 0);
        const int index = ComboSelection(preset_);
        if (index >= 0 && static_cast<size_t>(index) < customIndex_) {
            for (const std::wstring& model : Split(presets_[index].models, L' ')) {
                ComboAdd(model_, model.c_str());
            }
        }
    }

    void UpdateHint() {
        const int index = ComboSelection(preset_);
        std::wstring hint;
        if (index < 0 || static_cast<size_t>(index) >= customIndex_) {
            hint = ComboSelection(protocol_) == 1 ? L"填写服务商给出的 OpenAI 兼容地址，通常以 /v1 结尾。" : L"填写 Anthropic Messages 接口地址，通常以 /v1 结尾。";
        } else if (IStartsWith(presets_[index].baseUrl, L"http://127.0.0.1")) {
            hint = L"本机服务：先启动它的服务，API Key 可以留空。";
        } else {
            hint = std::wstring(presets_[index].name) + L"：API Key 在服务商的控制台创建。";
        }
        SetText(urlHint_, hint);
    }

    void UpdateVisibility() {
        const bool anthropic = ComboSelection(protocol_) != 1;
        ShowControl(effortLabel_, anthropic);
        ShowControl(effort_, anthropic);
        ShowControl(temperatureLabel_, !anthropic);
        ShowControl(temperature_, !anthropic);
        EnableWindow(confirmActions_, Checked(allowActions_));
    }

    void ShowSettings() {
        ComboAdd(protocol_, sys::AiProtocolName(sys::AiProtocol::Anthropic));
        ComboAdd(protocol_, sys::AiProtocolName(sys::AiProtocol::OpenAiCompatible));
        ComboSelect(protocol_, settings_.protocol == sys::AiProtocol::OpenAiCompatible ? 1 : 0);
        FillPresets();
        SetText(baseUrl_, settings_.baseUrl);  // the edit's change picks the matching provider
        ComboSelect(preset_, MatchPreset());
        FillModels();
        SetText(model_, settings_.model);
        SetText(key_, settings_.apiKey);
        SetText(maxTokens_, std::to_wstring(settings_.maxTokens));
        ComboAdd(effort_, L"低（快）");
        ComboAdd(effort_, L"中");
        ComboAdd(effort_, L"高（慢，适合复杂排查）");
        ComboSelect(effort_, static_cast<int>((std::min)(settings_.effort, 2u)));
        SetText(temperature_, settings_.temperature);
        SetText(timeout_, std::to_wstring(settings_.timeoutSeconds));
        ComboAdd(proxy_, kProxySystem);
        ComboAdd(proxy_, kProxyDirect);
        SetText(proxy_, settings_.proxy.empty() ? kProxySystem : IEquals(settings_.proxy, L"direct") ? kProxyDirect : settings_.proxy);
        SetText(headers_, settings_.customHeaders);
        Check(stream_, settings_.stream);
        Check(allowActions_, settings_.allowActions);
        Check(confirmActions_, settings_.confirmActions);
        SetText(historyTokens_, std::to_wstring(settings_.historyTokens));
        UpdateVisibility();
        UpdateHint();
    }

    void OnProtocolChange() {
        const sys::AiProtocol protocol = ComboSelection(protocol_) == 1 ? sys::AiProtocol::OpenAiCompatible : sys::AiProtocol::Anthropic;
        if (protocol == settings_.protocol) {
            return;
        }
        // A known provider's address follows the protocol; an address of the user's own stays.
        if (MatchPreset() != static_cast<int>(customIndex_)) {
            settings_.baseUrl = sys::DefaultBaseUrl(protocol);
            settings_.model = sys::DefaultModel(protocol);
        }
        settings_.protocol = protocol;
        FillPresets();
        SetText(baseUrl_, settings_.baseUrl);  // the edit's change selects the provider
        SetText(model_, settings_.model);
        UpdateVisibility();
        UpdateHint();
    }

    void OnPresetChange() {
        const int index = ComboSelection(preset_);
        if (index < 0 || static_cast<size_t>(index) >= customIndex_) {
            UpdateHint();  // the user's own address and model
            return;
        }
        SetText(baseUrl_, presets_[index].baseUrl);  // the edit's change fills the model list
        const std::vector<std::wstring> models = Split(presets_[index].models, L' ');
        const std::wstring current = Trim(ControlText(model_));
        bool listed = false;
        for (const std::wstring& model : models) {
            listed = listed || IEquals(current, model);
        }
        if (!models.empty() && !listed) {
            SetText(model_, models[0]);
        }
        UpdateHint();
    }

    void OnAddressChange() {
        const int matched = MatchPreset();
        if (matched != ComboSelection(preset_)) {
            ComboSelect(preset_, matched);
            FillModels();
        }
        UpdateHint();
    }

    void ReadControls() {
        settings_.protocol = ComboSelection(protocol_) == 1 ? sys::AiProtocol::OpenAiCompatible : sys::AiProtocol::Anthropic;
        settings_.baseUrl = Trim(ControlText(baseUrl_));
        settings_.model = Trim(ControlText(model_));
        settings_.apiKey = Trim(ControlText(key_));
        settings_.maxTokens = Number(maxTokens_);
        settings_.effort = static_cast<uint32_t>((std::max)(0, ComboSelection(effort_)));
        settings_.temperature = Trim(ControlText(temperature_));
        settings_.timeoutSeconds = Number(timeout_);
        const std::wstring proxy = Trim(ControlText(proxy_));
        settings_.proxy = proxy.empty() || IEquals(proxy, kProxySystem) ? std::wstring() : IEquals(proxy, kProxyDirect) ? std::wstring(L"direct") : proxy;
        settings_.customHeaders = ControlText(headers_);
        settings_.stream = Checked(stream_);
        settings_.allowActions = Checked(allowActions_);
        settings_.confirmActions = Checked(confirmActions_);
        settings_.historyTokens = Number(historyTokens_);
    }

    void Accept() {
        ReadControls();
        const std::wstring problem = sys::CheckAiSettings(settings_);
        if (!problem.empty()) {
            MessageBoxW(hwnd_, problem.c_str(), L"模型设置", MB_ICONWARNING | MB_OK);
            return;
        }
        if (save_) {
            sys::SaveAiSettings(settings_);
        }
        End(IDOK);
    }

    void Test() {
        ReadControls();
        const std::wstring problem = sys::CheckAiSettings(settings_);
        if (!problem.empty()) {
            SetText(status_, L"无法测试：" + problem);
            return;
        }
        SetText(status_, L"正在连接，请稍候…");
        EnableWindow(testButton_, FALSE);
        EnableWindow(okButton_, FALSE);
        cancel_ = std::make_shared<CancellationToken>();
        std::thread([this, settings = settings_, cancel = cancel_, alive = alive_]() mutable {
            sys::AiClient client(settings);
            std::wstring error;
            const Status status = client.Probe(error, *cancel);
            ui::TaskHost::Get().Post([this, status, error, cancel, alive] {
                // The dialog may have been closed meanwhile; its thread then owns nothing.
                if (!alive->load() || cancel->Cancelled()) {
                    return;
                }
                SetText(status_, (status.Ok() ? L"" : L"连接失败：") + error);
                EnableWindow(testButton_, TRUE);
                EnableWindow(okButton_, TRUE);
            });
        }).detach();
    }

    sys::AiSettings settings_;
    bool save_ = true;
    const sys::AiPreset* presets_ = nullptr;
    size_t customIndex_ = 0;
    CancellationToken::Ptr cancel_;
    const std::shared_ptr<std::atomic_bool> alive_ = std::make_shared<std::atomic_bool>(true);
    bool keyVisible_ = false;
    HWND protocol_ = nullptr;
    HWND preset_ = nullptr;
    HWND baseUrl_ = nullptr;
    HWND urlHint_ = nullptr;
    HWND model_ = nullptr;
    HWND key_ = nullptr;
    HWND showKey_ = nullptr;
    HWND maxTokens_ = nullptr;
    HWND effortLabel_ = nullptr;
    HWND effort_ = nullptr;
    HWND temperatureLabel_ = nullptr;
    HWND temperature_ = nullptr;
    HWND timeout_ = nullptr;
    HWND proxy_ = nullptr;
    HWND headers_ = nullptr;
    HWND stream_ = nullptr;
    HWND allowActions_ = nullptr;
    HWND confirmActions_ = nullptr;
    HWND historyTokens_ = nullptr;
    HWND note_ = nullptr;
    HWND status_ = nullptr;
    HWND testButton_ = nullptr;
    HWND okButton_ = nullptr;
};

// ---- self-test ----------------------------------------------------------------------------

// Waits for a window of the self-test, lets it paint, and runs 'steps' on it from another thread.
void Visit(const std::wstring& title, const std::function<void(HWND)>& steps) {
    HWND window = nullptr;
    for (int attempt = 0; attempt < 100 && window == nullptr; ++attempt) {
        Sleep(50);
        window = FindWindowW(nullptr, title.c_str());
    }
    if (window == nullptr) {
        return;
    }
    // The window exists before it has its size and content: wait until it is shown and settled.
    for (int attempt = 0; attempt < 100 && !IsWindowVisible(window); ++attempt) {
        Sleep(20);
    }
    Sleep(400);
    steps(window);
}

std::wstring Picture(const std::wstring& directory, const wchar_t* name) {
    return directory.empty() ? std::wstring() : directory + L"\\" + name;
}

bool SameSettings(const sys::AiSettings& a, const sys::AiSettings& b) {
    return a.protocol == b.protocol && a.baseUrl == b.baseUrl && a.model == b.model && a.apiKey == b.apiKey && a.maxTokens == b.maxTokens &&
           a.effort == b.effort && a.temperature == b.temperature && a.timeoutSeconds == b.timeoutSeconds && a.proxy == b.proxy &&
           a.customHeaders == b.customHeaders && a.stream == b.stream && a.allowActions == b.allowActions && a.confirmActions == b.confirmActions &&
           a.historyTokens == b.historyTokens;
}

}  // namespace

bool ShowAiSettingsDialog(HWND owner) {
    AiSettingsDialog dialog(sys::LoadAiSettings(), true);
    return dialog.Run(owner, L"AI 排查助手：模型设置", 680) == IDOK;
}

bool ShowAiActionDialog(HWND owner, const AiActionRequest& request) {
    AiActionDialog dialog(request);
    return dialog.Run(owner, L"WinHunter：确认处置操作", 600) == kIdAllow;
}

bool AiDialogSelfTest(const std::wstring& shotDirectory, const sys::AiSettings& probeSettings, std::wstring& report) {
    const std::wstring actionTitle = L"WinHunter 自检：处置确认";
    const std::wstring settingsTitle = L"WinHunter 自检：模型设置";
    AiActionRequest request;
    request.title = L"结束进程";
    request.arguments = {{L"PID", L"4321"}, {L"进程", L"C:\\WinHunterSelfTest\\sample.exe"}};
    request.reason = L"该进程位于临时目录、无数字签名，并且与外网地址保持连接。";
    request.warning = L"进程被结束后，它打开的文件不会被正常关闭。";

    bool ok = true;
    std::thread([shotDirectory, actionTitle] {
        Visit(actionTitle, [shotDirectory](HWND window) {
            ui::DialogWindow::PostPicture(window, Picture(shotDirectory, L"ai_confirm.png"));
            PostMessageW(window, WM_COMMAND, kIdAllow, 0);
        });
    }).detach();
    {
        AiActionDialog dialog(request);
        const INT_PTR result = dialog.Run(nullptr, actionTitle.c_str(), 600);
        ok = ok && result == kIdAllow;
        report += Format(L"[ai-dialog] allow=%u", result == kIdAllow ? 1u : 0u);
    }
    std::thread([actionTitle] {
        Visit(actionTitle, [](HWND window) { PostMessageW(window, WM_COMMAND, IDCANCEL, 0); });
    }).detach();
    {
        AiActionDialog dialog(request);
        const INT_PTR result = dialog.Run(nullptr, actionTitle.c_str(), 600);
        ok = ok && result == IDCANCEL;
        report += Format(L" decline=%u gone=%u", result == IDCANCEL ? 1u : 0u, FindWindowW(nullptr, actionTitle.c_str()) == nullptr ? 1u : 0u);
    }

    // The settings dialog on the mock endpoint: the connection test, a protocol switch, a provider.
    sys::AiSettings settings = probeSettings;
    settings.apiKey = L"sk-ant-WinHunterSelfTest";
    unsigned openAiState = 0;
    unsigned providerState = 0;
    std::wstring probed;
    std::thread([shotDirectory, settingsTitle, &openAiState, &providerState, &probed] {
        Visit(settingsTitle, [&](HWND window) {
            if (!shotDirectory.empty()) {
                ui::DialogWindow::PostPicture(window, Picture(shotDirectory, L"ai_settings.png"));
            }
            SendMessageW(window, WM_COMMAND, MAKEWPARAM(kIdTest, BN_CLICKED), 0);
            for (int attempt = 0; attempt < 160; ++attempt) {
                Sleep(50);
                probed = ControlText(GetDlgItem(window, kIdStatus));
                if (IContains(probed, L"连接成功") || IContains(probed, L"连接失败") || IContains(probed, L"无法")) {
                    break;
                }
            }
            SendMessageW(GetDlgItem(window, kIdProtocol), CB_SETCURSEL, 1, 0);  // OpenAI-compatible
            SendMessageW(window, WM_COMMAND, MAKEWPARAM(kIdProtocol, CBN_SELCHANGE), 0);
            openAiState = static_cast<unsigned>(SendMessageW(window, kMeasureSettings, 1, 0));
            SendMessageW(GetDlgItem(window, kIdPreset), CB_SETCURSEL, 1, 0);
            SendMessageW(window, WM_COMMAND, MAKEWPARAM(kIdPreset, CBN_SELCHANGE), 0);
            providerState = static_cast<unsigned>(SendMessageW(window, kMeasureSettings, 2, 0));
            Sleep(200);
            if (!shotDirectory.empty()) {
                ui::DialogWindow::PostPicture(window, Picture(shotDirectory, L"ai_settings_openai.png"));
            }
            PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
        });
    }).detach();
    {
        AiSettingsDialog dialog(settings, false);
        const INT_PTR result = dialog.Run(nullptr, settingsTitle.c_str(), 680);
        ok = ok && result == IDCANCEL;
    }
    // OpenAI-compatible: the effort box is gone and the temperature box is there; all controls lie inside.
    const bool switched = (openAiState & 1u) == 0 && (openAiState & 2u) != 0 && (openAiState & 4u) != 0;
    // The second provider filled in its address and first model.
    const bool filled = providerState == 7;
    ok = ok && switched && filled && IContains(probed, L"连接成功");
    report += Format(L"\r\n[ai-settings] closed=%u probe=%ls openai=%u/%u/%u provider=%u\r\n  %ls", FindWindowW(nullptr, settingsTitle.c_str()) == nullptr ? 1u : 0u,
                     probed.c_str(), openAiState & 1u, (openAiState >> 1) & 1u, (openAiState >> 2) & 1u, providerState, settings.baseUrl.c_str());

    // Accepting stores the configuration; one that cannot work is refused and nothing is stored.
    bool stored = false;
    std::thread([settingsTitle] {
        Visit(settingsTitle, [](HWND window) { PostMessageW(window, WM_COMMAND, IDOK, 0); });
    }).detach();
    {
        AiSettingsDialog dialog(settings, true);
        const INT_PTR result = dialog.Run(nullptr, settingsTitle.c_str(), 680);
        stored = result == IDOK && SameSettings(sys::LoadAiSettings(), settings);
    }
    sys::AiSettings broken = settings;
    broken.baseUrl = L"not an address";
    bool refused = false;
    std::thread([settingsTitle] {
        Visit(settingsTitle, [](HWND window) {
            PostMessageW(window, WM_COMMAND, IDOK, 0);
            // The warning box answers for itself, then the dialog is left with Cancel.
            for (int attempt = 0; attempt < 100; ++attempt) {
                Sleep(50);
                if (const HWND warning = FindWindowW(L"#32770", L"模型设置"); warning != nullptr) {
                    Sleep(200);
                    PostMessageW(warning, WM_CLOSE, 0, 0);
                    break;
                }
            }
            Sleep(200);
            PostMessageW(window, WM_COMMAND, IDCANCEL, 0);
        });
    }).detach();
    {
        AiSettingsDialog dialog(broken, true);
        const INT_PTR result = dialog.Run(nullptr, settingsTitle.c_str(), 680);
        refused = result == IDCANCEL && SameSettings(sys::LoadAiSettings(), settings);
    }
    ok = ok && stored && refused;
    report += Format(L"\r\n[ai-settings-save] stored=%u refused=%u\r\n", stored ? 1u : 0u, refused ? 1u : 0u);
    return ok;
}

}  // namespace wh::views
