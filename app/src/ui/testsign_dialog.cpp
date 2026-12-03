#include "pch.h"
#include "ui/testsign_dialog.h"

#include "base/string_util.h"
#include "sys/testsign.h"
#include "ui/dialog.h"

namespace wh::ui {

namespace {

constexpr WORD kIdStatus = 301;
constexpr WORD kIdEnable = 302;
constexpr WORD kIdDisable = 303;
constexpr WORD kIdRemove = 304;

// Part of both confirmation texts: whether BitLocker protects the system drive is not read
// here (the BitLocker WMI namespace gave no answer where it was tried), and with it on, the
// next boot asks for the recovery key.
const wchar_t* BitLockerNote() {
    return L"若系统盘开启了 BitLocker / 设备加密，重启时会要求输入 BitLocker 恢复密钥（48 位数字）。"
           L"请先暂停 BitLocker（管理员命令：manage-bde -protectors -disable C: -RebootCount 1），或者准备好恢复密钥。\n\n";
}

std::wstring Conclusion(const sys::TestSignState& state) {
    if (!state.embeddedDriverPresent) {
        return L"结论：此程序没有内嵌内核驱动。";
    }
    if (!state.embeddedDriverSigned) {
        return L"结论：内嵌驱动没有数字签名，64 位系统会拒绝加载。";
    }
    if (!state.driverSignedByEmbeddedCert) {
        return L"结论：内嵌驱动由其他证书签名（" + state.driverSigner + L"）；其颁发链受信任时可以直接加载。";
    }
    if (state.secureBootOn) {
        return L"结论：Secure Boot 处于开启状态，测试签名的驱动无法加载。请先在 BIOS/UEFI 中关闭 Secure Boot。";
    }
    if (!state.certInRoot || !state.certInTrustedPublisher) {
        return L"结论：需要先导入测试证书并启用测试签名，然后重启电脑。";
    }
    if (state.testSigning != 1) {
        return L"结论：证书已就绪，但测试签名模式尚未生效。如已启用请重启电脑；否则请点击「导入证书并启用测试签名」。";
    }
    return L"结论：测试签名已生效，内核驱动可以加载。";
}

class TestSignDialog final : public DialogWindow {
public:
    TestSignDialog() = default;

protected:
    void OnCreated() override {
        status_ = MakeEdit(L"", kIdStatus, true, false, true);
        AddRow({{status_, 0, -1}});
        AddGap(6);
        AddRow({{MakeLabel(L"测试签名模式让 Windows 加载测试证书签名的驱动，启用后需重启电脑才生效。"
                           L"若系统开启了 BitLocker / 设备加密，重启时可能要求输入恢复密钥。"
                           L"排查结束后请关闭测试签名并删除测试证书。"),
                0}});
        AddGap(8);
        enableButton_ = MakeButton(L"导入证书并启用测试签名", kIdEnable, true);
        disableButton_ = MakeButton(L"关闭测试签名", kIdDisable, false);
        removeButton_ = MakeButton(L"删除测试证书", kIdRemove, false);
        AddRow({{nullptr, 0}, {enableButton_, 176}, {disableButton_, 112}, {removeButton_, 112}, {MakeButton(L"关闭", IDCANCEL, false), 72}});
        state_ = sys::QueryTestSignState();
        ShowState();
    }

    void OnCommand(WORD id, WORD notification) override {
        if (notification != BN_CLICKED) {
            return;
        }
        if (id == kIdEnable) {
            Enable();
        } else if (id == kIdDisable) {
            Disable();
        } else if (id == kIdRemove) {
            Remove();
        }
    }

private:
    bool Confirm(const wchar_t* text) {
        return MessageBoxW(hwnd_, text, L"测试签名设置", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES;
    }

    void ShowState() {
        SetWindowTextW(status_, (DescribeText() + L"\r\n" + Conclusion(state_)).c_str());
        UpdateButtons();
    }

    // Shows what an action did, followed by the state it produced.
    void ShowLog(const std::wstring& log) {
        state_ = sys::QueryTestSignState();
        SetWindowTextW(status_, (DescribeText() + L"\r\n\r\n―――― 操作结果 ――――\r\n" + log + L"\r\n" + Conclusion(state_)).c_str());
        UpdateButtons();
    }

    void UpdateButtons() {
        const bool installed = state_.certInRoot && state_.certInTrustedPublisher;
        EnableWindow(enableButton_, state_.elevated && !state_.secureBootOn && !(state_.testSigning == 1 && installed));
        EnableWindow(disableButton_, state_.elevated && state_.testSigning >= 0);
        EnableWindow(removeButton_, state_.elevated && installed);
    }

    std::wstring DescribeText() const { return sys::DescribeTestSignState(state_); }

    void Enable() {
        if (Confirm((std::wstring(
                        L"将执行以下操作：\n\n"
                        "  1. 把 WinHunter 测试证书导入本机的「受限的根证书颁发机构」和「受信任的发布者」；\n"
                        "  2. 执行  bcdedit /set testsigning on。\n\n"
                        "重启电脑后生效。") +
                    BitLockerNote() + L"是否继续？")
                        .c_str())) {
            std::wstring log;
            const Status status = sys::EnableTestSigning(state_, log);
            ShowLog(log);
            if (status.Failed()) {
                MessageBoxW(hwnd_, (L"启用测试签名失败：" + status.Message()).c_str(), L"测试签名设置", MB_ICONERROR);
            }
        }
    }

    void Disable() {
        if (!Confirm((std::wstring(L"将执行  bcdedit /set testsigning off，重启电脑后 WinHunter 内核驱动将无法加载。\n\n") + BitLockerNote() +
                      L"是否继续？")
                         .c_str())) {
            return;
        }
        std::wstring output;
        const Status status = sys::RunBcdEditTestSigning(false, output);
        ShowLog(status.Ok() ? L"bcdedit：" + (output.empty() ? L"操作成功完成。" : output) + L"\r\n测试签名已关闭：重启电脑后生效。\r\n"
                            : L"关闭测试签名失败。\r\n" + output + L"\r\n");
    }

    void Remove() {
        if (!Confirm(L"将从本机删除 WinHunter 测试证书。删除后测试签名的驱动将无法加载。\n\n是否继续？")) {
            return;
        }
        std::wstring log;
        sys::RemoveTestCertificate(log);
        ShowLog(log);
    }

    HWND status_ = nullptr;
    HWND enableButton_ = nullptr;
    HWND disableButton_ = nullptr;
    HWND removeButton_ = nullptr;
    sys::TestSignState state_;
};

}  // namespace

void ShowTestSignDialog(HWND owner) {
    TestSignDialog dialog;
    dialog.Run(owner, L"内核驱动测试签名设置", 680, 0);
}

}  // namespace wh::ui
