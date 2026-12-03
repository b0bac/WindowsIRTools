#pragma once
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "ui/ui.h"
#include "views/ai_assistant.h"

namespace wh::views {

class AiChatBox;  // the transcript window (a RichEdit; an edit control when there is none)

// The conversation with the model: what was said and done, an input box and the commands.
// The conversation itself lives in AiAssistant and survives leaving this page.
class AiAssistantView : public ui::View, public ui::NotifyHandler {
public:
    AiAssistantView();
    ~AiAssistantView() override;

    void Refresh() override;
    bool HandleCommand(int id) override;
    bool KeepKey(const MSG& message) override;
    std::wstring ExportText() override;
    // 'argument' is a question to put into the input box (other pages hand over what to look at).
    void Navigate(const std::wstring& argument) override;

protected:
    void OnCreated() override;
    void OnDestroyed() override;
    void OnLayout(int width, int height) override;
    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam, bool& handled) override;
    LRESULT OnNotify(NMHDR* header, bool& handled) override;
    bool OnCommand(WORD id, WORD notification, HWND control) override;
    void OnContextMenu(POINT position, HWND control) override;

private:
    void Rebuild();
    void OnChanged();
    void Append(const AiEntry& entry);
    void UpdateState();
    void ShowStatus();
    void Send();
    void NewConversation();
    void OpenLink(size_t index);
    void ShowToolDetails();
    HWND Root() const noexcept;

    static LRESULT CALLBACK InputProc(HWND input, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR id, DWORD_PTR reference);

    std::unique_ptr<AiChatBox> box_;
    std::vector<std::pair<std::wstring, std::wstring>> details_;  // what a link opens: title and text
    HWND input_ = nullptr;
    HWND sendButton_ = nullptr;
    HWND stopButton_ = nullptr;
    HWND newButton_ = nullptr;
    HWND settingsButton_ = nullptr;
    HWND toolsButton_ = nullptr;
    HWND statusLabel_ = nullptr;
    bool busyShown_ = false;
    bool configured_ = false;  // a model service is configured (read again when settings may have changed)
    bool swallowEnter_ = false;  // Enter was taken for sending; its character is dropped next
};

// Self-test of the transcript window and of the page showing the current conversation; saves
// a picture of the page into 'shotDirectory' when given.
bool AiAssistantViewSelfTest(const std::wstring& shotDirectory, std::wstring& report);

}  // namespace wh::views
