#pragma once
#include <string>

namespace wh::ui {

// Asks for one line of text (a password, a name); returns false when cancelled.
bool PromptText(HWND owner, const std::wstring& title, const std::wstring& label, bool password, const std::wstring& initial,
                std::wstring& value);

// Opens the input box, checks that it reports what was typed, saves a picture of it when
// 'shotPath' is not empty, and closes it again; appends the result to 'report'.
bool PromptSelfTest(const std::wstring& shotPath, std::wstring& report);

}  // namespace wh::ui
