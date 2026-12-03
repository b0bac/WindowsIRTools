#pragma once
#include <windows.h>

#include <string>

#include "sys/ai_client.h"
#include "views/ai_tools.h"

namespace wh::views {

// Configures the model endpoint of the AI assistant (address, key, model, limits, safety).
// Returns true when the user accepted; the settings are then saved for this Windows account.
bool ShowAiSettingsDialog(HWND owner);

// Puts an operation the model asked for to the user. Returns true only when they allow it;
// Enter, Esc and the close button all decline.
bool ShowAiActionDialog(HWND owner, const AiActionRequest& request);

// Self-test: opens both dialogs, checks their behaviour, saves pictures of them in
// 'shotDirectory' (when given) and appends the result to 'report'. Nothing is saved to the
// registry. 'probeSettings' must point at a reachable endpoint: the connection test runs against it.
bool AiDialogSelfTest(const std::wstring& shotDirectory, const sys::AiSettings& probeSettings, std::wstring& report);

}  // namespace wh::views
