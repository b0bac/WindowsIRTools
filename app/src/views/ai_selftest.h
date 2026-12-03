#pragma once
#include <string>

namespace wh::views {

// The AI assistant against a model service on this machine: what it sends, tool calls,
// confirmations, streaming, cancelling, errors, and the dialogs and the page.
bool AiAssistantSelfTest(std::wstring& report, const std::wstring& shotDirectory);

}  // namespace wh::views
