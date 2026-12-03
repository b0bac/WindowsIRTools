#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "base/cancel.h"
#include "base/json.h"
#include "sys/ai_client.h"

namespace wh::views {

// What it takes before the assistant may run a tool.
enum class ToolClass : uint8_t {
    ReadOnly,       // collects information: always offered
    Safe,           // changes nothing on the machine but the tool's own state: always offered
    Confirm,        // a response or containment action: offered only with "allow actions", approved by the user
    AlwaysConfirm,  // an arbitrary command: can never be approved in advance
};

struct ToolResult {
    std::wstring text;
    bool isError = false;
};

// What the model asks for, in the words of the confirmation dialog.
struct AiActionRequest {
    std::wstring title;      // "结束进程 notepad.exe (PID 1234)"
    std::vector<std::pair<std::wstring, std::wstring>> arguments;
    std::wstring reason;     // given by the model
    std::wstring warning;    // what makes this particular target delicate, when something does
    bool alwaysAsk = false;  // ToolClass::AlwaysConfirm
};

struct ToolDefinition {
    std::wstring name;
    std::wstring description;  // for the model
    Json schema;                // JSON Schema of the input object
    ToolClass clazz = ToolClass::ReadOnly;
    // Collects the result for the model. An action refuses a target it must not touch with an
    // error result; the same check runs before the user is asked.
    std::function<ToolResult(const Json& input, CancellationToken& cancel)> run;
    // Action tools: the confirmation from a validated input, and the refusal of a target the
    // tool will not touch however the user decides (then 'request' stays empty).
    std::function<std::wstring(const Json& input, AiActionRequest& request)> describe;
};

// Every tool, in a fixed order (a stable order keeps cached prompts reusable).
const std::vector<ToolDefinition>& AiTools();

// The definitions offered in one request: the read-only and safe tools, plus the action tools
// when 'allowActions' is set.
std::vector<sys::AiToolSpec> AiToolSpecs(bool allowActions);

// Validates a tool call's input against its schema. Returns false with an explanation for the
// model when 'input' is not what the tool asks for.
bool ValidateToolInput(const Json& schema, const Json& input, std::wstring& problem);

}  // namespace wh::views
