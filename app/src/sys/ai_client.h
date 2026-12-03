#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "base/cancel.h"
#include "base/error.h"
#include "base/json.h"

namespace wh::sys {

enum class AiProtocol : uint32_t { Anthropic = 0, OpenAiCompatible = 1 };

// Everything the model endpoint needs. Stored per user under HKCU\Software\WinHunter\AI;
// the key is encrypted with DPAPI (readable by this Windows account only).
struct AiSettings {
    AiProtocol protocol = AiProtocol::Anthropic;
    std::wstring baseUrl;
    std::wstring model;
    std::wstring apiKey;
    uint32_t maxTokens = 32000;
    uint32_t effort = 1;         // Anthropic: 0 low, 1 medium, 2 high
    std::wstring temperature;    // OpenAI-compatible only; empty = the server's default
    uint32_t timeoutSeconds = 600;
    std::wstring proxy;          // "" = the user's proxy settings, "direct", or "host:port"
    std::wstring customHeaders;  // "Name: value" per line
    bool stream = true;
    bool allowActions = false;       // response and containment tools are offered to the model
    bool confirmActions = true;      // the user approves every action before it runs
    uint32_t historyTokens = 60000;  // the conversation is replaced by a summary of itself above this (estimated) size
};

AiSettings LoadAiSettings();
void SaveAiSettings(const AiSettings& settings);
// What keeps the configuration from being used, explained in Chinese; empty when it is fine.
std::wstring CheckAiSettings(const AiSettings& settings);

// ---- what an endpoint refused ------------------------------------------------------------
// Optional parts of a request that the endpoint answered 400 to are left out from then on, for
// that endpoint and model, in later sessions too: every turn would otherwise begin with a
// request that is refused. "测试连接" (AiClient::Probe) asks anew and forgets what was recorded.

enum class AiRefusal : uint32_t {
    None = 0,
    CompletionTokens = 1u << 0,  // OpenAI-compatible: max_completion_tokens instead of max_tokens
    NoTemperature = 1u << 1,
    NoUsage = 1u << 2,           // OpenAI-compatible: no stream_options (so no token counts)
    NoFallbacks = 1u << 3,       // Anthropic, first party: no "fallbacks"
    NoEager = 1u << 4,           // Anthropic, first party: no eager_input_streaming
    NoCaching = 1u << 5,         // Anthropic, first party: no cache_control
    NoEffort = 1u << 6,          // Anthropic: no output_config.effort
    NoThinking = 1u << 7,        // Anthropic: no thinking
};

struct AiRefusals {
    uint32_t flags = 0;        // AiRefusal bits
    uint32_t maxTokens = 0;    // an output limit the endpoint accepted after refusing a higher one; 0 = none
};
// Identifies an endpoint with its model: "protocol|base URL|model".
std::wstring AiRefusalKey(const AiSettings& settings);
std::map<std::wstring, AiRefusals> LoadAiRefusals();
void SaveAiRefusals(const std::map<std::wstring, AiRefusals>& refusals);
void ForgetAiRefusals(const AiSettings& settings);

// Well-known endpoints: name, base URL and models (blank separated) for the settings dialog.
struct AiPreset {
    const wchar_t* name;
    const wchar_t* baseUrl;
    const wchar_t* models;
};
const AiPreset* AiPresets(AiProtocol protocol, size_t& count);
std::wstring DefaultBaseUrl(AiProtocol protocol);
std::wstring DefaultModel(AiProtocol protocol);
const wchar_t* AiProtocolName(AiProtocol protocol);

// ---- conversation model (independent of the wire protocol) ----------------------------

struct AiToolSpec {
    std::wstring name;
    std::wstring description;
    Json schema;  // JSON Schema of the input object
};

struct AiBlock {
    // Opaque: replayed exactly as it arrived and shown nowhere (redacted thinking, a
    // "fallback" switch point, a block type WinHunter does not know).
    enum class Kind { Text, Thinking, ToolCall, ToolResult, Opaque } kind = Kind::Text;
    std::wstring text;        // text, thinking, result content
    std::wstring signature;   // thinking signature (Anthropic)
    std::wstring id;          // tool call id, repeated on the matching result
    std::wstring name;        // tool name
    Json input;               // parsed input object (ToolCall); null when 'rawInput' is set
    std::wstring rawInput;    // input as emitted, when it was not valid JSON
    bool isError = false;     // ToolResult reports a failure
    Json wire;                // assistant block exactly as it arrived, replayed in later requests
    std::string inputText;    // a tool call's input as it arrived (JSON text), replayed unchanged
};

struct AiMessage {
    enum class Role { User, Assistant } role = Role::User;
    std::vector<AiBlock> blocks;
};

AiMessage MakeUserMessage(const std::wstring& text);

// ---- the conversation as it is sent ------------------------------------------------------
// Messages are only ever appended to. Never cut or reword what was sent: the current Claude
// models check that every thinking block comes back in the conversation that produced it (the
// system prompt, the tools and all the messages before it unchanged) and refuse the request
// otherwise. Boundaries where the history is nevertheless replaced: a new conversation, and
// compaction (a summary message and nothing older).

// Rough token count: about four ASCII characters per token, one token per other character.
uint64_t EstimateTokens(const std::wstring& text);
uint64_t EstimateTokens(const std::vector<AiMessage>& messages);
// The whole input of a request: system prompt, tool definitions and conversation.
uint64_t EstimateTokens(const std::wstring& systemPrompt, const std::vector<AiToolSpec>& tools, const std::vector<AiMessage>& history);
// Removes every thinking block from the history (text and tool calls stay); returns how many.
// Allowed at any time, and the way out when an endpoint refuses the replayed reasoning.
size_t StripThinking(std::vector<AiMessage>& history);

struct AiUsage {
    uint64_t inputTokens = 0;
    uint64_t outputTokens = 0;
    uint64_t cachedTokens = 0;
    bool measured = false;  // false: estimated from the text length
};

struct AiResponse {
    std::wstring stopReason;  // as reported: "end_turn", "tool_use", "max_tokens", "refusal", "stop", "tool_calls", "length"
    std::wstring stopDetails; // of a refusal: the category the service named, when it did
    std::vector<AiBlock> blocks;  // assistant blocks in order: thinking, text, tool calls
    AiUsage usage;
    std::wstring model;
};

// Why a request failed, beyond the Status.
struct AiFailure {
    std::wstring message;          // what happened, in Chinese
    bool contextTooLong = false;   // the endpoint says the conversation no longer fits its context window
    bool historyRejected = false;  // replayed reasoning was refused because earlier turns changed (Anthropic)
};

// ---- model endpoint --------------------------------------------------------------------

// Talks to one endpoint with the Anthropic Messages API or with the OpenAI-compatible
// Chat Completions API. Member functions are blocking and meant for a worker thread.
class AiClient {
public:
    explicit AiClient(AiSettings settings);
    ~AiClient();
    AiClient(const AiClient&) = delete;
    AiClient& operator=(const AiClient&) = delete;

    // One request of the conversation. 'onText' receives assistant text as it streams
    // (thinking is not passed on).
    Status Complete(const std::wstring& systemPrompt, const std::vector<AiMessage>& history,
                    const std::vector<AiToolSpec>& tools, const std::function<void(const std::wstring& delta)>& onText,
                    AiResponse& response, AiFailure& failure, const CancellationToken& cancel);
    // Asks for a summary of 'history' as one text (what the user wanted, what was found, what
    // is still open): compaction starts the next request with it. The summary request is one
    // more step of the conversation, with its system prompt and tools, so 'systemPrompt' and
    // 'tools' are those of the conversation.
    Status Summarize(const std::wstring& systemPrompt, const std::vector<AiMessage>& history, const std::vector<AiToolSpec>& tools,
                     std::wstring& summary, AiFailure& failure, const CancellationToken& cancel, AiUsage* usage = nullptr);
    // The smallest possible request: checks address, key and model.
    Status Probe(std::wstring& error, const CancellationToken& cancel);

    const AiSettings& Settings() const noexcept { return settings_; }
    // True for the first-party endpoint, where protocol extensions (prompt caching, eager
    // tool input, server-side fallbacks) are known to work.
    bool FirstPartyHost() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
    AiSettings settings_;
};

// Text a model endpoint returns inside an HTTP error, for messages.
std::wstring AiHttpErrorMessage(uint32_t status, const std::string& body);

// For the self-test only: a host that is treated as the first-party endpoint, so that the
// protocol extensions can be tried against a server on this machine. An empty host ends it.
void AiTreatAsFirstParty(const std::wstring& host);

}  // namespace wh::sys
