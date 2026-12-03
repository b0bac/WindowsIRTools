#include "pch.h"
#include "sys/ai_client.h"

#include <algorithm>
#include <iterator>
#include <map>
#include <mutex>

#include <wincrypt.h>
#include <winhttp.h>

#include "base/log.h"
#include "base/string_util.h"
#include "sys/http_client.h"
#include "sys/registry.h"

namespace wh::sys {

namespace {

constexpr const wchar_t* kSettingsKey = L"Software\\WinHunter\\AI";
constexpr const wchar_t* kRefusalsValue = L"Refused";  // REG_MULTI_SZ under the same key
constexpr size_t kMaxRefusals = 32;
constexpr const wchar_t* kAnthropicVersion = L"2026-10-21";
constexpr const wchar_t* kFallbackBeta = L"server-side-fallback-2026-07-01";
constexpr uint32_t kModelError = ERROR_GEN_FAILURE;  // the explanation travels in the error text
constexpr uint32_t kDefaultMaxTokens[2] = {32000, 8192};
constexpr size_t kMaxBlocks = 4096;

// The bits of AiRefusal, for the bitwise expressions of the endpoint.
constexpr uint32_t kQCompletionTokens = static_cast<uint32_t>(AiRefusal::CompletionTokens);
constexpr uint32_t kQNoTemperature = static_cast<uint32_t>(AiRefusal::NoTemperature);
constexpr uint32_t kQNoUsage = static_cast<uint32_t>(AiRefusal::NoUsage);
constexpr uint32_t kQNoFallbacks = static_cast<uint32_t>(AiRefusal::NoFallbacks);
constexpr uint32_t kQNoEager = static_cast<uint32_t>(AiRefusal::NoEager);
constexpr uint32_t kQNoCaching = static_cast<uint32_t>(AiRefusal::NoCaching);
constexpr uint32_t kQNoEffort = static_cast<uint32_t>(AiRefusal::NoEffort);
constexpr uint32_t kQNoThinking = static_cast<uint32_t>(AiRefusal::NoThinking);

// How a summary of the conversation so far is asked for (compaction).
constexpr const wchar_t* kSummaryRequest =
    L"上面的排查过程已经很长。请为下一轮排查写一份摘要，直接输出摘要正文，不要调用工具。内容包括：\n"
    L"1. 用户的要求和已经确认的约束；\n"
    L"2. 已经检查过的项目及结论，保留 PID、路径、哈希、时间等依据；\n"
    L"3. 已经执行的处置操作及结果；\n"
    L"4. 尚未完成的事项和建议的下一步。\n"
    L"控制在 1500 字以内。";

// The stored refusals are read and written as a whole; the requests of one process take turns.
std::mutex& RefusalMutex() {
    static std::mutex mutex;
    return mutex;
}

// A host the self-test names as first party, so that the protocol extensions can be tried
// against a server on this machine. Empty otherwise.
std::wstring& FirstPartyTestHost() {
    static std::wstring host;
    return host;
}

const AiPreset kAnthropicPresets[] = {
    {L"Anthropic", L"https://api.anthropic.com/v1", L"claude-opus-5-5 claude-sonnet-5-5 claude-haiku-5-5"},
};
const AiPreset kOpenAiPresets[] = {
    {L"DeepSeek", L"https://api.deepseek.com/v1", L"deepseek-chat deepseek-reasoner"},
    {L"通义千问 Qwen", L"https://dashscope.aliyuncs.com/compatible-mode/v1", L"qwen-plus qwen-max qwen-turbo"},
    {L"Kimi (Moonshot)", L"https://api.moonshot.cn/v1", L"moonshot-v1-32k moonshot-v1-128k kimi-k2-0905-preview"},
    {L"智谱 GLM", L"https://api.bigmodel.cn/api/paas/v4", L"glm-4.6 glm-4.5 glm-4-flash"},
    {L"字节豆包", L"https://ark.cn-beijing.volces.com/api/v3", L""},
    {L"OpenAI", L"https://api.openai.com/v1", L"gpt-5 gpt-5-mini gpt-4.1"},
    {L"Google Gemini", L"https://generativelanguage.googleapis.com/v1beta/openai", L"gemini-2.5-pro gemini-2.5-flash"},
    {L"Ollama（本机）", L"http://127.0.0.1:11434/v1", L"qwen3 llama3.1 deepseek-r1"},
    {L"LM Studio（本机）", L"http://127.0.0.1:1234/v1", L""},
};

Json J(const std::wstring& value) { return Json::String(value); }

// ---- secrets at rest --------------------------------------------------------------------

std::vector<uint8_t> ProtectSecret(const std::wstring& text) {
    std::vector<uint8_t> blob;
    if (text.empty()) {
        return blob;
    }
    DATA_BLOB input{};
    input.cbData = static_cast<DWORD>(text.size() * sizeof(wchar_t));
    input.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(text.data()));
    DATA_BLOB output{};
    if (CryptProtectData(&input, L"WinHunter", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        blob.assign(output.pbData, output.pbData + output.cbData);
        LocalFree(output.pbData);
    }
    return blob;
}

std::wstring UnprotectSecret(const std::vector<uint8_t>& blob) {
    if (blob.empty() || blob.size() % sizeof(wchar_t) != 0) {
        return std::wstring();
    }
    DATA_BLOB input{};
    input.cbData = static_cast<DWORD>(blob.size());
    input.pbData = const_cast<BYTE*>(blob.data());
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        Log(L"AI key could not be decrypted: %lu (saved by another Windows account?)", GetLastError());
        return std::wstring();
    }
    std::wstring text(reinterpret_cast<const wchar_t*>(output.pbData), output.cbData / sizeof(wchar_t));
    LocalFree(output.pbData);
    return text;
}

bool ReadFlag(RegKey& key, const wchar_t* name, bool& value) {
    uint32_t number = 0;
    if (!key.ReadDword(name, number)) {
        return false;
    }
    value = number != 0;
    return true;
}

std::wstring TrimSlashes(std::wstring url) {
    url = Trim(url);
    while (!url.empty() && url.back() == L'/') {
        url.pop_back();
    }
    return url;
}

// Host of a URL, in lower case ("api.anthropic.com").
std::wstring HostOf(const std::wstring& url) {
    std::wstring rest = Trim(url);
    const size_t scheme = rest.find(L"://");
    if (scheme != std::wstring::npos) {
        rest = rest.substr(scheme + 3);
    }
    const size_t end = rest.find_first_of(L"/:?#@");
    return ToLower(end == std::wstring::npos ? rest : rest.substr(0, end));
}

// "Name: value" per line.
std::vector<std::pair<std::wstring, std::wstring>> ParseHeaderLines(const std::wstring& text) {
    std::vector<std::pair<std::wstring, std::wstring>> headers;
    size_t position = 0;
    while (position < text.size()) {
        size_t end = text.find(L'\n', position);
        if (end == std::wstring::npos) {
            end = text.size();
        }
        std::wstring_view line(text.data() + position, end - position);
        if (!line.empty() && line.back() == L'\r') {
            line.remove_suffix(1);
        }
        position = end + 1;
        const size_t colon = line.find(L':');
        if (colon == std::wstring_view::npos || colon == 0) {
            continue;
        }
        const std::wstring name = Trim(line.substr(0, colon));
        const std::wstring value = Trim(line.substr(colon + 1));
        if (!name.empty()) {
            headers.emplace_back(name, value);
        }
    }
    return headers;
}

void SetHeader(std::vector<std::pair<std::wstring, std::wstring>>& headers, const std::wstring& name,
               const std::wstring& value) {
    for (auto& header : headers) {
        if (IEquals(header.first, name)) {
            header.second = value;
            return;
        }
    }
    headers.emplace_back(name, value);
}

// ---- wire messages ----------------------------------------------------------------------

// An assistant block for the next request, exactly as it arrived. The input of a streamed tool
// call is put back as it came, piece by piece: not a normalized copy of it.
Json Replay(const AiBlock& block) {
    if (block.inputText.empty()) {
        return block.wire;
    }
    return Json::Raw(L"{\"type\":\"tool_use\",\"id\":" + Json::String(block.id).Dump() + L",\"name\":" + Json::String(block.name).Dump() +
                     L",\"input\":" + Utf8ToWide(block.inputText) + L"}");
}

// The arguments of a tool call as text, as they arrived where that is known.
std::wstring ArgumentsOf(const AiBlock& block) {
    if (!block.inputText.empty()) {
        return Utf8ToWide(block.inputText);
    }
    return block.rawInput.empty() ? block.input.Dump() : block.rawInput;
}

AiBlock BlockFromJson(const Json& wire) {
    AiBlock block;
    block.wire = wire;
    const std::wstring type = wire.Get(L"type").AsText();
    if (type == L"thinking") {
        block.kind = AiBlock::Kind::Thinking;
        block.text = wire.Get(L"thinking").AsString();
        block.signature = wire.Get(L"signature").AsString();
    } else if (type == L"tool_use") {
        block.kind = AiBlock::Kind::ToolCall;
        block.id = wire.Get(L"id").AsString();
        block.name = wire.Get(L"name").AsString();
        block.input = wire.Get(L"input");
    } else if (type == L"redacted_thinking" || type == L"fallback" || (type != L"text" && !type.empty())) {
        block.kind = AiBlock::Kind::Opaque;  // goes back as it came, and has nothing to show
    } else {
        block.kind = AiBlock::Kind::Text;
        block.text = wire.Get(L"text").AsString();
    }
    return block;
}

// Consecutive messages of one role are merged, so the roles strictly alternate.
Json AnthropicMessages(const std::vector<AiMessage>& history) {
    Json messages = Json::Array();
    for (const AiMessage& message : history) {
        const bool assistant = message.role == AiMessage::Role::Assistant;
        const wchar_t* role = assistant ? L"assistant" : L"user";
        Json content = Json::Array();
        for (const AiBlock& block : message.blocks) {
            if (assistant && block.wire.IsObject()) {
                content.Push(Replay(block));  // exactly as it arrived: reasoning is checked against it
                continue;
            }
            if (block.kind == AiBlock::Kind::Text && block.text.empty()) {
                continue;
            }
            Json wire = Json::Object();
            if (block.kind == AiBlock::Kind::Text) {
                wire.Set(L"type", J(L"text"));
                wire.Set(L"text", J(block.text));
            } else if (block.kind == AiBlock::Kind::ToolCall) {
                wire.Set(L"type", J(L"tool_use"));
                wire.Set(L"id", J(block.id));
                wire.Set(L"name", J(block.name));
                wire.Set(L"input", block.input.IsObject() ? block.input : Json::Object());
            } else {
                wire.Set(L"type", J(L"tool_result"));
                wire.Set(L"tool_use_id", J(block.id));
                wire.Set(L"content", J(block.text));
                if (block.isError) {
                    wire.Set(L"is_error", Json::Boolean(true));
                }
            }
            content.Push(std::move(wire));
        }
        if (content.Size() == 0) {
            continue;
        }
        Json* last = messages.Size() > 0 ? &messages.At(messages.Size() - 1) : nullptr;
        Json* previous = last != nullptr ? last->Find(L"content") : nullptr;
        if (previous != nullptr && last->Get(L"role").AsText() == role) {
            for (const Json& block : content.Items()) {
                previous->Push(block);
            }
        } else {
            Json entry = Json::Object();
            entry.Set(L"role", J(role));
            entry.Set(L"content", std::move(content));
            messages.Push(std::move(entry));
        }
    }
    return messages;
}

Json OpenAiMessages(const std::wstring& systemPrompt, const std::vector<AiMessage>& history, bool replayReasoning) {
    Json messages = Json::Array();
    Json system = Json::Object();
    system.Set(L"role", J(L"system"));
    system.Set(L"content", J(systemPrompt));
    messages.Push(std::move(system));
    for (const AiMessage& message : history) {
        if (message.role == AiMessage::Role::Assistant) {
            std::wstring text;
            std::wstring reasoning;
            Json calls = Json::Array();
            for (const AiBlock& block : message.blocks) {
                if (block.kind == AiBlock::Kind::Text) {
                    text += block.text;
                } else if (block.kind == AiBlock::Kind::Thinking) {
                    reasoning += block.text;
                } else if (block.kind == AiBlock::Kind::ToolCall) {
                    Json function = Json::Object();
                    function.Set(L"name", J(block.name));
                    function.Set(L"arguments", J(ArgumentsOf(block)));
                    Json call = Json::Object();
                    call.Set(L"id", J(block.id));
                    call.Set(L"type", J(L"function"));
                    call.Set(L"function", std::move(function));
                    calls.Push(std::move(call));
                }
            }
            if (text.empty() && calls.Size() == 0) {
                continue;
            }
            Json entry = Json::Object();
            entry.Set(L"role", J(L"assistant"));
            entry.Set(L"content", J(text));
            // DeepSeek expects the reasoning of the running turn back while tools execute.
            if (replayReasoning && !reasoning.empty()) {
                entry.Set(L"reasoning_content", J(reasoning));
            }
            if (calls.Size() > 0) {
                entry.Set(L"tool_calls", std::move(calls));
            }
            messages.Push(std::move(entry));
            continue;
        }
        for (const AiBlock& block : message.blocks) {
            Json entry = Json::Object();
            if (block.kind == AiBlock::Kind::ToolResult) {
                entry.Set(L"role", J(L"tool"));
                entry.Set(L"tool_call_id", J(block.id));
                entry.Set(L"content", J(block.text));
            } else if (block.kind == AiBlock::Kind::Text && !block.text.empty()) {
                entry.Set(L"role", J(L"user"));
                entry.Set(L"content", J(block.text));
            } else {
                continue;
            }
            messages.Push(std::move(entry));
        }
    }
    return messages;
}

// Parses the input of a tool call once all fragments have arrived.
void ResolveToolInput(const std::string& arguments, AiBlock& block) {
    std::wstring text = Utf8ToWide(arguments);
    if (Trim(text).empty()) {
        block.input = Json::Object();  // a tool without arguments
        block.rawInput.clear();
        return;
    }
    std::wstring error;
    const Json parsed = Json::Parse(text, &error);
    if (parsed.IsObject()) {
        block.input = parsed;
        block.rawInput.clear();
    } else {
        block.input = Json();
        block.rawInput = text.substr(0, 2000);  // the caller answers with an error result
    }
}

// ---- server-sent events -----------------------------------------------------------------

class SseDecoder {
public:
    using Handler = std::function<void(const std::string& event, const std::string& data)>;

    void SetHandler(Handler handler) { handler_ = std::move(handler); }

    void Feed(const char* data, size_t size) {
        buffer_.append(data, size);
        size_t start = 0;
        for (;;) {
            const size_t newline = buffer_.find('\n', start);
            if (newline == std::string::npos) {
                break;
            }
            const std::string line = buffer_.substr(start, newline - start);
            start = newline + 1;
            size_t length = line.size();
            if (length > 0 && line[length - 1] == '\r') {
                --length;
            }
            if (length == 0) {
                Dispatch();  // events end with a blank line
            } else if (line[0] != ':') {  // ": comment" keeps a connection alive
                const size_t colon = line.find(':');
                const std::string field = line.substr(0, colon == std::string::npos ? length : colon);
                size_t valueStart = colon == std::string::npos ? length : colon + 1;
                if (valueStart < length && line[valueStart] == ' ') {
                    ++valueStart;
                }
                const std::string value = line.substr(valueStart, length - valueStart);
                if (field == "event") {
                    event_ = value;
                } else if (field == "data") {
                    if (!data_.empty()) {
                        data_ += '\n';
                    }
                    data_ += value;
                }
            }
        }
        buffer_.erase(0, start);
        if (buffer_.size() > 64 * 1024 * 1024) {
            buffer_.clear();  // no line ending for 64 MB: this is not a text stream
        }
    }

    // Processes an event that the stream ended before a blank line could terminate.
    void Finish() { Dispatch(); }

private:
    void Dispatch() {
        if (!data_.empty() && handler_) {
            handler_(event_, data_);
        }
        event_.clear();
        data_.clear();
    }

    std::string buffer_;
    std::string event_;
    std::string data_;
    Handler handler_;
};

// Reads the usage object of a non-streaming or starting Anthropic message.
void ReadAnthropicUsage(const Json& usage, AiUsage& out) {
    if (!usage.IsObject()) {
        return;
    }
    out.measured = true;
    out.cachedTokens = static_cast<uint64_t>((std::max)(int64_t{0}, usage.Get(L"cache_read_input_tokens").AsInt()));
    out.inputTokens = static_cast<uint64_t>((std::max)(int64_t{0}, usage.Get(L"input_tokens").AsInt())) + out.cachedTokens;
    const int64_t output = usage.Get(L"output_tokens").AsInt();
    if (output > 0) {
        out.outputTokens = static_cast<uint64_t>(output);
    }
}

// Anthropic Messages API: collects a streaming response event by event.
class AnthropicStream {
public:
    void OnEvent(const std::string& event, const std::string& data) {
        const Json value = Json::Parse(Utf8ToWide(data), nullptr);
        if (!value.IsObject()) {
            return;
        }
        const std::wstring type = value.Get(L"type").AsText();
        if (type == L"error" || event == "error" || value.Get(L"error").IsObject()) {
            const Json& error = value.Get(L"error");
            failure = L"模型服务返回错误：" + error.Get(L"type").AsText() + L"，" + error.Get(L"message").AsText();
            overloaded = IEquals(error.Get(L"type").AsText(), L"overloaded_error");
            return;
        }
        if (type == L"message_start") {
            const Json& message = value.Get(L"message");
            response.model = message.Get(L"model").AsString();
            ReadAnthropicUsage(message.Get(L"usage"), response.usage);
        } else if (type == L"content_block_start") {
            const int64_t index = value.Get(L"index").AsInt(-1);
            if (index < 0 || static_cast<size_t>(index) >= kMaxBlocks) {
                return;
            }
            while (wires.size() <= static_cast<size_t>(index)) {
                wires.emplace_back(Json::Object());
                blocks.emplace_back();
                partials.emplace_back();
            }
            wires[static_cast<size_t>(index)] = value.Get(L"content_block");
            blocks[static_cast<size_t>(index)] = BlockFromJson(wires[static_cast<size_t>(index)]);
        } else if (type == L"content_block_delta") {
            const int64_t index = value.Get(L"index").AsInt(-1);
            if (index < 0 || static_cast<size_t>(index) >= blocks.size()) {
                return;
            }
            const Json& delta = value.Get(L"delta");
            const std::wstring kind = delta.Get(L"type").AsText();
            if (kind == L"text_delta") {
                const std::wstring text = delta.Get(L"text").AsString();
                blocks[static_cast<size_t>(index)].text += text;
                if (onText) {
                    onText(text);
                }
            } else if (kind == L"thinking_delta") {
                blocks[static_cast<size_t>(index)].text += delta.Get(L"thinking").AsString();
            } else if (kind == L"signature_delta") {
                blocks[static_cast<size_t>(index)].signature += delta.Get(L"signature").AsString();
            } else if (kind == L"input_json_delta") {
                partials[static_cast<size_t>(index)] += WideToUtf8(delta.Get(L"partial_json").AsString());
            }
        } else if (type == L"content_block_stop") {
            const int64_t index = value.Get(L"index").AsInt(-1);
            if (index < 0 || static_cast<size_t>(index) >= blocks.size()) {
                return;
            }
            AiBlock& block = blocks[static_cast<size_t>(index)];
            Json& wire = wires[static_cast<size_t>(index)];
            if (block.kind == AiBlock::Kind::ToolCall) {
                ResolveToolInput(partials[static_cast<size_t>(index)], block);
                wire.Set(L"input", block.input.IsObject() ? block.input : Json::Object());
                if (block.input.IsObject()) {
                    // The input as it streamed, for the next request.
                    block.inputText = partials[static_cast<size_t>(index)].empty() ? std::string("{}") : partials[static_cast<size_t>(index)];
                }
            } else if (block.kind != AiBlock::Kind::Opaque) {  // an opaque block goes back as it started
                wire.Set(block.kind == AiBlock::Kind::Thinking ? L"thinking" : L"text", J(block.text));
                if (block.kind == AiBlock::Kind::Thinking) {
                    wire.Set(L"signature", J(block.signature));
                }
            }
        } else if (type == L"message_delta") {
            const Json& delta = value.Get(L"delta");
            const std::wstring reason = delta.Get(L"stop_reason").AsText();
            if (!reason.empty()) {
                response.stopReason = reason;
            }
            const std::wstring category = delta.Get(L"stop_details").Get(L"category").AsText();
            if (!category.empty()) {
                response.stopDetails = category;
            }
            const int64_t output = value.Get(L"usage").Get(L"output_tokens").AsInt();
            if (output > 0) {
                response.usage.outputTokens = static_cast<uint64_t>(output);
                response.usage.measured = true;
            }
        } else if (type == L"message_stop") {
            stopped = true;
        }
    }

    // A whole (non-streaming) response message.
    void Load(const Json& message) {
        response.model = message.Get(L"model").AsString();
        response.stopReason = message.Get(L"stop_reason").AsText();
        response.stopDetails = message.Get(L"stop_details").Get(L"category").AsText();
        ReadAnthropicUsage(message.Get(L"usage"), response.usage);
        for (const Json& wire : message.Get(L"content").Items()) {
            if (wire.IsObject()) {
                blocks.push_back(BlockFromJson(wire));
                wires.push_back(wire);
            }
        }
    }

    AiResponse Take() {
        for (size_t i = 0; i < blocks.size(); ++i) {
            blocks[i].wire = wires[i];
        }
        response.blocks = std::move(blocks);
        return std::move(response);
    }

    std::function<void(const std::wstring& delta)> onText;
    std::wstring failure;
    bool overloaded = false;
    bool stopped = false;

private:
    AiResponse response;
    std::vector<Json> wires;            // blocks as they will be replayed in the history
    std::vector<AiBlock> blocks;
    std::vector<std::string> partials;  // tool input fragments
};

// OpenAI-compatible Chat Completions API: collects a streaming response chunk by chunk.
class OpenAiStream {
public:
    void OnData(const std::string& event, const std::string& data) {
        (void)event;
        if (data == "[DONE]") {
            done = true;
            return;
        }
        const Json chunk = Json::Parse(Utf8ToWide(data), nullptr);
        if (!chunk.IsObject()) {
            return;
        }
        if (chunk.Get(L"error").IsObject()) {
            const Json& error = chunk.Get(L"error");
            failure = L"模型服务返回错误：" + error.Get(L"type").AsText() + L"，" + error.Get(L"message").AsText();
            return;
        }
        const Json& usage = chunk.Get(L"usage");
        if (usage.IsObject()) {
            const int64_t input = usage.Get(L"prompt_tokens").AsInt();
            const int64_t output = usage.Get(L"completion_tokens").AsInt();
            if (input > 0 || output > 0) {
                response.usage.measured = true;
                response.usage.inputTokens = static_cast<uint64_t>((std::max)(int64_t{0}, input));
                response.usage.outputTokens = static_cast<uint64_t>((std::max)(int64_t{0}, output));
                response.usage.cachedTokens =
                    static_cast<uint64_t>((std::max)(int64_t{0}, usage.Get(L"prompt_tokens_details").Get(L"cached_tokens").AsInt()));
            }
        }
        if (chunk.Get(L"model").IsString() && !chunk.Get(L"model").AsString().empty()) {
            response.model = chunk.Get(L"model").AsString();
        }
        const Json& choice = chunk.Get(L"choices").At(0);
        if (!choice.IsObject()) {
            return;
        }
        if (choice.Get(L"finish_reason").IsString()) {
            response.stopReason = choice.Get(L"finish_reason").AsString();
        }
        const Json& delta = choice.Get(L"delta");
        if (!delta.IsObject()) {
            return;
        }
        const Json* reasoning = delta.Find(L"reasoning_content");
        if (reasoning == nullptr || !reasoning->IsString()) {
            reasoning = delta.Find(L"reasoning");
        }
        if (reasoning != nullptr && reasoning->IsString() && !reasoning->AsString().empty()) {
            if (blocks.empty() || blocks.back().kind != AiBlock::Kind::Thinking) {
                AppendBlock(AiBlock{});
                blocks.back().kind = AiBlock::Kind::Thinking;
            }
            blocks.back().text += reasoning->AsString();
        }
        const Json& content = delta.Get(L"content");
        if (content.IsString() && !content.AsString().empty()) {
            AppendText(content.AsString());
        } else if (content.IsArray()) {
            for (const Json& part : content.Items()) {
                if (part.Get(L"text").IsString()) {
                    AppendText(part.Get(L"text").AsString());
                }
            }
        }
        size_t position = 0;
        for (const Json& call : delta.Get(L"tool_calls").Items()) {
            const size_t ordinal = position++;
            if (!call.IsObject()) {
                continue;
            }
            int64_t index = static_cast<int64_t>(ordinal);
            if (call.Get(L"index").IsNumber()) {
                index = call.Get(L"index").AsInt();
            }
            if (index < 0 || static_cast<size_t>(index) >= kMaxBlocks) {
                continue;
            }
            auto found = blockOfCall.find(static_cast<int>(index));
            if (found == blockOfCall.end()) {
                AiBlock block;
                block.kind = AiBlock::Kind::ToolCall;
                AppendBlock(std::move(block));
                found = blockOfCall.emplace(static_cast<int>(index), blocks.size() - 1).first;
            }
            AiBlock& block = blocks[found->second];
            if (call.Get(L"id").IsString() && block.id.empty()) {
                block.id = call.Get(L"id").AsString();
            }
            const Json& function = call.Get(L"function");
            if (function.Get(L"name").IsString()) {
                block.name += function.Get(L"name").AsString();
            }
            if (function.Get(L"arguments").IsString()) {
                arguments[found->second] += WideToUtf8(function.Get(L"arguments").AsString());
            }
        }
    }

    // A whole (non-streaming) response.
    void Load(const Json& root) {
        response.model = root.Get(L"model").AsString();
        ReadWholeUsage(root.Get(L"usage"));
        const Json& choice = root.Get(L"choices").At(0);
        response.stopReason = choice.Get(L"finish_reason").AsString();
        const Json& message = choice.Get(L"message");
        if (message.Get(L"reasoning_content").IsString() && !message.Get(L"reasoning_content").AsString().empty()) {
            AiBlock block;
            block.kind = AiBlock::Kind::Thinking;
            block.text = message.Get(L"reasoning_content").AsString();
            AppendBlock(std::move(block));
        }
        const Json& content = message.Get(L"content");
        if (content.IsString() && !content.AsString().empty()) {
            AiBlock block;
            block.text = content.AsString();
            AppendBlock(std::move(block));
        } else if (content.IsArray()) {
            for (const Json& part : content.Items()) {
                if (part.Get(L"text").IsString()) {
                    AiBlock block;
                    block.text = part.Get(L"text").AsString();
                    AppendBlock(std::move(block));
                }
            }
        }
        for (const Json& call : message.Get(L"tool_calls").Items()) {
            AiBlock block;
            block.kind = AiBlock::Kind::ToolCall;
            block.id = call.Get(L"id").AsString();
            block.name = call.Get(L"function").Get(L"name").AsString();
            const std::wstring argsText = call.Get(L"function").Get(L"arguments").AsString();
            ResolveToolInput(WideToUtf8(argsText), block);
            block.inputText = WideToUtf8(argsText);
            AppendBlock(std::move(block));
        }
    }

    AiResponse Take() {
        for (const auto& call : blockOfCall) {
            ResolveToolInput(arguments[call.second], blocks[call.second]);
            blocks[call.second].inputText = arguments[call.second];
        }
        response.blocks = std::move(blocks);
        return std::move(response);
    }

    std::function<void(const std::wstring& delta)> onText;
    std::wstring failure;
    bool done = false;

private:
    void AppendBlock(AiBlock block) {
        blocks.push_back(std::move(block));
        arguments.emplace_back();
    }

    void AppendText(const std::wstring& text) {
        if (blocks.empty() || blocks.back().kind != AiBlock::Kind::Text) {
            AiBlock block;
            AppendBlock(std::move(block));  // text is the default kind
        }
        blocks.back().text += text;
        if (onText) {
            onText(text);
        }
    }

    void ReadWholeUsage(const Json& usage) {
        if (!usage.IsObject()) {
            return;
        }
        const int64_t input = usage.Get(L"prompt_tokens").AsInt();
        const int64_t output = usage.Get(L"completion_tokens").AsInt();
        if (input > 0 || output > 0) {
            response.usage.measured = true;
            response.usage.inputTokens = static_cast<uint64_t>((std::max)(int64_t{0}, input));
            response.usage.outputTokens = static_cast<uint64_t>((std::max)(int64_t{0}, output));
            response.usage.cachedTokens =
                static_cast<uint64_t>((std::max)(int64_t{0}, usage.Get(L"prompt_tokens_details").Get(L"cached_tokens").AsInt()));
        }
    }

    AiResponse response;
    std::vector<AiBlock> blocks;
    std::vector<std::string> arguments;  // tool input fragments, one per block
    std::map<int, size_t> blockOfCall;   // index of a streamed tool call -> position in 'blocks'
};

}  // namespace

// ---- settings ----------------------------------------------------------------------------

const AiPreset* AiPresets(AiProtocol protocol, size_t& count) {
    if (protocol == AiProtocol::OpenAiCompatible) {
        count = std::size(kOpenAiPresets);
        return kOpenAiPresets;
    }
    count = std::size(kAnthropicPresets);
    return kAnthropicPresets;
}

std::wstring DefaultBaseUrl(AiProtocol protocol) {
    size_t count = 0;
    const AiPreset* presets = AiPresets(protocol, count);
    return presets[0].baseUrl;
}

std::wstring DefaultModel(AiProtocol protocol) {
    size_t count = 0;
    const AiPreset* presets = AiPresets(protocol, count);
    const std::wstring models = presets[0].models;
    const size_t blank = models.find(L' ');
    return blank == std::wstring::npos ? models : models.substr(0, blank);
}

const wchar_t* AiProtocolName(AiProtocol protocol) {
    return protocol == AiProtocol::OpenAiCompatible ? L"OpenAI 兼容 (Chat Completions)" : L"Anthropic (Messages API)";
}

AiSettings LoadAiSettings() {
    AiSettings settings;
    settings.baseUrl = DefaultBaseUrl(settings.protocol);
    settings.model = DefaultModel(settings.protocol);
    RegKey key;
    if (key.Open(HKEY_CURRENT_USER, kSettingsKey, KEY_READ).Failed()) {
        return settings;
    }
    uint32_t number = 0;
    if (key.ReadDword(L"Protocol", number) && number == 1) {
        settings.protocol = AiProtocol::OpenAiCompatible;
        settings.baseUrl = DefaultBaseUrl(settings.protocol);
        settings.model = DefaultModel(settings.protocol);
        settings.maxTokens = kDefaultMaxTokens[1];
    }
    if (const auto text = key.ReadString(L"BaseUrl"); text && !Trim(*text).empty()) {
        settings.baseUrl = Trim(*text);
    }
    if (const auto text = key.ReadString(L"Model"); text && !Trim(*text).empty()) {
        settings.model = Trim(*text);
    }
    if (const auto blob = key.ReadBinary(L"Key")) {
        settings.apiKey = UnprotectSecret(*blob);
    }
    if (key.ReadDword(L"MaxTokens", number) && number >= 256) {
        settings.maxTokens = (std::min)(number, 200000u);
    }
    if (key.ReadDword(L"Effort", number) && number <= 2) {
        settings.effort = number;
    }
    if (const auto text = key.ReadString(L"Temperature")) {
        settings.temperature = Trim(*text);
    }
    if (key.ReadDword(L"TimeoutSeconds", number) && number >= 10) {
        settings.timeoutSeconds = (std::min)(number, 3600u);
    }
    if (const auto text = key.ReadString(L"Proxy")) {
        settings.proxy = Trim(*text);
    }
    if (const auto text = key.ReadString(L"Headers")) {
        settings.customHeaders = *text;
    }
    ReadFlag(key, L"Stream", settings.stream);
    ReadFlag(key, L"AllowActions", settings.allowActions);
    ReadFlag(key, L"ConfirmActions", settings.confirmActions);
    if (key.ReadDword(L"HistoryTokens", number) && number >= 8000) {
        settings.historyTokens = (std::min)(number, 400000u);
    }
    return settings;
}

void SaveAiSettings(const AiSettings& settings) {
    RegKey key;
    if (key.Create(HKEY_CURRENT_USER, kSettingsKey, KEY_SET_VALUE).Failed()) {
        return;
    }
    const std::vector<uint8_t> keyBlob = ProtectSecret(settings.apiKey);
    key.WriteDword(L"Protocol", settings.protocol == AiProtocol::OpenAiCompatible ? 1 : 0);
    key.WriteString(L"BaseUrl", settings.baseUrl);
    key.WriteString(L"Model", settings.model);
    if (keyBlob.empty()) {
        key.DeleteValue(L"Key");
    } else {
        key.WriteBinary(L"Key", REG_BINARY, keyBlob.data(), keyBlob.size());
    }
    key.WriteDword(L"MaxTokens", settings.maxTokens);
    key.WriteDword(L"Effort", settings.effort);
    key.WriteString(L"Temperature", settings.temperature);
    key.WriteDword(L"TimeoutSeconds", settings.timeoutSeconds);
    key.WriteString(L"Proxy", settings.proxy);
    key.WriteString(L"Headers", settings.customHeaders);
    key.WriteDword(L"Stream", settings.stream ? 1 : 0);
    key.WriteDword(L"AllowActions", settings.allowActions ? 1 : 0);
    key.WriteDword(L"ConfirmActions", settings.confirmActions ? 1 : 0);
    key.WriteDword(L"HistoryTokens", settings.historyTokens);
}

std::wstring AiRefusalKey(const AiSettings& settings) {
    return std::wstring(settings.protocol == AiProtocol::OpenAiCompatible ? L"openai|" : L"anthropic|") + ToLower(TrimSlashes(settings.baseUrl)) +
           L"|" + Trim(settings.model);
}

// "endpoint|flags in hex|output limit" per line.
std::map<std::wstring, AiRefusals> LoadAiRefusals() {
    std::map<std::wstring, AiRefusals> refusals;
    RegKey key;
    if (key.Open(HKEY_CURRENT_USER, kSettingsKey, KEY_READ).Failed()) {
        return refusals;
    }
    for (const std::wstring& line : key.ReadMultiString(kRefusalsValue)) {
        const size_t limitAt = line.rfind(L'|');
        const size_t flagsAt = limitAt == std::wstring::npos ? std::wstring::npos : line.rfind(L'|', limitAt - 1);
        if (flagsAt == std::wstring::npos || flagsAt == 0) {
            continue;
        }
        AiRefusals entry;
        wchar_t* end = nullptr;
        entry.flags = static_cast<uint32_t>(wcstoul(line.c_str() + flagsAt + 1, &end, 16));
        entry.maxTokens = static_cast<uint32_t>(wcstoul(line.c_str() + limitAt + 1, nullptr, 10));
        if (entry.flags != 0 || entry.maxTokens != 0) {
            refusals[line.substr(0, flagsAt)] = entry;
        }
    }
    return refusals;
}

void SaveAiRefusals(const std::map<std::wstring, AiRefusals>& refusals) {
    std::wstring list;  // REG_MULTI_SZ: every string ends with a zero, then one more closes the list
    size_t kept = 0;
    for (const auto& entry : refusals) {
        if ((entry.second.flags == 0 && entry.second.maxTokens == 0) || kept == kMaxRefusals) {
            continue;  // nothing was refused, or the list is full
        }
        wchar_t tail[48] = {};
        swprintf(tail, static_cast<size_t>(std::size(tail)), L"|%X|%u", entry.second.flags, entry.second.maxTokens);
        list += entry.first + tail + L'\0';
        ++kept;
    }
    if (kept == 0) {
        RegKey existing;  // no key is created for an empty list
        if (!existing.Open(HKEY_CURRENT_USER, kSettingsKey, KEY_SET_VALUE).Failed()) {
            existing.DeleteValue(kRefusalsValue);
        }
        return;
    }
    RegKey key;
    if (key.Create(HKEY_CURRENT_USER, kSettingsKey, KEY_SET_VALUE).Failed()) {
        return;
    }
    list += L'\0';
    key.WriteBinary(kRefusalsValue, REG_MULTI_SZ, list.data(), list.size() * sizeof(wchar_t));
}

void ForgetAiRefusals(const AiSettings& settings) {
    const std::lock_guard<std::mutex> lock(RefusalMutex());
    auto refusals = LoadAiRefusals();
    if (refusals.erase(AiRefusalKey(settings)) > 0) {
        SaveAiRefusals(refusals);
    }
}

std::wstring CheckAiSettings(const AiSettings& settings) {
    URL_COMPONENTSW parts;
    ZeroMemory(&parts, sizeof(parts));
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = static_cast<DWORD>(-1);
    parts.dwHostNameLength = static_cast<DWORD>(-1);
    parts.dwUserNameLength = static_cast<DWORD>(-1);
    parts.dwUrlPathLength = static_cast<DWORD>(-1);
    parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (settings.baseUrl.empty() || settings.baseUrl.size() > 2000 || !WinHttpCrackUrl(settings.baseUrl.c_str(), 0, 0, &parts) ||
        parts.dwHostNameLength == 0 || (parts.nScheme != INTERNET_SCHEME_HTTP && parts.nScheme != INTERNET_SCHEME_HTTPS)) {
        return L"API 地址无效：请填写以 http:// 或 https:// 开头的完整地址。";
    }
    if (parts.dwExtraInfoLength != 0) {
        return L"API 地址不能带有 ? 或 # 之后的内容，只填接口地址本身。";
    }
    if (settings.model.empty()) {
        return L"请填写模型名称。";
    }
    if (settings.apiKey.empty() && AiClient(settings).FirstPartyHost()) {
        return L"这个模型服务需要 API Key，请向服务商申请后填写。";
    }
    if (settings.maxTokens < 256 || settings.maxTokens > 200000) {
        return L"最大输出 tokens 需要是 256 到 200000 之间的整数。";
    }
    if (settings.timeoutSeconds < 10 || settings.timeoutSeconds > 3600) {
        return L"超时需要是 10 到 3600 之间的秒数。";
    }
    if (settings.historyTokens < 8000 || settings.historyTokens > 400000) {
        return L"对话上下文上限需要是 8000 到 400000 之间的整数。";
    }
    if (!settings.temperature.empty()) {
        wchar_t* end = nullptr;
        const double value = wcstod(settings.temperature.c_str(), &end);
        if (end == settings.temperature.c_str() || *end != L'\0' || value < 0.0 || value > 2.0) {
            return L"温度需要留空，或是 0 到 2 之间的数字。";
        }
    }
    if (!settings.proxy.empty() && !IEquals(settings.proxy, L"direct")) {
        std::wstring host = settings.proxy;
        std::wstring port;
        const size_t colon = settings.proxy.rfind(L':');
        if (colon != std::wstring::npos) {
            host = settings.proxy.substr(0, colon);
            port = settings.proxy.substr(colon + 1);
        }
        if (!host.empty() && host.front() == L'[' && host.back() == L']') {
            host = host.substr(1, host.size() - 2);
        }
        bool valid = !host.empty() && port.size() <= 5;
        for (const wchar_t c : host) {
            valid = valid && ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'.' || c == L'-' || c == L':');
        }
        uint64_t portNumber = 80;
        valid = valid && (port.empty() || (ParseUint(port, portNumber) && portNumber >= 1 && portNumber <= 65535));
        if (!valid) {
            return L"网络代理需要是 host:port 的形式，例如 127.0.0.1:7890。";
        }
    }
    for (const std::wstring& line : Split(settings.customHeaders, L'\n')) {
        std::wstring text = line;
        if (!text.empty() && text.back() == L'\r') {
            text.pop_back();
        }
        if (!Trim(text).empty() && text.find(L':') == std::wstring::npos) {
            return L"自定义请求头的格式不对：每行一个，写作「名称: 值」。";
        }
    }
    return std::wstring();
}

// ---- conversation helpers ---------------------------------------------------------------

AiMessage MakeUserMessage(const std::wstring& text) {
    AiMessage message;
    AiBlock block;
    block.text = text;
    message.blocks.push_back(std::move(block));
    return message;
}

uint64_t EstimateTokens(const std::wstring& text) {
    size_t ascii = 0;
    for (const wchar_t c : text) {
        if (c < 0x80) {
            ++ascii;
        }
    }
    return (text.size() - ascii) + ascii / 4;
}

uint64_t EstimateTokens(const std::vector<AiMessage>& messages) {
    uint64_t total = 0;
    for (const AiMessage& message : messages) {
        total += 4;
        for (const AiBlock& block : message.blocks) {
            total += 8 + EstimateTokens(block.text) + EstimateTokens(block.name) + EstimateTokens(block.signature);
            if (block.kind == AiBlock::Kind::ToolCall) {
                total += EstimateTokens(ArgumentsOf(block));
            }
        }
    }
    return total;
}

uint64_t EstimateTokens(const std::wstring& systemPrompt, const std::vector<AiToolSpec>& tools, const std::vector<AiMessage>& history) {
    uint64_t total = EstimateTokens(systemPrompt) + EstimateTokens(history);
    for (const AiToolSpec& spec : tools) {
        total += EstimateTokens(spec.name) + EstimateTokens(spec.description) + EstimateTokens(spec.schema.Dump());
    }
    return total;
}

size_t StripThinking(std::vector<AiMessage>& history) {
    size_t dropped = 0;
    for (AiMessage& message : history) {
        std::vector<AiBlock> kept;
        for (const AiBlock& block : message.blocks) {
            const bool reasoning = block.kind == AiBlock::Kind::Thinking ||
                                   (block.kind == AiBlock::Kind::Opaque && block.wire.Get(L"type").AsText() == L"redacted_thinking");
            if (reasoning) {
                ++dropped;
                continue;
            }
            kept.push_back(block);
        }
        message.blocks = std::move(kept);
    }
    return dropped;
}

// What services say when the conversation outgrew the context window of the model.
bool SaysContextTooLong(const std::string& body) {
    const std::wstring text = ToLower(Utf8ToWide(body.substr(0, 4000)));
    return IContains(text, L"prompt is too long") || IContains(text, L"context_length_exceeded") || IContains(text, L"context length") ||
           IContains(text, L"context window") || IContains(text, L"too many tokens") ||
           (IContains(text, L"exceed") && IContains(text, L"context limit")) || IContains(text, L"上下文长度") || IContains(text, L"超出上下文");
}

// What Anthropic says when replayed reasoning no longer belongs to the conversation sent with it.
bool SaysReasoningRefused(const std::string& body) {
    const std::wstring text = ToLower(Utf8ToWide(body.substr(0, 4000)));
    return IContains(text, L"bound to a different conversation") ||
           IContains(text, L"signature") && IContains(text, L"thinking") && IContains(text, L"invalid");
}

std::wstring AiHttpErrorMessage(uint32_t status, const std::string& body) {
    std::wstring detail;
    const Json parsed = Json::Parse(Utf8ToWide(body.substr(0, 8000)), nullptr);
    if (parsed.IsObject()) {
        if (parsed.Get(L"error").IsObject()) {
            const Json& error = parsed.Get(L"error");
            detail = error.Get(L"message").IsString() ? error.Get(L"message").AsText()
                                                     : error.Get(L"msg").IsString() ? error.Get(L"msg").AsText() : error.Dump();
        } else if (parsed.Get(L"error").IsString()) {
            detail = parsed.Get(L"error").AsString();
        } else if (parsed.Get(L"message").IsString()) {
            detail = parsed.Get(L"message").AsString();
        } else if (parsed.Get(L"msg").IsString()) {
            detail = parsed.Get(L"msg").AsString();
        }
    }
    std::wstring clean;
    for (const wchar_t c : Trim(detail).substr(0, 600)) {
        clean += c == L'\r' || c == L'\n' || c == L'\t' ? L' ' : c;
    }
    const wchar_t* reason = status >= 500                    ? L"模型服务出错"
                            : status == 429                  ? L"请求过于频繁或额度不足"
                            : status == 404                  ? L"地址不存在，或模型名无效"
                            : status == 401 || status == 403 ? L"认证失败，请检查 API Key"
                            : status == 413                  ? L"请求内容过长，请减小历史长度"
                            : status == 400 || status == 422 ? L"请求被拒绝"
                                                             : L"请求失败";
    std::wstring text = Format(L"HTTP %lu：%ls", static_cast<unsigned long>(status), reason);
    if (!clean.empty()) {
        text += L"。" + clean;
    }
    return text;
}

// ---- the endpoint -----------------------------------------------------------------------

class AiClient::Impl {
public:
    Impl(AiClient& owner, AiSettings settings) : owner_(owner), settings_(std::move(settings)) {}

    Status Complete(const std::wstring& systemPrompt, const std::vector<AiMessage>& history,
                    const std::vector<AiToolSpec>& tools, const std::function<void(const std::wstring& delta)>& onText,
                    AiResponse& response, AiFailure& failure, const CancellationToken& cancel) {
        const bool firstParty = owner_.FirstPartyHost();
        const bool anthropic = settings_.protocol == AiProtocol::Anthropic;
        Options options;
        options.thinking = anthropic;
        options.effort = anthropic;
        // Through a proxy or a gateway the first-party extensions may be rejected.
        options.fallbacks = firstParty && anthropic;
        options.eager = firstParty && anthropic && settings_.stream;
        options.caching = firstParty && anthropic;
        ApplyRefusals(options);
        const Status status = Run(systemPrompt, history, tools, options, onText, response, failure, cancel);
        Remember(options);
        return status;
    }

    Status Summarize(const std::wstring& systemPrompt, const std::vector<AiMessage>& history, const std::vector<AiToolSpec>& tools,
                     std::wstring& summary, AiFailure& failure, const CancellationToken& cancel, AiUsage* usage) {
        // Asked like any other turn, so that the request is one more step of the conversation:
        // the model's own rules for what it reads again apply here too, and with the effort
        // unchanged the cache of the conversation holds for it.
        std::vector<AiMessage> asked = history;
        asked.push_back(MakeUserMessage(kSummaryRequest));
        Options options;
        options.thinking = settings_.protocol == AiProtocol::Anthropic;
        options.effort = options.thinking;
        options.maxTokens = (std::min)(settings_.maxTokens, 8192u);
        ApplyRefusals(options);
        AiResponse response;
        const Status status = Run(systemPrompt, asked, tools, options, nullptr, response, failure, cancel);
        Remember(options);
        if (usage != nullptr) {
            *usage = response.usage;
        }
        if (status.Failed()) {
            return status;
        }
        for (const AiBlock& block : response.blocks) {
            if (block.kind == AiBlock::Kind::Text && !block.text.empty()) {
                summary += block.text + L"\n";
            }
        }
        if (Trim(summary).empty()) {
            failure = AiFailure{};
            failure.message = L"模型没有写出摘要";
            return Status::FromWin32(kModelError);
        }
        return Status::None();
    }

    Status Probe(std::wstring& error, const CancellationToken& cancel) {
        ForgetAiRefusals(settings_);  // the test asks anew what the endpoint accepts
        Options options;
        options.thinking = settings_.protocol == AiProtocol::Anthropic;  // cannot be turned off on every model
        options.effort = options.thinking;
        options.effortLevel = L"low";
        options.maxTokens = settings_.protocol == AiProtocol::Anthropic ? 1024 : 16;
        AiResponse response;
        AiFailure failure;
        const Status status = Run(L"Answer with the single word OK.", {MakeUserMessage(L"ping")}, {}, options, nullptr, response, failure,
                                  cancel);
        Remember(options);
        if (status.Ok()) {
            error = response.model.empty() ? L"连接成功" : L"连接成功，模型：" + response.model;
        } else {
            error = failure.message;
        }
        return status;
    }

private:
    // What a single request sends. 'Relax()' turns optional parts off when the endpoint
    // rejects them, so the same conversation works with strict gateways and older models.
    struct Options {
        bool thinking = false;          // adaptive thinking (Anthropic)
        bool effort = false;            // effort inside output_config (Anthropic)
        bool fallbacks = false;         // server-side refusal fallbacks (Anthropic, first party)
        bool eager = false;             // stream tool input while it is generated (Anthropic, first party)
        bool caching = false;           // prompt caching breakpoints (Anthropic, first party)
        bool completionTokens = false;  // OpenAI: max_completion_tokens instead of max_tokens
        bool temperature = true;
        bool noUsage = false;           // OpenAI: the endpoint rejects stream_options
        bool probe = false;
        uint32_t maxTokens = 0;         // 0 = the configured limit
        const wchar_t* effortLevel = nullptr;  // overrides the configured effort for this request
        uint32_t refused = 0;           // AiRefusal bits: what the endpoint refused during this request
        uint32_t loweredTo = 0;         // the output limit after it had to be lowered; 0 = it was not
    };

    // What the endpoint refused earlier is left out from the start.
    void ApplyRefusals(Options& options) const {
        const std::lock_guard<std::mutex> lock(RefusalMutex());
        const auto refusals = LoadAiRefusals();
        const auto found = refusals.find(AiRefusalKey(settings_));
        if (found == refusals.end()) {
            return;
        }
        const uint32_t flags = found->second.flags;
        options.completionTokens = (flags & kQCompletionTokens) != 0;
        options.temperature = (flags & kQNoTemperature) == 0;
        options.noUsage = (flags & kQNoUsage) != 0;
        options.fallbacks = options.fallbacks && (flags & kQNoFallbacks) == 0;
        options.eager = options.eager && (flags & kQNoEager) == 0;
        options.caching = options.caching && (flags & kQNoCaching) == 0;
        options.effort = options.effort && (flags & kQNoEffort) == 0;
        options.thinking = options.thinking && (flags & kQNoThinking) == 0;
        const uint32_t limit = options.maxTokens != 0 ? options.maxTokens : settings_.maxTokens;
        if (found->second.maxTokens != 0 && limit > found->second.maxTokens) {
            options.maxTokens = found->second.maxTokens;
        }
    }

    // What the endpoint refused in a request is left out from now on.
    void Remember(const Options& options) const {
        if (options.refused == 0 && options.loweredTo == 0) {
            return;
        }
        const std::lock_guard<std::mutex> lock(RefusalMutex());
        auto refusals = LoadAiRefusals();
        AiRefusals& entry = refusals[AiRefusalKey(settings_)];
        const uint32_t flags = entry.flags | options.refused;
        const uint32_t limit = options.loweredTo != 0 ? options.loweredTo : entry.maxTokens;
        if (flags == entry.flags && limit == entry.maxTokens) {
            return;  // known already
        }
        entry.flags = flags;
        entry.maxTokens = limit;
        SaveAiRefusals(refusals);
        Log(L"ai: the endpoint refused optional parts of the request (refusals now %08X, output limit %lu); they are left out from now on. "
            L"The connection test in the model settings asks anew.",
            flags, static_cast<unsigned long>(limit));
    }

    std::wstring Endpoint() const {
        std::wstring base = TrimSlashes(settings_.baseUrl);
        const wchar_t* suffix = settings_.protocol == AiProtocol::Anthropic ? L"/messages" : L"/chat/completions";
        if (!IEndsWith(base, suffix)) {
            base += suffix;
        }
        return base;
    }

    std::vector<std::pair<std::wstring, std::wstring>> Headers(const Options& options) const {
        std::vector<std::pair<std::wstring, std::wstring>> headers;
        headers.emplace_back(L"Content-Type", L"application/json");
        headers.emplace_back(L"Accept", settings_.stream ? L"text/event-stream" : L"application/json");
        if (settings_.protocol == AiProtocol::Anthropic) {
            if (!settings_.apiKey.empty()) {
                headers.emplace_back(L"x-api-key", settings_.apiKey);
            }
            headers.emplace_back(L"anthropic-version", kAnthropicVersion);
            if (options.fallbacks) {
                headers.emplace_back(L"anthropic-beta", kFallbackBeta);
            }
        } else if (!settings_.apiKey.empty()) {
            headers.emplace_back(L"Authorization", L"Bearer " + settings_.apiKey);
        }
        for (const auto& header : ParseHeaderLines(settings_.customHeaders)) {
            SetHeader(headers, header.first, header.second);  // the user's lines win
        }
        return headers;
    }

    static Json CacheControl() {
        Json control = Json::Object();
        control.Set(L"type", J(L"ephemeral"));
        return control;
    }

    // Marks the last block of a message as a cache breakpoint; false when there is none to mark.
    static bool Marked(Json& message) {
        Json* content = message.Find(L"content");
        if (content == nullptr || !content->IsArray()) {
            return false;
        }
        for (size_t i = content->Size(); i > 0; --i) {
            Json& block = content->At(i - 1);
            if (block.IsObject()) {
                block.Set(L"cache_control", CacheControl());
                return true;
            }
        }
        return false;
    }

    Json BuildBody(const std::wstring& systemPrompt, const std::vector<AiMessage>& history,
                   const std::vector<AiToolSpec>& tools, const Options& options) const {
        Json body = Json::Object();
        body.Set(L"model", J(settings_.model));
        const uint32_t maxTokens = options.maxTokens != 0 ? options.maxTokens : settings_.maxTokens;
        if (settings_.protocol == AiProtocol::Anthropic) {
            body.Set(L"max_tokens", Json::Integer(maxTokens));
            if (settings_.stream) {
                body.Set(L"stream", Json::Boolean(true));
            }
            if (options.thinking) {
                // Adaptive thinking; its depth follows the effort (Opus 5.5 defaults to medium).
                Json thinking = Json::Object();
                thinking.Set(L"type", J(L"adaptive"));
                thinking.Set(L"display", J(L"summarized"));
                body.Set(L"thinking", std::move(thinking));
            }
            if (options.effort) {
                static const wchar_t* const kEfforts[] = {L"low", L"medium", L"high"};
                Json output = Json::Object();
                output.Set(L"effort", J(options.effortLevel != nullptr ? options.effortLevel : kEfforts[(std::min)(settings_.effort, 2u)]));
                body.Set(L"output_config", std::move(output));
            }
            if (options.fallbacks) {
                body.Set(L"fallbacks", J(L"default"));
            }
            Json system = Json::Array();
            Json text = Json::Object();
            text.Set(L"type", J(L"text"));
            text.Set(L"text", J(systemPrompt));
            if (options.caching) {
                text.Set(L"cache_control", CacheControl());
            }
            system.Push(std::move(text));
            body.Set(L"system", std::move(system));
            if (!tools.empty()) {
                Json list = Json::Array();
                for (size_t i = 0; i < tools.size(); ++i) {
                    Json tool = Json::Object();
                    tool.Set(L"name", J(tools[i].name));
                    tool.Set(L"description", J(tools[i].description));
                    tool.Set(L"input_schema", tools[i].schema.IsObject() ? tools[i].schema : Json::Object());
                    if (options.eager) {
                        tool.Set(L"eager_input_streaming", Json::Boolean(true));
                    }
                    list.Push(std::move(tool));
                }
                body.Set(L"tools", std::move(list));
            }
            // Two cache breakpoints: after the system prompt (tools and prompt together) and
            // at the end of the conversation, so that a round pays for what the round before
            // added. The second marker moves with the end; that is no change to what was sent
            // before.
            Json messages = AnthropicMessages(history);
            if (options.caching) {
                bool marked = false;
                for (size_t i = messages.Size(); i > 0 && !marked; --i) {
                    marked = Marked(messages.At(i - 1));
                }
            }
            body.Set(L"messages", std::move(messages));
            return body;
        }
        // OpenAI-compatible
        body.Set(options.completionTokens ? L"max_completion_tokens" : L"max_tokens", Json::Integer(maxTokens));
        if (settings_.stream) {
            body.Set(L"stream", Json::Boolean(true));
            if (!options.noUsage) {
                Json streaming = Json::Object();
                streaming.Set(L"include_usage", Json::Boolean(true));
                body.Set(L"stream_options", std::move(streaming));
            }
        }
        if (options.temperature && !settings_.temperature.empty()) {
            wchar_t* end = nullptr;
            const double value = wcstod(settings_.temperature.c_str(), &end);
            if (end != settings_.temperature.c_str()) {
                body.Set(L"temperature", Json::Number(value));
            }
        }
        body.Set(L"messages", OpenAiMessages(systemPrompt, history, IContains(HostOf(settings_.baseUrl), L"deepseek.com")));
        if (!tools.empty()) {
            Json list = Json::Array();
            for (const AiToolSpec& spec : tools) {
                Json function = Json::Object();
                function.Set(L"name", J(spec.name));
                function.Set(L"description", J(spec.description));
                function.Set(L"parameters", spec.schema.IsObject() ? spec.schema : Json::Object());
                Json tool = Json::Object();
                tool.Set(L"type", J(L"function"));
                tool.Set(L"function", std::move(function));
                list.Push(std::move(tool));
            }
            body.Set(L"tools", std::move(list));
        }
        return body;
    }

    // One request. On failure exactly one of these tells why: 'httpStatus' for an HTTP error
    // status (the body in 'errorBody'), 'serviceFailure' for an error the server streamed,
    // or the returned Status for a transport failure.
    Status Attempt(const std::wstring& systemPrompt, const std::vector<AiMessage>& history,
                   const std::vector<AiToolSpec>& tools, const Options& options,
                   const std::function<void(const std::wstring& delta)>& onText, AiResponse& response, uint32_t& httpStatus,
                   std::string& errorBody, std::wstring& retryAfter, std::wstring& serviceFailure, bool& overloaded, bool& streamed,
                   const CancellationToken& cancel) {
        const bool anthropic = settings_.protocol == AiProtocol::Anthropic;
        HttpRequest http;
        http.url = Endpoint();
        http.headers = Headers(options);
        http.body = BuildBody(systemPrompt, history, tools, options).DumpUtf8();
        http.proxy = settings_.proxy;
        http.timeoutSeconds = settings_.timeoutSeconds;
        HttpResponse reply;
        AnthropicStream a;
        OpenAiStream o;
        SseDecoder decoder;
        const auto deliver = [&](const std::wstring& delta) {
            streamed = true;
            if (onText) {
                onText(delta);
            }
        };
        a.onText = deliver;
        o.onText = deliver;
        if (anthropic) {
            decoder.SetHandler([&a](const std::string& event, const std::string& data) { a.OnEvent(event, data); });
        } else {
            decoder.SetHandler([&o](const std::string& event, const std::string& data) { o.OnData(event, data); });
        }
        Status status;
        std::string errorStream;  // the body of an error reply, which the stream decoder does not keep
        if (settings_.stream) {
            status = http_.Send(http, reply,
                                [&](const char* data, size_t size) -> bool {
                                    if (reply.status != 200 && errorStream.size() < 64 * 1024) {
                                        errorStream.append(data, size);
                                    }
                                    decoder.Feed(data, size);
                                    return !cancel.Cancelled();
                                },
                                &cancel);
        } else {
            status = http_.Send(http, reply, nullptr, &cancel);
        }
        if (status.Failed()) {
            return status;
        }
        if (cancel.Cancelled()) {
            return Status::FromWin32(ERROR_OPERATION_ABORTED);
        }
        httpStatus = reply.status;
        for (const auto& header : ParseHeaderLines(reply.headers)) {
            if (IEquals(header.first, L"retry-after")) {
                retryAfter = header.second;
            }
        }
        if (reply.status != 200) {
            errorBody = reply.body.empty() ? errorStream : reply.body;
            return Status::FromWin32(kModelError);
        }
        if (settings_.stream) {
            decoder.Finish();
            if (!a.failure.empty()) {
                serviceFailure = a.failure;
                overloaded = a.overloaded;
                return Status::FromWin32(kModelError);
            }
            if (!o.failure.empty()) {
                serviceFailure = o.failure;
                return Status::FromWin32(kModelError);
            }
            response = anthropic ? a.Take() : o.Take();
        } else {
            const Json root = Json::Parse(Utf8ToWide(reply.body), nullptr);
            if (!root.IsObject()) {
                errorBody = reply.body.substr(0, 2000);
                httpStatus = 502;  // not JSON: a gateway page, a captive portal, a proxy error
                return Status::FromWin32(kModelError);
            }
            if (anthropic) {
                a.Load(root);
                response = a.Take();
            } else {
                o.Load(root);
                response = o.Take();
            }
        }
        if (!response.usage.measured) {
            response.usage.inputTokens = EstimateTokens(systemPrompt, tools, history);
            response.usage.outputTokens = 0;
            for (const AiBlock& block : response.blocks) {
                response.usage.outputTokens += EstimateTokens(block.text) + 8;
            }
        }
        return Status::None();
    }

    // True when a 400 names a parameter that can be left out (or lowered) next time.
    bool Relax(Options& options, const std::string& message) const {
        const std::wstring text = ToLower(Utf8ToWide(message.substr(0, 4000)));
        if (text.empty()) {
            return false;
        }
        // A limit that is too high is lowered in steps until the endpoint accepts it; every
        // relaxation only ever turns something off or down, so the loop cannot run forever.
        const uint32_t maxTokens = options.maxTokens != 0 ? options.maxTokens : settings_.maxTokens;
        const bool tooLarge = IContains(text, L"maximum") || IContains(text, L"too large") || IContains(text, L"exceed") ||
                              IContains(text, L"less than") || IContains(text, L"at most") || IContains(text, L"最大") ||
                              IContains(text, L"超过");
        if (settings_.protocol == AiProtocol::OpenAiCompatible) {
            if (!options.completionTokens && IContains(text, L"max_completion_tokens")) {
                options.completionTokens = true;
                options.refused |= kQCompletionTokens;
                return true;
            }
            if (options.temperature && IContains(text, L"temperature")) {
                options.temperature = false;
                options.refused |= kQNoTemperature;
                return true;
            }
            if (!options.noUsage && IContains(text, L"stream_options")) {
                options.noUsage = true;
                options.refused |= kQNoUsage;
                return true;
            }
            if (maxTokens > 2048 && tooLarge && (IContains(text, L"max_tokens") || IContains(text, L"max_completion_tokens"))) {
                options.loweredTo = maxTokens > 8192 ? 8192 : maxTokens > 4096 ? 4096 : 2048;
                options.maxTokens = options.loweredTo;
                return true;
            }
            return false;
        }
        if (options.fallbacks && IContains(text, L"fallback")) {
            options.fallbacks = false;
            options.refused |= kQNoFallbacks;
            return true;
        }
        if (options.eager && IContains(text, L"eager_input_streaming")) {
            options.eager = false;
            options.refused |= kQNoEager;
            return true;
        }
        if (options.caching && IContains(text, L"cache_control")) {
            options.caching = false;
            options.refused |= kQNoCaching;
            return true;
        }
        if (options.effort && (IContains(text, L"effort") || IContains(text, L"output_config"))) {
            options.effort = false;
            options.refused |= kQNoEffort;
            return true;
        }
        if (options.thinking && (IContains(text, L"thinking") || IContains(text, L"budget"))) {
            options.thinking = false;
            options.refused |= kQNoThinking;
            return true;
        }
        if (maxTokens > 4096 && tooLarge && IContains(text, L"max_tokens")) {
            options.loweredTo = maxTokens > 16384 ? 16384 : maxTokens > 8192 ? 8192 : 4096;
            options.maxTokens = options.loweredTo;
            return true;
        }
        return false;
    }

    // Waits before a retry; false when cancelled meanwhile.
    bool WaitBeforeRetry(int attempt, const std::wstring& retryAfter, const CancellationToken& cancel) const {
        uint64_t seconds = attempt == 0 ? 1 : 3;
        uint64_t header = 0;
        if (ParseUint(Trim(retryAfter), header)) {
            seconds = (std::min)(header, static_cast<uint64_t>(30));
        }
        const ULONGLONG until = GetTickCount64() + seconds * 1000;
        while (GetTickCount64() < until) {
            if (cancel.Cancelled()) {
                return false;
            }
            Sleep(100);
        }
        return true;
    }

    Status Run(const std::wstring& systemPrompt, const std::vector<AiMessage>& history, const std::vector<AiToolSpec>& tools,
               Options& options, const std::function<void(const std::wstring& delta)>& onText, AiResponse& response,
               AiFailure& failure, const CancellationToken& cancel) {
        failure = AiFailure{};
        response = AiResponse{};
        const auto cancelled = [&]() {
            failure.message = L"已取消";
            return Status::FromWin32(ERROR_OPERATION_ABORTED);
        };
        for (int attempt = 0;; ++attempt) {
            if (cancel.Cancelled()) {
                return cancelled();
            }
            uint32_t httpStatus = 0;
            std::string errorBody;
            std::wstring retryAfter;
            std::wstring serviceFailure;
            bool overloaded = false;
            bool streamed = false;
            const Status status = Attempt(systemPrompt, history, tools, options, onText, response, httpStatus, errorBody, retryAfter,
                                          serviceFailure, overloaded, streamed, cancel);
            if (status.Ok()) {
                return status;
            }
            if (cancel.Cancelled()) {
                return cancelled();
            }
            if (httpStatus == 0 && serviceFailure.empty()) {
                // Connection level: name resolution, connect, TLS, timeout.
                failure.message =
                    L"无法连接到模型服务：" + HttpClient::WinHttpErrorMessage(status.code) + L"（" + HostOf(settings_.baseUrl) + L"）";
                if (streamed) {
                    failure.message += L"。连接在输出过程中中断，上面的回答不完整";
                }
                return status;
            }
            if (httpStatus == 0) {
                // An error event inside an otherwise healthy stream.
                if (overloaded && !streamed && attempt < 2 && WaitBeforeRetry(attempt, retryAfter, cancel)) {
                    continue;
                }
                failure.message = serviceFailure;
                return Status::FromWin32(kModelError);
            }
            if (httpStatus == 400 && SaysReasoningRefused(errorBody)) {
                // Replay that the service refused is not a parameter to leave out: the caller
                // leaves out the reasoning instead.
                failure.message = AiHttpErrorMessage(httpStatus, errorBody);
                failure.historyRejected = true;
                return Status::FromWin32(kModelError);
            }
            if ((httpStatus == 400 || httpStatus == 422) && Relax(options, errorBody)) {
                continue;  // the endpoint does not know an optional parameter: leave it out
            }
            const bool retryable = httpStatus == 408 || httpStatus == 429 || (httpStatus >= 500 && httpStatus != 501);
            if (retryable && !streamed && attempt < 2 && WaitBeforeRetry(attempt, retryAfter, cancel)) {
                continue;
            }
            if (cancel.Cancelled()) {
                return cancelled();
            }
            failure.message = AiHttpErrorMessage(httpStatus, errorBody);
            failure.contextTooLong = httpStatus == 400 && SaysContextTooLong(errorBody);
            return Status::FromWin32(kModelError);
        }
    }

    AiClient& owner_;
    AiSettings settings_;
    HttpClient http_;
};

AiClient::AiClient(AiSettings settings) : impl_(std::make_unique<Impl>(*this, settings)), settings_(std::move(settings)) {}
AiClient::~AiClient() = default;

bool AiClient::FirstPartyHost() const {
    const std::wstring host = HostOf(settings_.baseUrl);
    if (host == (settings_.protocol == AiProtocol::Anthropic ? L"api.anthropic.com" : L"api.openai.com")) {
        return true;
    }
    const std::lock_guard<std::mutex> lock(RefusalMutex());
    return !FirstPartyTestHost().empty() && host == FirstPartyTestHost();
}

void AiTreatAsFirstParty(const std::wstring& host) {
    const std::lock_guard<std::mutex> lock(RefusalMutex());
    FirstPartyTestHost() = host;
}

Status AiClient::Complete(const std::wstring& systemPrompt, const std::vector<AiMessage>& history,
                          const std::vector<AiToolSpec>& tools, const std::function<void(const std::wstring& delta)>& onText,
                          AiResponse& response, AiFailure& failure, const CancellationToken& cancel) {
    response = AiResponse{};
    failure = AiFailure{};
    if (Trim(settings_.baseUrl).empty() || settings_.model.empty()) {
        failure.message = L"尚未配置模型服务：请打开「模型设置」填写 API 地址、模型和 API Key。";
        return Status::FromWin32(kModelError);
    }
    if (settings_.apiKey.empty() && FirstPartyHost()) {
        failure.message = L"未填写 API Key：请打开「模型设置」填写。";
        return Status::FromWin32(kModelError);
    }
    if (history.empty()) {
        failure.message = L"对话内容为空";
        return Status::FromWin32(kModelError);
    }
    return impl_->Complete(systemPrompt, history, tools, onText, response, failure, cancel);
}

Status AiClient::Summarize(const std::wstring& systemPrompt, const std::vector<AiMessage>& history, const std::vector<AiToolSpec>& tools,
                           std::wstring& summary, AiFailure& failure, const CancellationToken& cancel, AiUsage* usage) {
    summary.clear();
    failure = AiFailure{};
    if (usage != nullptr) {
        *usage = AiUsage{};
    }
    if (Trim(settings_.baseUrl).empty() || settings_.model.empty()) {
        failure.message = L"尚未配置模型服务：请打开「模型设置」填写 API 地址、模型和 API Key。";
        return Status::FromWin32(kModelError);
    }
    if (settings_.apiKey.empty() && FirstPartyHost()) {
        failure.message = L"未填写 API Key：请打开「模型设置」填写。";
        return Status::FromWin32(kModelError);
    }
    if (history.empty()) {
        failure.message = L"对话内容为空";
        return Status::FromWin32(kModelError);
    }
    return impl_->Summarize(systemPrompt, history, tools, summary, failure, cancel, usage);
}

Status AiClient::Probe(std::wstring& error, const CancellationToken& cancel) {
    error.clear();
    if (Trim(settings_.baseUrl).empty() || settings_.model.empty()) {
        error = L"请先填写 API 地址和模型名称";
        return Status::FromWin32(kModelError);
    }
    if (settings_.apiKey.empty() && FirstPartyHost()) {
        error = L"请先填写 API Key";
        return Status::FromWin32(kModelError);
    }
    return impl_->Probe(error, cancel);
}

}  // namespace wh::sys
