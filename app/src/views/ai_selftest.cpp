#include "pch.h"
#include "views/ai_selftest.h"

#include <thread>

#include "base/log.h"
#include "base/string_util.h"
#include "views/ai_view.h"
#include "views/ai_assistant.h"
#include "views/ai_dialogs.h"
#include "views/ai_tools.h"

namespace wh::views {

namespace {

// Lets windows and posted tasks work while waiting for 'done'.
bool PumpUntil(const std::function<bool()>& done, DWORD timeoutMs) {
    const ULONGLONG until = GetTickCount64() + timeoutMs;
    MSG message;
    while (!done()) {
        if (GetTickCount64() >= until) {
            return false;
        }
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(5);
    }
    return true;
}

// ---- a model service on this machine ------------------------------------------------------

class MockServer {
public:
    struct Request {
        std::string method;
        std::string target;
        std::string headers;  // without the request line
        std::string body;

        // Value of a request header, "" when it was not sent.
        std::string Header(const char* name) const {
            const std::string needle = "\n" + std::string(name) + ":";
            std::string haystack = "\n" + headers;
            std::transform(haystack.begin(), haystack.end(), haystack.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            std::string lowered = needle;
            std::transform(lowered.begin(), lowered.end(), lowered.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            const size_t at = haystack.find(lowered);
            if (at == std::string::npos) {
                return std::string();
            }
            size_t end = haystack.find('\n', at + lowered.size());
            if (end == std::string::npos) {
                end = haystack.size();
            }
            const size_t begin = haystack.find_first_not_of(" \t", at + lowered.size());
            if (begin == std::string::npos || begin > end) {
                return std::string();
            }
            if (end > begin && headers[end - 2] == '\r') {
                --end;  // a line that is not the last ends with CRLF
            }
            return headers.substr(begin - 1, end - begin);
        }
    };

    struct Reply {
        uint32_t status = 200;
        std::string contentType = "text/event-stream";
        std::vector<std::pair<DWORD, std::string>> parts;  // waited before each, then sent
    };

    MockServer() = default;

    ~MockServer() {
        stop_ = true;
        if (listener_ != INVALID_SOCKET) {
            closesocket(listener_);
        }
        if (started_) {
            WSACleanup();
        }
    }

    bool Start() {
        WSADATA data;
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
            return false;
        }
        started_ = true;
        listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (listener_ == INVALID_SOCKET || bind(listener_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener_, 8) != 0) {
            return false;
        }
        int length = sizeof(address);
        if (getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
            return false;
        }
        port_ = ntohs(address.sin_port);
        Log(L"[mock] listening on %u.%u.%u.%u:%u", address.sin_addr.S_un.S_un_b.s_b1, address.sin_addr.S_un.S_un_b.s_b2,
            address.sin_addr.S_un.S_un_b.s_b3, address.sin_addr.S_un.S_un_b.s_b4, port_);
        return true;
    }

    uint16_t Port() const noexcept { return port_; }

    // Serves 'count' requests, one connection at a time, answering each with the next queued reply.
    void Run(size_t count) {
        stop_ = false;
        for (size_t served = 0; served < count && !stop_.load();) {
            if (!Waiting()) {
                continue;  // nothing arrived meanwhile: look again at stop_
            }
            const SOCKET client = accept(listener_, nullptr, nullptr);
            if (client == INVALID_SOCKET) {
                if (stop_.load()) {
                    break;
                }
                Log(L"[mock] accept failed: %d", WSAGetLastError());
                continue;
            }
            Serve(client);
            closesocket(client);
            ++served;
        }
    }

    // Ends Run() at its next wait; the listener stays for the next conversation.
    void Stop() { stop_ = true; }

    void Enqueue(Reply reply) {
        const std::lock_guard<std::mutex> lock(mutex_);
        replies_.push_back(std::move(reply));
    }

    size_t Count() const {
        const std::lock_guard<std::mutex> lock(mutex_);
        return requests_.size();
    }

    // The requests received since 'mark'.
    std::vector<Request> Since(size_t mark) const {
        const std::lock_guard<std::mutex> lock(mutex_);
        return mark < requests_.size() ? std::vector<Request>(requests_.begin() + static_cast<std::ptrdiff_t>(mark), requests_.end())
                                       : std::vector<Request>();
    }

private:
    // Waits for a connection, for at most a moment: false when none came or Stop() was asked.
    bool Waiting() {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(listener_, &set);
        timeval moment{};
        moment.tv_usec = 200000;
        return select(0, &set, nullptr, nullptr, &moment) > 0;  // accept() itself does not time out
    }

    void Serve(SOCKET client) {
        const DWORD timeout = 20000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        std::string data;
        char buffer[16384];
        size_t headerEnd = std::string::npos;
        while (headerEnd == std::string::npos) {
            const int received = recv(client, buffer, static_cast<int>(sizeof(buffer)), 0);
            if (received <= 0) {
                return;
            }
            data.append(buffer, static_cast<size_t>(received));
            headerEnd = data.find("\r\n\r\n");
        }
        Request request;
        const size_t lineEnd = data.find("\r\n");
        const size_t blank = data.find(' ');
        request.method = data.substr(0, blank);
        request.target = data.substr(blank + 1, data.find(' ', blank + 1) - blank - 1);  // without the protocol version
        request.headers = data.substr(lineEnd + 2, headerEnd - lineEnd - 2);
        size_t length = 0;
        const std::string lengthHeader = request.Header("content-length");
        if (!lengthHeader.empty()) {
            length = static_cast<size_t>(strtoull(lengthHeader.c_str(), nullptr, 10));
        }
        while (data.size() - headerEnd - 4 < length) {
            const int received = recv(client, buffer, static_cast<int>(sizeof(buffer)), 0);
            if (received <= 0) {
                return;
            }
            data.append(buffer, static_cast<size_t>(received));
        }
        request.body = data.substr(headerEnd + 4, length);
        Log(L"[mock] %hs %hs (%u bytes)", request.method.c_str(), request.target.c_str(), static_cast<unsigned>(length));
        Reply reply;
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            requests_.push_back(request);
            if (!replies_.empty()) {
                reply = replies_.front();
                replies_.pop_front();
            }
        }
        if (reply.parts.empty()) {
            reply.status = 500;
            reply.parts.emplace_back(0, std::string("no scripted reply"));
            reply.contentType = "text/plain";
        }
        size_t size = 0;
        for (const auto& part : reply.parts) {
            size += part.second.size();
        }
        const char* reason = reply.status == 200 ? "OK" : reply.status == 400 ? "Bad Request" : reply.status == 401 ? "Unauthorized" : "Error";
        std::string head = "HTTP/1.1 " + std::to_string(reply.status) + " " + reason + "\r\nContent-Type: " + reply.contentType +
                           "\r\nContent-Length: " + std::to_string(size) + "\r\nConnection: close\r\n\r\n";
        Send(client, head);
        for (const auto& part : reply.parts) {
            if (part.first != 0 && !stop_.load()) {
                Sleep(part.first);
            }
            Send(client, part.second);
        }
        shutdown(client, SD_SEND);
        Log(L"[mock] replied %u (%u bytes)", reply.status, static_cast<unsigned>(size));
    }

    static void Send(SOCKET client, const std::string& text) {
        size_t sent = 0;
        while (sent < text.size()) {
            const int result = send(client, text.data() + sent, static_cast<int>(text.size() - sent), 0);
            if (result <= 0) {
                return;  // the client went away
            }
            sent += static_cast<size_t>(result);
        }
    }

    SOCKET listener_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    bool started_ = false;
    std::atomic_bool stop_{false};
    mutable std::mutex mutex_;
    std::deque<Reply> replies_;
    std::vector<Request> requests_;
};

// ---- Anthropic events ----------------------------------------------------------------------

std::string Ev(const char* type, const std::string& fields) {
    std::string out = std::string("event: ") + type + "\ndata: {\"type\":\"" + type + "\"";
    if (!fields.empty()) {
        out += ",";
        out += fields;
    }
    return out + "}\n\n";
}

std::string Index(unsigned index) { return "\"index\":" + std::to_string(index) + ","; }

std::string TextDelta(unsigned index, const std::wstring& text) {
    // A JSON string the way WinHunter writes them: control characters escaped.
    return Ev("content_block_delta", Index(index) + "\"delta\":{\"type\":\"text_delta\",\"text\":" + WideToUtf8(Json::String(text).Dump()) + "}");
}

std::string TextBlock(unsigned index, const std::wstring& text) {
    return Ev("content_block_start", Index(index) + "\"content_block\":{\"type\":\"text\",\"text\":\"\"}") + TextDelta(index, text) +
           Ev("content_block_stop", "\"index\":" + std::to_string(index));
}

std::string ThinkingBlock(unsigned index, const std::wstring& text) {
    return Ev("content_block_start", Index(index) + "\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}") +
           Ev("content_block_delta", Index(index) + "\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"" + WideToUtf8(text) + "\"}") +
           Ev("content_block_delta", Index(index) + "\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig-selftest\"}") +
           Ev("content_block_stop", "\"index\":" + std::to_string(index));
}

// The point where the service switched to another model: what the declining model wrote
// comes before it.
std::string FallbackBlock(unsigned index, const char* from, const char* to) {
    return Ev("content_block_start", Index(index) + "\"content_block\":{\"type\":\"fallback\",\"from\":{\"model\":\"" + from +
                                     "\"},\"to\":{\"model\":\"" + to + "\"}}") +
           Ev("content_block_stop", "\"index\":" + std::to_string(index));
}

// A JSON string value around UTF-8 text.
std::string Quoted(const std::string& text) {
    std::string out = "\"";
    for (const char c : text) {
        if (c == '"' || c == '\\') {
            out += '\\';
        }
        out += c;
    }
    return out + "\"";
}

std::string ToolBlock(unsigned index, const char* id, const char* name, const std::string& input) {
    std::string out = Ev("content_block_start",
                         Index(index) + "\"content_block\":{\"type\":\"tool_use\",\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"input\":{}}");
    if (!input.empty()) {
        out += Ev("content_block_delta", Index(index) + "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":" + Quoted(input) + "}");
    }
    out += Ev("content_block_stop", "\"index\":" + std::to_string(index));
    return out;
}

std::string Start() {
    return Ev("message_start", "\"message\":{\"id\":\"msg_selftest\",\"model\":\"wh-selftest\",\"usage\":{\"input_tokens\":120,"
                               "\"cache_read_input_tokens\":300,\"output_tokens\":1}}");
}

std::string ToolUseEnd() {
    return Ev("message_delta", "\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":42}") + Ev("message_stop", "");
}

std::string AnswerEnd() {
    return Ev("message_delta", "\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":20}") + Ev("message_stop", "");
}

MockServer::Reply Anthropic(std::string body) { return MockServer::Reply{200, "text/event-stream", {{0, std::move(body)}}}; }

// An Anthropic turn that only says 'text'.
MockServer::Reply Answer(const wchar_t* text) { return Anthropic(Start() + TextBlock(0, text) + AnswerEnd()); }

// The endpoint refuses a request parameter, as Anthropic-style services word it.
MockServer::Reply Refused(const std::string& message) {
    return MockServer::Reply{400, "application/json",
                             {{0, "{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":" +
                                      Quoted(message) + "}}"}}};
}

uint32_t Bit(sys::AiRefusal refusal) { return static_cast<uint32_t>(refusal); }

// ---- OpenAI-compatible events ----------------------------------------------------------------

std::string Chunk(const std::string& json) { return "data: " + json + "\n\n"; }

// An OpenAI-compatible turn that only says 'text'.
MockServer::Reply OpenAiText(const wchar_t* text) {
    return MockServer::Reply{200, "text/event-stream",
                             {{0, Chunk("{\"choices\":[{\"index\":0,\"delta\":{\"content\":" + WideToUtf8(Json::String(text).Dump()) +
                                        "},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":900,\"completion_tokens\":3}}") +
                                   Chunk("[DONE]")}}};
}

// ---- checks ----------------------------------------------------------------------------------

// One named group of checks; a failed one is logged with what was expected.
struct Check {
    const wchar_t* name;
    bool ok = true;

    void That(bool condition, const wchar_t* what) {
        if (!condition) {
            Log(L"[ai-check] %ls: FAILED: %ls", name, what);
            ok = false;
        }
    }
    ~Check() { Log(L"[ai-check] %ls: %ls", name, ok ? L"ok" : L"FAILED"); }
};

#define THAT(check, condition) (check).That((condition), L#condition)

bool Has(const std::string& text, const char* needle) { return text.find(needle) != std::string::npos; }

// Every request body is JSON, and what a model service insists on holds: a message has a role,
// a content block a type, a tool a name (its own, or inside its function description for the
// OpenAI format). A service would refuse the whole request otherwise.
bool WellFormed(const std::vector<MockServer::Request>& requests) {
    for (const MockServer::Request& request : requests) {
        std::wstring error;
        const Json body = Json::Parse(Utf8ToWide(request.body), &error);
        bool good = body.IsObject();
        for (const Json& tool : body.Get(L"tools").Items()) {
            good = good && (tool.Get(L"name").IsString() || tool.Get(L"function").Get(L"name").IsString());
        }
        for (const Json& message : body.Get(L"messages").Items()) {
            good = good && message.Get(L"role").IsString();
            for (const Json& block : message.Get(L"content").Items()) {
                good = good && block.Get(L"type").IsString();
            }
        }
        if (!good) {
            Log(L"[ai-check] request to %hs is not well-formed: %ls", request.target.c_str(), error.c_str());
            return false;
        }
    }
    return true;
}

// Names the first difference between two texts, for the log.
std::wstring Difference(const std::wstring& before, const std::wstring& now) {
    size_t at = 0;
    while (at < before.size() && at < now.size() && before[at] == now[at]) {
        ++at;
    }
    const auto show = [&at](const std::wstring& text) {
        const size_t from = at > 60 ? at - 60 : 0;
        return text.substr(from, 160);
    };
    return Format(L"at %u: was [%ls] now [%ls]", static_cast<unsigned>(at), show(before).c_str(), show(now).c_str());
}

// Cache breakpoints and the streaming of tool input move with the request or are transport
// options: the service counts neither as a change to what was sent before.
std::wstring Unmarked(std::wstring text) {
    static const wchar_t* const kOptions[] = {L",\"cache_control\":{\"type\":\"ephemeral\"}", L",\"eager_input_streaming\":true"};
    for (const wchar_t* option : kOptions) {
        for (size_t at = text.find(option); at != std::wstring::npos; at = text.find(option)) {
            text.erase(at, wcslen(option));
        }
    }
    return text;
}

// What a model service checks of a conversation that comes back: the system prompt and the
// tools are the same in every request, and what was sent before is sent again, as it was.
// 'systemKey' is the field that carries the prompt (null for the OpenAI format, where it is
// the first message).
bool AppendOnly(const std::vector<MockServer::Request>& requests, const wchar_t* systemKey) {
    std::wstring system;
    std::wstring tools;
    std::wstring messages;
    for (size_t i = 0; i < requests.size(); ++i) {
        const Json body = Json::Parse(Utf8ToWide(requests[i].body), nullptr);
        if (!body.IsObject()) {
            return false;
        }
        const std::wstring nowSystem = Unmarked(systemKey != nullptr ? body.Get(systemKey).Dump() : std::wstring());
        const std::wstring nowTools = Unmarked(body.Get(L"tools").Dump());
        const std::wstring nowMessages = Unmarked(body.Get(L"messages").Dump());
        if (i > 0 && system != nowSystem) {
            Log(L"[ai-check] request %u: the system prompt changed %ls", static_cast<unsigned>(i + 1), Difference(system, nowSystem).c_str());
            return false;
        }
        if (i > 0 && tools != nowTools) {
            Log(L"[ai-check] request %u: the tools changed %ls", static_cast<unsigned>(i + 1), Difference(tools, nowTools).c_str());
            return false;
        }
        // The array of the request before, without its closing bracket, opens the new one.
        if (i > 0 && nowMessages.rfind(messages.substr(0, messages.size() - 1), 0) != 0) {
            Log(L"[ai-check] request %u: the messages do not start with what was sent before %ls", static_cast<unsigned>(i + 1),
                Difference(messages, nowMessages).c_str());
            return false;
        }
        system = nowSystem;
        tools = nowTools;
        messages = nowMessages;
    }
    return true;
}

// Whether a notice of the transcript says 'needle'.
bool Noticed(const std::vector<AiEntry>& entries, const wchar_t* needle) {
    for (const AiEntry& entry : entries) {
        if (entry.kind == AiEntryKind::Notice && IContains(entry.text, needle)) {
            return true;
        }
    }
    return false;
}

// What the errors of the transcript say, joined.
std::wstring Errors(const std::vector<AiEntry>& entries) {
    std::wstring out;
    for (const AiEntry& entry : entries) {
        if (entry.kind == AiEntryKind::Error) {
            out += entry.text;
        }
    }
    return out;
}

std::vector<MockServer::Request> Slice(const std::vector<MockServer::Request>& requests, size_t begin, size_t end) {
    return begin < end && end <= requests.size() ? std::vector<MockServer::Request>(requests.begin() + static_cast<std::ptrdiff_t>(begin),
                                                                                    requests.begin() + static_cast<std::ptrdiff_t>(end))
                                                 : std::vector<MockServer::Request>();
}

// The system prompt of a request, as JSON text; and its messages.
std::wstring SystemOf(const MockServer::Request& request, bool anthropic) {
    const Json body = Json::Parse(Utf8ToWide(request.body), nullptr);
    return anthropic ? body.Get(L"system").Dump() : body.Get(L"messages").At(0).Dump();
}

std::wstring MessagesOf(const MockServer::Request& request) {
    return Json::Parse(Utf8ToWide(request.body), nullptr).Get(L"messages").Dump();
}

size_t Count(const std::wstring& text, const wchar_t* needle) {
    size_t count = 0;
    for (size_t at = text.find(needle); at != std::wstring::npos; at = text.find(needle, at + 1)) {
        ++count;
    }
    return count;
}

size_t Count(const std::string& text, const char* needle) {
    size_t count = 0;
    for (size_t at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1)) {
        ++count;
    }
    return count;
}

size_t Count(const std::vector<AiEntry>& entries, AiEntryKind kind) {
    return static_cast<size_t>(std::count_if(entries.begin(), entries.end(), [kind](const AiEntry& entry) { return entry.kind == kind; }));
}

// The result the tool 'name' returned, the n-th one.
const AiEntry* Result(const std::vector<AiEntry>& entries, const std::wstring& name, size_t nth = 0) {
    size_t seen = 0;
    for (const AiEntry& entry : entries) {
        if (entry.kind == AiEntryKind::ToolResult && entry.text == name && seen++ == nth) {
            return &entry;
        }
    }
    return nullptr;
}

// Everything the model said in answer blocks, joined.
std::wstring Answers(const std::vector<AiEntry>& entries) {
    std::wstring out;
    for (const AiEntry& entry : entries) {
        if (entry.kind == AiEntryKind::Assistant) {
            out += entry.text;
        }
    }
    return out;
}

// The user's real settings, and what their endpoints refused, are put back whatever happens.
struct SettingsGuard {
    SettingsGuard() : saved(sys::LoadAiSettings()), refusals(sys::LoadAiRefusals()) {
        HKEY key = nullptr;
        existed = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\WinHunter\\AI", 0, KEY_READ, &key) == ERROR_SUCCESS;
        if (existed) {
            RegCloseKey(key);
        }
    }

    ~SettingsGuard() {
        if (existed) {
            sys::SaveAiSettings(saved);
        }
        sys::SaveAiRefusals(refusals);
        if (!existed) {
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\WinHunter\\AI");
        }
    }

    sys::AiSettings saved;
    std::map<std::wstring, sys::AiRefusals> refusals;
    bool existed = false;
};

sys::AiSettings Settings(sys::AiProtocol protocol, uint16_t port) {
    sys::AiSettings settings;
    settings.protocol = protocol;
    settings.baseUrl = L"http://127.0.0.1:" + std::to_wstring(port) + L"/v1";
    settings.model = protocol == sys::AiProtocol::Anthropic ? L"wh-selftest" : L"wh-openai";
    settings.apiKey = protocol == sys::AiProtocol::Anthropic ? L"sk-ant-WinHunterSelfTest" : L"";
    settings.proxy = L"direct";  // whatever the machine's proxy settings are
    settings.timeoutSeconds = 30;
    settings.allowActions = true;
    return settings;
}

// Runs one conversation: the server serves its replies while the assistant works. Returns
// how many requests it took (0 when the turn did not end in time).
size_t Talk(MockServer& server, AiAssistant& assistant, size_t requests, const wchar_t* question) {
    const size_t before = server.Count();
    std::thread serving([&server, requests] { server.Run(requests); });
    assistant.Send(question);
    const bool done = PumpUntil([&assistant] { return !assistant.Busy(); }, 90000);
    server.Stop();
    serving.join();
    return done ? server.Count() - before : 0;
}

// Every read-only tool once, with a harmless argument where one is required.
bool ToolSmoke(std::wstring& report) {
    bool ok = true;
    const uint32_t pid = GetCurrentProcessId();
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(std::size(exePath)));
    // A "needs administrator" answer is the right one as long as the test runs unelevated.
    HANDLE token = nullptr;
    bool elevated = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION rise{};
        DWORD size = 0;
        elevated = GetTokenInformation(token, TokenElevation, &rise, sizeof(rise), &size) != 0 && rise.TokenIsElevated != 0;
        CloseHandle(token);
    }
    report += L"[ai-tools]";
    unsigned failed = 0;
    for (const ToolDefinition& tool : AiTools()) {
        if (tool.clazz != ToolClass::ReadOnly || tool.name == L"check_kernel_integrity") {
            continue;  // Safe tools change the machine (a report file); the kernel check needs the driver
        }
        Json input = Json::Object();
        if (tool.schema.Get(L"required").IsArray()) {
            for (const Json& required : tool.schema.Get(L"required").Items()) {
                const std::wstring parameter = required.AsString();
                if (parameter == L"pid") {
                    input.Set(L"pid", Json::Integer(pid));
                } else {
                    input.Set(L"path", Json::String(tool.name == L"read_registry" ? L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
                                                                                    : std::wstring(exePath)));
                }
            }
        }
        CancellationToken cancel;
        const ULONGLONG start = GetTickCount64();
        ToolResult result;
        std::wstring problem;
        try {
            if (!ValidateToolInput(tool.schema, input, problem)) {
                result.isError = true;
                result.text = L"input rejected: " + problem;
            } else {
                result = tool.run(input, cancel);
            }
        } catch (const std::exception& error) {
            result.isError = true;
            result.text = Utf8ToWide(error.what());
        } catch (...) {
            result.isError = true;
            result.text = L"unknown exception";
        }
        const bool good = !result.text.empty() && (!result.isError || (!elevated && IContains(result.text, L"管理员")));
        failed += good ? 0u : 1u;
        report += Format(L" %ls=%u%s/%ums", tool.name.c_str(), static_cast<unsigned>(result.text.size()), result.isError ? L"!" : L"",
                         static_cast<unsigned>(GetTickCount64() - start));
        if (!good) {
            report += Format(L"(%ls)", result.text.substr(0, 160).c_str());
        }
    }
    ok = failed == 0;
    report += Format(L"\r\n[ai-tools] failed=%u\r\n", failed);
    return ok;
}

}  // namespace

bool AiAssistantSelfTest(std::wstring& report, const std::wstring& shotDirectory) {
    SettingsGuard guard;
    AiAssistant& assistant = AiAssistant::Get();
    auto user = std::make_shared<std::vector<AiActionRequest>>();
    auto allow = std::make_shared<std::atomic_bool>(true);
    AiAssistant::Observer observer;
    // Stands in for the user at the confirmation: a request that carries the self-test marker
    // is allowed, anything else follows 'allow'.
    observer.confirm = [user, allow](const AiActionRequest& request) {
        user->push_back(request);
        for (const auto& argument : request.arguments) {
            if (IContains(argument.second, L"WinHunterSelfTest")) {
                return true;
            }
        }
        return allow->load();
    };
    assistant.SetObserver(std::move(observer));

    MockServer server;
    size_t took = 0;
    Check all{L"start"};
    THAT(all, server.Start());
    bool ok = all.ok;
    if (!ok) {
        report += L"[ai] mock server could not start\r\n";
        return false;
    }

    // ---- Anthropic: thinking, a text, an information tool, a confirmed command, a refused kill
    Check anthropic{L"anthropic"};
    assistant.NewConversation();
    assistant.SetSettingsOverride(Settings(sys::AiProtocol::Anthropic, server.Port()));
    server.Enqueue(Anthropic(Start() + ThinkingBlock(0, L"先看系统信息。") + TextBlock(1, L"我先查看系统信息。\n") +
                             ToolBlock(2, "toolu_1", "get_system_info", "") + ToolUseEnd()));
    server.Enqueue(Anthropic(Start() + TextBlock(0, L"接着执行命令并处理进程。\n") +
                             ToolBlock(1, "toolu_2", "run_shell_command",
                                       "{\"command\":\"echo WinHunterSelfTest\",\"timeout_seconds\":10,\"reason\":\"selftest\"}") +
                             ToolBlock(2, "toolu_3", "terminate_process", "{\"pid\":4,\"reason\":\"selftest\"}") + ToolUseEnd()));
    server.Enqueue(Anthropic(Start() + TextBlock(0, L"## 结论\n未发现**明") + TextDelta(0, L"显**恶意项。") +
                             Ev("content_block_stop", "\"index\":0") + AnswerEnd()));
    THAT(anthropic, (took = Talk(server, assistant, 3, L"排查这台电脑上有没有可疑项")) == 3);
    std::vector<MockServer::Request> requests = server.Since(server.Count() - took);
    THAT(anthropic, requests.size() == 3);
    THAT(anthropic, WellFormed(requests));
    THAT(anthropic, AppendOnly(requests, L"system"));
    if (requests.size() == 3) {
        // The clock is not in the system prompt (which never changes in a conversation): when
        // a question was asked is written with the question.
        THAT(anthropic, !IContains(SystemOf(requests[0], true), L"本机时间") && IContains(MessagesOf(requests[0]), L"（提问时间："));
        THAT(anthropic, requests[0].target == "/v1/messages" && requests[0].method == "POST");
        THAT(anthropic, requests[0].Header("x-api-key") == "sk-ant-WinHunterSelfTest");
        THAT(anthropic, !requests[0].Header("anthropic-version").empty());
        THAT(anthropic, Has(requests[0].body, "\"stream\":true") && Has(requests[0].body, "\"max_tokens\":32000"));
        THAT(anthropic, Has(requests[0].body, "\"name\":\"get_system_info\"") && Has(requests[0].body, "\"name\":\"run_shell_command\""));
        THAT(anthropic, !Has(requests[0].body, "\"fallbacks\""));  // only the first-party host gets the extensions
        THAT(anthropic, Has(requests[1].body, "\"tool_use_id\":\"toolu_1\"") && Has(requests[1].body, "WinHunter"));
        THAT(anthropic, Has(requests[1].body, "\"signature\":\"sig-selftest\"") && Has(requests[1].body, "\"type\":\"thinking\""));
        THAT(anthropic, Has(requests[2].body, "\"tool_use_id\":\"toolu_2\"") && Has(requests[2].body, "\"tool_use_id\":\"toolu_3\""));
        THAT(anthropic, Has(requests[2].body, "WinHunterSelfTest") && Has(requests[2].body, "\"is_error\":true"));
        // Both results travel in one user message, right after the assistant's calls.
        const size_t calls = requests[2].body.find("\"name\":\"terminate_process\"");
        const size_t results = requests[2].body.find("\"tool_use_id\":\"toolu_2\"");
        THAT(anthropic, calls != std::string::npos && results != std::string::npos && calls < results);
    }
    std::vector<AiEntry> entries = assistant.Transcript();
    const AiEntry* command = Result(entries, L"run_shell_command");
    const AiEntry* kill = Result(entries, L"terminate_process");
    THAT(anthropic, command != nullptr && !command->failed && IContains(command->detail, L"WinHunterSelfTest"));
    THAT(anthropic, kill != nullptr && kill->failed && IContains(kill->detail, L"PID 4") && IContains(kill->detail, L"不能操作"));
    THAT(anthropic, user->size() == 1 && IContains((*user)[0].title, L"命令"));
    THAT(anthropic, Answers(entries) == L"我先查看系统信息。\n接着执行命令并处理进程。\n## 结论\n未发现**明显**恶意项。");
    THAT(anthropic, Count(entries, AiEntryKind::ToolCall) == 3 && Count(entries, AiEntryKind::Error) == 0);
    THAT(anthropic, IContains(assistant.StatusText(), L"3 次请求"));
    report += Format(L"[ai-anthropic] ok=%u requests=%u confirmations=%u\r\n", anthropic.ok ? 1u : 0u, static_cast<unsigned>(requests.size()),
                     static_cast<unsigned>(user->size()));
    ok = ok && anthropic.ok;

    // ---- OpenAI-compatible: a rejected parameter, a tool call in fragments, the result replayed
    Check openai{L"openai"};
    assistant.NewConversation();
    user->clear();
    assistant.SetSettingsOverride(Settings(sys::AiProtocol::OpenAiCompatible, server.Port()));
    server.Enqueue(MockServer::Reply{400, "application/json", {{0,
        "{\"error\":{\"message\":\"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' "
        "instead.\",\"type\":\"invalid_request_error\",\"code\":\"unsupported_parameter\"}}"}}});
    server.Enqueue(MockServer::Reply{200, "text/event-stream",
                                     {{0, Chunk("{\"model\":\"wh-openai\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}") +
                                           Chunk("{\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\","
                                                 "\"function\":{\"name\":\"list_\",\"arguments\":\"\"}}]}}]}")},
                                      {50, Chunk("{\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"processes\","
                                                 "\"arguments\":\"{\\\"limit\\\":\"}}]}}]}") +
                                           Chunk("{\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"3}\"}}]}}]}") +
                                           Chunk("{\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}") +
                                           Chunk("{\"choices\":[],\"usage\":{\"prompt_tokens\":321,\"completion_tokens\":12}}") + Chunk("[DONE]")}}});
    server.Enqueue(MockServer::Reply{200, "text/event-stream",
                                     {{0, Chunk("{\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + WideToUtf8(L"完成。") +
                                                "\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":900,\"completion_tokens\":3}}") +
                                           Chunk("[DONE]")}}});
    THAT(openai, (took = Talk(server, assistant, 3, L"列出几个进程")) == 3);
    requests = server.Since(server.Count() - took);
    THAT(openai, requests.size() == 3);
    THAT(openai, WellFormed(requests));
    THAT(openai, AppendOnly(requests, nullptr));
    if (requests.size() == 3) {
        THAT(openai, requests[0].target == "/v1/chat/completions");
        THAT(openai, Has(requests[0].body, "\"max_tokens\":") && Has(requests[1].body, "\"max_completion_tokens\":"));
        THAT(openai, !Has(requests[1].body, "\"max_tokens\":"));
        THAT(openai, requests[0].Header("authorization").empty());  // no key, and not a first-party host
        THAT(openai, Has(requests[1].body, "\"name\":\"list_processes\""));
        THAT(openai, Has(requests[2].body, "\"tool_call_id\":\"call_1\"") && Has(requests[2].body, "\"role\":\"tool\""));
        THAT(openai, Has(requests[2].body, "\\\"limit\\\":3") && Has(requests[2].body, "\"name\":\"list_processes\""));
        // The next round starts with what the endpoint accepted, without trying again.
        THAT(openai, Has(requests[2].body, "\"max_completion_tokens\":") && !Has(requests[2].body, "\"max_tokens\":"));
    }
    {
        const auto refusals = sys::LoadAiRefusals();
        const auto entry = refusals.find(sys::AiRefusalKey(Settings(sys::AiProtocol::OpenAiCompatible, server.Port())));
        THAT(openai, entry != refusals.end() && (entry->second.flags & Bit(sys::AiRefusal::CompletionTokens)) != 0);
    }
    entries = assistant.Transcript();
    const AiEntry* listed = Result(entries, L"list_processes");
    THAT(openai, listed != nullptr && !listed->failed && IContains(listed->detail, L"PID"));
    THAT(openai, Answers(entries) == L"完成。");
    THAT(openai, Count(entries, AiEntryKind::ToolCall) == 1 && user->empty());
    report += Format(L"[ai-openai] requests=%u resultChars=%u\r\n", static_cast<unsigned>(requests.size()),
                     listed != nullptr ? static_cast<unsigned>(listed->detail.size()) : 0u);
    ok = ok && openai.ok;

    // ---- what the endpoint refused in an earlier session is left out from the start
    Check memory{L"remembered"};
    assistant.NewConversation();
    sys::AiSettings warm = Settings(sys::AiProtocol::OpenAiCompatible, server.Port());
    warm.temperature = L"0.3";
    {
        auto refusals = sys::LoadAiRefusals();
        sys::AiRefusals& entry = refusals[sys::AiRefusalKey(warm)];
        entry.flags = Bit(sys::AiRefusal::CompletionTokens) | Bit(sys::AiRefusal::NoTemperature);
        entry.maxTokens = 4096;
        sys::SaveAiRefusals(refusals);  // as an earlier session left it
    }
    assistant.SetSettingsOverride(warm);
    server.Enqueue(OpenAiText(L"好的。"));
    THAT(memory, (took = Talk(server, assistant, 1, L"自检：记住的拒绝")) == 1);
    requests = server.Since(server.Count() - took);
    THAT(memory, requests.size() == 1 && Has(requests[0].body, "\"max_completion_tokens\":4096") && !Has(requests[0].body, "\"max_tokens\"") &&
                  !Has(requests[0].body, "\"temperature\""));
    report += Format(L"[ai-remembered] ok=%u\r\n", memory.ok ? 1u : 0u);
    ok = ok && memory.ok;

    // ---- an output limit the endpoint refuses is lowered in steps, and stays there
    Check limit{L"limit"};
    assistant.NewConversation();
    assistant.SetSettingsOverride(Settings(sys::AiProtocol::Anthropic, server.Port()));
    server.Enqueue(Refused("max_tokens must be at most 8192 for this model"));
    server.Enqueue(Refused("max_tokens must be at most 8192 for this model"));
    server.Enqueue(Answer(L"好。"));
    THAT(limit, (took = Talk(server, assistant, 3, L"自检：输出上限")) == 3);
    requests = server.Since(server.Count() - took);
    THAT(limit, requests.size() == 3 && Has(requests[0].body, "\"max_tokens\":32000") && Has(requests[1].body, "\"max_tokens\":16384") &&
                  Has(requests[2].body, "\"max_tokens\":8192"));
    server.Enqueue(Answer(L"好。"));
    THAT(limit, (took = Talk(server, assistant, 1, L"自检：再来一次")) == 1);
    requests = server.Since(server.Count() - took);
    THAT(limit, requests.size() == 1 && Has(requests[0].body, "\"max_tokens\":8192") && !Has(requests[0].body, "\"max_tokens\":32000"));
    report += Format(L"[ai-limit] ok=%u\r\n", limit.ok ? 1u : 0u);
    ok = ok && limit.ok;

    // ---- cancel in the middle of the stream
    Check cancel{L"cancel"};
    assistant.NewConversation();
    assistant.SetSettingsOverride(Settings(sys::AiProtocol::Anthropic, server.Port()));
    server.Enqueue(MockServer::Reply{200, "text/event-stream",
                                     {{0, Start() + Ev("content_block_start", Index(0) + "\"content_block\":{\"type\":\"text\",\"text\":\"\"}") +
                                           TextDelta(0, L"开始输出")},
                                      {4000, TextBlock(0, L"后面的内容") + AnswerEnd()}}});
    {
        std::thread serving([&server] { server.Run(1); });
        assistant.Send(L"自检：取消");
        const bool started = PumpUntil([&assistant, &entries] { entries = assistant.Transcript(); return IContains(Answers(entries), L"开始输出"); }, 15000);
        assistant.Stop();
        const bool stopped = PumpUntil([&assistant] { return !assistant.Busy(); }, 5000);
        server.Stop();
        serving.join();
        entries = assistant.Transcript();
        THAT(cancel, started && stopped);
    }
    THAT(cancel, !assistant.Busy() && !entries.empty() && entries.back().kind == AiEntryKind::Notice && IContains(entries.back().text, L"已停止"));
    THAT(cancel, !IContains(Answers(entries), L"后面的内容"));
    report += Format(L"[ai-cancel] ok=%u\r\n", cancel.ok ? 1u : 0u);
    ok = ok && cancel.ok;

    // ---- a rejected key ends the turn at once
    Check auth{L"auth"};
    assistant.NewConversation();
    server.Enqueue(MockServer::Reply{401, "application/json",
                                     {{0, "{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid x-api-key\"}}"}}});
    THAT(auth, (took = Talk(server, assistant, 1, L"自检：错误的密钥")) == 1);
    requests = server.Since(server.Count() - took);
    THAT(auth, requests.size() == 1);
    entries = assistant.Transcript();
    THAT(auth, !entries.empty() && entries.back().kind == AiEntryKind::Error && IContains(entries.back().text, L"401"));
    THAT(auth, !assistant.Busy());
    report += Format(L"[ai-auth] requests=%u\r\n", static_cast<unsigned>(requests.size()));
    ok = ok && auth.ok;

    // ---- actions switched off: the tools are not offered, and a made-up call is refused
    Check off{L"actions-off"};
    assistant.NewConversation();
    user->clear();
    sys::AiSettings cautious = Settings(sys::AiProtocol::Anthropic, server.Port());
    cautious.allowActions = false;
    assistant.SetSettingsOverride(cautious);
    server.Enqueue(Anthropic(Start() + ToolBlock(0, "toolu_o1", "block_remote_address", "{\"remote_address\":\"203.0.113.9\",\"reason\":\"selftest\"}") +
                             ToolUseEnd()));
    server.Enqueue(Anthropic(Start() + TextBlock(0, L"好的，只做分析。\n") + AnswerEnd()));
    THAT(off, (took = Talk(server, assistant, 2, L"封禁一个地址")) == 2);
    requests = server.Since(server.Count() - took);
    entries = assistant.Transcript();
    const AiEntry* blocked = Result(entries, L"block_remote_address");
    THAT(off, WellFormed(requests));
    THAT(off, requests.size() == 2 && !Has(requests[0].body, "\"name\":\"block_remote_address\"") && Has(requests[0].body, "\"name\":\"get_system_info\""));
    THAT(off, blocked != nullptr && blocked->failed && IContains(blocked->detail, L"未启用响应处置操作"));
    THAT(off, user->empty());
    report += Format(L"[ai-actions-off] ok=%u\r\n", off.ok ? 1u : 0u);
    ok = ok && off.ok;

    // ---- the user declines; unknown tools and broken arguments never run
    Check decline{L"decline"};
    assistant.NewConversation();
    user->clear();
    allow->store(false);
    assistant.SetSettingsOverride(Settings(sys::AiProtocol::Anthropic, server.Port()));
    server.Enqueue(Anthropic(Start() + ToolBlock(0, "toolu_d1", "block_remote_address", "{\"remote_address\":\"203.0.113.10\",\"reason\":\"selftest\"}") +
                             ToolBlock(1, "toolu_d2", "no_such_tool", "") + ToolBlock(2, "toolu_d3", "get_system_info", "{") + ToolUseEnd()));
    server.Enqueue(Anthropic(Start() + TextBlock(0, L"用户拒绝后停止处置。\n") + AnswerEnd()));
    THAT(decline, (took = Talk(server, assistant, 2, L"处置一下")) == 2);
    entries = assistant.Transcript();
    const AiEntry* refused = Result(entries, L"block_remote_address");
    const AiEntry* unknown = Result(entries, L"no_such_tool");
    const AiEntry* broken = Result(entries, L"get_system_info");
    THAT(decline, user->size() == 1 && IContains((*user)[0].title, L"封禁远程地址"));
    THAT(decline, refused != nullptr && refused->failed && IContains(refused->detail, L"用户拒绝"));
    THAT(decline, unknown != nullptr && unknown->failed && IContains(unknown->detail, L"没有名为 no_such_tool"));
    THAT(decline, broken != nullptr && broken->failed && IContains(broken->detail, L"不是完整的 JSON"));
    requests = server.Since(server.Count() - took);
    THAT(decline, requests.size() == 2 && Has(requests[1].body, "用户拒绝"));
    report += Format(L"[ai-decline] confirmations=%u\r\n", static_cast<unsigned>(user->size()));
    ok = ok && decline.ok;
    allow->store(true);

    // ---- output cut by the length limit: the half tool call is never executed
    Check cut{L"cut"};
    assistant.NewConversation();
    server.Enqueue(Anthropic(Start() + ToolBlock(0, "toolu_c1", "get_system_info", "") +
                             Ev("message_delta", "\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":32000}") + Ev("message_stop", "")));
    THAT(cut, (took = Talk(server, assistant, 1, L"自检：截断")) == 1);
    entries = assistant.Transcript();
    THAT(cut, Result(entries, L"get_system_info") == nullptr && Count(entries, AiEntryKind::Error) == 1);
    THAT(cut, !entries.empty() && entries.back().kind == AiEntryKind::Error && IContains(entries.back().text, L"长度上限"));
    report += Format(L"[ai-cut] ok=%u\r\n", cut.ok ? 1u : 0u);
    ok = ok && cut.ok;

    // ---- a long investigation: the conversation is replaced by a summary of itself
    Check compact{L"compact"};
    assistant.NewConversation();
    sys::AiSettings narrow = Settings(sys::AiProtocol::Anthropic, server.Port());
    // The prompt and the tool definitions take nearly all of the room: one big tool result
    // more and the conversation is over the limit.
    const uint64_t overhead = sys::EstimateTokens(AiAssistant::SystemPrompt(true), AiToolSpecs(true), std::vector<sys::AiMessage>());
    narrow.historyTokens = static_cast<uint32_t>(overhead + 600);
    assistant.SetSettingsOverride(narrow);
    server.Enqueue(Anthropic(Start() + TextBlock(0, L"先看进程。") + ToolBlock(1, "toolu_g1", "list_processes", "{\"limit\":400}") + ToolUseEnd()));
    server.Enqueue(Answer(L"摘要一：已检查进程列表，未见异常。"));
    server.Enqueue(Anthropic(Start() + ToolBlock(0, "toolu_g2", "list_processes", "{\"limit\":300}") + ToolUseEnd()));
    server.Enqueue(Answer(L"摘要二：已检查进程，建议再看启动项。"));
    server.Enqueue(Answer(L"完成。"));
    THAT(compact, (took = Talk(server, assistant, 5, L"自检：长对话")) == 5);
    requests = server.Since(server.Count() - took);
    THAT(compact, requests.size() == 5);
    THAT(compact, WellFormed(requests));
    if (requests.size() == 5) {
        // Each summary is asked for with the conversation so far, once the limit was crossed.
        THAT(compact, Has(requests[0].body, "\"name\":\"list_processes\"") && !Has(requests[0].body, "写一份摘要"));
        THAT(compact, Has(requests[1].body, "\"tool_use_id\":\"toolu_g1\"") && Has(requests[1].body, "写一份摘要"));
        THAT(compact, AppendOnly(Slice(requests, 0, 2), L"system"));
        // From then on nothing older than the summary is sent again.
        THAT(compact, Has(requests[2].body, "之前排查过程的摘要") && Has(requests[2].body, "摘要一"));
        THAT(compact, !Has(requests[2].body, "\"tool_use_id\"") && !Has(requests[2].body, "\"role\":\"assistant\""));
        THAT(compact, Has(requests[3].body, "\"tool_use_id\":\"toolu_g2\"") && Has(requests[3].body, "摘要一") && Has(requests[3].body, "写一份摘要"));
        THAT(compact, Has(requests[4].body, "摘要二") && !Has(requests[4].body, "\"tool_use_id\"") && !Has(requests[4].body, "\"role\":\"assistant\""));
    }
    entries = assistant.Transcript();
    THAT(compact, Errors(entries).empty() && Count(entries, AiEntryKind::Notice) == 2 && Noticed(entries, L"压缩成摘要"));
    // The transcript keeps what was said and found; only what is sent changed.
    THAT(compact, Result(entries, L"list_processes", 0) != nullptr && Result(entries, L"list_processes", 1) != nullptr);
    THAT(compact, Answers(entries) == L"先看进程。完成。");
    // The answer and the last summary stay in the conversation.
    server.Enqueue(Answer(L"好的。"));
    THAT(compact, (took = Talk(server, assistant, 1, L"自检：继续")) == 1);
    requests = server.Since(server.Count() - took);
    THAT(compact, requests.size() == 1 && Has(requests[0].body, "摘要二") && Has(requests[0].body, "完成。") && Has(requests[0].body, "提问时间"));
    report += Format(L"[ai-compact] ok=%u\r\n", compact.ok ? 1u : 0u);
    ok = ok && compact.ok;

    // ---- the model's context is full: a summary makes room, and one is put together here
    // when the model cannot write it
    Check overflow{L"overflow"};
    assistant.NewConversation();
    assistant.SetSettingsOverride(Settings(sys::AiProtocol::Anthropic, server.Port()));
    server.Enqueue(Answer(L"第一步完成。"));
    THAT(overflow, (took = Talk(server, assistant, 1, L"自检：溢出前")) == 1);
    server.Enqueue(Refused("prompt is too long: 210000 tokens > 200000 maximum"));
    server.Enqueue(Refused("prompt is too long: 210000 tokens > 200000 maximum"));
    server.Enqueue(Answer(L"继续完成。"));
    THAT(overflow, (took = Talk(server, assistant, 3, L"自检：溢出")) == 3);
    requests = server.Since(server.Count() - took);
    THAT(overflow, requests.size() == 3 && WellFormed(requests));
    if (requests.size() == 3) {
        THAT(overflow, Has(requests[1].body, "写一份摘要") && Has(requests[1].body, "第一步完成。") && Has(requests[1].body, "\"max_tokens\":8192"));
        // The question that was not answered yet is sent as it is, after the summary.
        THAT(overflow, Has(requests[2].body, "之前排查过程的摘要") && Has(requests[2].body, "助手的结论：第一步完成。"));
        const std::wstring messages = MessagesOf(requests[2]);
        const size_t summary = messages.find(L"之前排查过程的摘要");
        const size_t question = messages.rfind(L"（提问时间：");
        THAT(overflow, summary != std::wstring::npos && question != std::wstring::npos && summary < question &&
                          Count(messages, L"\"role\"") == 1);  // summary and question travel in one user message
    }
    entries = assistant.Transcript();
    THAT(overflow, Errors(entries).empty() && Answers(entries) == L"第一步完成。继续完成。");
    THAT(overflow, Noticed(entries, L"放不下") && Noticed(entries, L"WinHunter 整理的摘要"));
    report += Format(L"[ai-overflow] ok=%u\r\n", overflow.ok ? 1u : 0u);
    ok = ok && overflow.ok;

    // ---- the service refuses the reasoning that was sent back: it is left out and asked again
    Check rejected{L"rejected"};
    assistant.NewConversation();
    server.Enqueue(Anthropic(Start() + ThinkingBlock(0, L"想一想。") + TextBlock(1, L"第一步。") + AnswerEnd()));
    THAT(rejected, (took = Talk(server, assistant, 1, L"自检：推理")) == 1);
    server.Enqueue(Refused("messages.1.content.0.thinking: Invalid `signature` in `thinking` block. The block is bound to a different "
                           "conversation from the one it was produced in"));
    server.Enqueue(Anthropic(Start() + ThinkingBlock(0, L"再想。") + TextBlock(1, L"第二步。") + AnswerEnd()));
    THAT(rejected, (took = Talk(server, assistant, 2, L"自检：推理续")) == 2);
    requests = server.Since(server.Count() - took);
    THAT(rejected, requests.size() == 2);
    if (requests.size() == 2) {
        THAT(rejected, Has(requests[0].body, "\"signature\":\"sig-selftest\""));
        // Only the reasoning is left out; the answer before it stays, and thinking stays on.
        THAT(rejected, !Has(requests[1].body, "\"type\":\"thinking\"") && Has(requests[1].body, "第一步。") && Has(requests[1].body, "\"type\":\"adaptive\""));
    }
    entries = assistant.Transcript();
    THAT(rejected, Errors(entries).empty() && Answers(entries) == L"第一步。第二步。");
    {
        const auto refusals = sys::LoadAiRefusals();
        const auto entry = refusals.find(sys::AiRefusalKey(Settings(sys::AiProtocol::Anthropic, server.Port())));
        THAT(rejected, entry == refusals.end() || (entry->second.flags & Bit(sys::AiRefusal::NoThinking)) == 0);
    }
    report += Format(L"[ai-rejected] ok=%u\r\n", rejected.ok ? 1u : 0u);
    ok = ok && rejected.ok;

    // ---- the service switches to another model in mid-answer, and a request it declines
    Check switched{L"fallback"};
    assistant.NewConversation();
    user->clear();
    server.Enqueue(Anthropic(Start() + TextBlock(0, L"前半") + ToolBlock(1, "toolu_f0", "get_system_info", "") + FallbackBlock(2, "wh-primary", "wh-backup") +
                             TextBlock(3, L"后半。") + AnswerEnd()));
    THAT(switched, (took = Talk(server, assistant, 1, L"自检：切换")) == 1);
    requests = server.Since(server.Count() - took);
    entries = assistant.Transcript();
    THAT(switched, requests.size() == 1 && WellFormed(requests));
    // The tool call of the model that declined is neither run nor sent back; its text and the
    // switch point are.
    THAT(switched, Result(entries, L"get_system_info") == nullptr && Errors(entries).empty() && Noticed(entries, L"wh-primary → wh-backup"));
    THAT(switched, Answers(entries) == L"前半后半。");
    server.Enqueue(Answer(L"好的。"));
    THAT(switched, (took = Talk(server, assistant, 1, L"自检：切换后")) == 1);
    requests = server.Since(server.Count() - took);
    if (requests.size() == 1) {
        const std::wstring messages = MessagesOf(requests[0]);
        // Sent back in the next turn as it was: both texts, the switch point, nothing of the call.
        THAT(switched, Count(messages, L"\"type\":\"text\"") == 4 && Count(messages, L"\"type\":\"fallback\"") == 1);
        THAT(switched, IContains(messages, L"前半") && IContains(messages, L"后半。") && !IContains(messages, L"toolu_f0"));
    }
    // A request the service declines ends the turn; its tool calls are never run, and nothing
    // of it belongs to the conversation.
    server.Enqueue(Anthropic(Start() + ToolBlock(0, "toolu_r1", "terminate_process", "{\"pid\":4,\"reason\":\"selftest\"}") +
                             Ev("message_delta", "\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"category\":\"cyber\"}},\"usage\":{\"output_tokens\":5}") +
                             Ev("message_stop", "")));
    THAT(switched, (took = Talk(server, assistant, 1, L"自检：拒绝")) == 1);
    entries = assistant.Transcript();
    THAT(switched, Result(entries, L"terminate_process") == nullptr && user->empty());
    THAT(switched, IContains(Errors(entries), L"cyber") && IContains(Errors(entries), L"拒绝"));
    server.Enqueue(Answer(L"可以。"));
    THAT(switched, (took = Talk(server, assistant, 1, L"自检：再问")) == 1);
    requests = server.Since(server.Count() - took);
    if (requests.size() == 1) {
        // No assistant message between the refused question and the next one.
        const std::wstring messages = MessagesOf(requests[0]);
        const size_t refusedAt = messages.find(L"自检：拒绝");
        const size_t again = messages.find(L"自检：再问");
        THAT(switched, refusedAt != std::wstring::npos && again > refusedAt && !IContains(messages.substr(refusedAt, again - refusedAt), L"assistant"));
    }
    entries = assistant.Transcript();
    THAT(switched, Answers(entries) == L"前半后半。好的。可以。");
    report += Format(L"[ai-fallback] ok=%u\r\n", switched.ok ? 1u : 0u);
    ok = ok && switched.ok;

    // ---- response actions switched off in mid-conversation
    Check toggle{L"toggle"};
    assistant.NewConversation();
    assistant.SetSettingsOverride(Settings(sys::AiProtocol::Anthropic, server.Port()));
    const size_t mark = server.Count();
    server.Enqueue(Anthropic(Start() + ThinkingBlock(0, L"想一想。") + ToolBlock(1, "toolu_t1", "get_system_info", "") + ToolUseEnd()));
    server.Enqueue(Anthropic(Start() + ThinkingBlock(0, L"再想。") + TextBlock(1, L"一。") + AnswerEnd()));
    THAT(toggle, (took = Talk(server, assistant, 2, L"自检：切换前")) == 2);
    sys::AiSettings careful = Settings(sys::AiProtocol::Anthropic, server.Port());
    careful.allowActions = false;
    assistant.SetSettingsOverride(careful);
    server.Enqueue(Answer(L"二。"));
    server.Enqueue(Answer(L"三。"));
    THAT(toggle, (took = Talk(server, assistant, 1, L"自检：切换后")) == 1);
    THAT(toggle, (took = Talk(server, assistant, 1, L"自检：再问")) == 1);
    requests = server.Since(mark);
    THAT(toggle, requests.size() == 4);
    if (requests.size() == 4) {
        THAT(toggle, Has(requests[1].body, "\"sig-selftest\"") && Has(requests[1].body, "\"name\":\"terminate_process\""));
        THAT(toggle, IContains(SystemOf(requests[1], true), L"可以调用处置工具"));
        // The prompt and the tools changed with the setting: the reasoning sent before is left
        // out from here on, and nothing else.
        THAT(toggle, !Has(requests[2].body, "\"sig-selftest\"") && Has(requests[2].body, "一。") && Has(requests[2].body, "\"tool_use_id\":\"toolu_t1\""));
        THAT(toggle, !Has(requests[2].body, "\"name\":\"terminate_process\"") && IContains(SystemOf(requests[2], true), L"当前未启用处置功能"));
        THAT(toggle, AppendOnly(Slice(requests, 2, 4), L"system") && !Has(requests[3].body, "\"sig-selftest\""));
    }
    entries = assistant.Transcript();
    THAT(toggle, Errors(entries).empty() && Answers(entries) == L"一。二。三。");
    report += Format(L"[ai-toggle] ok=%u\r\n", toggle.ok ? 1u : 0u);
    ok = ok && toggle.ok;

    // ---- the page, with the conversation above, and the dialogs
    const bool page = AiAssistantViewSelfTest(shotDirectory, report);
    ok = ok && page;
    sys::AiSettings probe = Settings(sys::AiProtocol::Anthropic, server.Port());
    server.Enqueue(Anthropic(Start() + TextBlock(0, L"OK") + AnswerEnd()));
    {
        std::thread serving([&server] { server.Run(1); });
        const bool dialogs = AiDialogSelfTest(shotDirectory, probe, report);
        server.Stop();
        serving.join();
        ok = ok && dialogs;
    }
    // The connection test asked the endpoint anew: what it refused before is forgotten.
    Check anew{L"connection-test"};
    const auto left = sys::LoadAiRefusals();
    THAT(anew, left.find(sys::AiRefusalKey(probe)) == left.end());
    report += Format(L"[ai-connection-test] ok=%u\r\n", anew.ok ? 1u : 0u);
    ok = ok && anew.ok;

    // ---- the first-party endpoint: the protocol extensions, and each left out once refused
    Check first{L"firstparty"};
    assistant.NewConversation();
    sys::AiSettings direct = Settings(sys::AiProtocol::Anthropic, server.Port());
    direct.model = L"wh-firstparty";
    sys::AiTreatAsFirstParty(L"127.0.0.1");
    assistant.SetSettingsOverride(direct);
    server.Enqueue(Refused("Extra inputs are not permitted - 'fallbacks'"));
    server.Enqueue(Refused("tools.0: Extra inputs are not permitted - 'eager_input_streaming'"));
    server.Enqueue(Refused("system.0: Extra inputs are not permitted - 'cache_control'"));
    server.Enqueue(Refused("output_config: 'effort' is not supported"));
    server.Enqueue(Refused("thinking: Invalid type: the model does not think"));
    server.Enqueue(Answer(L"好。"));
    THAT(first, (took = Talk(server, assistant, 6, L"自检：官方接口")) == 6);
    requests = server.Since(server.Count() - took);
    THAT(first, requests.size() == 6 && WellFormed(requests));
    static const char* const kCache = "\"cache_control\":{\"type\":\"ephemeral\"}";
    if (requests.size() == 6) {
        // Server-side refusal fallbacks, tool input streamed while it is written, a cache
        // breakpoint after the system prompt and one at the end of the conversation.
        const std::string tail = std::string(kCache) + "}]}]}";
        THAT(first, requests[0].Header("anthropic-beta") == "server-side-fallback-2026-07-01");
        THAT(first, Has(requests[0].body, "\"fallbacks\":\"default\"") && Has(requests[0].body, "\"eager_input_streaming\":true"));
        THAT(first, Count(requests[0].body, kCache) == 2 && requests[0].body.size() > tail.size() &&
                      requests[0].body.compare(requests[0].body.size() - tail.size(), tail.size(), tail) == 0);
        THAT(first, Has(requests[0].body, "\"output_config\":{\"effort\":\"medium\"}") && Has(requests[0].body, "\"thinking\":{\"type\":\"adaptive\""));
        // Each is left out from the request after the one it was refused in.
        THAT(first, !Has(requests[1].body, "\"fallbacks\"") && requests[1].Header("anthropic-beta").empty() && Has(requests[1].body, "\"eager_input_streaming\":true"));
        THAT(first, !Has(requests[2].body, "\"eager_input_streaming\"") && Count(requests[2].body, kCache) == 2);
        THAT(first, !Has(requests[3].body, kCache) && Has(requests[3].body, "\"output_config\":") && Has(requests[3].body, "\"thinking\":"));
        THAT(first, !Has(requests[4].body, "\"output_config\"") && Has(requests[4].body, "\"thinking\":{\"type\":\"adaptive\""));
        THAT(first, !Has(requests[5].body, "\"thinking\":") && !Has(requests[5].body, "\"effort\""));
        // What is sent again did not change with them.
        THAT(first, AppendOnly(requests, L"system"));
    }
    // The next conversation starts without them.
    server.Enqueue(Answer(L"好。"));
    THAT(first, (took = Talk(server, assistant, 1, L"自检：再来")) == 1);
    requests = server.Since(server.Count() - took);
    THAT(first, requests.size() == 1 && !Has(requests[0].body, "\"fallbacks\"") && !Has(requests[0].body, "\"cache_control\"") &&
                  !Has(requests[0].body, "\"thinking\":") && requests[0].Header("anthropic-beta").empty());
    {
        const auto refusals = sys::LoadAiRefusals();
        const auto entry = refusals.find(sys::AiRefusalKey(direct));
        const uint32_t expected = Bit(sys::AiRefusal::NoFallbacks) | Bit(sys::AiRefusal::NoEager) | Bit(sys::AiRefusal::NoCaching) |
                                  Bit(sys::AiRefusal::NoEffort) | Bit(sys::AiRefusal::NoThinking);
        THAT(first, entry != refusals.end() && entry->second.flags == expected && entry->second.maxTokens == 0);
    }
    entries = assistant.Transcript();
    THAT(first, Errors(entries).empty() && Answers(entries) == L"好。好。");
    sys::AiTreatAsFirstParty(L"");
    report += Format(L"[ai-firstparty] ok=%u\r\n", first.ok ? 1u : 0u);
    ok = ok && first.ok;

    const bool tools = ToolSmoke(report);
    ok = ok && tools;

    assistant.SetSettingsOverride(std::nullopt);
    assistant.Shutdown();
    report += Format(L"[ai] ok=%u\r\n", ok ? 1u : 0u);
    return ok;
}

}  // namespace wh::views
