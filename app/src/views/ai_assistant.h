#pragma once
#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "base/cancel.h"
#include "sys/ai_client.h"
#include "views/ai_tools.h"

namespace wh::views {

enum class AiEntryKind : uint8_t {
    Notice,     // a remark of the assistant (privacy note, "stopped", "the conversation was compacted")
    User,       // what the user typed
    Assistant,  // text of the model; one entry per streamed piece while it is being written
    ToolCall,   // the model calls a tool: 'text' names it, 'detail' holds the arguments
    ToolResult, // what a tool returned: 'text' names it, 'detail' holds the result
    Error,      // why a turn ended without an answer
};

// A tool result kept for the transcript is cut here; a result of exactly this length may be cut.
constexpr size_t kAiTranscriptDetail = 6000;

struct AiEntry {
    AiEntryKind kind = AiEntryKind::Notice;
    std::wstring text;
    std::wstring detail;
    bool failed = false;  // ToolResult: the tool reported an error
};

// The conversation with the model and the worker thread that drives it. One instance serves
// the whole process, so the conversation survives leaving the chat page; a turn that is
// running goes on in the background.
//
// What was sent to the model is only ever appended to (see sys/ai_client.h): the system
// prompt and the tool definitions stay as first sent, and a conversation that outgrows its
// budget is replaced as a whole by a summary the model writes of it.
class AiAssistant {
public:
    struct Observer {
        // Called on the UI thread whenever entries were added or the state changed.
        std::function<void()> changed;
        // Called on the UI thread to approve an action; false declines it. Null declines everything.
        std::function<bool(const AiActionRequest&)> confirm;
    };

    static AiAssistant& Get();
    ~AiAssistant();

    // Stops a running turn and waits for its thread: call before the process goes down.
    void Shutdown();

    bool Busy() const noexcept { return busy_.load(std::memory_order_relaxed); }
    // Starts a turn with the user's message on a worker thread; ignored while a turn runs.
    void Send(const std::wstring& text);
    // Asks the running turn to stop; what was collected so far stays in the conversation.
    void Stop();
    // Ends the conversation and clears the transcript; ignored while a turn runs.
    void NewConversation();
    // Opens an empty conversation with a short introduction; ignored once anything was said.
    void Welcome();

    // Replaces the observer (the chat page sets its handlers and clears them before it goes away).
    void SetObserver(Observer observer);

    // ---- UI thread
    // The conversation as it is now. Text the model streams after this call arrives through
    // TakeEntries(), so a page rebuilt in mid-answer neither loses nor repeats anything:
    // it shows this copy and then drains what arrived in between.
    std::vector<AiEntry> Transcript() const;
    // Entries since the last call; assistant text comes as the new part only.
    std::vector<AiEntry> TakeEntries();
    // Model and token usage of the current turn.
    std::wstring StatusText() const;
    // The whole conversation as plain text, for the export.
    std::wstring TranscriptText() const;
    // False until an endpoint, a model and (where the provider needs one) a key are configured.
    bool Configured() const;

    // Replaces the settings for this process; the self-test talks to a local mock server with it.
    void SetSettingsOverride(const std::optional<sys::AiSettings>& settings);

    static std::wstring SystemPrompt(bool actions);

private:
    struct Pending;  // a confirmation the user has not answered yet

    AiAssistant() = default;
    void Run(const std::shared_ptr<CancellationToken>& token);
    sys::AiBlock ExecuteTool(const sys::AiBlock& call, const sys::AiSettings& settings, CancellationToken& cancel);
    bool Confirm(const AiActionRequest& request);
    // Replaces the conversation by a summary of it: the model's where it writes one, else one
    // put together here. A question the model has not answered yet stays as it is. False when
    // there was nothing to summarize or the turn was stopped.
    bool Compact(sys::AiClient& client, const std::wstring& systemPrompt, const std::vector<sys::AiToolSpec>& tools,
                 const std::shared_ptr<CancellationToken>& token);
    void Append(AiEntry entry, bool stream = false);
    void Notify();
    void JoinWorker();
    sys::AiSettings Settings() const;

    mutable std::mutex mutex_;
    std::vector<AiEntry> transcript_;          // the conversation, assistant text merged per answer
    std::deque<AiEntry> pending_;              // not yet handed to the UI (assistant text as deltas)
    std::vector<sys::AiMessage> history_;      // what is sent to the model
    std::wstring promptSent_;                  // the system prompt as first sent in this conversation
    std::vector<sys::AiToolSpec> toolsSent_;   // the tool definitions as first sent
    std::optional<sys::AiSettings> override_;
    Observer observer_;
    std::vector<std::shared_ptr<Pending>> confirms_;
    std::wstring model_;
    unsigned requests_ = 0;
    uint64_t inputTokens_ = 0;
    uint64_t outputTokens_ = 0;
    uint64_t cachedTokens_ = 0;
    ULONGLONG started_ = 0;
    std::thread worker_;
    std::shared_ptr<CancellationToken> token_;
    std::atomic_bool busy_{false};
    std::atomic_bool notifyPosted_{false};
    const std::shared_ptr<std::atomic_bool> alive_ = std::make_shared<std::atomic_bool>(true);
};

}  // namespace wh::views
