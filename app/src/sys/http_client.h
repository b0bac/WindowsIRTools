#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "base/cancel.h"
#include "base/error.h"

namespace wh::sys {

struct HttpRequest {
    std::wstring method = L"POST";
    std::wstring url;  // absolute, "http://" or "https://"
    std::vector<std::pair<std::wstring, std::wstring>> headers;
    std::string body;
    std::wstring proxy;            // "" = the user's proxy settings, "direct" = none, else "host:port"
    DWORD timeoutSeconds = 120;    // without any progress for this long the request fails
    uint64_t deadlineSeconds = 0;  // limit for the whole exchange, 0 = none
};

struct HttpResponse {
    uint32_t status = 0;
    std::wstring reason;
    std::wstring headers;
    std::string body;
};

// One HTTP exchange over WinHTTP (asynchronous underneath, synchronous for the caller).
// Redirects are never followed, so a key in a header cannot leak to another host, and
// certificate errors are never ignored.
class HttpClient {
public:
    HttpClient() = default;
    ~HttpClient();
    HttpClient(const HttpClient&) = delete;
    HttpClient& operator=(const HttpClient&) = delete;

    // Aborts the request in progress from any thread: Send() then returns ERROR_OPERATION_ABORTED.
    void Cancel() noexcept { cancelled_.store(true, std::memory_order_relaxed); }

    // With 'onData' the body is handed over as it arrives (streaming) and only kept in
    // 'response.body' when the callback returns false before the end.
    Status Send(const HttpRequest& request, HttpResponse& response,
                const std::function<bool(const char* data, size_t size)>& onData = nullptr,
                const CancellationToken* cancel = nullptr);

    // Message for a WinHTTP error code, which FormatMessage() does not resolve by itself.
    static std::wstring WinHttpErrorMessage(DWORD error);

private:
    std::atomic_bool cancelled_{false};
};

}  // namespace wh::sys
