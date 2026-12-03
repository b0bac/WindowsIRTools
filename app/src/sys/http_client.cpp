#include "pch.h"
#include "sys/http_client.h"

#include <winhttp.h>

#include "base/log.h"
#include "base/string_util.h"

namespace wh::sys {

namespace {

constexpr size_t kReadChunk = 16 * 1024;
constexpr DWORD kPollMs = 50;

#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 0x00000800
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3 0x00002000
#endif
#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif
#ifndef WINHTTP_OPTION_DECOMPRESSION
#define WINHTTP_OPTION_DECOMPRESSION 118
#define WINHTTP_DECOMPRESSION_FLAG_ALL 3
#endif

struct HInternet {
    HINTERNET handle = nullptr;
    ~HInternet() {
        if (handle != nullptr) {
            WinHttpCloseHandle(handle);
        }
    }
    HInternet() = default;
    HInternet(const HInternet&) = delete;
    HInternet& operator=(const HInternet&) = delete;
};

// Completion state of the request handle. WinHTTP signals 'event' when a step finishes
// or fails; the other fields are only read after waiting for it.
struct AsyncCall {
    HANDLE event = nullptr;
    DWORD error = 0;
    DWORD bytes = 0;
    DWORD secureFailure = 0;
    bool done = false;
    bool closing = false;

    AsyncCall() { event = CreateEventW(nullptr, TRUE, FALSE, nullptr); }
    ~AsyncCall() {
        if (event != nullptr) {
            CloseHandle(event);
        }
    }
    AsyncCall(const AsyncCall&) = delete;
    AsyncCall& operator=(const AsyncCall&) = delete;
    // Before a step is issued.
    void Arm() {
        error = 0;
        bytes = 0;
        done = false;
        if (event != nullptr) {
            ResetEvent(event);
        }
    }
};

void CALLBACK WinHttpCallback(HINTERNET, DWORD_PTR context, DWORD status, LPVOID info, DWORD infoLength) {
    auto* call = reinterpret_cast<AsyncCall*>(context);
    if (call == nullptr) {
        return;
    }
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        call->error = info != nullptr ? static_cast<WINHTTP_ASYNC_RESULT*>(info)->dwError : static_cast<DWORD>(ERROR_WINHTTP_INTERNAL_ERROR);
        call->done = true;
        SetEvent(call->event);
        break;
    case WINHTTP_CALLBACK_STATUS_SECURE_FAILURE:
        call->secureFailure = info != nullptr ? *static_cast<DWORD*>(info) : 0;
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        call->closing = true;
        SetEvent(call->event);
        break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
    case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        if (status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE) {
            call->bytes = infoLength;
        } else if (status == WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE && info != nullptr) {
            call->bytes = *static_cast<DWORD*>(info);
        }
        call->done = true;
        SetEvent(call->event);
        break;
    default:
        break;
    }
}

// Owns the request handle: closing it is asynchronous, so the destructor waits for the
// HANDLE_CLOSING callback before the completion state goes away.
struct RequestScope {
    HINTERNET request = nullptr;
    AsyncCall* call = nullptr;

    ~RequestScope() { Close(); }
    RequestScope() = default;
    RequestScope(const RequestScope&) = delete;
    RequestScope& operator=(const RequestScope&) = delete;

    void Close() {
        if (request == nullptr) {
            return;
        }
        const HINTERNET handle = request;
        request = nullptr;
        WinHttpCloseHandle(handle);
        for (int attempt = 0; attempt < 200 && !call->closing; ++attempt) {
            WaitForSingleObject(call->event, kPollMs);
        }
    }
};

std::wstring QueryHeader(HINTERNET request, DWORD query) {
    DWORD size = 0;
    WinHttpQueryHeaders(request, query, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    std::wstring out(static_cast<size_t>(size) / sizeof(wchar_t), L'\0');
    if (size == 0) {
        return out;
    }
    if (!WinHttpQueryHeaders(request, query, WINHTTP_HEADER_NAME_BY_INDEX, out.data(), &size, WINHTTP_NO_HEADER_INDEX)) {
        return std::wstring();
    }
    out.resize(size / sizeof(wchar_t));
    return out;
}

}  // namespace

HttpClient::~HttpClient() = default;

std::wstring HttpClient::WinHttpErrorMessage(DWORD error) {
    switch (error) {
    case ERROR_WINHTTP_TIMEOUT: return L"连接或读取超时";
    case ERROR_WINHTTP_NAME_NOT_RESOLVED: return L"无法解析主机名";
    case ERROR_WINHTTP_CANNOT_CONNECT: return L"无法连接到服务器";
    case ERROR_WINHTTP_CONNECTION_ERROR: return L"连接被重置或中断";
    case ERROR_WINHTTP_SECURE_FAILURE: return L"TLS 安全连接失败";
    case ERROR_WINHTTP_SECURE_CERT_DATE_INVALID: return L"服务器证书已过期或尚未生效";
    case ERROR_WINHTTP_SECURE_CERT_CN_INVALID: return L"服务器证书与主机名不匹配";
    case ERROR_WINHTTP_SECURE_INVALID_CA: return L"服务器证书的颁发机构不受信任";
    case ERROR_WINHTTP_SECURE_CERT_REV_FAILED: return L"无法检查服务器证书是否被吊销";
    case ERROR_WINHTTP_SECURE_CHANNEL_ERROR: return L"无法建立安全通道（系统可能不支持 TLS 1.2）";
    case ERROR_WINHTTP_OPERATION_CANCELLED: return L"操作已取消";
    case ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR:
    case ERROR_WINHTTP_AUTODETECTION_FAILED: return L"自动检测代理失败";
    case ERROR_WINHTTP_LOGIN_FAILURE: return L"服务器拒绝了身份验证";
    case ERROR_WINHTTP_INTERNAL_ERROR: return L"WinHTTP 内部错误";
    default: break;
    }
    wchar_t buffer[512] = {};
    const DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                         GetModuleHandleW(L"winhttp.dll"), error, 0, buffer, static_cast<DWORD>(std::size(buffer)), nullptr);
    std::wstring text = length > 0 ? Trim(buffer) : std::wstring();
    while (!text.empty() && (text.back() == L'.' || text.back() == L'\r' || text.back() == L'\n')) {
        text.pop_back();
    }
    return text.empty() ? Format(L"WinHTTP 错误 %lu", error) : text;
}

Status HttpClient::Send(const HttpRequest& request, HttpResponse& response,
                        const std::function<bool(const char* data, size_t size)>& onData, const CancellationToken* cancel) {
    cancelled_.store(false, std::memory_order_relaxed);  // Cancel() only concerns the request in progress
    response = HttpResponse{};
    URL_COMPONENTS url{};
    url.dwStructSize = sizeof(url);
    url.dwSchemeLength = static_cast<DWORD>(-1);
    url.dwHostNameLength = static_cast<DWORD>(-1);
    url.dwUrlPathLength = static_cast<DWORD>(-1);
    url.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (request.url.empty() || !WinHttpCrackUrl(request.url.c_str(), static_cast<DWORD>(request.url.size()), 0, &url) ||
        (url.nScheme != INTERNET_SCHEME_HTTPS && url.nScheme != INTERNET_SCHEME_HTTP)) {
        return Status::FromWin32(ERROR_WINHTTP_INVALID_URL);
    }
    const bool secure = url.nScheme == INTERNET_SCHEME_HTTPS;
    const std::wstring host(url.lpszHostName, url.dwHostNameLength);
    std::wstring path(url.lpszUrlPath != nullptr ? url.lpszUrlPath : L"", url.dwUrlPathLength);
    if (url.lpszExtraInfo != nullptr) {
        path.append(url.lpszExtraInfo, url.dwExtraInfoLength);
    }
    if (path.empty()) {
        path = L"/";
    }

    // ---- proxy -----------------------------------------------------------------------
    DWORD access = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;  // the signed-in user's settings
    const wchar_t* proxyName = WINHTTP_NO_PROXY_NAME;
    const wchar_t* proxyBypass = WINHTTP_NO_PROXY_BYPASS;
    std::wstring proxyText;
    if (IEquals(request.proxy, L"direct")) {
        access = WINHTTP_ACCESS_TYPE_NO_PROXY;
    } else if (!request.proxy.empty()) {
        access = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
        proxyText = request.proxy;
        if (IStartsWith(proxyText, L"http://")) {
            proxyText = proxyText.substr(7);
        }
        while (!proxyText.empty() && proxyText.back() == L'/') {
            proxyText.pop_back();
        }
        proxyName = proxyText.c_str();
        proxyBypass = L"<local>";
    }
    HInternet session;
    session.handle = WinHttpOpen(L"WinHunter/1.0", access, proxyName, proxyBypass, WINHTTP_FLAG_ASYNC);
    if (session.handle == nullptr && access == WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY) {
        // Windows 7 / 8 do not know the automatic proxy mode: use the user's manual setting, if any.
        WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie{};
        std::wstring manual;
        std::wstring bypass;
        if (WinHttpGetIEProxyConfigForCurrentUser(&ie)) {
            if (ie.lpszProxy != nullptr) {
                manual = ie.lpszProxy;
            }
            if (ie.lpszProxyBypass != nullptr) {
                bypass = ie.lpszProxyBypass;
            }
            if (ie.lpszProxy != nullptr) GlobalFree(ie.lpszProxy);
            if (ie.lpszProxyBypass != nullptr) GlobalFree(ie.lpszProxyBypass);
            if (ie.lpszAutoConfigUrl != nullptr) GlobalFree(ie.lpszAutoConfigUrl);
        }
        if (!manual.empty()) {
            session.handle = WinHttpOpen(L"WinHunter/1.0", WINHTTP_ACCESS_TYPE_NAMED_PROXY, manual.c_str(),
                                         bypass.empty() ? WINHTTP_NO_PROXY_BYPASS : bypass.c_str(), WINHTTP_FLAG_ASYNC);
        } else {
            session.handle = WinHttpOpen(L"WinHunter/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                                         WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
        }
    }
    if (session.handle == nullptr) {
        return Status::FromWin32(GetLastError());
    }
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(session.handle, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
    DWORD decompression = WINHTTP_DECOMPRESSION_FLAG_ALL;  // ignored where unsupported
    WinHttpSetOption(session.handle, WINHTTP_OPTION_DECOMPRESSION, &decompression, sizeof(decompression));

    AsyncCall call;
    if (call.event == nullptr) {
        return Status::FromWin32(GetLastError());
    }
    const DWORD timeoutMs = 1000 * (std::max)(5ul, (std::min)(3600ul, request.timeoutSeconds));
    const ULONGLONG start = GetTickCount64();
    ULONGLONG lastProgress = start;
    const auto idleLimit = [&](ULONGLONG now) { return now - lastProgress > timeoutMs; };
    const auto deadlinePassed = [&](ULONGLONG now) { return request.deadlineSeconds != 0 && now - start > request.deadlineSeconds * 1000; };
    const auto aborted = [&]() { return cancelled_.load(std::memory_order_relaxed) || (cancel != nullptr && cancel->Cancelled()); };

    // Waits for the current step; 0 on success, otherwise the error that ends the request.
    const auto waitStep = [&]() -> DWORD {
        for (;;) {
            if (WaitForSingleObject(call.event, kPollMs) == WAIT_OBJECT_0 && call.done) {
                lastProgress = GetTickCount64();
                return call.error;
            }
            if (aborted()) {
                return ERROR_OPERATION_ABORTED;
            }
            const ULONGLONG now = GetTickCount64();
            if (idleLimit(now)) {
                return ERROR_WINHTTP_TIMEOUT;
            }
            if (deadlinePassed(now)) {
                return ERROR_TIMEOUT;
            }
        }
    };

    HInternet connect;
    connect.handle = WinHttpConnect(session.handle, host.c_str(), url.nPort, 0);
    if (connect.handle == nullptr) {
        return Status::FromWin32(GetLastError());
    }
    RequestScope scope;
    scope.call = &call;
    scope.request = WinHttpOpenRequest(connect.handle, request.method.c_str(), path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);
    if (scope.request == nullptr) {
        return Status::FromWin32(GetLastError());
    }
    DWORD failure = 0;
    do {
        WinHttpSetTimeouts(scope.request, timeoutMs, timeoutMs, timeoutMs, timeoutMs);
        DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;  // a key must never travel to another host
        WinHttpSetOption(scope.request, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));
        DWORD_PTR context = reinterpret_cast<DWORD_PTR>(&call);
        WinHttpSetOption(scope.request, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context));
        if (WinHttpSetStatusCallback(scope.request, &WinHttpCallback,
                                     WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES |
                                         WINHTTP_CALLBACK_FLAG_SECURE_FAILURE,
                                     0) == WINHTTP_INVALID_STATUS_CALLBACK) {
            failure = GetLastError();
            break;
        }
        std::wstring headers;
        for (const auto& header : request.headers) {
            headers += header.first + L": " + header.second + L"\r\n";
        }
        if (!headers.empty() && !WinHttpAddRequestHeaders(scope.request, headers.c_str(), static_cast<DWORD>(-1),
                                                          WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE)) {
            failure = GetLastError();
            break;
        }

        // ---- send ---------------------------------------------------------------------
        const DWORD bodySize = static_cast<DWORD>(request.body.size());
        for (;;) {
            call.Arm();
            if (!WinHttpSendRequest(scope.request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                    bodySize == 0 ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(request.body.data()), bodySize,
                                    bodySize, 0)) {
                failure = GetLastError();
                break;
            }
            failure = waitStep();
            if (failure != ERROR_WINHTTP_RESEND_REQUEST) {
                break;
            }
        }
        if (failure != 0) {
            break;
        }

        // ---- response head ------------------------------------------------------------
        call.Arm();
        if (!WinHttpReceiveResponse(scope.request, nullptr)) {
            failure = GetLastError();
            break;
        }
        failure = waitStep();
        if (failure != 0) {
            break;
        }
        DWORD status = 0;
        DWORD size = sizeof(status);
        WinHttpQueryHeaders(scope.request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                            &status, &size, WINHTTP_NO_HEADER_INDEX);
        response.status = status;
        response.reason = QueryHeader(scope.request, WINHTTP_QUERY_STATUS_TEXT);
        response.headers = QueryHeader(scope.request, WINHTTP_QUERY_RAW_HEADERS);

        // ---- body ---------------------------------------------------------------------
        std::string chunk(kReadChunk, '\0');
        for (;;) {
            call.Arm();
            if (!WinHttpQueryDataAvailable(scope.request, nullptr)) {
                failure = GetLastError();
                break;
            }
            failure = waitStep();
            if (failure != 0 || call.bytes == 0) {
                break;
            }
            const DWORD available = call.bytes;  // Arm() clears it
            call.Arm();
            if (!WinHttpReadData(scope.request, chunk.data(), (std::min)(available, static_cast<DWORD>(kReadChunk)), nullptr)) {
                failure = GetLastError();
                break;
            }
            failure = waitStep();
            if (failure != 0 || call.bytes == 0) {
                break;
            }
            if (onData && !onData(chunk.data(), call.bytes)) {
                break;  // the caller has what it needs
            }
            if (!onData) {
                response.body.append(chunk.data(), call.bytes);
            }
        }
    } while (false);

    if (failure == ERROR_OPERATION_ABORTED) {
        cancelled_.store(true, std::memory_order_relaxed);
    }
    scope.Close();
    if (failure == 0) {
        // Host only: a query string can carry a key.
        Log(L"http %ls %ls -> %lu in %ums", request.method.c_str(), host.c_str(), response.status,
            static_cast<unsigned>(GetTickCount64() - start));
    }
    if (failure != 0) {
        // Host only: a query string can carry a key.
        Log(L"http %ls %ls failed: %lu", request.method.c_str(), host.c_str(), failure);
        return Status::FromWin32(failure);
    }
    return Status::None();
}

}  // namespace wh::sys
