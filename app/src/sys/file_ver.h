#pragma once
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "base/cancel.h"

namespace wh::sys {

enum class SignatureStatus : uint8_t {
    NotChecked,
    NotSigned,
    Trusted,         // valid embedded or catalog signature
    Corrupted,       // hash mismatch: the file was modified after signing
    UntrustedRoot,   // signature is intact but the root is not trusted
    Expired,
    Revoked,
    Failed,          // any other verification failure
};

struct FileInfo {
    std::wstring company;
    std::wstring description;
    std::wstring productName;
    std::wstring fileVersion;
    std::wstring originalName;
    std::wstring signer;         // simple name of the signing certificate subject
    SignatureStatus signature = SignatureStatus::NotChecked;
    std::wstring signatureNote;  // extra detail on failures
    bool fromCatalog = false;    // signed through a catalog (typical for Windows binaries)

    std::wstring SignatureText() const;
};

// Version resource + Authenticode information, cached per file for the lifetime of the
// process. All members are thread-safe; computation happens on a small worker pool.
class FileVerService {
public:
    static FileVerService& Get();
    ~FileVerService();

    // Blocking on a cache miss.
    std::shared_ptr<const FileInfo> Get(const std::wstring& path);

    // Computes 'path' on a worker thread; 'done' is then invoked on that same worker
    // thread (UI code must marshal the result itself). Requests for the same path that
    // are still in flight are coalesced.
    void Request(const std::wstring& path, std::function<void(std::shared_ptr<const FileInfo>)> done);

private:
    FileVerService();
    std::shared_ptr<const FileInfo> Compute(const std::wstring& path);
    void Worker();

    struct Pending {
        std::wstring path;
        std::vector<std::function<void(std::shared_ptr<const FileInfo>)>> callbacks;
    };

    std::mutex mutex_;
    std::condition_variable wakeUp_;
    std::deque<std::shared_ptr<Pending>> queue_;
    std::unordered_map<std::wstring, std::shared_ptr<Pending>> pending_;   // lower-cased path
    std::unordered_map<std::wstring, std::shared_ptr<const FileInfo>> cache_;
    bool stopping_ = false;
    std::vector<std::thread> workers_;
};

}  // namespace wh::sys
