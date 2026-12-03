#include "pch.h"
#include "sys/file_ver.h"

#include <wincrypt.h>
#include <bcrypt.h>
#include <mscat.h>
#include <softpub.h>
#include <wintrust.h>

#include "base/handle.h"
#include "base/string_util.h"

namespace wh::sys {

namespace {

using AcquireContext2Fn = BOOL(WINAPI*)(HCATADMIN*, const GUID*, PCWSTR, void*, DWORD);
using CalcHash2Fn = BOOL(WINAPI*)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);

// WINTRUST_CATALOG_INFO including the Windows 8+ hCatAdmin member, which the SDK hides
// when building for Windows 7. It is required for every hash type other than SHA-1.
struct CatalogInfoEx {
    DWORD cbStruct;
    DWORD dwCatalogVersion;
    LPCWSTR pcwszCatalogFilePath;
    LPCWSTR pcwszMemberTag;
    LPCWSTR pcwszMemberFilePath;
    HANDLE hMemberFile;
    BYTE* pbCalculatedFileHash;
    DWORD cbCalculatedFileHash;
    PCCTL_CONTEXT pcCatalogContext;
    HCATADMIN hCatAdmin;
};
static_assert(sizeof(WINTRUST_CATALOG_INFO) == offsetof(CatalogInfoEx, hCatAdmin), "WINTRUST_CATALOG_INFO layout");

struct CatalogApi {
    AcquireContext2Fn acquireContext2 = nullptr;  // Windows 8+
    CalcHash2Fn calcHash2 = nullptr;              // Windows 8+
};

const CatalogApi& CatalogApis() noexcept {
    static const CatalogApi api = [] {
        CatalogApi result;
        if (HMODULE module = GetModuleHandleW(L"wintrust.dll")) {  // the catalog administration API lives in wintrust
            result.acquireContext2 =
                reinterpret_cast<AcquireContext2Fn>(GetProcAddress(module, "CryptCATAdminAcquireContext2"));
            result.calcHash2 = reinterpret_cast<CalcHash2Fn>(GetProcAddress(module, "CryptCATAdminCalcHashFromFileHandle2"));
        }
        return result;
    }();
    return api;
}

void QueryVersionInfo(const std::wstring& path, FileInfo& info) {
    DWORD unused = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &unused);
    if (size == 0) {
        return;
    }
    std::vector<uint8_t> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data())) {
        return;
    }
    struct LangCodePage {
        WORD language;
        WORD codePage;
    };
    LangCodePage* translations = nullptr;
    UINT translationCount = 0;
    std::wstring prefix = L"\\StringFileInfo";
    if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&translations), &translationCount) &&
        translationCount > 0) {
        prefix += Format(L"\\%04X%04X", translations[0].language, translations[0].codePage);
    }
    const auto read = [&data, &prefix](const wchar_t* name, std::wstring& out) {
        wchar_t* value = nullptr;
        UINT length = 0;
        if (VerQueryValueW(data.data(), (prefix + L"\\" + name).c_str(), reinterpret_cast<LPVOID*>(&value), &length) &&
            value != nullptr && length > 0) {
            out.assign(value, length - 1 < 1024 ? length - 1 : 1023);
        }
    };
    read(L"CompanyName", info.company);
    read(L"FileDescription", info.description);
    read(L"ProductName", info.productName);
    read(L"FileVersion", info.fileVersion);
    read(L"OriginalFilename", info.originalName);
}

std::wstring SignerFromState(HANDLE state) {
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(state);
    if (provider == nullptr || provider->csSigners == 0) {
        return std::wstring();
    }
    CRYPT_PROVIDER_SGNR* signer = WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (signer == nullptr || signer->csCertChain == 0) {
        return std::wstring();
    }
    CRYPT_PROVIDER_CERT* cert = WTHelperGetProvCertFromChain(signer, 0);
    if (cert == nullptr || cert->pCert == nullptr) {
        return std::wstring();
    }
    wchar_t name[512];
    const DWORD length = CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, _countof(name));
    return length > 1 ? std::wstring(name, length - 1) : std::wstring();
}

void CloseTrustState(WINTRUST_DATA& trustData) {
    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WinVerifyTrust(nullptr, &policy, &trustData);
}

// Fills the WINTRUST_DATA fields common to file and catalog verification.
void InitTrustData(WINTRUST_DATA& trustData) {
    ZeroMemory(&trustData, sizeof(trustData));
    // Built for Windows 7, the SDK structure ends at dwUIContext. Windows 7 rejects the
    // larger Windows 8+ structure size while every later release still accepts this one.
    static_assert(sizeof(WINTRUST_DATA) == 80, "WINTRUST_DATA must have the Windows 7 layout");
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
}

void ClassifyFailure(LONG result, FileInfo& info) {
    switch (result) {
    case TRUST_E_BAD_DIGEST: info.signature = SignatureStatus::Corrupted; break;
    case CERT_E_UNTRUSTEDROOT: info.signature = SignatureStatus::UntrustedRoot; break;
    case CERT_E_EXPIRED: info.signature = SignatureStatus::Expired; break;
    case CERT_E_REVOKED:
    case TRUST_E_EXPLICIT_DISTRUST: info.signature = SignatureStatus::Revoked; break;
    default: info.signature = SignatureStatus::Failed; break;
    }
    info.signatureNote = Format(L"0x%08X", static_cast<uint32_t>(result));
}

// Searches the catalog for 'hash' and verifies the member signature of 'path'.
bool VerifyCatalogWithHash(HCATADMIN admin, HANDLE file, const BYTE* hash, DWORD hashSize, const std::wstring& path,
                           bool needsAdmin, FileInfo& info) {
    wchar_t tag[258];
    for (DWORD i = 0; i < hashSize; ++i) {
        swprintf_s(&tag[2 * i], 3, L"%02X", hash[i]);
    }
    tag[2 * hashSize] = 0;

    HCATINFO catalog = CryptCATAdminEnumCatalogFromHash(admin, const_cast<BYTE*>(hash), hashSize, 0, nullptr);
    while (catalog != nullptr) {
        CATALOG_INFO catalogInfo;
        catalogInfo.cbStruct = sizeof(catalogInfo);
        if (CryptCATCatalogInfoFromContext(catalog, &catalogInfo, 0)) {
            CatalogInfoEx wcInfo;
            ZeroMemory(&wcInfo, sizeof(wcInfo));
            // Only the SHA-256 path (Windows 8+) may pass the larger structure.
            wcInfo.cbStruct = needsAdmin ? sizeof(wcInfo) : sizeof(WINTRUST_CATALOG_INFO);
            wcInfo.pcwszCatalogFilePath = catalogInfo.wszCatalogFile;
            wcInfo.pcwszMemberTag = tag;
            wcInfo.pcwszMemberFilePath = path.c_str();
            wcInfo.hMemberFile = file;
            wcInfo.pbCalculatedFileHash = const_cast<BYTE*>(hash);
            wcInfo.cbCalculatedFileHash = hashSize;
            wcInfo.hCatAdmin = admin;

            WINTRUST_DATA trustData;
            InitTrustData(trustData);
            trustData.dwUnionChoice = WTD_CHOICE_CATALOG;
            trustData.pCatalog = reinterpret_cast<WINTRUST_CATALOG_INFO*>(&wcInfo);

            GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            const LONG result = WinVerifyTrust(nullptr, &policy, &trustData);
            if (result == ERROR_SUCCESS) {
                info.signer = SignerFromState(trustData.hWVTStateData);
                info.signature = SignatureStatus::Trusted;
                info.fromCatalog = true;
            }
            CloseTrustState(trustData);
            if (result == ERROR_SUCCESS) {
                CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                return true;
            }
        }
        // Enumerating with the previous handle releases it and moves on to the next catalog.
        catalog = CryptCATAdminEnumCatalogFromHash(admin, const_cast<BYTE*>(hash), hashSize, 0, &catalog);
    }
    return false;
}

bool VerifyCatalogSignature(const std::wstring& path, FileInfo& info) {
    const CatalogApi& api = CatalogApis();
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                  OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) {
        return false;
    }

    // SHA-256 catalogs exist since Windows 8; Windows 7 only knows SHA-1 catalogs. Try SHA-256 first.
    const int attempts = (api.acquireContext2 != nullptr && api.calcHash2 != nullptr) ? 2 : 1;
    for (int attempt = 0; attempt < attempts; ++attempt) {
        const bool sha256 = attempt == 0 && api.acquireContext2 != nullptr && api.calcHash2 != nullptr;
        HCATADMIN admin = nullptr;
        if (sha256) {
            if (!api.acquireContext2(&admin, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) {
                continue;
            }
        } else if (!CryptCATAdminAcquireContext(&admin, nullptr, 0)) {
            break;
        }
        auto releaseAdmin = MakeScopeExit([admin] { CryptCATAdminReleaseContext(admin, 0); });

        BYTE hash[128];
        DWORD hashSize = sizeof(hash);
        const BOOL hashed = sha256 ? api.calcHash2(admin, file.Get(), &hashSize, hash, 0)
                                   : CryptCATAdminCalcHashFromFileHandle(file.Get(), &hashSize, hash, 0);
        if (!hashed || hashSize == 0 || hashSize > sizeof(hash)) {
            continue;
        }
        if (VerifyCatalogWithHash(admin, file.Get(), hash, hashSize, path, sha256, info)) {
            return true;
        }
    }
    return false;
}

}  // namespace

std::wstring FileInfo::SignatureText() const {
    switch (signature) {
    case SignatureStatus::Trusted: return signer;
    case SignatureStatus::NotSigned: return L"无签名";
    case SignatureStatus::Corrupted: return L"签名无效（文件已被篡改）";
    case SignatureStatus::UntrustedRoot: return L"签名根证书不受信任";
    case SignatureStatus::Expired: return L"签名已过期";
    case SignatureStatus::Revoked: return L"签名已吊销";
    case SignatureStatus::Failed: return signatureNote.empty() ? L"验证失败" : L"验证失败 " + signatureNote;
    default: return std::wstring();
    }
}

FileVerService& FileVerService::Get() {
    static FileVerService service;
    return service;
}

FileVerService::FileVerService() {
    const unsigned count = (std::min)(4u, (std::max)(2u, std::thread::hardware_concurrency()));
    for (unsigned i = 0; i < count; ++i) {
        workers_.emplace_back([this] { Worker(); });
    }
}

FileVerService::~FileVerService() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
    }
    wakeUp_.notify_all();
    for (auto& worker : workers_) {
        if (worker.joinable()) {
            worker.join();
        }
    }
}

std::shared_ptr<const FileInfo> FileVerService::Get(const std::wstring& path) {
    const std::wstring key = ToLower(path);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = cache_.find(key);
        if (it != cache_.end()) {
            return it->second;
        }
    }
    std::shared_ptr<const FileInfo> info = Compute(path);
    std::lock_guard<std::mutex> lock(mutex_);
    cache_[key] = info;
    return info;
}

void FileVerService::Request(const std::wstring& path, std::function<void(std::shared_ptr<const FileInfo>)> done) {
    std::shared_ptr<Pending> request;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::wstring key = ToLower(path);
        auto inflight = pending_.find(key);
        if (inflight != pending_.end()) {
            inflight->second->callbacks.push_back(std::move(done));
            return;
        }
        request = std::make_shared<Pending>();
        request->path = path;
        request->callbacks.push_back(std::move(done));
        if (cache_.find(key) == cache_.end()) {
            pending_[key] = request;  // only cache misses need coalescing
        }
        queue_.push_back(request);
    }
    wakeUp_.notify_all();
}

std::shared_ptr<const FileInfo> FileVerService::Compute(const std::wstring& path) {
    auto info = std::make_shared<FileInfo>();
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return info;  // gone or not accessible: nothing to say about it
    }
    QueryVersionInfo(path, *info);

    WINTRUST_FILE_INFO fileInfo;
    ZeroMemory(&fileInfo, sizeof(fileInfo));
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    WINTRUST_DATA trustData;
    InitTrustData(trustData);
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG result = WinVerifyTrust(nullptr, &policy, &trustData);
    if (result == ERROR_SUCCESS) {
        info->signer = SignerFromState(trustData.hWVTStateData);
        info->signature = SignatureStatus::Trusted;
    }
    CloseTrustState(trustData);

    if (result == TRUST_E_NOSIGNATURE || result == TRUST_E_SUBJECT_FORM_UNKNOWN) {
        // No embedded signature, or a file type that cannot carry one (Windows ships scripts
        // this way): Windows files are usually signed through catalogs.
        info->signature = SignatureStatus::NotSigned;
        VerifyCatalogSignature(path, *info);
    } else if (result != ERROR_SUCCESS) {
        ClassifyFailure(result, *info);
    }
    return info;
}

void FileVerService::Worker() {
    for (;;) {
        std::shared_ptr<Pending> request;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            wakeUp_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
            if (queue_.empty()) {
                return;  // stopping
            }
            request = std::move(queue_.front());
            queue_.pop_front();
            const std::wstring key = ToLower(request->path);
            auto registered = pending_.find(key);
            if (registered != pending_.end() && registered->second == request) {
                pending_.erase(registered);
            }
        }
        const std::shared_ptr<const FileInfo> info = Get(request->path);
        for (auto& callback : request->callbacks) {
            callback(info);
        }
    }
}

}  // namespace wh::sys
