#include "pch.h"
#include "sys/testsign.h"

#include <wincrypt.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "resource.h"
#include "sys/command.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/privilege.h"

namespace wh::sys {

namespace {

constexpr ULONG kSystemCodeIntegrityInformation = 103;
constexpr ULONG kCodeIntegrityOptionTestSign = 0x02;
constexpr ULONG kSystemSecureBootInformation = 189;  // Windows 8 and later
constexpr int kMaxStoreCopies = 16;

// PCCERT_CONTEXT points to a const CERT_CONTEXT.
struct CertContextDeleter {
    void operator()(const _CERT_CONTEXT* context) const noexcept {
        if (context != nullptr) {
            CertFreeCertificateContext(context);
        }
    }
};
using UniqueCert = std::unique_ptr<const _CERT_CONTEXT, CertContextDeleter>;

struct CertStoreDeleter {
    void operator()(void* store) const noexcept {
        if (store != nullptr) {
            CertCloseStore(static_cast<HCERTSTORE>(store), 0);
        }
    }
};
class UniqueCertStore {
public:
    UniqueCertStore() = default;
    explicit UniqueCertStore(HCERTSTORE store) : store_(store) {}
    ~UniqueCertStore() { reset(); }
    UniqueCertStore(const UniqueCertStore&) = delete;
    UniqueCertStore& operator=(const UniqueCertStore&) = delete;
    HCERTSTORE get() const noexcept { return store_; }
    explicit operator bool() const noexcept { return store_ != nullptr; }
    void reset(HCERTSTORE store = nullptr) noexcept {
        if (store_ != nullptr) {
            CertCloseStore(store_, 0);
        }
        store_ = store;
    }

private:
    HCERTSTORE store_ = nullptr;
};

struct CryptMsgDeleter {
    void operator()(void* message) const noexcept {
        if (message != nullptr) {
            CryptMsgClose(static_cast<HCRYPTMSG>(message));
        }
    }
};
using UniqueCryptMsg = std::unique_ptr<void, CryptMsgDeleter>;

bool LoadResourceBytes(int id, std::vector<uint8_t>& out) {
    const HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (resource == nullptr) {
        return false;
    }
    const DWORD size = SizeofResource(nullptr, resource);
    const HGLOBAL loaded = LoadResource(nullptr, resource);
    const auto* bytes = loaded != nullptr ? static_cast<const uint8_t*>(LockResource(loaded)) : nullptr;
    if (bytes == nullptr || size == 0) {
        return false;
    }
    out.assign(bytes, bytes + size);
    return true;
}

std::wstring ThumbprintText(const std::vector<uint8_t>& hash) {
    std::wstring text;
    for (size_t i = 0; i < hash.size(); ++i) {
        if (i != 0) {
            text += L':';
        }
        text += Format(L"%02X", static_cast<unsigned>(hash[i]));
    }
    return text;
}

bool CertificateSha1(PCCERT_CONTEXT certificate, std::vector<uint8_t>& hash) {
    DWORD size = 0;
    if (!CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID, nullptr, &size)) {
        return false;
    }
    hash.resize(size);
    return CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID, hash.data(), &size) != FALSE;
}

int QueryTestSigningOption() {
    struct {
        ULONG Length;
        ULONG Options;
    } codeIntegrity{};
    codeIntegrity.Length = sizeof(codeIntegrity);
    ULONG returned = 0;
    if (nt::Nt().NtQuerySystemInformation == nullptr ||
        nt::Nt().NtQuerySystemInformation(kSystemCodeIntegrityInformation, &codeIntegrity, sizeof(codeIntegrity), &returned) < 0) {
        return -1;
    }
    return (codeIntegrity.Options & kCodeIntegrityOptionTestSign) != 0 ? 1 : 0;
}

void QuerySecureBoot(bool& capable, bool& enabled) {
    capable = false;
    enabled = false;
    struct {
        ULONG Capable;
        ULONG Enabled;
    } secureBoot{};
    ULONG returned = 0;
    if (nt::Nt().NtQuerySystemInformation == nullptr || nt::OsBuildNumber() < 9200) {
        return;  // Windows 7 has no Secure Boot
    }
    if (nt::Nt().NtQuerySystemInformation(kSystemSecureBootInformation, &secureBoot, sizeof(secureBoot), &returned) < 0) {
        return;
    }
    capable = secureBoot.Capable != 0;
    enabled = secureBoot.Enabled != 0;
}

bool CertInMachineStore(const wchar_t* storeName, const std::vector<uint8_t>& sha1) {
    UniqueCertStore store(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
                                        storeName));
    if (!store) {
        return false;
    }
    CRYPT_HASH_BLOB blob{};
    blob.cbData = static_cast<DWORD>(sha1.size());
    blob.pbData = const_cast<BYTE*>(sha1.data());
    const UniqueCert found(CertFindCertificateInStore(store.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, nullptr));
    return found != nullptr;
}

// Subject and SHA-1 hash of the certificate behind the first embedded signature of a PE image.
bool QueryImageSigner(const std::vector<uint8_t>& image, std::wstring& subject, std::vector<uint8_t>& sha1) {
    CRYPT_DATA_BLOB blob{};
    blob.cbData = static_cast<DWORD>(image.size());
    blob.pbData = const_cast<BYTE*>(image.data());
    HCERTSTORE rawStore = nullptr;
    HCRYPTMSG rawMessage = nullptr;
    DWORD encoding = 0;
    DWORD contentType = 0;
    DWORD formatType = 0;
    const BOOL found = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                                        CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType, &formatType, &rawStore,
                                        &rawMessage, nullptr);
    const UniqueCertStore store(found ? rawStore : nullptr);
    const UniqueCryptMsg message(found ? rawMessage : nullptr);
    if (!found) {
        return false;
    }
    DWORD size = 0;
    if (!CryptMsgGetParam(static_cast<HCRYPTMSG>(message.get()), CMSG_SIGNER_INFO_PARAM, 0, nullptr, &size)) {
        return false;
    }
    std::vector<uint8_t> buffer(size);
    if (!CryptMsgGetParam(static_cast<HCRYPTMSG>(message.get()), CMSG_SIGNER_INFO_PARAM, 0, buffer.data(), &size)) {
        return false;
    }
    const auto* signer = reinterpret_cast<const CMSG_SIGNER_INFO*>(buffer.data());
    CERT_INFO lookup{};
    lookup.Issuer = signer->Issuer;
    lookup.SerialNumber = signer->SerialNumber;
    const UniqueCert certificate(CertFindCertificateInStore(store.get(), encoding, 0, CERT_FIND_SUBJECT_CERT, &lookup, nullptr));
    if (!certificate) {
        return false;
    }
    wchar_t name[256] = {};
    CertGetNameStringW(certificate.get(), CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, static_cast<DWORD>(std::size(name)));
    subject = name;
    return CertificateSha1(certificate.get(), sha1);
}

}  // namespace

TestSignState QueryTestSignState() {
    TestSignState state;
    state.elevated = IsElevated();
    QuerySecureBoot(state.secureBootCapable, state.secureBootOn);
    state.testSigning = QueryTestSigningOption();

    std::vector<uint8_t> certificateSha1;
    std::vector<uint8_t> certificateDer;
    if (LoadResourceBytes(IDR_WH_TESTCERT, certificateDer)) {
        const UniqueCert certificate(CertCreateCertificateContext(X509_ASN_ENCODING, certificateDer.data(),
                                                                  static_cast<DWORD>(certificateDer.size())));
        if (certificate) {
            state.embeddedCertPresent = true;
            wchar_t name[256] = {};
            CertGetNameStringW(certificate.get(), CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, static_cast<DWORD>(std::size(name)));
            state.certSubject = name;
            if (CertificateSha1(certificate.get(), certificateSha1)) {
                state.certThumbprint = ThumbprintText(certificateSha1);
                state.certInRoot = CertInMachineStore(L"Root", certificateSha1);
                state.certInTrustedPublisher = CertInMachineStore(L"TrustedPublisher", certificateSha1);
            }
            const FILETIME& notAfter = certificate->pCertInfo->NotAfter;
            state.certNotAfter = (static_cast<uint64_t>(notAfter.dwHighDateTime) << 32) | notAfter.dwLowDateTime;
        }
    }

    std::vector<uint8_t> driver;
    if (LoadResourceBytes(IDR_WH_DRIVER, driver)) {
        state.embeddedDriverPresent = true;
        std::vector<uint8_t> driverSha1;
        if (QueryImageSigner(driver, state.driverSigner, driverSha1)) {
            state.embeddedDriverSigned = true;
            state.driverSignedByEmbeddedCert = state.embeddedCertPresent && driverSha1 == certificateSha1;
        }
    }
    return state;
}

std::wstring DescribeTestSignState(const TestSignState& state) {
    std::wstring text;
    text += Format(L"当前权限：%ls\r\n", state.elevated ? L"管理员" : L"标准用户（修改测试签名设置需要管理员权限）");
    text += state.secureBootCapable
                ? Format(L"Secure Boot：%ls\r\n", state.secureBootOn ? L"已开启（必须先在 BIOS/UEFI 中关闭）" : L"已关闭")
                : std::wstring(L"Secure Boot：未启用\r\n");
    text += Format(L"测试签名模式：%ls\r\n", state.testSigning < 0   ? L"未知"
                                          : state.testSigning == 1 ? L"已生效"
                                                                   : L"未生效");
    if (state.embeddedCertPresent) {
        text += Format(L"内嵌测试证书：%ls\r\n", state.certSubject.c_str());
        text += Format(L"  SHA-1 指纹：%ls\r\n", state.certThumbprint.c_str());
        text += Format(L"  有效期至：%ls\r\n", FormatDateTime(state.certNotAfter).c_str());
        text += Format(L"  已导入受限根证书：%ls；已导入受信任的发布者：%ls\r\n", state.certInRoot ? L"是" : L"否",
                       state.certInTrustedPublisher ? L"是" : L"否");
    } else {
        text += L"内嵌测试证书：无\r\n";
    }
    if (state.embeddedDriverPresent) {
        text += state.embeddedDriverSigned
                    ? Format(L"内嵌驱动签名：%ls\r\n", state.driverSigner.c_str())
                    : std::wstring(L"内嵌驱动签名：无（未签名的驱动无法在 64 位系统上加载）\r\n");
    } else {
        text += L"内嵌驱动：无\r\n";
    }
    return text;
}

std::wstring ConsoleTextToWide(const std::string& raw) {
    // Console tools write the OEM code page when their output is redirected.
    const int size = static_cast<int>((std::min)(raw.size(), static_cast<size_t>(4 * 1024 * 1024)));
    const int length = MultiByteToWideChar(GetOEMCP(), 0, raw.data(), size, nullptr, 0);
    std::wstring text(static_cast<size_t>(length), L'\0');
    if (length > 0) {
        MultiByteToWideChar(GetOEMCP(), 0, raw.data(), size, text.data(), length);
    }
    return text;
}

Status RunBcdEditTestSigning(bool enable, std::wstring& output) {
    output.clear();
    std::string raw;
    DWORD exitCode = static_cast<DWORD>(-1);
    const Status status = RunAndCapture(paths::SystemDirectory() + L"\\bcdedit.exe", enable ? L"/set testsigning on" : L"/set testsigning off",
                                        raw, 60000, &exitCode);
    output = Trim(ConsoleTextToWide(raw));
    if (status.Failed()) {
        output += (output.empty() ? std::wstring() : L"\r\n") + L"bcdedit.exe：" + status.Message();
        return status;
    }
    if (exitCode != 0) {
        return Status::FromWin32(ERROR_GEN_FAILURE);
    }
    return Status::None();
}

Status EnableTestSigning(const TestSignState& state, std::wstring& log) {
    if (!state.elevated) {
        log += L"需要管理员权限。\r\n";
        return Status::FromWin32(ERROR_ELEVATION_REQUIRED);
    }
    if (state.secureBootOn) {
        log += L"Secure Boot 处于开启状态，无法启用测试签名。请先在 BIOS/UEFI 中关闭 Secure Boot。\r\n";
        return Status::FromWin32(ERROR_NOT_SUPPORTED);
    }
    std::vector<uint8_t> certificateDer;
    if (!LoadResourceBytes(IDR_WH_TESTCERT, certificateDer)) {
        log += L"此程序没有内嵌测试证书，无需导入。\r\n";
        return Status::FromWin32(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    // The kernel trusts test certificates from TrustedPublisher only when they chain to a
    // root in the Root store, so the self-signed certificate goes into both stores.
    for (const wchar_t* storeName : {L"Root", L"TrustedPublisher"}) {
        const UniqueCertStore store(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, storeName));
        if (!store) {
            const Status status = Status::FromWin32(GetLastError());
            log += Format(L"无法打开证书存储 LocalMachine\\%ls：%ls\r\n", storeName, status.Message().c_str());
            return status;
        }
        if (!CertAddEncodedCertificateToStore(store.get(), X509_ASN_ENCODING, certificateDer.data(),
                                              static_cast<DWORD>(certificateDer.size()), CERT_STORE_ADD_REPLACE_EXISTING, nullptr)) {
            const Status status = Status::FromWin32(GetLastError());
            log += Format(L"导入证书到 LocalMachine\\%ls 失败：%ls\r\n", storeName, status.Message().c_str());
            return status;
        }
        log += Format(L"测试证书已导入 LocalMachine\\%ls。\r\n", storeName);
    }
    std::wstring output;
    const Status status = RunBcdEditTestSigning(true, output);
    if (!output.empty()) {
        log += output + L"\r\n";
    }
    if (status.Failed()) {
        log += L"启用测试签名失败。\r\n";
        return status;
    }
    log += L"测试签名已启用：重启电脑后生效（桌面右下角会出现“测试模式”标记）。\r\n";
    return Status::None();
}

Status RemoveTestCertificate(std::wstring& log) {
    std::vector<uint8_t> certificateDer;
    std::vector<uint8_t> sha1;
    if (!LoadResourceBytes(IDR_WH_TESTCERT, certificateDer)) {
        log += L"此程序没有内嵌测试证书。\r\n";
        return Status::None();
    }
    const UniqueCert certificate(
        CertCreateCertificateContext(X509_ASN_ENCODING, certificateDer.data(), static_cast<DWORD>(certificateDer.size())));
    if (!certificate || !CertificateSha1(certificate.get(), sha1)) {
        log += L"无法读取内嵌测试证书。\r\n";
        return Status::FromWin32(ERROR_INVALID_DATA);
    }
    Status result = Status::None();
    for (const wchar_t* storeName : {L"Root", L"TrustedPublisher"}) {
        const UniqueCertStore store(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                                  CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG, storeName));
        if (!store) {
            log += Format(L"无法打开证书存储 LocalMachine\\%ls：%ls\r\n", storeName, Status::FromWin32(GetLastError()).Message().c_str());
            continue;
        }
        CRYPT_HASH_BLOB blob{};
        blob.cbData = static_cast<DWORD>(sha1.size());
        blob.pbData = sha1.data();
        unsigned removed = 0;
        for (int attempt = 0; attempt < kMaxStoreCopies; ++attempt) {
            PCCERT_CONTEXT found = CertFindCertificateInStore(store.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, nullptr);
            if (found == nullptr) {
                break;
            }
            // CertDeleteCertificateFromStore also frees the context.
            if (!CertDeleteCertificateFromStore(found)) {
                break;
            }
            ++removed;
        }
        log += Format(L"LocalMachine\\%ls：%ls\r\n", storeName, removed != 0 ? L"测试证书已删除" : L"没有该证书");
    }
    return result;
}

}  // namespace wh::sys
