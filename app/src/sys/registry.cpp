#include "pch.h"
#include "sys/registry.h"

#include "base/string_util.h"

namespace wh::sys {

namespace {

std::optional<std::vector<uint8_t>> QueryRaw(HKEY key, const wchar_t* name, DWORD& type) {
    DWORD size = 0;
    LONG result = RegQueryValueExW(key, name, nullptr, &type, nullptr, &size);
    if (result != ERROR_SUCCESS && result != ERROR_MORE_DATA) {
        return std::nullopt;
    }
    std::vector<uint8_t> data(size);
    if (size != 0) {
        result = RegQueryValueExW(key, name, nullptr, &type, data.data(), &size);
        if (result != ERROR_SUCCESS) {
            return std::nullopt;
        }
    }
    data.resize(size);
    return data;
}

std::wstring BinaryToText(const uint8_t* data, size_t size) {
    std::wstring out;
    out.reserve(size * 3);
    const size_t shown = (std::min)(size, static_cast<size_t>(64));
    for (size_t i = 0; i < shown; ++i) {
        if (i != 0) {
            out.push_back(L' ');
        }
        out += FormatHex(data[i], 2);
    }
    if (shown < size) {
        out += Format(L" … (%s 字节)", FormatNumber(static_cast<int64_t>(size)).c_str());
    }
    return out;
}

template <typename T>
std::wstring NumberText(const uint8_t* data, size_t size, bool bigEndian) {
    if (size < sizeof(T)) {
        return std::wstring();
    }
    T value = 0;
    memcpy(&value, data, sizeof(value));
    if (bigEndian) {
        uint8_t* bytes = reinterpret_cast<uint8_t*>(&value);
        std::reverse(bytes, bytes + sizeof(T));
    }
    return FormatNumber(static_cast<int64_t>(value));
}

std::wstring ReadWide(const uint8_t* data, size_t size, bool* printable) {
    const size_t characters = size / sizeof(wchar_t);
    std::wstring out;
    for (size_t i = 0; i < characters; ++i) {
        uint16_t unit = 0;
        memcpy(&unit, data + i * sizeof(wchar_t), sizeof(unit));
        if (unit == 0) {
            break;
        }
        if (unit < 0x20 && unit != L'\t' && unit != L'\n' && unit != L'\r') {
            *printable = false;
            return std::wstring();
        }
        out.push_back(static_cast<wchar_t>(unit));
    }
    *printable = true;
    return out;
}

}  // namespace

RegKey::~RegKey() {
    Close();
}

RegKey::RegKey(RegKey&& other) noexcept : key_(other.key_) {
    other.key_ = nullptr;
}

RegKey& RegKey::operator=(RegKey&& other) noexcept {
    if (this != &other) {
        Close();
        key_ = other.key_;
        other.key_ = nullptr;
    }
    return *this;
}

Status RegKey::Open(HKEY root, const wchar_t* path, uint32_t access) {
    Close();
    HKEY key = nullptr;
    const LONG result = RegOpenKeyExW(root, path, 0, access | KEY_WOW64_64KEY, &key);
    if (result != ERROR_SUCCESS) {
        return Status::FromWin32(static_cast<uint32_t>(result));
    }
    key_ = key;
    return Status::None();
}

Status RegKey::OpenForBackup(HKEY root, const wchar_t* path) {
    Close();
    HKEY key = nullptr;
    // REG_OPTION_BACKUP_RESTORE makes the access check honour SeBackupPrivilege instead of the ACL.
    const LONG result = RegCreateKeyExW(root, path, 0, nullptr, REG_OPTION_BACKUP_RESTORE, KEY_READ, nullptr, &key, nullptr);
    if (result != ERROR_SUCCESS) {
        return Status::FromWin32(static_cast<uint32_t>(result));
    }
    key_ = key;
    return Status::None();
}

Status RegKey::Create(HKEY root, const wchar_t* path, uint32_t access) {
    Close();
    HKEY key = nullptr;
    const LONG result = RegCreateKeyExW(root, path, 0, nullptr, 0, access | KEY_WOW64_64KEY, nullptr, &key, nullptr);
    if (result != ERROR_SUCCESS) {
        return Status::FromWin32(static_cast<uint32_t>(result));
    }
    key_ = key;
    return Status::None();
}

void RegKey::Close() noexcept {
    if (key_ != nullptr) {
        RegCloseKey(key_);
        key_ = nullptr;
    }
}

bool RegKey::ReadDword(const wchar_t* name, uint32_t& out) const {
    if (key_ == nullptr) {
        return false;
    }
    DWORD type = 0;
    DWORD size = sizeof(out);
    DWORD value = 0;
    if (RegQueryValueExW(key_, name, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size) != ERROR_SUCCESS ||
        (type != REG_DWORD && type != REG_DWORD_LITTLE_ENDIAN) || size != sizeof(out)) {
        return false;
    }
    out = value;
    return true;
}

std::optional<std::wstring> RegKey::ReadString(const wchar_t* name) const {
    if (key_ == nullptr) {
        return std::nullopt;
    }
    DWORD type = 0;
    const auto data = QueryRaw(key_, name, type);
    if (!data || (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_LINK)) {
        return std::nullopt;
    }
    const size_t characters = data->size() / sizeof(wchar_t);
    // Malformed values are not terminated: copy them into a terminated string.
    std::wstring out(characters + 1, L'\0');
    if (characters != 0) {
        memcpy(out.data(), data->data(), characters * sizeof(wchar_t));
        const size_t end = out.find(L'\0');
        out.resize(end == std::wstring::npos ? characters : end);
    } else {
        out.clear();
    }
    return out;
}

std::optional<std::wstring> RegKey::ReadExpandedString(const wchar_t* name) const {
    if (key_ == nullptr) {
        return std::nullopt;
    }
    DWORD type = 0;
    const auto data = QueryRaw(key_, name, type);
    if (!data) {
        return std::nullopt;
    }
    if (type == REG_DWORD || type == REG_DWORD_LITTLE_ENDIAN) {
        return NumberText<uint32_t>(data->data(), data->size(), false);
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_LINK) {
        return std::nullopt;
    }
    std::wstring text(data->size() / sizeof(wchar_t) + 1, L'\0');
    if (!data->empty()) {
        memcpy(text.data(), data->data(), data->size());
        const size_t end = text.find(L'\0');
        text.resize(end == std::wstring::npos ? text.size() - 1 : end);
    } else {
        text.clear();
    }
    if (type == REG_EXPAND_SZ && !text.empty()) {
        wchar_t expanded[4096];
        const DWORD length = ExpandEnvironmentStringsW(text.c_str(), expanded, _countof(expanded));
        if (length != 0 && length <= _countof(expanded)) {
            text.assign(expanded, length - 1);
        }
    }
    return text;
}

std::optional<std::vector<uint8_t>> RegKey::ReadBinary(const wchar_t* name) const {
    if (key_ == nullptr) {
        return std::nullopt;
    }
    DWORD type = 0;
    return QueryRaw(key_, name, type);
}

std::vector<std::wstring> RegKey::ReadMultiString(const wchar_t* name) const {
    std::vector<std::wstring> out;
    DWORD type = 0;
    const auto data = key_ != nullptr ? QueryRaw(key_, name, type) : std::nullopt;
    if (!data || type != REG_MULTI_SZ || data->empty()) {
        return out;
    }
    size_t position = 0;
    while (position < data->size()) {
        const auto* first = reinterpret_cast<const wchar_t*>(data->data() + position);
        const size_t capacity = (data->size() - position) / sizeof(wchar_t);
        const size_t length = wcsnlen(first, capacity);
        if (length == 0) {
            break;
        }
        out.emplace_back(first, length);
        position += (length + 1) * sizeof(wchar_t);
    }
    return out;
}

std::optional<std::wstring> RegKey::ReadAsText(const wchar_t* name, uint32_t* type) const {
    if (key_ == nullptr) {
        return std::nullopt;
    }
    DWORD actualType = 0;
    const auto data = QueryRaw(key_, name, actualType);
    if (!data) {
        return std::nullopt;
    }
    if (type != nullptr) {
        *type = actualType;
    }
    return FormatRegValue(actualType, data->data(), data->size());
}

std::vector<std::wstring> RegKey::SubKeyNames() const {
    std::vector<std::wstring> names;
    if (key_ == nullptr) {
        return names;
    }
    for (DWORD index = 0;; ++index) {
        wchar_t name[512];
        DWORD length = _countof(name);
        const LONG result = RegEnumKeyExW(key_, index, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (result == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (result == ERROR_MORE_DATA) {
            continue;  // a name longer than the buffer: skip it rather than fail the whole listing
        }
        if (result != ERROR_SUCCESS) {
            break;
        }
        names.emplace_back(name, length);
    }
    return names;
}

std::vector<RegValue> RegKey::Values() const {
    std::vector<RegValue> values;
    if (key_ == nullptr) {
        return values;
    }
    for (DWORD index = 0;; ++index) {
        wchar_t name[16384];
        DWORD nameLength = _countof(name);
        DWORD type = 0;
        DWORD size = 0;
        LONG result = RegEnumValueW(key_, index, name, &nameLength, nullptr, &type, nullptr, &size);
        if (result == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (result != ERROR_SUCCESS) {
            break;
        }
        RegValue value;
        value.name.assign(name, nameLength);
        value.type = type;
        value.data.resize(size);
        if (size != 0) {
            // The value may change between the two calls; grow and retry a few times.
            for (int attempt = 0; attempt < 4; ++attempt) {
                nameLength = _countof(name);
                size = static_cast<DWORD>(value.data.size());
                result = RegEnumValueW(key_, index, name, &nameLength, nullptr, &type, value.data.data(), &size);
                if (result == ERROR_SUCCESS) {
                    value.data.resize(size);
                    value.type = type;
                    break;
                }
                if (result != ERROR_MORE_DATA) {
                    break;
                }
                value.data.resize(value.data.size() * 2 + 1024);
            }
            if (result != ERROR_SUCCESS) {
                continue;
            }
        }
        values.push_back(std::move(value));
    }
    return values;
}

bool RegKey::QueryInfo(RegKeyInfo& info) const {
    if (key_ == nullptr) {
        return false;
    }
    DWORD subKeys = 0;
    DWORD maxSubKeyLength = 0;
    DWORD maxClassLength = 0;
    DWORD values = 0;
    DWORD maxValueNameLength = 0;
    DWORD maxValueLength = 0;
    DWORD securityDescriptor = 0;
    FILETIME lastWrite{};
    if (RegQueryInfoKeyW(key_, nullptr, &maxClassLength, nullptr, &subKeys, &maxSubKeyLength, &maxClassLength, &values,
                         &maxValueNameLength, &maxValueLength, &securityDescriptor, &lastWrite) != ERROR_SUCCESS) {
        return false;
    }
    info.subKeys = subKeys;
    info.values = values;
    info.lastWriteTime = (static_cast<uint64_t>(lastWrite.dwHighDateTime) << 32) | lastWrite.dwLowDateTime;
    return true;
}

Status RegKey::WriteDword(const wchar_t* name, uint32_t value) {
    const LONG result = RegSetValueExW(key_, name, 0, REG_DWORD, reinterpret_cast<const LPBYTE>(&value), sizeof(value));
    return result == ERROR_SUCCESS ? Status::None() : Status::FromWin32(static_cast<uint32_t>(result));
}

Status RegKey::WriteString(const wchar_t* name, const std::wstring& value, uint32_t type) {
    const LONG result = RegSetValueExW(key_, name, 0, type, reinterpret_cast<const BYTE*>(value.c_str()),
                                       static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    return result == ERROR_SUCCESS ? Status::None() : Status::FromWin32(static_cast<uint32_t>(result));
}

Status RegKey::WriteBinary(const wchar_t* name, uint32_t type, const void* data, size_t size) {
    const LONG result = RegSetValueExW(key_, name, 0, type, static_cast<const BYTE*>(data), static_cast<DWORD>(size));
    return result == ERROR_SUCCESS ? Status::None() : Status::FromWin32(static_cast<uint32_t>(result));
}

Status RegKey::DeleteValue(const wchar_t* name) {
    const LONG result = RegDeleteValueW(key_, name);
    return result == ERROR_SUCCESS ? Status::None() : Status::FromWin32(static_cast<uint32_t>(result));
}

std::wstring FormatRegValue(uint32_t type, const uint8_t* data, size_t size) {
    bool printable = false;
    switch (type) {
    case REG_SZ:
    case REG_EXPAND_SZ:
    case REG_LINK: {
        const std::wstring text = ReadWide(data, size, &printable);
        return printable ? text : BinaryToText(data, size);
    }
    case REG_MULTI_SZ: {
        std::wstring out;
        size_t position = 0;
        while (position < size) {
            const auto* first = reinterpret_cast<const wchar_t*>(data + position);
            const size_t capacity = (size - position) / sizeof(wchar_t);
            const size_t length = wcsnlen(first, capacity);
            if (length == 0) {
                break;
            }
            if (!out.empty()) {
                out += L"; ";
            }
            out.append(first, length);
            position += (length + 1) * sizeof(wchar_t);
        }
        return out;
    }
    case REG_DWORD_LITTLE_ENDIAN:
        return NumberText<uint32_t>(data, size, false);
    case REG_DWORD_BIG_ENDIAN:
        return NumberText<uint32_t>(data, size, true);
    case REG_QWORD:
        return NumberText<uint64_t>(data, size, false);
    default:
        return BinaryToText(data, size);
    }
}

const wchar_t* RegTypeName(uint32_t type) noexcept {
    switch (type) {
    case REG_NONE: return L"REG_NONE";
    case REG_SZ: return L"REG_SZ";
    case REG_EXPAND_SZ: return L"REG_EXPAND_SZ";
    case REG_BINARY: return L"REG_BINARY";
    case REG_DWORD: return L"REG_DWORD";
    case REG_DWORD_BIG_ENDIAN: return L"REG_DWORD_BIG_ENDIAN";
    case REG_LINK: return L"REG_LINK";
    case REG_MULTI_SZ: return L"REG_MULTI_SZ";
    case REG_RESOURCE_LIST: return L"REG_RESOURCE_LIST";
    case REG_FULL_RESOURCE_DESCRIPTOR: return L"REG_FULL_RESOURCE_DESCRIPTOR";
    case REG_RESOURCE_REQUIREMENTS_LIST: return L"REG_RESOURCE_REQUIREMENTS_LIST";
    case REG_QWORD: return L"REG_QWORD";
    default: return L"REG_UNKNOWN";
    }
}

std::wstring FormatRegHexDump(const uint8_t* data, size_t size, size_t maxBytes) {
    if (size == 0) {
        return L"(0 字节)";
    }
    const size_t shown = (std::min)(size, maxBytes);
    std::wstring out;
    out.reserve(shown * 4);
    for (size_t offset = 0; offset < shown; offset += 16) {
        if (offset != 0) {
            out += L"\r\n";
        }
        out += Format(L"%04X: ", static_cast<unsigned>(offset));
        std::wstring ascii;
        for (size_t i = 0; i < 16; ++i) {
            if (offset + i < shown) {
                const uint8_t b = data[offset + i];
                out += Format(L"%02X ", b);
                ascii.push_back((b >= 0x20 && b <= 0x7E) ? static_cast<wchar_t>(b) : L'.');
            } else {
                out += L"   ";
                ascii.push_back(L' ');
            }
            if (i == 7) {
                out.push_back(L' ');
            }
        }
        out += L" " + ascii;
    }
    if (shown < size) {
        out += Format(L"\r\n… 共 %s 字节，仅显示前 %s 字节",
                      FormatNumber(static_cast<int64_t>(size)).c_str(),
                      FormatNumber(static_cast<int64_t>(shown)).c_str());
    }
    return out;
}

bool ParseRegPath(const std::wstring& fullPath, HKEY& root, std::wstring& fullRootName, std::wstring& subPath) {
    std::wstring p = Trim(fullPath);
    while (!p.empty() && p.front() == L'\\') {
        p.erase(0, 1);
    }
    while (!p.empty() && p.back() == L'\\') {
        p.pop_back();
    }
    if (p.empty()) {
        return false;
    }
    // Accept NT-style "\Registry\Machine\..." and "\Registry\User\..."
    if (IStartsWith(p, L"Registry\\Machine")) {
        p = L"HKLM" + p.substr(16);
    } else if (IStartsWith(p, L"Registry\\User")) {
        p = L"HKU" + p.substr(13);
    }
    // Strip optional "Computer\" / "计算机\" prefix copied from regedit.
    if (IStartsWith(p, L"Computer\\")) {
        p.erase(0, 9);
    } else if (IStartsWith(p, L"计算机\\")) {
        p.erase(0, 4);
    }

    const size_t slash = p.find(L'\\');
    const std::wstring head = (slash == std::wstring::npos) ? p : p.substr(0, slash);
    subPath = (slash == std::wstring::npos) ? std::wstring() : p.substr(slash + 1);
    while (!subPath.empty() && subPath.front() == L'\\') {
        subPath.erase(0, 1);
    }

    if (IEquals(head, L"HKLM") || IEquals(head, L"HKEY_LOCAL_MACHINE")) {
        root = HKEY_LOCAL_MACHINE;
        fullRootName = L"HKEY_LOCAL_MACHINE";
        return true;
    }
    if (IEquals(head, L"HKCU") || IEquals(head, L"HKEY_CURRENT_USER")) {
        root = HKEY_CURRENT_USER;
        fullRootName = L"HKEY_CURRENT_USER";
        return true;
    }
    if (IEquals(head, L"HKCR") || IEquals(head, L"HKEY_CLASSES_ROOT")) {
        root = HKEY_CLASSES_ROOT;
        fullRootName = L"HKEY_CLASSES_ROOT";
        return true;
    }
    if (IEquals(head, L"HKU") || IEquals(head, L"HKEY_USERS")) {
        root = HKEY_USERS;
        fullRootName = L"HKEY_USERS";
        return true;
    }
    if (IEquals(head, L"HKCC") || IEquals(head, L"HKEY_CURRENT_CONFIG")) {
        root = HKEY_CURRENT_CONFIG;
        fullRootName = L"HKEY_CURRENT_CONFIG";
        return true;
    }
    return false;
}

Status DeleteRegKeyTree(HKEY root, const wchar_t* subPath) {
    if (subPath == nullptr || subPath[0] == L'\0') {
        return Status::FromWin32(ERROR_INVALID_PARAMETER);
    }
    RegKey target;
    Status st = target.Open(root, subPath, DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE);
    if (st.Failed()) {
        return st;
    }
    LONG err = RegDeleteTreeW(target.Get(), nullptr);
    target.Close();
    if (err != ERROR_SUCCESS) {
        return Status::FromWin32(static_cast<uint32_t>(err));
    }
    err = RegDeleteKeyExW(root, subPath, KEY_WOW64_64KEY, 0);
    return err == ERROR_SUCCESS ? Status::None() : Status::FromWin32(static_cast<uint32_t>(err));
}

namespace {

std::wstring EscapeRegString(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t ch : s) {
        if (ch == L'\\' || ch == L'"') {
            out.push_back(L'\\');
        }
        out.push_back(ch);
    }
    return out;
}

void AppendRegHexBytes(std::wstring& out, const uint8_t* data, size_t size, size_t lineStartColumn) {
    size_t col = lineStartColumn;
    for (size_t i = 0; i < size; ++i) {
        if (i != 0) {
            out.push_back(L',');
            ++col;
            if (col >= 76) {
                out += L"\\\r\n  ";
                col = 2;
            }
        }
        out += Format(L"%02x", data[i]);
        col += 2;
    }
}

void ExportRegRecursive(HKEY root, const std::wstring& fullRootName, const std::wstring& subPath,
                        std::wstring& out, unsigned& visited, unsigned maxKeys) {
    if (visited >= maxKeys) {
        return;
    }
    RegKey key;
    if (key.Open(root, subPath.c_str(), KEY_READ).Failed()) {
        return;
    }
    ++visited;
    out += L"\r\n[";
    out += fullRootName;
    if (!subPath.empty()) {
        out.push_back(L'\\');
        out += subPath;
    }
    out += L"]\r\n";

    const auto values = key.Values();
    for (const auto& v : values) {
        std::wstring lhs = v.name.empty() ? L"@=" : (L"\"" + EscapeRegString(v.name) + L"\"=");
        out += lhs;
        if (v.type == REG_SZ) {
            bool printable = false;
            const std::wstring text = ReadWide(v.data.data(), v.data.size(), &printable);
            if (printable) {
                out += L"\"" + EscapeRegString(text) + L"\"\r\n";
                continue;
            }
        } else if (v.type == REG_DWORD && v.data.size() >= sizeof(uint32_t)) {
            uint32_t d = 0;
            memcpy(&d, v.data.data(), sizeof(d));
            out += Format(L"dword:%08x\r\n", d);
            continue;
        }
        const std::wstring prefix = (v.type == REG_BINARY) ? L"hex:" : Format(L"hex(%x):", v.type);
        out += prefix;
        AppendRegHexBytes(out, v.data.data(), v.data.size(), lhs.size() + prefix.size());
        out += L"\r\n";
    }

    const auto subs = key.SubKeyNames();
    for (const auto& name : subs) {
        if (visited >= maxKeys) {
            break;
        }
        const std::wstring childPath = subPath.empty() ? name : (subPath + L"\\" + name);
        ExportRegRecursive(root, fullRootName, childPath, out, visited, maxKeys);
    }
}

}  // namespace

Status ExportRegKeyToText(HKEY root, const std::wstring& fullRootName, const std::wstring& subPath,
                          std::wstring& out, unsigned maxKeys) {
    RegKey check;
    const Status st = check.Open(root, subPath.c_str(), KEY_READ);
    if (st.Failed()) {
        return st;
    }
    check.Close();
    out = L"Windows Registry Editor Version 5.00\r\n";
    unsigned visited = 0;
    ExportRegRecursive(root, fullRootName, subPath, out, visited, maxKeys);
    if (visited >= maxKeys) {
        out += Format(L"\r\n; 已达到导出上限 (%u 个子键)，后续子键未展开\r\n", maxKeys);
    }
    return Status::None();
}

}  // namespace wh::sys
