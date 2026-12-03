#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// A registry value in its raw form.
struct RegValue {
    std::wstring name;
    uint32_t type = 0;  // REG_*
    std::vector<uint8_t> data;
};

struct RegKeyInfo {
    uint32_t subKeys = 0;
    uint32_t values = 0;
    uint64_t lastWriteTime = 0;  // FILETIME
};

// RAII wrapper around a registry key. Reading never throws; missing values are reported as
// false / empty results so callers can chain optional lookups.
class RegKey {
public:
    RegKey() = default;
    ~RegKey();
    RegKey(const RegKey&) = delete;
    RegKey& operator=(const RegKey&) = delete;
    RegKey(RegKey&& other) noexcept;
    RegKey& operator=(RegKey&& other) noexcept;

    explicit RegKey(HKEY key) noexcept : key_(key) {}

    // Opens an existing key. 'access' is a combination of KEY_*; KEY_WOW64_64KEY is added
    // automatically so a WOW64 process would still see the native view.
    Status Open(HKEY root, const wchar_t* path, uint32_t access = KEY_READ);
    // Opens with SeBackupPrivilege enabled semantics, ignoring the key's ACL. Works for keys
    // such as HKLM\SAM that administrators cannot read through the normal path.
    Status OpenForBackup(HKEY root, const wchar_t* path);
    // Creates the key when missing (intermediate keys included).
    Status Create(HKEY root, const wchar_t* path, uint32_t access = KEY_ALL_ACCESS);
    void Close() noexcept;

    bool IsValid() const noexcept { return key_ != nullptr; }
    HKEY Get() const noexcept { return key_; }

    bool ReadDword(const wchar_t* name, uint32_t& out) const;
    // REG_SZ and REG_EXPAND_SZ; environment variables are not expanded.
    std::optional<std::wstring> ReadString(const wchar_t* name) const;
    // REG_SZ / REG_EXPAND_SZ with %variables% expanded; falls back to REG_DWORD formatted as text.
    std::optional<std::wstring> ReadExpandedString(const wchar_t* name) const;
    std::optional<std::vector<uint8_t>> ReadBinary(const wchar_t* name) const;
    std::vector<std::wstring> ReadMultiString(const wchar_t* name) const;
    // Reads any value; strings come back as text, numbers as decimal text, binary as hex.
    std::optional<std::wstring> ReadAsText(const wchar_t* name, uint32_t* type = nullptr) const;

    std::vector<std::wstring> SubKeyNames() const;
    std::vector<RegValue> Values() const;
    bool QueryInfo(RegKeyInfo& info) const;

    Status WriteDword(const wchar_t* name, uint32_t value);
    Status WriteString(const wchar_t* name, const std::wstring& value, uint32_t type = REG_SZ);
    Status WriteBinary(const wchar_t* name, uint32_t type, const void* data, size_t size);
    Status DeleteValue(const wchar_t* name);

private:
    HKEY key_ = nullptr;
};

// Text of a value for display: strings as they are, numbers in decimal, binary as hex bytes.
std::wstring FormatRegValue(uint32_t type, const uint8_t* data, size_t size);
const wchar_t* RegTypeName(uint32_t type) noexcept;
std::wstring FormatRegHexDump(const uint8_t* data, size_t size, size_t maxBytes = 4096);

// Splits "HKLM\\SOFTWARE\\..." or "HKEY_LOCAL_MACHINE\\SOFTWARE\\..." into root handle,
// canonical full hive name ("HKEY_LOCAL_MACHINE") and subkey path.
bool ParseRegPath(const std::wstring& fullPath, HKEY& root, std::wstring& fullRootName, std::wstring& subPath);

// Deletes a key and all its subkeys (64-bit registry view).
Status DeleteRegKeyTree(HKEY root, const wchar_t* subPath);

// Exports a key and its subkeys in Windows Registry Editor Version 5.00 (.reg) format.
Status ExportRegKeyToText(HKEY root, const std::wstring& fullRootName, const std::wstring& subPath,
                          std::wstring& out, unsigned maxKeys = 2000);

}  // namespace wh::sys
