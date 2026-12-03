#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wh {

// ---- Formatting (MSVC semantics: %s takes wide strings, %hs narrow ones).
std::wstring VFormat(const wchar_t* fmt, va_list args);
std::wstring Format(_Printf_format_string_ const wchar_t* fmt, ...);

// ---- Conversions
std::wstring Utf8ToWide(std::string_view text);
std::string WideToUtf8(std::wstring_view text);
// Output of console programs: UTF-8 when the bytes are valid UTF-8 with non-ASCII characters,
// otherwise the OEM code page that console programs write when their output is redirected.
std::wstring ConsoleBytesToWide(std::string_view bytes);

// ---- Case helpers (ASCII-only, locale independent, fast)
wchar_t AsciiLower(wchar_t c) noexcept;
std::wstring ToLower(std::wstring_view text);
bool IEquals(std::wstring_view a, std::wstring_view b) noexcept;
bool IStartsWith(std::wstring_view text, std::wstring_view prefix) noexcept;
bool IEndsWith(std::wstring_view text, std::wstring_view suffix) noexcept;
bool IContains(std::wstring_view haystack, std::wstring_view needle) noexcept;
size_t IFind(std::wstring_view haystack, std::wstring_view needle) noexcept;  // npos when absent

std::wstring Trim(std::wstring_view text);
std::vector<std::wstring> Split(std::wstring_view text, wchar_t separator, bool keepEmpty = false);

// ---- Numbers
std::wstring FormatNumber(int64_t value);                 // thousands separators
std::wstring FormatSize(uint64_t bytes);                   // 12 / 1.50 KB / 2.75 MB / GB / TB
std::wstring FormatHex(uint64_t value, int minDigits = 0); // upper-case hex, no prefix
std::wstring FormatPtr(uint64_t value);                    // 0x7FFD12345678
bool ParseUint(std::wstring_view text, uint64_t& value, int radix = 10);

// ---- Time (arguments are FILETIME values: 100ns since 1601 UTC)
std::wstring FormatDateTime(uint64_t fileTime, bool utc = false); // 0 -> "-"
std::wstring FormatCpuTime(uint64_t hundredNs);                   // h:mm:ss.mmm
std::wstring FormatDuration(double seconds);

// Natural sort: digit runs compare numerically ("file10" > "file9").
int NaturalCompare(std::wstring_view a, std::wstring_view b) noexcept;
bool NaturalLess(std::wstring_view a, std::wstring_view b) noexcept;

}  // namespace wh
