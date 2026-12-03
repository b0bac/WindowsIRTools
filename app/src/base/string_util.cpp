#include "pch.h"
#include "base/string_util.h"

namespace wh {

std::wstring VFormat(const wchar_t* fmt, va_list args) {
    wchar_t stackBuffer[512];
    va_list copy;
    va_copy(copy, args);
    int written = _vsnwprintf_s(stackBuffer, _countof(stackBuffer), _TRUNCATE, fmt, copy);
    va_end(copy);
    if (written >= 0) {
        return std::wstring(stackBuffer, static_cast<size_t>(written));
    }
    va_copy(copy, args);
    int needed = _vscwprintf(fmt, copy);
    va_end(copy);
    if (needed <= 0) {
        return std::wstring();
    }
    std::wstring out(static_cast<size_t>(needed) + 1, L'\0');
    va_copy(copy, args);
    written = _vsnwprintf_s(out.data(), out.size(), _TRUNCATE, fmt, copy);
    va_end(copy);
    out.resize(written > 0 ? static_cast<size_t>(written) : 0);
    return out;
}

std::wstring Format(const wchar_t* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    std::wstring out = VFormat(fmt, args);
    va_end(args);
    return out;
}

std::wstring Utf8ToWide(std::string_view text) {
    if (text.empty()) {
        return std::wstring();
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) {
        return std::wstring();
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), needed);
    return out;
}

std::string WideToUtf8(std::wstring_view text) {
    if (text.empty()) {
        return std::string();
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return std::string();
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring ConsoleBytesToWide(std::string_view bytes) {
    if (bytes.empty()) {
        return std::wstring();
    }
    // Far more than any command prints; a longer output is cut rather than converted in parts.
    const int size = static_cast<int>((std::min)(bytes.size(), static_cast<size_t>(32 * 1024 * 1024)));
    UINT page = GetOEMCP();
    if (std::any_of(bytes.begin(), bytes.begin() + size, [](char c) { return (static_cast<unsigned char>(c) & 0x80) != 0; })) {
        // Strictly valid UTF-8 with non-ASCII characters is UTF-8; GBK and friends are not.
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), size, nullptr, 0) > 0) {
            page = CP_UTF8;
        }
    }
    const int length = MultiByteToWideChar(page, 0, bytes.data(), size, nullptr, 0);
    std::wstring out(static_cast<size_t>((std::max)(length, 0)), L'\0');
    if (length > 0) {
        MultiByteToWideChar(page, 0, bytes.data(), size, out.data(), length);
    }
    return out;
}

wchar_t AsciiLower(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

std::wstring ToLower(std::wstring_view text) {
    std::wstring out(text);
    for (auto& c : out) {
        c = AsciiLower(c);
    }
    return out;
}

bool IEquals(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (AsciiLower(a[i]) != AsciiLower(b[i])) {
            return false;
        }
    }
    return true;
}

bool IStartsWith(std::wstring_view text, std::wstring_view prefix) noexcept {
    if (prefix.size() > text.size()) {
        return false;
    }
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (AsciiLower(text[i]) != AsciiLower(prefix[i])) {
            return false;
        }
    }
    return true;
}

bool IEndsWith(std::wstring_view text, std::wstring_view suffix) noexcept {
    if (suffix.size() > text.size()) {
        return false;
    }
    const size_t base = text.size() - suffix.size();
    for (size_t i = 0; i < suffix.size(); ++i) {
        if (AsciiLower(text[base + i]) != AsciiLower(suffix[i])) {
            return false;
        }
    }
    return true;
}

size_t IFind(std::wstring_view haystack, std::wstring_view needle) noexcept {
    if (needle.empty()) {
        return 0;
    }
    if (needle.size() > haystack.size()) {
        return std::wstring_view::npos;
    }
    const wchar_t first = AsciiLower(needle[0]);
    const size_t last = haystack.size() - needle.size();
    for (size_t i = 0; i <= last; ++i) {
        if (AsciiLower(haystack[i]) != first) {
            continue;
        }
        size_t j = 1;
        for (; j < needle.size(); ++j) {
            if (AsciiLower(haystack[i + j]) != AsciiLower(needle[j])) {
                break;
            }
        }
        if (j == needle.size()) {
            return i;
        }
    }
    return std::wstring_view::npos;
}

bool IContains(std::wstring_view haystack, std::wstring_view needle) noexcept {
    return IFind(haystack, needle) != std::wstring_view::npos;
}

std::wstring Trim(std::wstring_view text) {
    size_t begin = 0;
    size_t end = text.size();
    while (begin < end && iswspace(text[begin])) {
        ++begin;
    }
    while (end > begin && iswspace(text[end - 1])) {
        --end;
    }
    return std::wstring(text.substr(begin, end - begin));
}

std::vector<std::wstring> Split(std::wstring_view text, wchar_t separator, bool keepEmpty) {
    std::vector<std::wstring> out;
    size_t begin = 0;
    while (begin <= text.size()) {
        size_t end = text.find(separator, begin);
        if (end == std::wstring_view::npos) {
            end = text.size();
        }
        if (end > begin || keepEmpty) {
            out.emplace_back(text.substr(begin, end - begin));
        }
        if (end == text.size()) {
            break;
        }
        begin = end + 1;
    }
    return out;
}

std::wstring FormatNumber(int64_t value) {
    wchar_t digits[32];
    uint64_t magnitude;
    size_t length = 0;
    bool negative = value < 0;
    magnitude = negative ? (~static_cast<uint64_t>(value) + 1) : static_cast<uint64_t>(value);
    do {
        digits[length++] = static_cast<wchar_t>(L'0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude != 0);

    const size_t groups = (length - 1) / 3;
    std::wstring out;
    out.reserve(length + groups + (negative ? 1 : 0));
    if (negative) {
        out.push_back(L'-');
    }
    for (size_t i = length; i-- > 0;) {
        out.push_back(digits[i]);
        if (i > 0 && i % 3 == 0) {
            out.push_back(L',');
        }
    }
    return out;
}

std::wstring FormatSize(uint64_t bytes) {
    static const wchar_t* const units[] = {L"KB", L"MB", L"GB", L"TB", L"PB"};
    if (bytes < 1024ull) {
        return FormatNumber(static_cast<int64_t>(bytes));
    }
    double value = static_cast<double>(bytes);
    int unit = -1;
    do {
        value /= 1024.0;
        ++unit;
    } while (value >= 1024.0 && unit < 4);
    if (unit == 0) {
        return Format(L"%.0f %s", value, units[unit]);
    }
    return Format(L"%.2f %s", value, units[unit]);
}

std::wstring FormatHex(uint64_t value, int minDigits) {
    wchar_t buffer[32];
    wchar_t* end = buffer + _countof(buffer);
    wchar_t* p = end;
    do {
        *--p = L"0123456789ABCDEF"[value & 0xF];
        value >>= 4;
    } while (value != 0);
    while (end - p < minDigits && p > buffer) {
        *--p = L'0';
    }
    return std::wstring(p, end - p);
}

std::wstring FormatPtr(uint64_t value) {
    return L"0x" + FormatHex(value, sizeof(uint64_t) * 2);
}

bool ParseUint(std::wstring_view text, uint64_t& value, int radix) {
    value = 0;
    bool any = false;
    for (wchar_t c : text) {
        int digit;
        if (c >= L'0' && c <= L'9') {
            digit = c - L'0';
        } else if (c >= L'a' && c <= L'f') {
            digit = c - L'a' + 10;
        } else if (c >= L'A' && c <= L'F') {
            digit = c - L'A' + 10;
        } else {
            return false;
        }
        if (digit >= radix) {
            return false;
        }
        if (value > (UINT64_MAX - static_cast<uint64_t>(digit)) / static_cast<uint64_t>(radix)) {
            return false;
        }
        value = value * static_cast<uint64_t>(radix) + static_cast<uint64_t>(digit);
        any = true;
    }
    return any;
}

std::wstring FormatDateTime(uint64_t fileTime, bool utc) {
    if (fileTime == 0) {
        return L"-";
    }
    FILETIME utcTime;
    utcTime.dwLowDateTime = static_cast<DWORD>(fileTime);
    utcTime.dwHighDateTime = static_cast<DWORD>(fileTime >> 32);
    FILETIME localTime;
    const FILETIME* use = &utcTime;
    if (!utc) {
        if (!FileTimeToLocalFileTime(&utcTime, &localTime)) {
            return L"-";
        }
        use = &localTime;
    }
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(use, &st)) {
        return L"-";
    }
    return Format(L"%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
}

std::wstring FormatCpuTime(uint64_t hundredNs) {
    const uint64_t ms = hundredNs / 10000;
    return Format(L"%u:%02u:%02u.%03u", static_cast<unsigned>(ms / 3600000), static_cast<unsigned>(ms / 60000 % 60),
                  static_cast<unsigned>(ms / 1000 % 60), static_cast<unsigned>(ms % 1000));
}

std::wstring FormatDuration(double seconds) {
    if (seconds < 60.0) {
        return Format(L"%.1f 秒", seconds);
    }
    if (seconds < 3600.0) {
        return Format(L"%u 分 %02u 秒", static_cast<unsigned>(seconds) / 60, static_cast<unsigned>(seconds) % 60);
    }
    const uint64_t total = static_cast<uint64_t>(seconds);
    return Format(L"%u 小时 %02u 分", static_cast<unsigned>(total / 3600), static_cast<unsigned>(total / 60 % 60));
}

int NaturalCompare(std::wstring_view a, std::wstring_view b) noexcept {
    size_t i = 0;
    size_t j = 0;
    while (i < a.size() && j < b.size()) {
        const wchar_t ca = a[i];
        const wchar_t cb = b[j];
        const bool digitA = ca >= L'0' && ca <= L'9';
        const bool digitB = cb >= L'0' && cb <= L'9';
        if (digitA && digitB) {
            size_t endA = i;
            size_t endB = j;
            while (endA < a.size() && a[endA] >= L'0' && a[endA] <= L'9') {
                ++endA;
            }
            while (endB < b.size() && b[endB] >= L'0' && b[endB] <= L'9') {
                ++endB;
            }
            const size_t runA = endA - i;
            const size_t runB = endB - j;
            while (i < endA && a[i] == L'0') {
                ++i;
            }
            while (j < endB && b[j] == L'0') {
                ++j;
            }
            if (endA - i != endB - j) {
                return endA - i < endB - j ? -1 : 1;
            }
            while (i < endA) {
                if (a[i] != b[j]) {
                    return a[i] < b[j] ? -1 : 1;
                }
                ++i;
                ++j;
            }
            if (runA != runB) {
                return runA < runB ? -1 : 1;
            }
            continue;
        }
        const wchar_t la = AsciiLower(ca);
        const wchar_t lb = AsciiLower(cb);
        if (la != lb) {
            return la < lb ? -1 : 1;
        }
        ++i;
        ++j;
    }
    if (i < a.size()) {
        return 1;
    }
    if (j < b.size()) {
        return -1;
    }
    return 0;
}

bool NaturalLess(std::wstring_view a, std::wstring_view b) noexcept {
    return NaturalCompare(a, b) < 0;
}

}  // namespace wh
