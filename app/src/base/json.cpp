#include "pch.h"
#include "base/json.h"

#include <cmath>
#include <cstdio>

#include "base/string_util.h"

namespace wh {

namespace {

constexpr int kMaxDepth = 128;

const Json& SharedNull() noexcept {
    static const Json nullValue;
    return nullValue;
}

void AppendEscaped(std::wstring& out, const std::wstring& text) {
    out += L'"';
    for (const wchar_t c : text) {
        switch (c) {
        case L'"': out += L"\\\""; break;
        case L'\\': out += L"\\\\"; break;
        case L'\n': out += L"\\n"; break;
        case L'\r': out += L"\\r"; break;
        case L'\t': out += L"\\t"; break;
        case L'\b': out += L"\\b"; break;
        case L'\f': out += L"\\f"; break;
        default:
            if (c < 0x20) {
                wchar_t buffer[8] = {};
                swprintf(buffer, static_cast<size_t>(std::size(buffer)), L"\\u%04X", static_cast<unsigned>(c));
                out += buffer;
            } else {
                out += c;
            }
        }
    }
    out += L'"';
}

// Recursive-descent parser over UTF-16 text. It is strict, as JSON.parse is: a single bad
// escape or trailing comma rejects the whole document instead of yielding a truncated value.
class Parser {
public:
    explicit Parser(std::wstring_view text) : text_(text) {}

    Json Run(std::wstring* error) {
        if (!text_.empty() && text_[pos_] == 0xFEFF) {
            ++pos_;
        }
        SkipSpace();
        Json value = ParseValue(0);
        SkipSpace();
        if (!failed_ && pos_ != text_.size()) {
            Fail(L"结尾有多余字符");
        }
        if (failed_ && error != nullptr) {
            *error = error_;
        }
        return failed_ ? Json() : value;
    }

private:
    void Fail(const wchar_t* what) {
        if (!failed_) {
            failed_ = true;
            error_ = std::wstring(what) + L"（位置 " + std::to_wstring(pos_) + L"）";
        }
    }

    void SkipSpace() {
        while (pos_ < text_.size()) {
            const wchar_t c = text_[pos_];
            if (c != L' ' && c != L'\t' && c != L'\n' && c != L'\r') {
                break;
            }
            ++pos_;
        }
    }

    bool Take(wchar_t c) {
        SkipSpace();
        if (pos_ < text_.size() && text_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    void Expect(const wchar_t* word) {
        const size_t length = wcslen(word);
        if (text_.substr(pos_, length) != word) {
            Fail(L"无效的字面量");
            return;
        }
        pos_ += length;
    }

    Json ParseValue(int depth) {
        SkipSpace();
        if (failed_) {
            return Json();
        }
        if (pos_ >= text_.size()) {
            Fail(L"意外的结尾");
            return Json();
        }
        if (depth > kMaxDepth) {
            Fail(L"嵌套过深");
            return Json();
        }
        switch (text_[pos_]) {
        case L'{': return ParseObject(depth);
        case L'[': return ParseArray(depth);
        case L'"': return Json::String(ParseString());
        case L't': Expect(L"true"); return Json::Boolean(true);
        case L'f': Expect(L"false"); return Json::Boolean(false);
        case L'n': Expect(L"null"); return Json();
        default: return ParseNumber();
        }
    }

    Json ParseObject(int depth) {
        Json object = Json::Object();
        ++pos_;  // '{'
        SkipSpace();
        if (Take(L'}')) {
            return object;
        }
        for (;;) {
            SkipSpace();
            if (pos_ >= text_.size() || text_[pos_] != L'"') {
                Fail(L"对象的键必须是字符串");
                return Json();
            }
            const std::wstring key = ParseString();
            if (!Take(L':')) {
                Fail(L"键后面缺少冒号");
                return Json();
            }
            object.Set(key.c_str(), ParseValue(depth + 1));
            if (failed_) {
                return Json();
            }
            if (Take(L'}')) {
                return object;
            }
            if (!Take(L',')) {
                Fail(L"对象成员之间缺少逗号");
                return Json();
            }
        }
    }

    Json ParseArray(int depth) {
        Json array = Json::Array();
        ++pos_;  // '['
        SkipSpace();
        if (Take(L']')) {
            return array;
        }
        for (;;) {
            array.Push(ParseValue(depth + 1));
            if (failed_) {
                return Json();
            }
            if (Take(L']')) {
                return array;
            }
            if (!Take(L',')) {
                Fail(L"数组元素之间缺少逗号");
                return Json();
            }
        }
    }

    unsigned Hex4() {
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const wchar_t c = pos_ < text_.size() ? text_[pos_] : L'\0';
            unsigned digit = 0;
            if (c >= L'0' && c <= L'9') {
                digit = static_cast<unsigned>(c - L'0');
            } else if (c >= L'a' && c <= L'f') {
                digit = static_cast<unsigned>(c - L'a' + 10);
            } else if (c >= L'A' && c <= L'F') {
                digit = static_cast<unsigned>(c - L'A' + 10);
            } else {
                Fail(L"\\u 转义不完整");
                return 0;
            }
            ++pos_;
            value = value * 16 + digit;
        }
        return value;
    }

    std::wstring ParseString() {
        std::wstring out;
        ++pos_;  // opening quote
        for (;;) {
            if (pos_ >= text_.size()) {
                Fail(L"字符串没有结束");
                return out;
            }
            const wchar_t c = text_[pos_++];
            if (c == L'"') {
                return out;
            }
            if (c == L'\\') {
                if (pos_ >= text_.size()) {
                    Fail(L"转义序列不完整");
                    return out;
                }
                const wchar_t escape = text_[pos_++];
                switch (escape) {
                case L'"': out += L'"'; break;
                case L'\\': out += L'\\'; break;
                case L'/': out += L'/'; break;
                case L'b': out += L'\b'; break;
                case L'f': out += L'\f'; break;
                case L'n': out += L'\n'; break;
                case L'r': out += L'\r'; break;
                case L't': out += L'\t'; break;
                case L'u': {
                    unsigned code = Hex4();
                    if (code >= 0xD800 && code <= 0xDBFF && text_.substr(pos_, 2) == L"\\u") {
                        // Surrogate pair: both escapes stand for one character.
                        pos_ += 2;
                        const unsigned low = Hex4();
                        if (low >= 0xDC00 && low <= 0xDFFF) {
                            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                        } else {
                            Fail(L"无效的代理项对");
                        }
                    }
                    if (code > 0xFFFF) {
                        code -= 0x10000;
                        out += static_cast<wchar_t>(0xD800 + (code >> 10));
                        out += static_cast<wchar_t>(0xDC00 + (code & 0x3FF));
                    } else {
                        out += static_cast<wchar_t>(code);
                    }
                    break;
                }
                default:
                    Fail(L"无效的转义字符");
                    return out;
                }
            } else if (c < 0x20) {
                Fail(L"字符串中有未转义的控制字符");
                return out;
            } else {
                out += c;
            }
        }
    }

    Json ParseNumber() {
        const size_t start = pos_;
        bool negative = false;
        if (pos_ < text_.size() && text_[pos_] == L'-') {
            negative = true;
            ++pos_;
        }
        uint64_t whole = 0;
        size_t digits = 0;
        while (pos_ < text_.size() && text_[pos_] >= L'0' && text_[pos_] <= L'9') {
            if (digits < 18) {
                whole = whole * 10 + static_cast<unsigned>(text_[pos_] - L'0');
                ++digits;
            } else {
                ++pos_;
                continue;  // beyond double precision: the extra digits do not change the value
            }
            ++pos_;
        }
        double value = static_cast<double>(whole);
        size_t fractionDigits = 0;
        if (pos_ < text_.size() && text_[pos_] == L'.') {
            ++pos_;
            if (pos_ >= text_.size() || text_[pos_] < L'0' || text_[pos_] > L'9') {
                Fail(L"小数点后缺少数字");
                return Json();
            }
            while (pos_ < text_.size() && text_[pos_] >= L'0' && text_[pos_] <= L'9') {
                if (fractionDigits < 15) {
                    value = value * 10 + static_cast<double>(text_[pos_] - L'0');
                    ++fractionDigits;
                }
                ++pos_;
            }
            value /= std::pow(10.0, static_cast<double>(fractionDigits));
        }
        int exponent = 0;
        if (pos_ < text_.size() && (text_[pos_] == L'e' || text_[pos_] == L'E')) {
            ++pos_;
            bool negativeExponent = false;
            if (pos_ < text_.size() && (text_[pos_] == L'+' || text_[pos_] == L'-')) {
                negativeExponent = text_[pos_] == L'-';
                ++pos_;
            }
            if (pos_ >= text_.size() || text_[pos_] < L'0' || text_[pos_] > L'9') {
                Fail(L"指数不完整");
                return Json();
            }
            while (pos_ < text_.size() && text_[pos_] >= L'0' && text_[pos_] <= L'9') {
                exponent = exponent * 10 + static_cast<int>(text_[pos_] - L'0');
                if (exponent > 400) {
                    exponent = 400;
                }
                ++pos_;
            }
            if (negativeExponent) {
                exponent = -exponent;
            }
        }
        if (pos_ == start + (negative ? 1 : 0) || digits == 0) {
            Fail(L"无效的数字");
            return Json();
        }
        if (exponent != 0) {
            value *= std::pow(10.0, static_cast<double>(exponent));
        }
        return Json::Number(negative ? -value : value);
    }

    std::wstring_view text_;
    size_t pos_ = 0;
    bool failed_ = false;
    std::wstring error_;
};

}  // namespace

Json Json::Parse(std::wstring_view text, std::wstring* error) {
    std::wstring message;
    Parser parser(text);
    const Json value = parser.Run(&message);
    if (error != nullptr) {
        *error = message;
    }
    return value;
}

std::string Json::DumpUtf8() const {
    return WideToUtf8(Dump());
}

int64_t Json::AsInt(int64_t fallback) const noexcept {
    return type_ == Type::Number ? static_cast<int64_t>(number_) : fallback;
}

std::wstring Json::AsText() const {
    switch (type_) {
    case Type::String: return string_;
    case Type::Bool: return bool_ ? L"true" : L"false";
    case Type::Number: {
        wchar_t buffer[40] = {};
        if (number_ == std::floor(number_) && std::fabs(number_) < 1e15) {
            swprintf(buffer, static_cast<size_t>(std::size(buffer)), L"%.0f", number_);
        } else {
            swprintf(buffer, static_cast<size_t>(std::size(buffer)), L"%.17g", number_);
        }
        return buffer;
    }
    default: return std::wstring();
    }
}

void DumpValue(const Json& value, std::wstring& out) {
    switch (value.type()) {
    case Json::Type::Null: out += L"null"; break;
    case Json::Type::Bool: out += value.AsBool() ? L"true" : L"false"; break;
    case Json::Type::Number: out += value.AsText(); break;
    case Json::Type::String: AppendEscaped(out, value.AsString()); break;
    case Json::Type::Raw: out += value.AsString(); break;
    case Json::Type::Array: {
        out += L'[';
        bool first = true;
        for (const Json& item : value.Items()) {
            if (!first) {
                out += L',';
            }
            first = false;
            DumpValue(item, out);
        }
        out += L']';
        break;
    }
    case Json::Type::Object: {
        out += L'{';
        bool first = true;
        for (const auto& member : value.Entries()) {
            if (!first) {
                out += L',';
            }
            first = false;
            AppendEscaped(out, member.first);
            out += L':';
            DumpValue(member.second, out);
        }
        out += L'}';
        break;
    }
    }
}

std::wstring Json::Dump() const {
    std::wstring out;
    out.reserve(1024);
    DumpValue(*this, out);
    return out;
}

const Json& Json::NullValue() noexcept {
    return SharedNull();
}

const Json* Json::Find(const wchar_t* key) const noexcept {
    if (type_ != Type::Object) {
        return nullptr;
    }
    for (const auto& member : members_) {
        if (member.first == key) {
            return &member.second;
        }
    }
    return nullptr;
}

Json* Json::Find(const wchar_t* key) noexcept {
    if (type_ != Type::Object) {
        return nullptr;
    }
    for (auto& member : members_) {
        if (member.first == key) {
            return &member.second;
        }
    }
    return nullptr;
}

const Json& Json::Get(const wchar_t* key) const noexcept {
    const Json* found = Find(key);
    return found != nullptr ? *found : SharedNull();
}

Json& Json::operator[](const wchar_t* key) {
    if (type_ != Type::Object) {
        *this = Object();
    }
    for (auto& member : members_) {
        if (member.first == key) {
            return member.second;
        }
    }
    members_.emplace_back(key, Json());
    return members_.back().second;
}

void Json::Set(const wchar_t* key, Json value) {
    (*this)[key] = std::move(value);
}

bool Json::Erase(const wchar_t* key) {
    for (auto it = members_.begin(); it != members_.end(); ++it) {
        if (it->first == key) {
            members_.erase(it);
            return true;
        }
    }
    return false;
}

size_t Json::Size() const noexcept {
    return type_ == Type::Array ? items_.size() : type_ == Type::Object ? members_.size() : 0;
}

const Json& Json::At(size_t index) const noexcept {
    return type_ == Type::Array && index < items_.size() ? items_[index] : SharedNull();
}

Json& Json::At(size_t index) {
    return items_[index];
}

void Json::Push(Json value) {
    if (type_ != Type::Array) {
        *this = Array();
    }
    items_.push_back(std::move(value));
}

}  // namespace wh
