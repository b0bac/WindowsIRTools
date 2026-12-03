#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wh {

// Small JSON document model for talking to model APIs. Objects keep their insertion
// order, so a serialized request is byte-for-byte stable (prompt caching depends on it).
class Json {
public:
    enum class Type { Null, Bool, Number, String, Array, Object, Raw };
    using Members = std::vector<std::pair<std::wstring, Json>>;

    Json() = default;
    static Json Object() { Json value; value.type_ = Type::Object; return value; }
    static Json Array() { Json value; value.type_ = Type::Array; return value; }
    static Json String(std::wstring text) {
        Json value;
        value.type_ = Type::String;
        value.string_ = std::move(text);
        return value;
    }
    // Text that is already JSON; Dump() writes it as it is. For what came from a service
    // and must go back to it unchanged.
    static Json Raw(std::wstring serialized) {
        Json value;
        value.type_ = Type::Raw;
        value.string_ = std::move(serialized);
        return value;
    }
    static Json Number(double number) {
        Json value;
        value.type_ = Type::Number;
        value.number_ = number;
        return value;
    }
    static Json Integer(int64_t number) { return Number(static_cast<double>(number)); }
    static Json Boolean(bool flag) {
        Json value;
        value.type_ = Type::Bool;
        value.bool_ = flag;
        return value;
    }

    // Parses UTF-16 text (a leading byte order mark is ignored). Returns null and describes
    // the problem in 'error' when the text is not valid JSON.
    static Json Parse(std::wstring_view text, std::wstring* error = nullptr);
    // Compact serialization: no spaces between tokens, every non-ASCII character as is.
    std::wstring Dump() const;
    std::string DumpUtf8() const;

    Type type() const noexcept { return type_; }
    bool IsNull() const noexcept { return type_ == Type::Null; }
    bool IsBool() const noexcept { return type_ == Type::Bool; }
    bool IsNumber() const noexcept { return type_ == Type::Number; }
    bool IsString() const noexcept { return type_ == Type::String; }
    bool IsArray() const noexcept { return type_ == Type::Array; }
    bool IsObject() const noexcept { return type_ == Type::Object; }
    bool IsRaw() const noexcept { return type_ == Type::Raw; }

    bool AsBool(bool fallback = false) const noexcept { return type_ == Type::Bool ? bool_ : fallback; }
    double AsNumber(double fallback = 0) const noexcept { return type_ == Type::Number ? number_ : fallback; }
    int64_t AsInt(int64_t fallback = 0) const noexcept;
    // The string itself; empty for every other type (also for an empty string).
    const std::wstring& AsString() const noexcept { return string_; }
    // String conversion of scalars (numbers and booleans included), for messages from models.
    std::wstring AsText() const;

    // ---- objects
    const Json* Find(const wchar_t* key) const noexcept;       // null when absent
    Json* Find(const wchar_t* key) noexcept;                    // null when absent
    const Json& Get(const wchar_t* key) const noexcept;          // a shared null when absent
    // The member comes back, so members nest: object[L"outer"][L"inner"] = value.
    Json& operator[](const wchar_t* key);                        // inserts a null member when absent
    // Returns nothing on purpose: a chained call would have gone into the member just set.
    void Set(const wchar_t* key, Json value);                    // replaces, keeps the position of an existing member
    bool Has(const wchar_t* key) const noexcept { return Find(key) != nullptr; }
    bool Erase(const wchar_t* key);
    const Members& Entries() const noexcept { return members_; }

    // ---- arrays
    size_t Size() const noexcept;
    const Json& At(size_t index) const noexcept;                 // a shared null when out of range
    Json& At(size_t index);
    void Push(Json value);
    const std::vector<Json>& Items() const noexcept { return items_; }

private:
    static const Json& NullValue() noexcept;

    Type type_ = Type::Null;
    bool bool_ = false;
    double number_ = 0;
    std::wstring string_;
    Members members_;
    std::vector<Json> items_;
};

}  // namespace wh
