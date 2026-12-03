#pragma once
// Pieces shared by ai_tools.cpp (information tools) and ai_actions.cpp (response tools).
#include <initializer_list>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include "base/cancel.h"
#include "base/json.h"
#include "sys/ai_client.h"
#include "sys/autostart.h"
#include "ui/ui.h"
#include "views/ai_tools.h"
#include "views/process_model.h"

namespace wh::views::aid {

using Run = ToolResult (*)(const Json&, CancellationToken&);
using Describe = std::wstring (*)(const Json&, AiActionRequest&);

constexpr size_t kMaxCell = 300;          // one table cell
constexpr size_t kMaxResultChars = 16000; // about what a model works with comfortably
constexpr unsigned kSignatureBudget = 80; // files whose signature is verified for one list

// ---- schema pieces -----------------------------------------------------------------------

Json J(const std::wstring& value);
Json Object(std::initializer_list<std::pair<const wchar_t*, Json>> members);
Json Text(const wchar_t* description);
Json Choice(const wchar_t* description, std::initializer_list<const wchar_t*> values);
Json Number(const wchar_t* description, int64_t minimum, int64_t maximum);
Json Flag(const wchar_t* description);
Json List(const wchar_t* description);
Json Schema(std::initializer_list<std::pair<const wchar_t*, Json>> properties, std::initializer_list<const wchar_t*> required = {});
ToolDefinition Make(const wchar_t* name, const wchar_t* description, Json schema, ToolClass clazz, Run run, Describe describe = nullptr);

// ---- reading arguments -------------------------------------------------------------------

class Args {
public:
    explicit Args(const Json& input) : input_(input) {}

    bool Has(const wchar_t* key) const { return input_.Has(key); }
    // Text of a scalar, "" when absent or empty (models sometimes write a number for a string).
    std::wstring Text(const wchar_t* key) const;
    std::wstring Lower(const wchar_t* key) const;
    // An integer clamped to [minimum, maximum]; digits written as text count.
    int64_t Int(const wchar_t* key, int64_t fallback, int64_t minimum, int64_t maximum) const;
    bool Flag(const wchar_t* key, bool fallback) const;

private:
    const Json& input_;
};

// ---- writing results ---------------------------------------------------------------------

std::wstring Cell(const std::wstring& value);

inline std::wstring CellOf(const std::wstring& value) { return value; }
inline std::wstring CellOf(const wchar_t* value) { return value; }
inline std::wstring CellOf(bool value) { return value ? L"是" : L"否"; }
template <typename T, typename = std::enable_if_t<std::is_arithmetic_v<T> && !std::is_same_v<T, bool> && !std::is_same_v<T, wchar_t>>>
std::wstring CellOf(T value) {
    // One text for every integer width (to_wstring() would see each as a different overload).
    return std::is_signed_v<T> ? std::to_wstring(static_cast<long long>(value)) : std::to_wstring(static_cast<unsigned long long>(value));
}

// A tab separated table: one header line and one line per row.
class Table {
public:
    explicit Table(std::vector<const wchar_t*> header) : header_(std::move(header)) {}

    template <typename... Cells>
    void Row(Cells&&... cells) {
        std::vector<std::wstring> row;
        row.reserve(sizeof...(cells));
        (row.push_back(Cell(CellOf(std::forward<Cells>(cells)))), ...);
        rows_.push_back(std::move(row));
    }

    size_t Rows() const noexcept { return rows_.size(); }

    // Empty when there is no row.
    std::wstring Build() const {
        if (rows_.empty()) {
            return std::wstring();
        }
        std::wstring out;
        out.reserve(rows_.size() * 200);
        AppendLine(out, header_);
        for (const auto& row : rows_) {
            AppendLine(out, row);
        }
        return out;
    }

private:
    template <typename Line>
    static void AppendLine(std::wstring& out, const Line& line) {
        for (size_t i = 0; i < line.size(); ++i) {
            if (i != 0) {
                out += L'\t';
            }
            out += line[i];
        }
        out += L'\n';
    }

    std::vector<const wchar_t*> header_;
    std::vector<std::vector<std::wstring>> rows_;
};

const wchar_t* RiskLabel(ui::Risk risk) noexcept;
// Cuts a result to a size the model can work with, at a line end when possible.
std::wstring Finish(std::wstring text, size_t maxChars = kMaxResultChars);
ToolResult Failure(const std::wstring& text);
std::wstring ActionFailure(const wchar_t* what, const Status& status);

uint32_t PidOf(HANDLE pid) noexcept;
std::wstring UptimeText(uint64_t seconds);
// A "name: value" line; empty values are left out.
void AddLine(std::wstring& out, const wchar_t* name, const std::wstring& value);
// "x.y" (leaf name) of an NT object path, as the object path itself when there is none.
std::wstring LeafName(const std::wstring& objectPath);
bool IsDrivePath(const std::wstring& text) noexcept;

// Signature of the files rows may be flagged for: everything outside the OS-owned
// directories, and what was flagged before its signature was known.
class SignatureVerifier {
public:
    explicit SignatureVerifier(unsigned budget = kSignatureBudget) : budget_(budget) {}

    void Verify(std::shared_ptr<const sys::FileInfo>& target, const std::wstring& path, bool flagged);

private:
    unsigned budget_;
};

std::wstring SignatureOf(const std::shared_ptr<const sys::FileInfo>& file);

// ---- processes ---------------------------------------------------------------------------

struct ProcessSet {
    std::vector<ProcessItem> items;  // the rows of the process page, signatures not included
    std::unordered_map<uint32_t, size_t> byPid;
};

void LoadProcessSet(ProcessSet& set, const CancellationToken& cancel);
void VerifyProcessSignatures(ProcessSet& set, unsigned budget = kSignatureBudget);

// ---- pieces both halves use ---------------------------------------------------------------

// Shortens one long value (a registry value's data) for a table cell.
std::wstring Clip(const std::wstring& text, size_t limit);
// The first 'maximum' items, separated by 'separator'.
std::wstring Join(const std::vector<std::wstring>& items, const wchar_t* separator, size_t maximum = 6);

std::wstring AutostartLocation(const sys::AutostartEntry& entry);  // registry key path, or the startup file
// The entry of 'entries' that list_autostarts shows as 'location' + 'name'; null when there is none.
const sys::AutostartEntry* FindAutostart(std::vector<sys::AutostartEntry>& entries, const std::wstring& location,
                                         const std::wstring& name);

// Is 'value' acceptable for a parameter of schema type 'type'?
bool TypeMatches(const std::wstring& type, const Json& value);

// ---- the two halves of the registry ------------------------------------------------------

std::vector<ToolDefinition> InformationTools();  // read-only, plus the tool's own driver
std::vector<ToolDefinition> ResponseTools();     // response and containment actions

}  // namespace wh::views::aid
