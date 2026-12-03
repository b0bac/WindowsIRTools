#pragma once
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "resource.h"
#include "sys/file_ver.h"
#include "ui/ui.h"

namespace wh::views {

// First command id available to a page's context menu.
constexpr int kCmdUser = ID_CONTEXT_FIRST + 1;

// The main window, used as the owner of dialogs and menus.
HWND OwnerWindow();

// Builds the multi-line text of the details pane; empty values are skipped.
class DetailText {
public:
    void Add(const wchar_t* label, const std::wstring& value);
    void AddList(const wchar_t* label, const std::vector<std::wstring>& values, const wchar_t* separator = L", ");
    std::wstring Build() const { return text_; }

private:
    std::wstring text_;
};

// Collects the most severe risk of an item together with all the reasons.
class RiskAccumulator {
public:
    void Add(ui::Risk level, const std::wstring& reason);
    void Add(ui::Risk level, const wchar_t* reason) { Add(level, std::wstring(reason)); }
    ui::Risk Level() const noexcept { return level_; }
    bool Flagged() const noexcept { return level_ != ui::Risk::None; }
    const std::vector<std::wstring>& Reasons() const noexcept { return reasons_; }
    // Lowers the level to 'maximum' (an entry that is disabled does not run), keeping the
    // original reasons behind 'note' for reference.
    void Cap(ui::Risk maximum, const wchar_t* note);
    // "[风险] reason1；reason2", empty when not flagged.
    std::wstring Text() const;
    // Appends a "风险: ..." line to 'details' when flagged.
    void Describe(DetailText& details) const;

private:
    ui::Risk level_ = ui::Risk::None;
    std::vector<std::wstring> reasons_;
};

// Signature evaluation shared by every file-backed item (process, driver, service, ...).
// 'file' is null while unknown; 'missing' when the file does not exist on disk;
// 'signatureExpected' when an unsigned file is abnormal in that place (kernel drivers,
// system directories).
void AddSignatureRisk(RiskAccumulator& risk, const sys::FileInfo* file, const std::wstring& path, bool missing,
                      bool signatureExpected);

// Scans a command line for patterns typical of malware and of living-off-the-land abuse.
ui::Risk CommandLineRisk(const std::wstring& commandLine, std::wstring& reason);

// True when the path certainly does not exist. A file that merely cannot be inspected
// (access denied) counts as existing.
bool FileMissing(const std::wstring& path);

// Executable file name (lower case) of a command line, "" when the line is empty.
std::wstring CommandLineProgram(const std::wstring& commandLine);

// Runs a system-changing command off the UI thread (its call can take a moment when a
// service is busy); the error text it returns ("" on success) is shown and the active page
// is refreshed afterwards.
void RunOffUiThread(const wchar_t* errorTitle, std::function<std::wstring()> command);

}  // namespace wh::views
