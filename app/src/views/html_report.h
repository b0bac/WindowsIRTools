#pragma once
#include <functional>
#include <string>
#include <vector>

#include "ui/ui.h"

namespace wh::views {

struct HtmlReportSummary {
    unsigned high = 0;
    unsigned medium = 0;
    unsigned low = 0;
    unsigned unverified = 0;
    unsigned elapsedMs = 0;
    size_t htmlChars = 0;
};

// One high or medium finding of the consolidated evaluation, most severe first.
struct RiskFinding {
    ui::Risk level = ui::Risk::Medium;
    std::wstring module;
    std::wstring subject;
    std::wstring detail;
};

// Collects a full local incident-response snapshot across all modules and renders a
// standalone, offline, single-file HTML triage report (no external network dependencies).
// 'findingsOut' receives the findings of the summary section.
std::wstring GenerateHtmlReport(HtmlReportSummary* summary = nullptr,
                                const std::function<void(const std::wstring&)>& progress = nullptr,
                                std::vector<RiskFinding>* findingsOut = nullptr);

// Generates and writes the HTML report to 'path' as UTF-8.
bool SaveHtmlReport(const std::wstring& path, HtmlReportSummary* summary = nullptr,
                    const std::function<void(const std::wstring&)>& progress = nullptr);

// Suggested file name: "WinHunter-应急报告-<HOST>-YYYYMMDD-HHMMSS.html".
std::wstring DefaultReportFileName();

void HtmlReportSelfTest(std::wstring& report, const std::wstring& outputDirectory = std::wstring());

}  // namespace wh::views
