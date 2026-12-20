#pragma once
// Builds the official "Cyber Chowki Security Report" (SPEC 10) as HTML from a stored JSON snapshot. No GUI code: Qt renders the HTML to PDF/print.
#include <string>
#include <vector>
namespace cc {
struct ReportContext {
    std::string consoleName;        // shown in the footer, e.g. "Acme Corp - Cyber Chowki Console"
    std::string auditStatus;        // "Audit chain verified at export: OK (123 entries)" or a WARNING line
    bool auditOk = true;
    int maxRows = 12;               // table rows per section before "+N more" (keeps the PDF on one page)
    int fontPx = 12;
};
struct ReportListInfo { std::string subject, title; double before = 0, after = 0; bool valid = false; };
ReportListInfo reportListInfo(const std::string& snapshotJson);       // for the Reports list: affected PC, plain-language action, risk before/after
std::string actionTitle(const std::string& action);                    // "user_added" -> "User added"
std::string actionWhy(const std::string& action);                      // one sentence: why this action produces a report
std::vector<std::string> reportRecommendations(const std::string& snapshotJson);
std::string reportHtml(const std::string& snapshotJson, const ReportContext& ctx);
std::string htmlEscape(const std::string& s);
}
