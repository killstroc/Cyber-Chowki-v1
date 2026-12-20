#pragma once
// NEXT_TASK_26 Part C: ONE report per login session (sign-in to sign-out). Built FROM the audit log and the current data; the audit log is never edited.
// No GUI code: Qt renders the HTML to the screen, the PDF and the printer.
#include "audit.h"
#include "database.h"
#include "report_doc.h"
#include <functional>
#include <string>
#include <vector>
namespace cc {
struct SessionRec {
    long long id = 0, startAudit = 0, endAudit = 0; std::string number, admin, startTs, endTs, endHow;       // endAudit 0 = still open
    double riskStart = -1, riskEnd = -1; std::string pcStart, pcEnd; bool migrated = false;
    bool open() const { return endAudit == 0; }
};
struct SessionListItem { SessionRec rec; int actions = 0; };
// the idea of a session boundary, kept apart so it can be tested without a database
struct SessionSpan { size_t loginIdx = 0, endIdx = 0; bool hasEnd = false; std::string how; };       // indexes into the audit entries
std::vector<SessionSpan> findSessionSpans(const std::vector<AuditEntry>& entries, bool lastMayBeOpen);
std::string sessionCategory(const AuditEntry& e);                      // Scan, Port, Permission, Folder access, Malware, Isolation, User/PC, Audit, Settings, Reports, Sign-in, System
std::string sessionWhat(const AuditEntry& e);                          // plain English; never contains codes, passwords or tokens
class SessionReports {
public:
    SessionReports(Database& db, AuditLog& audit, std::function<long long()> clock) : db_(db), audit_(audit), clock_(std::move(clock)) {}
    void sync(bool lastIsOpen);                                         // creates a row for every login_success, finalises the ended ones (also after a crash); the first run migrates the past
    void closeCurrent();                                                // before sign-out: risk at the end is saved
    std::vector<SessionListItem> list() const;                          // newest first
    bool find(long long id, SessionRec& out) const;
    std::string html(long long id, const ReportContext& ctx) const;     // the report text (also for the PDF)
    std::string backupTable() const;                                    // name of the copy of the old reports table made by the migration ("" = none)
    static std::string fileName(const std::string& number, const std::string& isoDate);          // CyberChowki_Session_<number>_<date>.pdf
private:
    Database& db_; AuditLog& audit_; std::function<long long()> clock_;
};
}
