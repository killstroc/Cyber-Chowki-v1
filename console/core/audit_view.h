#pragma once
// Search/filter and the human-readable result of "Verify chain" for the Audit Log page. No GUI, no database access.
#include "audit.h"
#include <string>
#include <vector>
namespace cc {
struct AuditFilter { std::string text; std::string action; std::string dateFrom, dateTo; };      // dates "YYYY-MM-DD", both inclusive, empty = open
std::vector<AuditEntry> filterAudit(const std::vector<AuditEntry>& all, const AuditFilter& f);    // newest first
std::vector<std::string> auditActions(const std::vector<AuditEntry>& all);                         // distinct, sorted
bool validDateText(const std::string& s);                                                          // "" or a real calendar date YYYY-MM-DD
struct VerifyBanner { bool ok = false; std::string headline, summary, detail; };   // summary: "First problem: entry #N. K entries flagged." (empty when ok)
VerifyBanner describeVerify(const AuditVerify& v);
std::string describeVerifyText(const AuditVerify& v);   // detail text only
}

namespace cc {
// ---- chain check with entry numbers --------------------------------------------------------------------------------------------------------
// AuditLog::verify (core, unchanged) covers hashes, links and the checkpoint, but the entry NUMBER (#) is not part of any hash. Entries are written with consecutive numbers,
// so a number that jumps, repeats or moved is a sign of tampering ("missing entry"). This adds that check without touching core/.
struct ChainProblems { std::vector<long long> badHash, brokenLinks, idGaps; bool ok() const { return badHash.empty() && brokenLinks.empty() && idGaps.empty(); } };
ChainProblems chainProblems(const std::vector<AuditEntry>& rowsInIdOrder);       // pure: used on stored rows and on a simulated restore
struct ChainReport {
    AuditVerify core; std::vector<long long> idGaps;
    bool ok() const { return core.ok() && idGaps.empty(); }
    std::vector<long long> red() const;       // edited entries: content no longer matches its hash, or its number is out of sequence
    std::vector<long long> flagged() const;   // every entry that is part of a problem (red + broken links), sorted
};
ChainReport verifyChain(const AuditLog& log);
VerifyBanner describeChain(const ChainReport& r);
}
