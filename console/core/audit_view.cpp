#include "audit_view.h"
#include <algorithm>
#include <ctime>
#include <set>
namespace cc {
static std::string lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
bool validDateText(const std::string& s) {
    if (s.empty()) return true; if (s.size() != 10 || s[4] != '-' || s[7] != '-') return false;
    for (size_t i = 0; i < s.size(); i++) if (i != 4 && i != 7 && !isdigit((unsigned char)s[i])) return false;
    struct tm t{}; return strptime(s.c_str(), "%Y-%m-%d", &t) != nullptr && atoi(s.substr(5, 2).c_str()) >= 1 && atoi(s.substr(5, 2).c_str()) <= 12 && atoi(s.substr(8, 2).c_str()) >= 1 && atoi(s.substr(8, 2).c_str()) <= 31;
}
std::vector<AuditEntry> filterAudit(const std::vector<AuditEntry>& all, const AuditFilter& f) {
    std::vector<AuditEntry> out; const std::string q = lower(f.text);
    for (auto it = all.rbegin(); it != all.rend(); ++it) {
        const AuditEntry& e = *it; const std::string day = e.ts.substr(0, 10);
        if (!f.action.empty() && e.action != f.action) continue;
        if (!f.dateFrom.empty() && day < f.dateFrom) continue;
        if (!f.dateTo.empty() && day > f.dateTo) continue;
        if (!q.empty() && lower(e.actor + " " + e.action + " " + e.details + " " + e.hash + " " + std::to_string(e.id)).find(q) == std::string::npos) continue;
        out.push_back(e);
    }
    return out;
}
std::vector<std::string> auditActions(const std::vector<AuditEntry>& all) { std::set<std::string> s; for (auto& e : all) s.insert(e.action); return {s.begin(), s.end()}; }
static std::string list(const std::vector<long long>& v) { std::string s; for (size_t i = 0; i < v.size(); i++) { if (i) s += ", "; s += "#" + std::to_string(v[i]); } return s; }
VerifyBanner describeVerify(const AuditVerify& v) {
    VerifyBanner b; b.ok = v.ok();
    if (b.ok) { b.headline = "Audit chain OK"; b.detail = std::to_string(v.total) + " entries checked: every hash matches, every link is intact, and the entry count and last hash match the protected checkpoint."; return b; }
    b.headline = "AUDIT CHAIN BROKEN"; std::string d;
    if (!v.badHash.empty()) d += "Edited " + std::string(v.badHash.size() == 1 ? "entry " : "entries ") + list(v.badHash) + ": the content no longer matches its hash. ";
    if (!v.brokenLinks.empty()) d += "Broken link at " + list(v.brokenLinks) + ": the entry before " + std::string(v.brokenLinks.size() == 1 ? "it was" : "each was") + " deleted or reordered. ";
    if (v.truncated) d += "Log truncated or changed: the entry count or last hash does not match the checkpoint. ";
    if (v.checkpointInvalid) d += "The checkpoint file itself was altered. ";
    b.detail = d; return b;
}
std::string describeVerifyText(const AuditVerify& v) { return describeVerify(v).detail; }
ChainProblems chainProblems(const std::vector<AuditEntry>& rows) {
    ChainProblems r; std::string prevStored(64, '0'); long long prevId = 0; bool first = true;
    for (const auto& e : rows) {
        if (e.prevHash != prevStored) r.brokenLinks.push_back(e.id);
        if (auditHash(e.prevHash, e.ts, e.actor, e.action, e.details) != e.hash) r.badHash.push_back(e.id);
        if (!first && e.id != prevId + 1) r.idGaps.push_back(e.id);
        prevStored = e.hash; prevId = e.id; first = false;
    }
    return r;
}
std::vector<long long> ChainReport::red() const { std::vector<long long> v = core.badHash; v.insert(v.end(), idGaps.begin(), idGaps.end()); std::sort(v.begin(), v.end()); v.erase(std::unique(v.begin(), v.end()), v.end()); return v; }
std::vector<long long> ChainReport::flagged() const { std::vector<long long> v = red(); v.insert(v.end(), core.brokenLinks.begin(), core.brokenLinks.end()); std::sort(v.begin(), v.end()); v.erase(std::unique(v.begin(), v.end()), v.end()); return v; }
ChainReport verifyChain(const AuditLog& log) { ChainReport r; r.core = log.verify(); r.idGaps = chainProblems(log.all()).idGaps; return r; }
VerifyBanner describeChain(const ChainReport& r) {
    VerifyBanner b = describeVerify(r.core); b.ok = r.ok(); if (r.ok()) return b;
    b.headline = "AUDIT CHAIN BROKEN";
    if (!r.idGaps.empty()) b.detail += "Entry " + std::string(r.idGaps.size() == 1 ? "" : "numbers out of sequence at ") + list(r.idGaps) + (r.idGaps.size() == 1 ? " is out of sequence: an entry before it is missing, or its number (#) was changed. " : ": entries are missing, or numbers (#) were changed. ");
    auto fl = r.flagged(); if (!fl.empty()) b.summary = "First problem: entry #" + std::to_string(fl.front()) + ". " + std::to_string(fl.size()) + (fl.size() == 1 ? " entry flagged." : " entries flagged.");
    else if (r.core.truncated || r.core.checkpointInvalid) b.summary = "The entries themselves look fine, but the log does not match its protected checkpoint.";
    return b;
}
}
