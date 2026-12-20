#include "audit_demo.h"
#include <sqlite3.h>
#include <algorithm>
#include <map>
#include <set>
namespace cc {
static bool run(sqlite3* db, const std::string& sql) { return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK; }
static std::string txt(sqlite3_stmt* s, int i) { auto p = sqlite3_column_text(s, i); return std::string(p ? (const char*)p : ""); }
bool AuditDemo::ensureTable() const {
    sqlite3* db = auth_.db().handle();
    if (!run(db, "CREATE TABLE IF NOT EXISTS audit_demo_backup(entry_id INTEGER PRIMARY KEY, edited_id INTEGER, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, saved_at TEXT NOT NULL)")) return false;
    bool has = false; sqlite3_stmt* s;       // a table made by the first version of the demo has no edited_id column: add it
    if (sqlite3_prepare_v2(db, "PRAGMA table_info(audit_demo_backup)", -1, &s, nullptr) == SQLITE_OK) while (sqlite3_step(s) == SQLITE_ROW) if (txt(s, 1) == "edited_id") has = true;
    sqlite3_finalize(s); if (!has) run(db, "ALTER TABLE audit_demo_backup ADD COLUMN edited_id INTEGER"); return true;
}
std::vector<long long> AuditDemo::backedUpIds() const {
    std::vector<long long> v; if (!auth_.db().isOpen() || !ensureTable()) return v; sqlite3_stmt* s;
    if (sqlite3_prepare_v2(auth_.db().handle(), "SELECT entry_id FROM audit_demo_backup ORDER BY entry_id", -1, &s, nullptr) == SQLITE_OK) while (sqlite3_step(s) == SQLITE_ROW) v.push_back(sqlite3_column_int64(s, 0));
    sqlite3_finalize(s); return v;
}
bool AuditDemo::numberChangeActive() const {
    if (!auth_.db().isOpen() || !ensureTable()) return false; sqlite3_stmt* s; bool any = false;
    if (sqlite3_prepare_v2(auth_.db().handle(), "SELECT 1 FROM audit_demo_backup WHERE edited_id IS NOT NULL AND edited_id<>entry_id LIMIT 1", -1, &s, nullptr) == SQLITE_OK) any = sqlite3_step(s) == SQLITE_ROW;
    sqlite3_finalize(s); return any;
}
bool AuditDemo::hasBackup() const { return !backedUpIds().empty(); }
bool AuditDemo::authorize(const std::string& pw, std::string* err) {
    if (!auth_.isAuthenticated() || !auth_.audit()) { if (err) *err = "Not logged in"; return false; }
    if (!auth_.checkAdminPassword(pw)) { auth_.audit()->append(auth_.username(), "audit_demo_refused", "tamper demo refused: wrong password"); if (err) *err = "Wrong password"; return false; }
    return true;
}
static std::string idList(const std::vector<long long>& v) { std::string s; for (size_t i = 0; i < v.size(); i++) { if (i == 8) { s += ", ..."; break; } s += (i ? ", #" : "#") + std::to_string(v[i]); } return s; }
bool AuditDemo::simulateTamper(const std::string& pw, const std::vector<AuditEdit>& edits, std::string* err) {
    auto bad = [&](const std::string& m) { if (err) *err = m; return false; };
    if (!authorize(pw, err)) return false;
    if (numberChangeActive()) return bad("A number (#) is still changed from the last demo. Press Restore log first.");
    auto all = auth_.audit()->all(); std::map<long long, const AuditEntry*> byId; for (auto& e : all) byId[e.id] = &e; const long long nextId = all.empty() ? 1 : all.back().id + 1;     // the number the DEMO entry will get
    struct Work { long long orig; AuditEntry now, cur; }; std::vector<Work> work; std::set<long long> seen, finals;
    for (auto& ed : edits) {
        auto it = byId.find(ed.originalId); if (it == byId.end()) return bad("Entry #" + std::to_string(ed.originalId) + " does not exist");
        if (!seen.insert(ed.originalId).second) return bad("Entry #" + std::to_string(ed.originalId) + " was edited twice");
        const AuditEntry& cur = *it->second; const AuditEntry& v = ed.values;
        if (v.id == cur.id && v.ts == cur.ts && v.actor == cur.actor && v.action == cur.action && v.details == cur.details && v.hash == cur.hash) continue;     // nothing changed in this row
        if (v.id < 1 || v.id > 9000000000000000LL) return bad("The number (#) of entry #" + std::to_string(cur.id) + " must be a positive whole number");
        if (v.ts.empty() || v.ts.size() > 40 || v.actor.size() > 100 || v.action.empty() || v.action.size() > 100 || v.details.size() > 4000 || v.hash.empty() || v.hash.size() > 130) return bad("A value in entry #" + std::to_string(cur.id) + " is empty or too long");
        if (v.id == nextId && v.id != cur.id) return bad("The number #" + std::to_string(v.id) + " is reserved for the next log entry; choose another");
        if (!finals.insert(v.id).second) return bad("Two entries would get the number #" + std::to_string(v.id));
        work.push_back({cur.id, v, cur});
    }
    if (work.empty()) return bad("No changes were made");
    for (auto& w : work) { bool edited = false; for (auto& o : work) if (o.orig == w.now.id) edited = true; if (!edited && byId.count(w.now.id) && byId[w.now.id]->id != w.orig) return bad("The number #" + std::to_string(w.now.id) + " is already used by another entry"); }
    sqlite3* db = auth_.db().handle(); if (!ensureTable()) return bad("Could not create the demo backup table");
    // an original may only be saved if it is a genuine, undamaged entry (and an existing backup of the same row is never overwritten)
    std::set<long long> have; for (long long id : backedUpIds()) have.insert(id);
    for (auto& w : work) if (!have.count(w.orig) && auditHash(w.cur.prevHash, w.cur.ts, w.cur.actor, w.cur.action, w.cur.details) != w.cur.hash) return bad("Entry #" + std::to_string(w.orig) + " is already damaged, so it cannot be saved as an original. Restore or verify the log first.");
    // The DEMO entry is written FIRST, while the log is still intact: the normal append chains a new entry to the entry with the highest number, which would be the wrong one once a row has been renumbered.
    std::vector<long long> ids; for (auto& w : work) ids.push_back(w.orig); std::sort(ids.begin(), ids.end());
    auth_.audit()->append(auth_.username(), "audit_demo", "DEMO: tampering simulated on " + std::to_string(ids.size()) + (ids.size() == 1 ? " entry (" : " entries (") + idList(ids) + ")");
    if (!run(db, "BEGIN")) return bad("Database busy");
    bool ok = true; sqlite3_stmt* s;
    for (auto& w : work) {
        if (!have.count(w.orig)) {
            ok = sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO audit_demo_backup(entry_id,edited_id,ts,actor,action,details,prev_hash,hash,saved_at) VALUES(?,?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%SZ','now'))", -1, &s, nullptr) == SQLITE_OK; if (!ok) break;
            sqlite3_bind_int64(s, 1, w.orig); sqlite3_bind_int64(s, 2, w.now.id); const std::string* f[] = {&w.cur.ts, &w.cur.actor, &w.cur.action, &w.cur.details, &w.cur.prevHash, &w.cur.hash}; for (int i = 0; i < 6; i++) sqlite3_bind_text(s, i + 3, f[i]->c_str(), -1, SQLITE_TRANSIENT);
            ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); if (!ok) break;
        } else { ok = sqlite3_prepare_v2(db, "UPDATE audit_demo_backup SET edited_id=? WHERE entry_id=?", -1, &s, nullptr) == SQLITE_OK; if (!ok) break; sqlite3_bind_int64(s, 1, w.now.id); sqlite3_bind_int64(s, 2, w.orig); ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); if (!ok) break; }
    }
    // the "attack": typed values go straight into the table. Two phases (temporary numbers first) so that numbers can be swapped. Hash chain, prev_hash and checkpoint are not touched.
    for (size_t i = 0; ok && i < work.size(); i++) { ok = sqlite3_prepare_v2(db, "UPDATE audit_log SET id=?,ts=?,actor=?,action=?,details=?,hash=? WHERE id=?", -1, &s, nullptr) == SQLITE_OK; if (!ok) break;
        const Work& w = work[i]; sqlite3_bind_int64(s, 1, -(long long)(i + 1)); const std::string* f[] = {&w.now.ts, &w.now.actor, &w.now.action, &w.now.details, &w.now.hash}; for (int k = 0; k < 5; k++) sqlite3_bind_text(s, k + 2, f[k]->c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 7, w.orig); ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); }
    for (size_t i = 0; ok && i < work.size(); i++) { ok = sqlite3_prepare_v2(db, "UPDATE audit_log SET id=? WHERE id=?", -1, &s, nullptr) == SQLITE_OK; if (!ok) break; sqlite3_bind_int64(s, 1, work[i].now.id); sqlite3_bind_int64(s, 2, -(long long)(i + 1)); ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); }
    if (!ok) { run(db, "ROLLBACK"); auth_.audit()->append(auth_.username(), "audit_demo_failed", "DEMO: the tampering simulation could not be applied; nothing was changed"); return bad("Could not apply the changes (a number may already be in use); nothing was changed"); }
    run(db, "COMMIT");
    return true;
}
bool AuditDemo::restore(const std::string& pw, std::string* err) {
    auto bad = [&](const std::string& m, const char* why = nullptr) { if (err) *err = m; if (why && auth_.audit()) auth_.audit()->append(auth_.username(), "audit_restore_refused", why); return false; };
    if (!auth_.isAuthenticated() || !auth_.audit()) return bad("Not logged in");
    if (!auth_.checkAdminPassword(pw)) return bad("Wrong password", "audit restore refused: wrong password");
    if (!hasBackup()) return bad("There is no demo backup, so there is nothing to restore", "audit restore refused: no demo backup");
    sqlite3* db = auth_.db().handle(); struct Row { long long id, edited; AuditEntry orig; }; std::vector<Row> rows; sqlite3_stmt* s;
    if (sqlite3_prepare_v2(db, "SELECT entry_id,edited_id,ts,actor,action,details,prev_hash,hash FROM audit_demo_backup ORDER BY entry_id", -1, &s, nullptr) == SQLITE_OK)
        while (sqlite3_step(s) == SQLITE_ROW) { Row r; r.id = sqlite3_column_int64(s, 0); r.edited = sqlite3_column_type(s, 1) == SQLITE_NULL ? r.id : sqlite3_column_int64(s, 1); r.orig.id = r.id; r.orig.ts = txt(s, 2); r.orig.actor = txt(s, 3); r.orig.action = txt(s, 4); r.orig.details = txt(s, 5); r.orig.prevHash = txt(s, 6); r.orig.hash = txt(s, 7); rows.push_back(r); }
    sqlite3_finalize(s);
    // simulate the restore in memory: put every saved original in the place of its edited row, then the WHOLE log must verify (own hashes, links, numbering). A forged backup row cannot pass this.
    auto all = auth_.audit()->all(); std::map<long long, size_t> at; for (size_t i = 0; i < all.size(); i++) at[all[i].id] = i;
    std::vector<AuditEntry> sim = all; std::set<long long> usedEdited;
    for (auto& r : rows) { auto it = at.find(r.edited); if (it == at.end() || !usedEdited.insert(r.edited).second) return bad("A saved row no longer has a place in the log; nothing was restored", "audit restore refused: edited entry missing"); sim[it->second] = r.orig; }
    std::sort(sim.begin(), sim.end(), [](const AuditEntry& a, const AuditEntry& b) { return a.id < b.id; });
    for (size_t i = 1; i < sim.size(); i++) if (sim[i].id == sim[i - 1].id) return bad("Two entries would share a number; nothing was restored", "audit restore refused: duplicate numbers");
    if (!chainProblems(sim).ok()) return bad("The saved rows do not fit the chain (they are not valid log entries); nothing was restored", "audit restore refused: saved rows do not fit the chain");
    if (!run(db, "BEGIN")) return bad("Database busy");
    bool ok = true;
    for (size_t i = 0; ok && i < rows.size(); i++) { ok = sqlite3_prepare_v2(db, "UPDATE audit_log SET id=? WHERE id=?", -1, &s, nullptr) == SQLITE_OK; if (!ok) break; sqlite3_bind_int64(s, 1, -(long long)(i + 1)); sqlite3_bind_int64(s, 2, rows[i].edited); ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); }
    for (size_t i = 0; ok && i < rows.size(); i++) { ok = sqlite3_prepare_v2(db, "UPDATE audit_log SET id=?,ts=?,actor=?,action=?,details=?,prev_hash=?,hash=? WHERE id=?", -1, &s, nullptr) == SQLITE_OK; if (!ok) break;
        const Row& r = rows[i]; sqlite3_bind_int64(s, 1, r.id); const std::string* f[] = {&r.orig.ts, &r.orig.actor, &r.orig.action, &r.orig.details, &r.orig.prevHash, &r.orig.hash}; for (int k = 0; k < 6; k++) sqlite3_bind_text(s, k + 2, f[k]->c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 8, -(long long)(i + 1)); ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); }
    if (ok) ok = run(db, "DELETE FROM audit_demo_backup");
    if (!ok) { run(db, "ROLLBACK"); return bad("Could not restore the log; nothing was changed"); }
    run(db, "COMMIT");
    ChainReport rep = verifyChain(*auth_.audit()); if (!rep.ok()) return bad("The log still does not verify after the restore: something other than the demo changed it. Check the Audit Log page.");
    auth_.audit()->append(auth_.username(), "audit_restore", "restored " + std::to_string(rows.size()) + (rows.size() == 1 ? " entry" : " entries") + " after simulated tampering"); return true;
}
}
