#include "database.h"
#include "fsutil.h"
#include "keys.h"
#include <sqlite3.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cstdio>
namespace cc {
bool Database::open(const std::string& path, const std::string& key, std::string* err) {
    close();
    if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) { if (err) *err = "cannot open database file"; close(); return false; }
    restrictFile(path);
#ifdef CC_SQLCIPHER
    std::string hexKey = "x'" + toHex(key) + "'";          // raw key form: no extra passphrase KDF
    int rc = sqlite3_key(db_, hexKey.c_str(), (int)hexKey.size());
    wipe(hexKey);
    if (rc != SQLITE_OK) { if (err) *err = "key rejected"; close(); return false; }
#else
    (void)key;
#endif
    // Touch the file: with a wrong key this fails with "file is not a database".
    if (sqlite3_exec(db_, "SELECT count(*) FROM sqlite_master;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        if (err) *err = "wrong key or corrupt database";
        close(); return false;
    }
    sqlite3_exec(db_, "PRAGMA foreign_keys=ON;", nullptr, nullptr, nullptr);
    return true;
}
void Database::close() { if (db_) { sqlite3_close(db_); db_ = nullptr; } }
bool Database::exec(const std::string& sql, std::string* err) {
    char* e = nullptr; int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &e);
    if (rc != SQLITE_OK) { if (err) *err = e ? e : "sql error"; sqlite3_free(e); return false; }
    return true;
}
bool Database::createSchema(std::string* err) {
    if (!exec(R"SQL(
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS org(id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL, max_users INTEGER NOT NULL CHECK(max_users BETWEEN 1 AND 10));
CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL, email TEXT NOT NULL, pw_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS backup_codes(id INTEGER PRIMARY KEY, code_hash TEXT NOT NULL, used_at TEXT);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, device_id TEXT UNIQUE, name TEXT NOT NULL, ip TEXT NOT NULL UNIQUE,
  grp TEXT NOT NULL, site TEXT DEFAULT 'HQ', status TEXT NOT NULL DEFAULT 'pending',
  isolated INTEGER NOT NULL DEFAULT 0, last_seen TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS enrollment_tokens(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);
CREATE TABLE IF NOT EXISTS ports(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  proto TEXT NOT NULL, port INTEGER NOT NULL, service TEXT, severity TEXT NOT NULL, state TEXT NOT NULL,
  banner TEXT, admin_closed INTEGER NOT NULL DEFAULT 0, seen_at TEXT NOT NULL, UNIQUE(user_id, proto, port));
CREATE TABLE IF NOT EXISTS perm_findings(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item TEXT NOT NULL, current TEXT NOT NULL, fix_label TEXT, fixed_value TEXT, previous_value TEXT, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER, filetype TEXT, entropy REAL, reason TEXT,
  status TEXT NOT NULL DEFAULT 'active', quarantine_id TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  change_id TEXT NOT NULL, kind TEXT NOT NULL, key TEXT, previous_value TEXT, new_value TEXT, ts TEXT NOT NULL, rolled_back INTEGER NOT NULL DEFAULT 0);
-- Increment 7 step 2: the Agent's latest report of listening sockets, and the result of the last cross-check against the Nmap scan
CREATE TABLE IF NOT EXISTS agent_reports(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, ts TEXT NOT NULL, listening TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS crosscheck(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, ts TEXT NOT NULL, checked INTEGER NOT NULL, message TEXT NOT NULL, local_only TEXT NOT NULL DEFAULT '[]', uncertain TEXT NOT NULL DEFAULT '[]');
-- NEXT_TASK_9: ports the Console blocked (kept apart from the scan rows, which are replaced at every scan) and the counts Nmap collapses into "extraports"
CREATE TABLE IF NOT EXISTS blocked_ports(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, proto TEXT NOT NULL, port INTEGER NOT NULL, since TEXT NOT NULL, PRIMARY KEY(user_id, proto, port));
CREATE TABLE IF NOT EXISTS scan_meta(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, ts TEXT NOT NULL, extra_filtered INTEGER NOT NULL DEFAULT 0, extra_closed INTEGER NOT NULL DEFAULT 0);
-- NEXT_TASK_14: what the PC's ufw allowed at the last Agent report (read only), and the blocked ports whose "local firewall allows it" was already written to the audit log
CREATE TABLE IF NOT EXISTS agent_ufw(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, ts TEXT NOT NULL, info TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ufw_override_seen(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, proto TEXT NOT NULL, port INTEGER NOT NULL, PRIMARY KEY(user_id,proto,port));
CREATE TABLE IF NOT EXISTS known_bad_hashes(sha256 TEXT PRIMARY KEY, label TEXT);
CREATE TABLE IF NOT EXISTS risk_history(id INTEGER PRIMARY KEY, ts TEXT NOT NULL, org_score REAL NOT NULL);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, number TEXT NOT NULL UNIQUE, ts TEXT NOT NULL, trigger_action TEXT NOT NULL,
  audit_ref TEXT NOT NULL, json_snapshot TEXT NOT NULL);
-- NEXT_TASK_26 C: one row per login session (the report is built from the audit log; this keeps the number, the risk at start and end and how it ended); open ports of every scan
CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, number TEXT NOT NULL UNIQUE, admin TEXT NOT NULL, start_audit INTEGER NOT NULL UNIQUE, end_audit INTEGER, start_ts TEXT NOT NULL, end_ts TEXT,
  end_how TEXT NOT NULL DEFAULT '', risk_start REAL, risk_end REAL, pc_start TEXT NOT NULL DEFAULT '', pc_end TEXT NOT NULL DEFAULT '', migrated INTEGER NOT NULL DEFAULT 0, created_ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scan_history(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ts TEXT NOT NULL, ports TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pc_services(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, ts TEXT NOT NULL, units TEXT NOT NULL, files TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
-- Increment 3: one SSH key pair per PC (inside the encrypted DB) and the pinned host key fingerprint
-- Increment 4: one device key per enrolled Agent (inside the encrypted DB, S-18)
CREATE TABLE IF NOT EXISTS devices(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, device_id TEXT NOT NULL UNIQUE, device_key TEXT NOT NULL,
  enrolled_at TEXT NOT NULL, host TEXT, os TEXT, agent TEXT);
CREATE TABLE IF NOT EXISTS pc_ssh(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, private_key TEXT NOT NULL, public_key TEXT NOT NULL, host_key TEXT, host_key_pinned_at TEXT);
)SQL", err)) return false;
    // migrations for databases created by earlier increments
    sqlite3_stmt* st = nullptr; bool has = sqlite3_prepare_v2(db_, "SELECT alert_uid FROM alerts LIMIT 0", -1, &st, nullptr) == SQLITE_OK; if (st) sqlite3_finalize(st);
    if (!has && !exec("ALTER TABLE alerts ADD COLUMN alert_uid TEXT", err)) return false;
    st = nullptr; has = sqlite3_prepare_v2(db_, "SELECT unreported FROM ports LIMIT 0", -1, &st, nullptr) == SQLITE_OK; if (st) sqlite3_finalize(st);        // Increment 7 step 2: an open port the Agent did not report
    if (!has && !exec("ALTER TABLE ports ADD COLUMN unreported INTEGER NOT NULL DEFAULT 0", err)) return false;
    if (!exec("INSERT OR IGNORE INTO blocked_ports(user_id,proto,port,since) SELECT user_id,proto,port,seen_at FROM ports WHERE admin_closed=1", err)) return false;      // NEXT_TASK_9: databases from before this table keep what they had blocked
    st = nullptr; has = sqlite3_prepare_v2(db_, "SELECT source FROM known_bad_hashes LIMIT 0", -1, &st, nullptr) == SQLITE_OK; if (st) sqlite3_finalize(st);     // Increment 7: where an entry came from, and when it was added
    if (!has && (!exec("ALTER TABLE known_bad_hashes ADD COLUMN source TEXT", err) || !exec("ALTER TABLE known_bad_hashes ADD COLUMN added_at TEXT", err))) return false;
    st = nullptr; has = sqlite3_prepare_v2(db_, "SELECT pc_user FROM users LIMIT 0", -1, &st, nullptr) == SQLITE_OK; if (st) sqlite3_finalize(st);     // Increment 6b: the account name on the user's PC
    if (!has && !exec("ALTER TABLE users ADD COLUMN pc_user TEXT", err)) return false;
    return exec("CREATE UNIQUE INDEX IF NOT EXISTS alerts_uid ON alerts(alert_uid)", err);
}
bool Database::wipeOperationalData(std::string* err) {
    // users cascades to enrollment_tokens, ports, perm_findings, alerts, changes.
    return exec("BEGIN; DELETE FROM users; DELETE FROM known_bad_hashes; DELETE FROM risk_history; DELETE FROM reports; INSERT OR REPLACE INTO meta(key,value) SELECT 'sessions_floor', CAST(COALESCE(MAX(id),0) AS TEXT) FROM audit_log WHERE action='login_success'; DELETE FROM sessions WHERE start_audit < (SELECT CAST(value AS INTEGER) FROM meta WHERE key='sessions_floor'); COMMIT;", err);
}
bool Database::rekey(const std::string& key, std::string* err) {
    if (!db_) { if (err) *err = "database not open"; return false; }
#ifdef CC_SQLCIPHER
    std::string hexKey = "x'" + toHex(key) + "'"; int rc = sqlite3_rekey(db_, hexKey.c_str(), (int)hexKey.size()); wipe(hexKey);
    if (rc != SQLITE_OK) { if (err) *err = sqlite3_errmsg(db_); return false; }
#else
    (void)key;
#endif
    return true;
}
bool Database::exportTo(const std::string& path, const std::string& key, std::string* err) {
    if (!db_) { if (err) *err = "database not open"; return false; }
#ifdef CC_SQLCIPHER
    std::string q; for (char c : path) { if (c == '\'') q += "''"; else q += c; }
    std::string hexKey = toHex(key); remove(path.c_str());
    bool ok = exec("ATTACH DATABASE '" + q + "' AS newdb KEY \"x'" + hexKey + "'\"", err); wipe(hexKey);
    if (ok) ok = exec("SELECT sqlcipher_export('newdb')", err);
    std::string e2; exec("DETACH DATABASE newdb", &e2);
    if (!ok) { remove(path.c_str()); return false; }
    int fd = ::open(path.c_str(), O_RDONLY); if (fd >= 0) { fsync(fd); ::close(fd); } chmod(path.c_str(), 0600);
    return true;
#else
    (void)path; (void)key; if (err) *err = "needs SQLCipher"; return false;
#endif
}
std::string Database::getMeta(const std::string& k) const {
    sqlite3_stmt* s; std::string v;
    if (sqlite3_prepare_v2(db_, "SELECT value FROM meta WHERE key=?", -1, &s, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(s, 1, k.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(s) == SQLITE_ROW) v = (const char*)sqlite3_column_text(s, 0);
    }
    sqlite3_finalize(s); return v;
}
bool Database::setMeta(const std::string& k, const std::string& v) {
    sqlite3_stmt* s; if (sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", -1, &s, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(s, 1, k.c_str(), -1, SQLITE_TRANSIENT); sqlite3_bind_text(s, 2, v.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); return ok;
}
}
