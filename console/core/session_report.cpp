#include "session_report.h"
#include "risk_service.h"
#include "sqlhelp.h"
#include "timeutil.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cstdio>
#include <map>
#include <regex>
#include <set>
namespace cc {
using json = nlohmann::json;
namespace {
bool isPrelude(const std::string& a) { static const std::set<std::string> s = {"otp_issued", "otp_failed", "otp_wrong", "password_ok", "backup_code_used", "backup_code_failed", "login_failed", "lockout"}; return s.count(a) > 0; }
bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }
bool has(const std::string& s, const char* p) { return s.find(p) != std::string::npos; }
std::string howFromLogout(const std::string& d) { return has(d, "idle") ? "Idle timeout" : has(d, "closed") ? "Console closed" : "Signed out"; }
std::string dateOf(const std::string& ts) { return ts.substr(0, 10); }
std::string clockOf(const std::string& ts) { return ts.size() >= 19 ? ts.substr(11, 8) : ts; }
std::string niceTs(const std::string& ts) { return ts.size() >= 19 ? ts.substr(0, 10) + " " + ts.substr(11, 8) : ts; }
long long epoch(const std::string& ts) { struct tm t{}; if (ts.size() < 19 || !strptime(ts.c_str(), "%Y-%m-%dT%H:%M:%S", &t)) return 0; return (long long)timegm(&t); }
std::string durText(long long s) { if (s < 0) s = 0; char b[48]; if (s >= 3600) snprintf(b, sizeof b, "%lld h %02lld min %02lld s", s / 3600, (s % 3600) / 60, s % 60); else snprintf(b, sizeof b, "%lld min %02lld s", s / 60, s % 60); return b; }
std::string levelOf(double s) { return levelFor((int)(s + 0.5)); }
std::string num0(double v) { char b[32]; snprintf(b, sizeof b, "%.0f", v); return b; }
}
std::vector<SessionSpan> findSessionSpans(const std::vector<AuditEntry>& e, bool lastMayBeOpen) {
    std::vector<size_t> logins; for (size_t i = 0; i < e.size(); i++) if (e[i].action == "login_success") logins.push_back(i);
    std::vector<SessionSpan> out;
    for (size_t k = 0; k < logins.size(); k++) {
        SessionSpan sp; sp.loginIdx = logins[k]; const size_t next = k + 1 < logins.size() ? logins[k + 1] : e.size(); bool found = false;
        for (size_t i = logins[k] + 1; i < next; i++) if (e[i].action == "logout") { sp.endIdx = i; sp.hasEnd = true; sp.how = howFromLogout(e[i].details); found = true; break; }
        if (!found && k + 1 == logins.size() && lastMayBeOpen) { sp.hasEnd = false; sp.endIdx = e.size() - 1; sp.how = "In progress"; }
        else if (!found) { size_t last = logins[k]; for (size_t i = logins[k] + 1; i < next; i++) if (!isPrelude(e[i].action)) last = i; sp.endIdx = last; sp.hasEnd = true; sp.how = "unexpected"; }
        out.push_back(sp);
    }
    return out;
}
std::string sessionCategory(const AuditEntry& e) {
    const std::string& a = e.action; const std::string& d = e.details;
    if (a == "login_success" || a == "logout" || startsWith(a, "otp_") || startsWith(a, "password_") || startsWith(a, "backup_code") || a == "forced_password_reset" || startsWith(a, "email_change") || a == "email_changed" || startsWith(a, "recovery_") || a == "setup_complete") return "Sign-in";
    if (startsWith(a, "scan_") || a == "crosscheck_unreported") return "Scan";
    if (a == "change_applied" || a == "change_rolled_back") return has(d, "port") ? "Port" : "Permission";
    if (startsWith(a, "close_and_stop") || startsWith(a, "program_stop") || a == "ufw_override_attempt") return "Port";
    if (a == "acl_changed" || a == "acl_undone" || a == "acl_read") return "Folder access";
    if (a == "permissions_checked" || a == "list_findings" || a == "services_checked" || a == "list_services" || startsWith(a, "host_key")) return "Permission";
    if (startsWith(a, "malware") || a == "alerts_acknowledged" || startsWith(a, "file_") || a == "hashlist_pushed" || a == "hashlist_updated") return "Malware";
    if (a == "user_isolated" || a == "user_released" || startsWith(a, "isolation_")) return "Isolation";
    if (startsWith(a, "user_") || startsWith(a, "enroll") || startsWith(a, "agent_") || a == "token_created" || a == "ip_changed") return "User/PC";
    if (startsWith(a, "audit_")) return "Audit";
    if (startsWith(a, "report_")) return "Reports";
    if (a == "settings_changed" || a == "admin_renamed" || startsWith(a, "admin_rename") || startsWith(a, "backup_") || a == "organization_reset" || a == "reset" || a == "reset_refused" || startsWith(a, "test_email")) return "Settings";
    return "System";
}
std::string sessionWhat(const AuditEntry& e) {
    const std::string& a = e.action;
    // sign-in events: fixed words only, never the stored details (nothing secret is logged there, but the report must not depend on that)
    static const std::map<std::string, std::string> fixed = {
        {"login_success", "Signed in (password + e-mail code)"}, {"otp_issued", "A one-time e-mail code was sent"}, {"otp_wrong", "A wrong one-time code was entered"}, {"otp_failed", "The e-mail code could not be sent"},
        {"password_ok", "Password accepted"}, {"password_changed", "The admin password was changed"}, {"password_change_failed", "A password change failed"}, {"password_change_refused", "A password change was refused"},
        {"backup_code_used", "A recovery code was used to sign in"}, {"backup_code_failed", "A wrong recovery code was entered"}, {"password_reset_by_recovery", "The password was reset with a recovery code"}, {"forced_password_reset", "A password reset was forced"}};
    auto f = fixed.find(a); if (f != fixed.end()) return f->second;
    if (a == "logout") return "Signed out (" + std::string(has(e.details, "idle") ? "idle timeout" : has(e.details, "closed") ? "Console closed" : "by the admin") + ")";
    if (a == "token_created") return "An enrollment token was created (the token is never recorded)";
    std::string t = actionTitle(a); std::string d = e.details; if (d.empty()) return t; if (d.size() > 260) d = d.substr(0, 257) + "...";
    return t + ": " + d;
}
std::string SessionReports::fileName(const std::string& number, const std::string& isoDate) { std::string n, d; for (char c : number) if (isalnum((unsigned char)c) || c == '-') n += c; for (char c : isoDate) if (isdigit((unsigned char)c) || c == '-') d += c; return "CyberChowki_Session_" + n + "_" + d.substr(0, 10) + ".pdf"; }
std::string SessionReports::backupTable() const { Stmt s(db_.handle(), "SELECT value FROM meta WHERE key='sessions_migration_backup'"); return s.row() ? s.str(0) : ""; }
static std::string pcJson() { return ""; }
static std::string pcSnapshot(Database& db, const OrgRisk& r) {
    json j = json::object(); for (auto& u : r.users) { std::string top; std::vector<std::pair<int, std::string>> f; for (auto& x : u.risk.factors) f.push_back({x.second, x.first}); std::sort(f.rbegin(), f.rend()); for (size_t i = 0; i < f.size() && i < 3; i++) top += (i ? ", " : "") + f[i].second + " (" + std::to_string(f[i].first) + ")"; j[u.name] = {{"s", u.risk.score}, {"g", u.group}, {"f", top}}; }
    (void)db; return j.dump();
}
static double riskAt(Database& db, const std::string& ts) { Stmt s(db.handle(), "SELECT org_score FROM risk_history WHERE ts<=? ORDER BY ts DESC, id DESC LIMIT 1"); s.text(1, ts); return s.row() ? s.dbl(0) : -1; }
void SessionReports::sync(bool lastIsOpen) {
    auto entries = audit_.all(); auto spans = findSessionSpans(entries, lastIsOpen);
    { long long floorId = 0; { Stmt f(db_.handle(), "SELECT value FROM meta WHERE key='sessions_floor'"); if (f.row()) floorId = atoll(f.str(0).c_str()); }          // an organisation reset removed the reports of earlier sessions: they are not made again
      if (floorId > 0) spans.erase(std::remove_if(spans.begin(), spans.end(), [&](const SessionSpan& sp) { return entries[sp.loginIdx].id < floorId; }), spans.end()); }
    std::map<long long, long long> have; std::map<long long, bool> ended; long long nRows = 0; { Stmt s(db_.handle(), "SELECT start_audit,id,end_audit IS NOT NULL FROM sessions"); while (s.row()) { have[s.i64(0)] = s.i64(1); ended[s.i64(0)] = s.i64(2) != 0; nRows++; } }
    bool work = false; for (auto& sp : spans) { const long long sid = entries[sp.loginIdx].id; if (!have.count(sid) || (sp.hasEnd && !ended[sid])) work = true; }
    bool needBackup = false; if (nRows == 0 && !spans.empty()) { Stmt c(db_.handle(), "SELECT COUNT(*) FROM reports"); needBackup = c.row() && c.i64(0) > 0 && spans.size() > (lastIsOpen ? 1u : 0u); }
    if (!work) return;
    std::string err; if (!db_.exec("BEGIN", &err)) return;            // one transaction for the whole migration; never touches the audit log
    bool ok = true; const std::string now = isoTime(clock_());
    if (needBackup) {
        std::string name = "reports_backup_" + now.substr(0, 4) + now.substr(5, 2) + now.substr(8, 2);
        ok = db_.exec("CREATE TABLE IF NOT EXISTS " + name + " AS SELECT * FROM reports");
        if (ok) { Stmt m(db_.handle(), "INSERT OR REPLACE INTO meta(key,value) VALUES('sessions_migration_backup',?)"); m.text(1, name); ok = m.done(); }
    }
    OrgRisk cur; bool curDone = false;
    for (size_t k = 0; ok && k < spans.size(); k++) {
        auto& sp = spans[k]; const AuditEntry& L = entries[sp.loginIdx]; const AuditEntry& E = entries[sp.endIdx]; const bool isOpenNow = !sp.hasEnd;
        std::string how = sp.how == "unexpected" ? "unexpected" : sp.how;
        auto it = have.find(L.id);
        if (it == have.end()) {
            const bool live = isOpenNow && k + 1 == spans.size(); std::string year = L.ts.substr(0, 4);
            long long n = 0; { Stmt c(db_.handle(), "SELECT (SELECT COUNT(*) FROM reports WHERE number LIKE ?) + (SELECT COUNT(*) FROM sessions WHERE number LIKE ?)"); c.text(1, "CC-" + year + "-%").text(2, "CC-" + year + "-%"); if (c.row()) n = c.i64(0); } n++;
            char num[40]; snprintf(num, sizeof num, "CC-%s-%04lld", year.c_str(), n);
            double rs = -1; std::string pcs; if (live) { if (!curDone) { cur = computeOrgRisk(db_); curDone = true; } rs = cur.orgScore; pcs = pcSnapshot(db_, cur); } else rs = riskAt(db_, L.ts);
            Stmt i(db_.handle(), "INSERT INTO sessions(number,admin,start_audit,start_ts,risk_start,pc_start,migrated,created_ts) VALUES(?,?,?,?,?,?,?,?)");
            i.text(1, num).text(2, L.actor).num(3, L.id).text(4, L.ts); if (rs >= 0) i.real(5, rs); else i.null(5); i.text(6, pcs).num(7, live ? 0 : 1).text(8, now); ok = i.done();
            have[L.id] = 0; { Stmt g(db_.handle(), "SELECT id FROM sessions WHERE start_audit=?"); g.num(1, L.id); if (g.row()) have[L.id] = g.i64(0); }
            it = have.find(L.id);
        }
        if (!ok) break;
        if (!isOpenNow) {
            std::string endHow = how; bool mig = false; { Stmt g(db_.handle(), "SELECT migrated FROM sessions WHERE id=?"); g.num(1, it->second); mig = g.row() && g.i64(0) != 0; }
            if (how == "unexpected") endHow = mig ? "Ended: unknown" : "Ended: unexpectedly (Console closed without signing out)";
            Stmt u(db_.handle(), "UPDATE sessions SET end_audit=?, end_ts=?, end_how=?, risk_end=COALESCE(risk_end,?) WHERE id=?"); const double re = riskAt(db_, E.ts); u.num(1, E.id).text(2, E.ts).text(3, endHow); if (re >= 0) u.real(4, re); else u.null(4); u.num(5, it->second); ok = u.done();
        }
    }
    if (ok) db_.exec("COMMIT"); else db_.exec("ROLLBACK");
}
void SessionReports::closeCurrent() {
    OrgRisk r = computeOrgRisk(db_); Stmt u(db_.handle(), "UPDATE sessions SET risk_end=?, pc_end=? WHERE id=(SELECT MAX(id) FROM sessions WHERE end_audit IS NULL)"); u.real(1, r.orgScore).text(2, pcSnapshot(db_, r)); u.done();
}
static SessionRec readRow(Stmt& s) { SessionRec r; r.id = s.i64(0); r.number = s.str(1); r.admin = s.str(2); r.startAudit = s.i64(3); r.endAudit = s.i64(4); r.startTs = s.str(5); r.endTs = s.str(6); r.endHow = s.str(7); r.riskStart = s.dbl(8) ; r.riskEnd = s.dbl(9); r.pcStart = s.str(10); r.pcEnd = s.str(11); r.migrated = s.i64(12) != 0; return r; }
static const char* kCols = "id,number,admin,start_audit,COALESCE(end_audit,0),start_ts,COALESCE(end_ts,''),end_how,COALESCE(risk_start,-1),COALESCE(risk_end,-1),pc_start,pc_end,migrated";
std::vector<SessionListItem> SessionReports::list() const {
    std::vector<SessionListItem> v; { Stmt s(db_.handle(), (std::string("SELECT ") + kCols + " FROM sessions ORDER BY start_audit DESC").c_str()); while (s.row()) { SessionListItem it; it.rec = readRow(s); v.push_back(it); } }
    for (auto& it : v) { Stmt c(db_.handle(), "SELECT COUNT(*) FROM audit_log WHERE id>=? AND id<=? AND action NOT IN ('login_success','logout')"); c.num(1, it.rec.startAudit).num(2, it.rec.endAudit ? it.rec.endAudit : (1LL << 60)); it.actions = c.row() ? (int)c.i64(0) : 0; }
    return v;
}
bool SessionReports::find(long long id, SessionRec& out) const { Stmt s(db_.handle(), (std::string("SELECT ") + kCols + " FROM sessions WHERE id=?").c_str()); s.num(1, id); if (!s.row()) return false; out = readRow(s); return true; }

// ---------------------------------------------------------------- the report text
static const char* kTh = " style=\"background-color:#e8edf5;border:1px solid #b8c2d4;padding:3px\"";
static const char* kTd = " style=\"border:1px solid #cfd6e2;padding:3px\"";
static std::string cell(const std::string& v, const std::string& extra = "") { return std::string("<td") + kTd + extra + ">" + htmlEscape(v) + "</td>"; }
static std::string head(std::initializer_list<const char*> h) { std::string o = "<tr>"; for (auto x : h) o += std::string("<th") + kTh + ">" + x + "</th>"; return o + "</tr>"; }
static std::string lvlCell(const std::string& l) { const char* c = l == "High" ? "#b3261e" : l == "Medium" ? "#b26a00" : "#1b7f3b"; return cell(l, std::string(" ") + "bgcolor=\"\"").substr(0, 0) + std::string("<td") + kTd + "><span style=\"color:" + c + ";font-weight:bold\">" + htmlEscape(l) + "</span></td>"; }
std::string SessionReports::html(long long id, const ReportContext& ctx) const {
    SessionRec r; if (!find(id, r)) return "<html><body><p>This session report could not be found.</p></body></html>";
    auto all = audit_.all(); std::vector<AuditEntry> ev; for (auto& e : all) if (e.id >= r.startAudit && (r.endAudit == 0 || e.id <= r.endAudit)) ev.push_back(e);
    const bool open = r.open(); std::string endTs = open ? isoTime(clock_()) : r.endTs; const long long dur = epoch(endTs) - epoch(r.startTs);
    OrgRisk now = computeOrgRisk(db_); const double riskEnd = open ? now.orgScore : r.riskEnd;
    std::map<std::string, int> byCat; int actions = 0; for (auto& e : ev) { if (e.action == "login_success" || e.action == "logout") continue; byCat[sessionCategory(e)]++; actions++; }
    std::string h = std::string("<html><body style=\"font-family:'DejaVu Sans',Arial,sans-serif;font-size:") + std::to_string(ctx.fontPx) + "px;color:#12305c\">";
    h += "<table width=\"100%\"><tr><td><span style=\"font-size:20px;font-weight:bold;color:#12305c\">Cyber Chowki Session Report</span></td><td align=\"right\"><b>" + htmlEscape(r.number) + "</b><br/><span style=\"color:#b3261e;font-weight:bold\">Confidential - Internal use only</span></td></tr></table>";
    h += "<p style=\"color:#555\">" + htmlEscape(ctx.consoleName) + "</p>";
    // 2. session table
    const std::string howText = open ? "In progress" : r.endHow;
    h += "<p><b>1. Session</b></p><table width=\"100%\" cellspacing=\"0\">";
    auto kv = [&](const std::string& k, const std::string& v) { h += "<tr><td" + std::string(kTd) + " width=\"28%\"><b>" + htmlEscape(k) + "</b></td>" + cell(v) + "</tr>"; };
    kv("Admin", r.admin); kv("Signed in (UTC)", niceTs(r.startTs)); kv("Signed out (UTC)", open ? "Still signed in" : niceTs(r.endTs)); kv("Duration", durText(dur)); kv("How the session ended", howText);
    kv("Console version", "Cyber Chowki v1.0"); kv("Sign-in method", "password + e-mail code"); h += "</table>";
    // 3. executive summary
    std::string types; for (auto& c : byCat) types += (types.empty() ? "" : ", ") + std::to_string(c.second) + " " + c.first;
    int malwareEv = 0, iso = 0; for (auto& e : ev) { if (e.action == "malware_alert") malwareEv++; if (e.action == "user_isolated") iso++; }
    std::string sum;
    if (actions == 0) sum = "No actions were taken in this session. ";
    else sum = "The admin " + r.admin + " took " + std::to_string(actions) + " action" + (actions == 1 ? "" : "s") + " (" + types + "). ";
    if (r.riskStart >= 0 && riskEnd >= 0) sum += "Risk moved from " + num0(r.riskStart) + " to " + num0(riskEnd) + " (" + levelOf(r.riskStart) + " to " + levelOf(riskEnd) + "). "; else if (riskEnd >= 0) sum += "Risk at the end was " + num0(riskEnd) + " (" + levelOf(riskEnd) + "); the value at the start was not recorded. ";
    sum += std::to_string(malwareEv) + " malware event" + (malwareEv == 1 ? "" : "s") + " and " + std::to_string(iso) + " PC isolation" + (iso == 1 ? "" : "s") + ". ";
    sum += ctx.auditOk ? "The audit chain verified OK when this report was created." : "WARNING: the audit chain did NOT verify when this report was created.";
    h += "<p><b>2. Executive summary</b></p><p>" + htmlEscape(sum) + "</p>";
    // 4. timeline
    std::map<std::string, std::string> undoOf; for (auto& e : ev) if (e.action == "change_rolled_back" || e.action == "acl_undone") { std::smatch m; static const std::regex cid("c-[0-9]{4,}"); if (std::regex_search(e.details, m, cid)) undoOf[std::to_string(e.id)] = m.str(); }
    h += "<p><b>3. Activity timeline</b></p>";
    if (actions == 0) h += "<p>No actions were taken in this session.</p>";
    h += "<table width=\"100%\" cellspacing=\"0\">" + head({"Time (UTC)", "Category", "What was done", "Result", "Audit #"});
    for (auto& e : ev) {
        std::string what = sessionWhat(e), res = "OK"; const std::string& a = e.action;
        if (has(a, "fail") || has(a, "refused") || has(a, "wrong") || has(a, "aborted") || has(a, "mismatch") || has(a, "cancelled") || has(a, "blocked")) res = "failed"; else if (a == "change_rolled_back" || a == "acl_undone") res = "undone";
        auto u = undoOf.find(std::to_string(e.id)); if (u != undoOf.end()) what += " (Undo of " + u->second + ")";
        h += "<tr>" + cell(clockOf(e.ts)) + cell(sessionCategory(e)) + cell(what) + cell(res) + cell(std::to_string(e.id)) + "</tr>";
    }
    h += "</table>";
    // 5. changes made
    const std::string t0 = r.startTs, t1 = open ? "9999" : r.endTs;
    h += "<p><b>4. Changes made to PCs</b></p>"; { Stmt s(db_.handle(), "SELECT u.name,u.ip,c.change_id,c.key,COALESCE(c.previous_value,''),COALESCE(c.new_value,''),c.rolled_back,c.ts FROM changes c JOIN users u ON u.id=c.user_id WHERE c.ts>=? AND c.ts<=? ORDER BY c.ts, c.id"); s.text(1, t0).text(2, t1);
        std::string rows; std::set<std::string> undoneInSession; for (auto& kvp : undoOf) undoneInSession.insert(kvp.second);
        while (s.row()) { const std::string cid = s.str(2); std::string st = s.i64(6) ? (undoneInSession.count(cid) ? "undone in this session" : "undone later") : "kept"; rows += "<tr>" + cell(s.str(0) + " (" + s.str(1) + ")") + cell(cid) + cell(s.str(3)) + cell(s.str(4).empty() ? "-" : s.str(4)) + cell(s.str(5).empty() ? "-" : s.str(5)) + cell(st) + "</tr>"; }
        if (rows.empty()) h += "<p>No change was made to a PC in this session.</p>"; else h += "<table width=\"100%\" cellspacing=\"0\">" + head({"PC", "Change", "What", "Previous value", "New value", "State"}) + rows + "</table>"; }
    // 6. scans
    h += "<p><b>5. Network scans</b></p>"; { std::string rows; std::map<long long, std::string> prevPorts;
        Stmt s(db_.handle(), "SELECT h.user_id,u.name,u.ip,h.ts,h.ports,(SELECT p.ports FROM scan_history p WHERE p.user_id=h.user_id AND p.id<h.id ORDER BY p.id DESC LIMIT 1),h.id FROM scan_history h JOIN users u ON u.id=h.user_id WHERE h.ts>=? AND h.ts<=? ORDER BY h.id"); s.text(1, t0).text(2, t1);
        auto lines = [](const std::string& t) { std::set<std::string> v; size_t p = 0; while (p <= t.size() && !t.empty()) { size_t q = t.find('\n', p); if (q == std::string::npos) q = t.size(); if (q > p) v.insert(t.substr(p, q - p)); p = q + 1; } return v; };
        while (s.row()) { auto cur = lines(s.str(4)); std::string pv = s.str(5); auto prev = lines(pv); std::string ports, cmp; for (auto& x : cur) ports += (ports.empty() ? "" : ", ") + x; if (ports.empty()) ports = "none open";
            bool hadPrev = !pv.empty() || true; Stmt c(db_.handle(), "SELECT COUNT(*) FROM scan_history WHERE user_id=? AND id<?"); c.num(1, s.i64(0)).num(2, s.i64(6)); hadPrev = c.row() && c.i64(0) > 0;
            if (!hadPrev) cmp = "first scan of this PC"; else { std::string nw, gone; for (auto& x : cur) if (!prev.count(x)) nw += (nw.empty() ? "" : ", ") + x; for (auto& x : prev) if (!cur.count(x)) gone += (gone.empty() ? "" : ", ") + x; cmp = nw.empty() && gone.empty() ? "same as the previous scan" : (nw.empty() ? "" : "new: " + nw) + (nw.empty() || gone.empty() ? "" : "; ") + (gone.empty() ? "" : "no longer open: " + gone); }
            rows += "<tr>" + cell(s.str(1) + " (" + s.str(2) + ")") + cell(clockOf(s.str(3))) + cell(ports) + cell(cmp) + "</tr>"; }
        if (rows.empty()) h += "<p>No network scan finished in this session.</p>"; else h += "<table width=\"100%\" cellspacing=\"0\">" + head({"PC", "Time (UTC)", "Open ports found", "Compared with the previous scan"}) + rows + "</table>"; }
    // 7. malware
    h += "<p><b>6. Malware events</b></p>"; { Stmt s(db_.handle(), "SELECT a.created_at,u.name,a.path,a.sha256,COALESCE(a.reason,''),a.status FROM alerts a JOIN users u ON u.id=a.user_id WHERE a.created_at>=? AND a.created_at<=? ORDER BY a.created_at, a.id"); s.text(1, t0).text(2, t1); std::string rows;
        static const std::map<std::string, std::string> act = {{"active", "none yet"}, {"acknowledged", "acknowledged"}, {"quarantined", "quarantined"}, {"deleted", "deleted"}, {"file_removed", "file already removed"}, {"restored", "restored"}};
        while (s.row()) { auto a = act.find(s.str(5)); rows += "<tr>" + cell(clockOf(s.str(0))) + cell(s.str(1)) + cell(s.str(2)) + cell(s.str(3).substr(0, 16) + "...") + cell(s.str(4)) + cell(a != act.end() ? a->second : s.str(5)) + "</tr>"; }
        if (rows.empty()) h += "<p>No malware alert was raised in this session.</p>"; else h += "<table width=\"100%\" cellspacing=\"0\">" + head({"Time (UTC)", "PC", "File path", "Hash (start)", "Reason", "Action taken"}) + rows + "</table>"; }
    // 8. risk
    h += "<p><b>7. Risk</b></p>"; { json ps = json::parse(r.pcStart, nullptr, false), pe = open ? json::parse(pcSnapshot(db_, now), nullptr, false) : json::parse(r.pcEnd, nullptr, false);
        if (!pe.is_object()) pe = json::parse(pcSnapshot(db_, now), nullptr, false);
        const bool endIsNow = open || !json::parse(r.pcEnd, nullptr, false).is_object();
        h += "<p>Organisation risk at the start: " + (r.riskStart >= 0 ? num0(r.riskStart) + " (" + levelOf(r.riskStart) + ")" : std::string("not recorded")) + "; at the end: " + (riskEnd >= 0 ? num0(riskEnd) + " (" + levelOf(riskEnd) + ")" : std::string("not recorded")) + ".</p>";
        std::string rows; if (pe.is_object()) for (auto it = pe.begin(); it != pe.end(); ++it) { std::string st = ps.is_object() && ps.contains(it.key()) ? std::to_string(ps[it.key()].value("s", 0)) : ps.is_object() ? "added during the session" : "not recorded"; const int en = it.value().value("s", 0); rows += "<tr>" + cell(it.key()) + cell(it.value().value("g", "")) + cell(st) + cell(std::to_string(en)) + lvlCell(levelOf(en)) + cell(it.value().value("f", "") .empty() ? "-" : it.value().value("f", "")) + "</tr>"; }
        if (rows.empty()) h += "<p>No monitored PC.</p>"; else h += "<table width=\"100%\" cellspacing=\"0\">" + head({"PC", "Group", "Risk at start", "Risk at end", "Level", "Top risk factors at the end"}) + rows + "</table>";
        if (endIsNow && !open) h += "<p style=\"color:#555\">The values at the end are the current ones (this session ended without a saved end snapshot).</p>";
        std::map<std::string, std::pair<int, int>> g; if (pe.is_object()) for (auto it = pe.begin(); it != pe.end(); ++it) { auto& x = g[it.value().value("g", "")]; x.first += it.value().value("s", 0); x.second++; }
        if (!g.empty()) { std::string gr; for (auto& x : g) gr += "<tr>" + cell(x.first) + cell(std::to_string(x.second.second)) + cell(num0((double)x.second.first / x.second.second)) + "</tr>"; h += "<p><b>Group risk (at the end)</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"Group", "PCs", "Average risk"}) + gr + "</table>"; } }
    // 9. audit integrity
    h += "<p><b>8. Audit integrity</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"", "Audit #", "Entry hash"});
    if (!ev.empty()) { h += "<tr>" + cell("First entry of the session") + cell(std::to_string(ev.front().id)) + cell(ev.front().hash) + "</tr><tr>" + cell("Last entry of the session") + cell(std::to_string(ev.back().id)) + cell(ev.back().hash) + "</tr>"; }
    h += "</table><p>" + htmlEscape(ctx.auditStatus) + "</p>";
    if (r.migrated) { std::string bk = backupTable(); h += "<p style=\"color:#555\">This report was built afterwards from the audit log (migration to session reports)." + (bk.empty() ? std::string() : " The old reports table was copied first to the table " + htmlEscape(bk) + ".") + "</p>"; }
    h += "<p style=\"color:#555;font-size:" + std::to_string(std::max(8, ctx.fontPx - 2)) + "px\">Report generated by Cyber Chowki v1.0, Air University CY104. " + (open ? "This session is in progress: the report shows everything up to now." : "") + "</p></body></html>";
    (void)pcJson; (void)dateOf; return h;
}
}
