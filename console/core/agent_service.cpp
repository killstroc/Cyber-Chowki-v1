#include "agent_service.h"
#include <set>
#include "crypto_util.h"
#include "protocol.h"
#include "scanner.h"
#include "sqlhelp.h"
#include "timeutil.h"
#include "validation.h"
namespace cc {
using ca::json;
static std::string newUuid() {                                                // random (version 4) UUID
    std::string h = randomHex(16); h[12] = '4'; h[16] = "89ab"[std::string("0123456789abcdef").find(h[16]) % 4];
    return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" + h.substr(16, 4) + "-" + h.substr(20, 12);
}
std::string AgentService::nameOf(long long id) const { UserRow u; return org_.users().find(id, u) ? u.name + " (" + u.ip + ")" : "unknown PC"; }
void AgentService::setStatus(long long id, const char* st) { Stmt s(db_.handle(), "UPDATE users SET status=?, last_seen=? WHERE id=?"); s.text(1, st).text(2, isoTime(clock_())).num(3, id); s.done(); }

EnrollResult AgentService::enroll(const std::string& token, const std::string& host, const std::string& os, const std::string& peerIp) {
    EnrollResult r; long long uid = 0;
    if (token.size() != 64 || !org_.users().consumeToken(token, &uid)) { authFailed(peerIp, "enrollment refused (unknown, expired or already used token)"); r.error = "enrollment refused"; return r; }
    UserRow u; if (!org_.users().find(uid, u)) { r.error = "enrollment refused"; return r; }
    double before = org_.risk().orgScore;
    r.deviceId = newUuid(); r.deviceKey = randomHex(32);                                   // 256-bit device key
    { Stmt d(db_.handle(), "DELETE FROM devices WHERE user_id=?"); d.num(1, uid); d.done(); }
    Stmt i(db_.handle(), "INSERT INTO devices(user_id,device_id,device_key,enrolled_at,host,os,agent) VALUES(?,?,?,?,?,?,'')");
    i.num(1, uid).text(2, r.deviceId).text(3, r.deviceKey).text(4, isoTime(clock_())).text(5, host.substr(0, 64)).text(6, os.substr(0, 64));
    if (!i.done()) { r.error = "could not store the device"; return r; }
    { Stmt s(db_.handle(), "UPDATE users SET device_id=?, status='online', last_seen=? WHERE id=?"); s.text(1, r.deviceId).text(2, isoTime(clock_())).num(3, uid); s.done(); }
    r.ok = true; r.userId = uid;
    org_.record("agent_enrolled", "Agent enrolled for " + nameOf(uid) + ", device " + r.deviceId + ", host " + host.substr(0, 64) + " (token burned, device key stored encrypted, not logged)", before, true);
    return r;
}
AuthResult AgentService::authenticate(const std::string& deviceId, const std::string& nonce, const std::string& mac) {
    AuthResult r; Stmt s(db_.handle(), "SELECT user_id,device_key FROM devices WHERE device_id=?"); s.text(1, deviceId.substr(0, 64));
    if (!s.row()) { r.error = "unknown device"; return r; }
    long long uid = s.i64(0); std::string key = s.str(1);
    if (!constantTimeEq(helloMac(key, nonce, deviceId), mac)) { r.error = "bad mac"; return r; }
    r.ok = true; r.userId = uid; r.deviceKey = key; return r;
}
void AgentService::authFailed(const std::string& ip, const std::string& why) {
    auto& f = authFails_[ip]; long long now = clock_(); if (now - f.second > 60) f = {0, now}; f.first++;
    if (f.first <= 5) org_.auditOnly("agent_auth_failed", "connection from " + ip.substr(0, 45) + " refused: " + why);          // flood protection: only the first 5 per minute are written
}
void AgentService::connected(long long uid, const std::string& host, const std::string& os, const std::string& ver, const std::string& peerIp) {
    UserRow u; if (!org_.users().find(uid, u)) return; double before = org_.risk().orgScore; const bool was = u.status != "online";
    { Stmt d(db_.handle(), "UPDATE devices SET host=?, os=?, agent=? WHERE user_id=?"); d.text(1, host.substr(0, 64)).text(2, os.substr(0, 64)).text(3, ver.substr(0, 16)).num(4, uid); d.done(); }
    setStatus(uid, "online");
    if (!peerIp.empty() && peerIp != u.ip && isPrivateIPv4(peerIp)) {                    // S-11: the device id is the identity; the address follows it
        Stmt c(db_.handle(), "SELECT COUNT(*) FROM users WHERE ip=? AND id<>?"); c.text(1, peerIp).num(2, uid);
        if (c.row() && c.i64(0) == 0) { Stmt up(db_.handle(), "UPDATE users SET ip=? WHERE id=?"); up.text(1, peerIp).num(2, uid); up.done();
            Stmt k(db_.handle(), "UPDATE pc_ssh SET host_key=NULL, host_key_pinned_at=NULL WHERE user_id=?"); k.num(1, uid); k.done();             // a new address: the SSH host key must be confirmed again
            org_.record("ip_changed", "Agent of " + u.name + " connected from a new address: " + u.ip + " -> " + peerIp + " (device id unchanged; pinned SSH host key cleared)", before, false); }
    }
    if (was) org_.record("agent_online", "Agent of " + u.name + " is online (host " + host.substr(0, 64) + ", agent " + ver.substr(0, 16) + ")", before, true);
}
void AgentService::heartbeat(long long uid) {
    UserRow u; if (!org_.users().find(uid, u) || (u.status != "online" && u.status != "offline")) return;
    double before = org_.risk().orgScore; const bool was = u.status == "offline";
    Stmt s(db_.handle(), "UPDATE users SET last_seen=?, status='online' WHERE id=?"); s.text(1, isoTime(clock_())).num(2, uid); s.done();
    if (was) org_.record("agent_online", "Agent of " + u.name + " is back online (heartbeat received)", before, true);
}
std::vector<std::string> AgentService::sweepOffline() {
    std::vector<std::string> names; std::vector<long long> ids;
    { Stmt s(db_.handle(), "SELECT id,last_seen FROM users WHERE status='online' AND device_id IS NOT NULL"); while (s.row()) { long long t = parseIsoTime(s.str(1)); if (t > 0 && clock_() - t >= kOfflineAfterSeconds) ids.push_back(s.i64(0)); } }
    for (long long id : ids) { double before = org_.risk().orgScore; std::string n = nameOf(id);
        { Stmt o(db_.handle(), "UPDATE users SET status='offline' WHERE id=?"); o.num(1, id); o.done(); }         // last_seen stays: offline PCs keep their last data
        org_.record("agent_offline", "No heartbeat from " + n + " for " + std::to_string(kOfflineAfterSeconds) + " seconds: marked Offline. Its last data is kept.", before, false); names.push_back(n); }
    return names;
}

// ------------------------------------------------------------------ alerts
AgentService::AlertOutcome AgentService::onAlert(long long uid, const json& m) {
    AlertOutcome o; auto str = [&](const char* k, size_t max) { return m.contains(k) && m[k].is_string() ? m[k].get<std::string>().substr(0, max) : std::string(); };
    std::string uidText = str("alert_id", 40), path = str("path", 4096), sha = str("sha256", 64);
    if (uidText.empty() || path.empty() || sha.size() != 64) { o.error = "bad alert"; return o; }
    for (char c : sha) if (!isxdigit((unsigned char)c)) { o.error = "bad alert"; return o; }
    for (char c : uidText) if (!(isalnum((unsigned char)c) || c == '-')) { o.error = "bad alert"; return o; }
    o.alertId = uidText; { Stmt d(db_.handle(), "SELECT id FROM alerts WHERE alert_uid=?"); d.text(1, uidText); if (d.row()) { o.ok = true; o.duplicate = true; return o; } }   // already stored: just acknowledge again
    for (unsigned char c : path) if (c < 0x20) { o.error = "bad path"; return o; }
    { Stmt d(db_.handle(), "SELECT id FROM alerts WHERE user_id=? AND path=? AND sha256=? AND status IN ('active','acknowledged')"); d.num(1, uid).text(2, path).text(3, sha);       // the same file is still reported by an Agent that does not de-duplicate (or after a lost acknowledgement): it is already open
      if (d.row()) { o.ok = true; o.duplicate = true; return o; } }
    double before = org_.risk().orgScore;
    long long size = m.contains("size") && m["size"].is_number_integer() ? m["size"].get<long long>() : 0; double ent = m.contains("entropy") && m["entropy"].is_number() ? m["entropy"].get<double>() : 0;
    Stmt i(db_.handle(), "INSERT INTO alerts(user_id,path,sha256,size,filetype,entropy,reason,status,created_at,alert_uid) VALUES(?,?,?,?,?,?,?,'active',?,?)");
    i.num(1, uid).text(2, path).text(3, sha).num(4, size).text(5, str("filetype", 16)).real(6, ent).text(7, str("reason", 400)).text(8, isoTime(clock_())).text(9, uidText);
    if (!i.done()) { o.error = "could not store the alert"; return o; }
    o.ok = true;
    org_.record("malware_alert", "Suspicious file on " + nameOf(uid) + ": " + path + " (sha256 " + sha + ", " + str("filetype", 16) + ", " + str("reason", 400) + "). Metadata only; the file content was not sent.", before, true);
    return o;
}
std::vector<AlertRow> AgentService::alerts(long long uid, bool onlyOpen) const {
    std::vector<AlertRow> v; std::string q = "SELECT a.id,a.user_id,u.name,a.path,a.sha256,COALESCE(a.filetype,''),COALESCE(a.reason,''),a.status,COALESCE(a.quarantine_id,''),a.created_at,COALESCE(a.size,0),COALESCE(a.entropy,0) FROM alerts a JOIN users u ON u.id=a.user_id";
    q += " WHERE (?1=0 OR a.user_id=?1)"; if (onlyOpen) q += " AND a.status IN ('active','acknowledged','quarantined')"; q += " ORDER BY a.id DESC";
    Stmt s(db_.handle(), q.c_str()); s.num(1, uid);
    while (s.row()) { AlertRow a; a.id = s.i64(0); a.userId = s.i64(1); a.userName = s.str(2); a.path = s.str(3); a.sha256 = s.str(4); a.filetype = s.str(5); a.reason = s.str(6); a.status = s.str(7); a.quarantineId = s.str(8); a.createdAt = s.str(9); a.size = s.i64(10); a.entropy = s.dbl(11); v.push_back(a); }
    return v;
}
int AgentService::acknowledgedAlerts() const { Stmt s(db_.handle(), "SELECT COUNT(*) FROM alerts WHERE status='acknowledged'"); return s.row() ? (int)s.i64(0) : 0; }
int AgentService::newAlertsFor(long long uid) const { Stmt s(db_.handle(), "SELECT COUNT(*) FROM alerts WHERE status='active' AND (?1=0 OR user_id=?1)"); s.num(1, uid); return s.row() ? (int)s.i64(0) : 0; }
AgentService::AckResult AgentService::acknowledgeAlerts(long long uid, long long alertId) {
    AckResult r; std::vector<std::pair<long long, std::string>> hits;       // (alert id, "PC name: path")
    { Stmt s(db_.handle(), "SELECT a.id,u.name,a.path FROM alerts a JOIN users u ON u.id=a.user_id WHERE a.status='active' AND (?1=0 OR a.user_id=?1) AND (?2=0 OR a.id=?2) ORDER BY a.id"); s.num(1, uid).num(2, alertId);
      while (s.row()) hits.push_back({s.i64(0), s.str(1)}); }
    if (hits.empty()) return r;                                              // nothing new: no change and no audit noise
    double before = org_.risk().orgScore; std::set<std::string> names;
    for (auto& h : hits) { Stmt u(db_.handle(), "UPDATE alerts SET status='acknowledged' WHERE id=? AND status='active'"); u.num(1, h.first); if (u.done() && sqlite3_changes(db_.handle()) > 0) { r.count++; names.insert(h.second); } }
    if (r.count == 0) return r;
    r.pcs.assign(names.begin(), names.end()); std::string who; for (auto& n : r.pcs) who += (who.empty() ? "" : ", ") + n;
    org_.record("alerts_acknowledged", "Admin acknowledged " + std::to_string(r.count) + " malware alert(s) on " + who + ". Only marked as seen: no file was deleted or quarantined, no PC was isolated, no command was sent. The files are still on the PCs, so the risk score does not change.", before, false);
    return r;
}
int AgentService::activeAlerts() const { Stmt s(db_.handle(), "SELECT COUNT(*) FROM alerts WHERE status='active'"); return s.row() ? (int)s.i64(0) : 0; }
std::vector<std::pair<std::string, std::string>> AgentService::knownBadEntries() const { std::vector<std::pair<std::string, std::string>> v; Stmt s(db_.handle(), "SELECT sha256,COALESCE(label,'known-bad list') FROM known_bad_hashes ORDER BY sha256"); while (s.row()) v.push_back({s.str(0), s.str(1)}); return v; }
std::string AgentService::knownBadVersion() const { std::map<std::string, std::string> m; for (auto& e : knownBadEntries()) m[e.first] = e.second; return ca::hashlistVersion(m); }
void AgentService::setAgentListVersion(long long uid, const std::string& v) { std::string t; for (char c : v) if (isxdigit((unsigned char)c)) t += (char)tolower((unsigned char)c); listVersions_[uid] = t.size() == 16 ? t : ""; }
std::string AgentService::agentListVersion(long long uid) const { auto it = listVersions_.find(uid); return it == listVersions_.end() ? "" : it->second; }
std::vector<long long> AgentService::onlineUsers() const { std::vector<long long> v; for (auto& u : org_.users().all()) if (u.status == "online") v.push_back(u.id); return v; }
std::vector<std::string> AgentService::knownBadHashes() const { std::vector<std::string> v; Stmt s(db_.handle(), "SELECT sha256 FROM known_bad_hashes"); while (s.row()) v.push_back(s.str(0)); return v; }

// ------------------------------------------------------------------ commands
bool AgentService::deviceFor(long long uid, std::string& dev) const { Stmt s(db_.handle(), "SELECT device_id FROM devices WHERE user_id=?"); s.num(1, uid); if (!s.row()) return false; dev = s.str(0); return true; }
bool AgentService::userForDevice(const std::string& dev, long long& uid) const { Stmt s(db_.handle(), "SELECT user_id FROM devices WHERE device_id=?"); s.text(1, dev); if (!s.row()) return false; uid = s.i64(0); return true; }
long long AgentService::nextCommandId() {
    long long prev = 0; { Stmt s(db_.handle(), "SELECT value FROM settings WHERE key='cmd_seq'"); if (s.row()) prev = atoll(s.str(0).c_str()); }
    long long id = std::max(prev + 1, clock_() * 1000);                                    // strictly increasing, also across restarts (the Agent refuses lower ids)
    Stmt w(db_.handle(), "INSERT OR REPLACE INTO settings(key,value) VALUES('cmd_seq',?)"); w.text(1, std::to_string(id)); w.done(); return id;
}
Prepared AgentService::prepare(long long uid, const std::string& cmd, const json& args, long long alertId) {
    Prepared p; std::string err;
    if (!ca::validateCommand(cmd, args, err)) { p.error = "Command refused: " + err; org_.auditOnly("agent_command_refused", "'" + cmd.substr(0, 32) + "' not sent: " + err); return p; }
    UserRow u; if (!org_.users().find(uid, u)) { p.error = "PC not found."; return p; }
    std::string dev, key; { Stmt s(db_.handle(), "SELECT device_id,device_key FROM devices WHERE user_id=?"); s.num(1, uid); if (s.row()) { dev = s.str(0); key = s.str(1); } }
    if (dev.empty()) { p.error = "This PC has no Agent yet (it is Pending)."; return p; }
    if (u.status != "online") { p.error = "This PC is " + u.displayStatus() + ": the Agent is not connected."; return p; }
    p.id = nextCommandId(); p.deviceId = dev; p.line = ca::dumpLine(ca::buildCommand(key, p.id, clock_(), cmd, args)); p.ok = true;
    ca::json keep = args; if (cmd == "update_hashlist" && args.contains("entries")) keep = {{"version", args["version"]}, {"part", args["part"]}, {"parts", args["parts"]}, {"count", args["entries"].size()}};     // a whole list part is not kept in memory
    pending_[p.id] = {uid, alertId, cmd, keep}; return p;
}
void AgentService::commandTimedOut(long long id) {
    auto it = pending_.find(id); if (it == pending_.end()) return; Pending p = it->second; pending_.erase(it);
    org_.auditOnly("agent_command_failed", "'" + p.cmd + "' on " + nameOf(p.userId) + " got no reply in time");
    if (p.cmd == "report") org_.crossCheck(p.userId);                       // a check was waiting for this report: run it with what there is (an old report makes it skip, with a message)
}
std::vector<long long> AgentService::isolatedUsers() const { std::vector<long long> v; Stmt s(db_.handle(), "SELECT id FROM users WHERE isolated=1"); while (s.row()) v.push_back(s.i64(0)); return v; }
long long AgentService::revertAfter(long long uid) const { Stmt s(db_.handle(), "SELECT value FROM settings WHERE key=?"); s.text(1, "isolate_revert_" + std::to_string(uid)); long long v = s.row() ? atoll(s.str(0).c_str()) : 900; return v < 60 ? 900 : v; }
CommandDone AgentService::complete(const std::string& dev, const json& reply) {
    CommandDone d; long long uidOfDev = 0; if (!userForDevice(dev, uidOfDev)) return d;
    long long id = reply.contains("id") && reply["id"].is_number_integer() ? reply["id"].get<long long>() : 0;
    auto it = pending_.find(id); if (it == pending_.end() || it->second.userId != uidOfDev) return d;                  // unknown or someone else's reply: ignored
    Pending p = it->second; pending_.erase(it); d.known = true; d.id = id; d.cmd = p.cmd; d.userId = p.userId;
    const bool ok = reply.contains("ok") && reply["ok"].is_boolean() && reply["ok"].get<bool>();
    auto text = [&](const char* k) { return reply.contains(k) && reply[k].is_string() ? reply[k].get<std::string>().substr(0, 300) : std::string(); };
    const std::string who = nameOf(p.userId); double before = org_.risk().orgScore;
    if (!ok && p.cmd == "quarantine_file" && text("error") == "file not found" && p.args.contains("path") && p.args["path"].is_string()) {
        // The file is already gone from the PC (the user or something else removed it). That is not an error: the alert is resolved as "file removed", with an audit entry and a report.
        const std::string path = p.args["path"].get<std::string>(); int n = 0;
        { Stmt u(db_.handle(), "UPDATE alerts SET status='file_removed' WHERE user_id=? AND path=? AND status IN ('active','acknowledged')"); u.num(1, p.userId).text(2, path); if (u.done()) n = sqlite3_changes(db_.handle()); }
        if (p.alertId) { Stmt u(db_.handle(), "UPDATE alerts SET status='file_removed' WHERE id=? AND user_id=? AND status IN ('active','acknowledged')"); u.num(1, p.alertId).num(2, p.userId); if (u.done()) n += sqlite3_changes(db_.handle()); }
        d.ok = true; d.message = "The file was already gone from the PC. The alert is closed as 'file removed'.";
        org_.record("malware_file_gone", "File " + path + " on " + who + " was already gone when the admin chose Delete file (the PC reported 'file not found'). " + std::to_string(n) + " open alert(s) for this path closed as 'file removed'. Nothing was deleted by the Console.", before, true);
        return d; }
    if (p.cmd == "stop_program") {                                                                                              // NEXT_TASK_9: every stop is audited, success or failure, with the program and the result
        const std::string what = p.args.value("proto", "") + "/" + std::to_string(p.args.value("port", 0)), prog = text("program"), expect = p.args.value("expect", std::string());
        if (ok) { d.ok = true; d.message = text("detail"); org_.agentListenerGone(p.userId, p.args.value("proto", ""), p.args.value("port", 0));
        org_.record("program_stopped", "Admin stopped " + (prog.empty() ? std::string("the program") : prog) + (text("unit").empty() ? "" : " (" + text("unit") + ")") + " on " + who + ", which was listening on " + what + ". Result: stopped. " + d.message, before, true); return d; }
        d.message = text("error").empty() ? "The Agent refused the command." : text("error");
        org_.record("program_stop_failed", "Admin asked to stop " + (expect.empty() ? std::string("the program") : expect) + " on " + who + " (port " + what + "). Result: NOT stopped. " + d.message, before, true); return d; }
    if (!ok) { d.message = text("error").empty() ? "The Agent refused the command." : text("error"); org_.auditOnly("agent_command_failed", "'" + p.cmd + "' on " + who + " failed: " + d.message); return d; }
    d.ok = true; d.message = text("detail");
    auto setAlert = [&](const char* st, const std::string& qid) { if (!p.alertId) return; Stmt a(db_.handle(), "UPDATE alerts SET status=?, quarantine_id=COALESCE(NULLIF(?,''),quarantine_id) WHERE id=?"); a.text(1, st).text(2, qid).num(3, p.alertId); a.done(); };
    if (p.cmd == "quarantine_file") { std::string q = text("quarantine_id"); setAlert("quarantined", q); org_.record("malware_quarantined", "File " + p.args["path"].get<std::string>() + " on " + who + " moved to quarantine as " + q + " (execute bits removed, original path and hash recorded on the PC)", before, true); }
    else if (p.cmd == "delete_file") { setAlert("deleted", ""); org_.record("malware_deleted", "Quarantined file " + p.args["quarantine_id"].get<std::string>() + " on " + who + " deleted permanently (admin confirmed)", before, true); }
    else if (p.cmd == "restore_file") { setAlert("restored", ""); org_.record("file_restored", "Quarantined file " + p.args["quarantine_id"].get<std::string>() + " on " + who + " restored to its original path (admin undo)", before, true); }
    else if (p.cmd == "isolate") { long long secs = p.args.value("revert_after_s", 900ll); { Stmt u(db_.handle(), "UPDATE users SET isolated=1 WHERE id=?"); u.num(1, p.userId); u.done(); }
        { Stmt w(db_.handle(), "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)"); w.text(1, "isolate_revert_" + std::to_string(p.userId)).text(2, std::to_string(secs)); w.done(); }
        org_.record("user_isolated", who + " isolated from the network (only the Console, loopback and established traffic allowed). Reverts automatically after " + std::to_string(secs) + " s unless the Console keeps it isolated. Change " + text("change_id"), before, true); }
    else if (p.cmd == "unisolate") { Stmt u(db_.handle(), "UPDATE users SET isolated=0 WHERE id=?"); u.num(1, p.userId); u.done(); org_.record("user_released", who + " released from isolation (network rules removed)", before, true); }
    else if (p.cmd == "keep_isolated") { /* routine: not audited every time */ }
    else if (p.cmd == "report") { org_.storeAgentUfw(p.userId, reply.contains("ufw") ? reply["ufw"].dump() : std::string("null"));          // NEXT_TASK_14: the PC's ufw (read only), before the list so the override check sees it
        if (reply.contains("listening") && reply["listening"].is_array()) org_.storeAgentReport(p.userId, reply["listening"].dump());          // keeps the sockets list; a cross-check that was waiting for it runs now
        bool iso = reply.contains("isolated") && reply["isolated"].is_boolean() && reply["isolated"].get<bool>();
        UserRow u; org_.users().find(p.userId, u); if (u.isolated != iso) { Stmt s(db_.handle(), "UPDATE users SET isolated=? WHERE id=?"); s.num(1, iso ? 1 : 0).num(2, p.userId); s.done(); org_.record(iso ? "isolation_confirmed" : "isolation_ended", who + (iso ? " is isolated (Agent report)" : " is no longer isolated (the Agent lifted it automatically or was restarted)"), before, true); } }
    else if (p.cmd == "update_hashlist") { if (!p.args.contains("part") || p.args["part"] == p.args["parts"]) org_.auditOnly("hashlist_pushed", "known-bad list sent to " + who + ": " + d.message + (reply.contains("count") && reply["count"].is_number_integer() ? " (" + std::to_string(reply["count"].get<long long>()) + " entries)" : "") + (reply.contains("matches") && reply["matches"].is_number_integer() && reply["matches"].get<long long>() > 0 ? "; matches found among existing files: " + std::to_string(reply["matches"].get<long long>()) : "")); }
    else if (p.cmd == "scan_folder" || p.cmd == "update_config") org_.auditOnly("agent_command", "'" + p.cmd + "' on " + who + ": " + d.message);
    return d;
}
}
