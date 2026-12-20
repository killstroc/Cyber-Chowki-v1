#include "org_service.h"
#include <sstream>
#include "crosscheck.h"
#include "sqlhelp.h"
#include "timeutil.h"
#include <nlohmann/json.hpp>
namespace cc {
using json = nlohmann::json;
OrgService::OrgService(Database& db, AuditLog& a, Clock c, std::string actor) : db_(db), audit_(a), clock_(c), actor_(std::move(actor)), repo_(db, c) {}

std::string OrgService::auditRef(long long id) const {
    Stmt s(db_.handle(), "SELECT hash FROM audit_log WHERE id=?"); s.num(1, id);
    return s.row() ? "#" + std::to_string(id) + " " + s.str(0) : "#" + std::to_string(id);
}
void OrgService::finish(const std::string& action, const std::string& details, double before, bool hist) {
    std::string ts = isoTime(clock_());
    long long id = audit_.append(actor_, action, details, ts);
    OrgRisk after = computeOrgRisk(db_);
    if (hist) recordRiskHistory(db_, after.orgScore, ts);
    (void)id;          // NEXT_TASK_26 C: no report per action any more; the session report is built from the audit log
}
AddUserResult OrgService::addUser(const std::string& name, const std::string& ip, const std::string& group, const std::string& site) {
    AddUserResult r; double before = risk().orgScore;
    r.id = repo_.add(name, ip, group, site, &r.error);
    if (r.id < 0) { audit_.append(actor_, "user_add_refused", "name=" + name + " ip=" + ip + ": " + r.error, isoTime(clock_())); return r; }
    r.token = repo_.issueToken(r.id); r.ok = true;
    finish("user_added", "name=" + name + " ip=" + ip + " group=" + group + " status=pending", before, true);
    audit_.append(actor_, "token_created", "enrollment token for " + name + ", valid 15 minutes (token not logged)", isoTime(clock_()));
    return r;
}
bool OrgService::editUser(long long id, const std::string& name, const std::string& ip, const std::string& group, std::string* err) {
    UserRow old; if (!repo_.find(id, old)) { if (err) *err = "User not found."; return false; }
    double before = risk().orgScore;
    if (!repo_.edit(id, name, ip, group, err)) return false;
    if (old.ip != ip) { Stmt k(db_.handle(), "UPDATE pc_ssh SET host_key=NULL, host_key_pinned_at=NULL WHERE user_id=?"); k.num(1, id); k.done(); }   // a new address must be trusted again
    finish("user_edited", "id=" + std::to_string(id) + " was " + old.name + "/" + old.ip + "/" + old.group + ", now " + name + "/" + ip + "/" + group, before, true);   // previous value kept (S-20)
    return true;
}
bool OrgService::removeUser(long long id, std::string* err) {
    UserRow u; if (!repo_.find(id, u)) { if (err) *err = "User not found."; return false; }
    double before = risk().orgScore;
    if (!repo_.remove(id)) { if (err) *err = "Could not remove the user."; return false; }
    finish("user_removed", "name=" + u.name + " ip=" + u.ip + " group=" + u.group + "; all related ports, findings, alerts, tokens and changes deleted", before, true);
    return true;
}
IssuedToken OrgService::newToken(long long userId) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore; IssuedToken t = repo_.issueToken(userId);
    finish("token_created", "new enrollment token for " + u.name + ", valid 15 minutes (token not logged)", before, false); return t;
}
void OrgService::scanStarted(long long userId) {
    UserRow u; repo_.find(userId, u);
    audit_.append(actor_, "scan_started", "nmap TCP+UDP scan of " + u.name + " (" + u.ip + ")", isoTime(clock_()));
}
void OrgService::scanFinished(long long userId, const std::vector<ScanPort>& ports, int extraFiltered, int extraClosed) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore; int open = 0;
    for (auto& p : ports) if (p.state == "open") open++;
    repo_.storeScan(userId, ports, extraFiltered, extraClosed);
    { std::set<std::string> openList; for (auto& p : ports) if (p.state == "open") openList.insert(p.proto + "/" + std::to_string(p.port) + (p.service.empty() ? "" : " " + p.service));          // NEXT_TASK_26 C: kept to compare a scan with the previous one in the session report
      std::string joined; for (auto& x : openList) joined += (joined.empty() ? "" : "\n") + x; Stmt h(db_.handle(), "INSERT INTO scan_history(user_id,ts,ports) VALUES(?,?,?)"); h.num(1, userId).text(2, isoTime(clock_())).text(3, joined); h.done(); }
    for (auto it = unverified_.begin(); it != unverified_.end();) it = std::get<0>(*it) == userId ? unverified_.erase(it) : std::next(it);        // a scan confirms the real state again
    finish("scan_finished", "nmap scan of " + u.name + " (" + u.ip + "): " + std::to_string(ports.size()) + " ports listed, " + std::to_string(open) + " open", before, true);
}
void OrgService::scanFailed(long long userId, const std::string& reason, bool cancelled) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore;
    finish(cancelled ? "scan_cancelled" : "scan_failed", "scan of " + u.name + " (" + u.ip + "): " + reason, before, false);
}
// ------------------------------------------------------------------ Increment 3
namespace {
std::string firstWord(const std::string& a) { return a.substr(0, a.find(' ')); }
std::string word(const std::string& a, int n) { std::string r; size_t p = 0; for (int i = 0; i <= n; i++) { size_t e = a.find(' ', p); r = a.substr(p, e == std::string::npos ? std::string::npos : e - p); if (e == std::string::npos) { if (i < n) r.clear(); break; } p = e + 1; } return r; }
std::string itemForAction(const std::string& a) {
    std::string k = firstWord(a);
    if (k == "stop_service" || k == "start_service") return "Service " + word(a, 1);
    if (k == "set_sshd_option") return "sshd " + word(a, 1);
    if (k == "set_path_perm") return "Folder " + word(a, 1);
    return "";
}
}
void OrgService::permissionsChecked(long long userId, const HelperReply& r) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore; int bad = 0, warn = 0;
    db_.exec("BEGIN");
    { Stmt d(db_.handle(), "DELETE FROM perm_findings WHERE user_id=?"); d.num(1, userId); d.done(); }
    for (auto& f : r.findings) {
        if (f.status == "bad") bad++; else if (f.status == "warn") warn++;
        Stmt i(db_.handle(), "INSERT INTO perm_findings(user_id,item,current,fix_label,fixed_value,previous_value,status) VALUES(?,?,?,?,?,NULL,?)");
        i.num(1, userId).text(2, f.item).text(3, f.current).text(4, f.fixLabel).text(5, f.fixAction).text(6, f.status); i.done();
    }
    // ports the helper currently blocks are "closed by the admin"; the others are not
    for (auto& bp : repo_.blockedPorts(userId)) repo_.setBlocked(userId, bp.first, bp.second, false);                      // the helper's list is the truth: forget, then record what it reports
    for (auto& pr : r.closedPorts) { size_t sl = pr.find('/'); if (sl == std::string::npos) continue; const int po = atoi(pr.substr(0, sl).c_str()); const std::string pp = pr.substr(sl + 1); if (po > 0 && po < 65536 && (pp == "tcp" || pp == "udp")) repo_.setBlocked(userId, pp, po, true); }
    { Stmt m(db_.handle(), "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)"); m.text(1, "last_check_" + std::to_string(userId)).text(2, isoTime(clock_())); m.done(); }
    db_.exec("COMMIT");
    finish("permissions_checked", "SSH check of " + u.name + " (" + u.ip + "): " + std::to_string(r.findings.size()) + " items, " + std::to_string(bad) + " risky, " + std::to_string(warn) + " warnings, " + std::to_string(r.closedPorts.size()) + " ports blocked by the helper", before, true);
}
void OrgService::changeApplied(long long userId, const std::string& action, const HelperReply& r) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore; std::string kind = firstWord(action);
    if (kind == "stop_unit" || kind == "start_unit") { const bool nowActive = kind == "start_unit"; patchService(userId, word(action, 1), nowActive, nowActive ? "" : (r.previous.find("enabled") != std::string::npos ? "disabled" : ""));
    } else if (kind == "close_port" || kind == "open_port") {
        const std::string pr = word(action, 2); const int po = atoi(word(action, 1).c_str());
        repo_.setBlocked(userId, pr, po, kind == "close_port"); ufwChangedByHelper(userId, pr, po, r.ufw);
        if (kind == "open_port") unverified_.insert({userId, pr, po}); else unverified_.erase({userId, pr, po});
        checkUfwOverrides(userId);
    } else {
        std::string item = itemForAction(action);
        Stmt g(db_.handle(), "SELECT status,current,COALESCE(fix_label,''),COALESCE(fixed_value,'') FROM perm_findings WHERE user_id=? AND item=?"); g.num(1, userId).text(2, item);
        if (g.row()) {
            json prev = {{"status", g.str(0)}, {"current", g.str(1)}, {"fix_label", g.str(2)}, {"fix", g.str(3)}}; std::string pj = prev.dump();
            Stmt up(db_.handle(), "UPDATE perm_findings SET status='ok', current=?, fix_label='', fixed_value='', previous_value=? WHERE user_id=? AND item=?");
            up.text(1, r.current).text(2, pj).num(3, userId).text(4, item); up.done();
        }
    }
    if (!r.changeId.empty()) {
        Stmt i(db_.handle(), "INSERT INTO changes(user_id,change_id,kind,key,previous_value,new_value,ts,rolled_back) VALUES(?,?,?,?,?,?,?,0)");
        i.num(1, userId).text(2, r.changeId).text(3, kind).text(4, action).text(5, r.previous).text(6, r.current).text(7, isoTime(clock_())); i.done();
    }
    finish("change_applied", "SSH change on " + u.name + " (" + u.ip + "): " + action + (r.changeId.empty() ? "" : "; change " + r.changeId) + "; previous value: " + (r.previous.empty() ? "-" : r.previous) + ", new value: " + (r.current.empty() ? "-" : r.current) + (r.note.empty() ? "" : "; " + r.note), before, true);
}
void OrgService::changeRolledBack(long long userId, const std::string& changeId, const HelperReply& r) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore; std::string action;
    { Stmt g(db_.handle(), "SELECT key FROM changes WHERE user_id=? AND change_id=?"); g.num(1, userId).text(2, changeId); if (g.row()) action = g.str(0); }
    std::string kind = firstWord(action);
    if (kind == "stop_unit" || kind == "start_unit") { std::string prev; { Stmt g(db_.handle(), "SELECT previous_value FROM changes WHERE user_id=? AND change_id=?"); g.num(1, userId).text(2, changeId); if (g.row()) prev = g.str(0); }
        patchService(userId, word(action, 1), prev.rfind("active", 0) == 0, prev.find(", enabled") != std::string::npos ? "enabled" : prev.find(", disabled") != std::string::npos ? "disabled" : "");
    } else if (kind == "close_port" || kind == "open_port") {
        const std::string pr = word(action, 2); const int po = atoi(word(action, 1).c_str());
        repo_.setBlocked(userId, pr, po, kind != "close_port"); ufwChangedByHelper(userId, pr, po, r.ufw);
        if (kind == "close_port") unverified_.insert({userId, pr, po}); else unverified_.erase({userId, pr, po});        // undoing a close reopens the port without a rescan
        checkUfwOverrides(userId);
    } else if (!action.empty()) {
        std::string item = itemForAction(action);
        Stmt g(db_.handle(), "SELECT previous_value FROM perm_findings WHERE user_id=? AND item=?"); g.num(1, userId).text(2, item);
        if (g.row()) { std::string pv = g.str(0);
            if (!pv.empty() && json::accept(pv)) { json p = json::parse(pv); auto sv = [&](const char* k) { return p.value(k, std::string()); };
                Stmt up(db_.handle(), "UPDATE perm_findings SET status=?, current=?, fix_label=?, fixed_value=?, previous_value=NULL WHERE user_id=? AND item=?");
                up.text(1, sv("status")).text(2, sv("current")).text(3, sv("fix_label")).text(4, sv("fix")).num(5, userId).text(6, item); up.done(); } }
    }
    { Stmt m(db_.handle(), "UPDATE changes SET rolled_back=1 WHERE user_id=? AND change_id=?"); m.num(1, userId).text(2, changeId); m.done(); }
    finish("change_rolled_back", "undo of " + changeId + " on " + u.name + " (" + u.ip + "): " + (action.empty() ? "unknown action" : action) + (r.note.empty() ? "" : "; " + r.note), before, true);
}
void OrgService::sshFailed(long long userId, const std::string& action, const std::string& reason) {
    UserRow u; repo_.find(userId, u); audit_.append(actor_, "ssh_failed", "SSH '" + action + "' on " + u.name + " (" + u.ip + ") did not run: " + reason, isoTime(clock_()));
}
void OrgService::hostKeyPinned(long long userId, const std::string& fp) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore;
    finish("host_key_pinned", "SSH host key of " + u.name + " (" + u.ip + ") confirmed by the admin and pinned: " + fp, before, false);
}
void OrgService::hostKeyForgotten(long long userId) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore;
    finish("host_key_forgotten", "pinned SSH host key of " + u.name + " (" + u.ip + ") removed by the admin; it must be confirmed again", before, false);
}
void OrgService::hostKeyMismatch(long long userId, const std::string& seen) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore;
    finish("host_key_mismatch", "SECURITY: " + u.name + " (" + u.ip + ") presented a different SSH host key (" + seen + "). No login was attempted and nothing was sent.", before, false);
}
std::vector<OrgService::ChangeRow> OrgService::changes(long long userId) const {
    std::vector<ChangeRow> v; Stmt s(db_.handle(), "SELECT change_id,key,COALESCE(previous_value,''),COALESCE(new_value,''),ts,rolled_back,kind FROM changes WHERE user_id=? AND kind<>'acl-set' ORDER BY id DESC"); s.num(1, userId);
    while (s.row()) { ChangeRow c; c.changeId = s.str(0); c.action = s.str(1); c.previous = s.str(2); c.now = s.str(3); c.ts = s.str(4); c.rolledBack = s.i64(5) != 0; c.kind = s.str(6); v.push_back(c); } return v;
}
std::vector<OrgService::ChangeRow> OrgService::aclChanges(long long userId) const {
    std::vector<ChangeRow> v; Stmt s(db_.handle(), "SELECT change_id,key,COALESCE(previous_value,''),COALESCE(new_value,''),ts,rolled_back,kind FROM changes WHERE user_id=? AND kind='acl-set' ORDER BY id DESC"); s.num(1, userId);
    while (s.row()) { ChangeRow c; c.changeId = s.str(0); c.action = s.str(1); c.previous = s.str(2); c.now = s.str(3); c.ts = s.str(4); c.rolledBack = s.i64(5) != 0; c.kind = s.str(6); v.push_back(c); } return v;
}
// ------------------------------------------------------------------ cross-check (Increment 7 step 2)
static std::string portsText(const std::vector<PortKey>& v) { std::string t; for (size_t i = 0; i < v.size(); i++) { if (i) t += ", "; t += std::to_string(v[i].port) + "/" + v[i].proto; } return t; }
void OrgService::storeAgentReport(long long uid, const std::string& listeningJson) {
    Stmt s(db_.handle(), "INSERT OR REPLACE INTO agent_reports(user_id,ts,listening) VALUES(?,?,?)"); s.num(1, uid).text(2, isoTime(clock_())).text(3, listeningJson.substr(0, 200000)); s.done();
    if (waitingForReport_.erase(uid)) crossCheck(uid);
}
void OrgService::storeAgentUfw(long long uid, const std::string& infoJson) {
    json j = json::parse(infoJson, nullptr, false);
    const bool good = j.is_object() && ((j.contains("installed") && j["installed"].is_boolean() && !j["installed"].get<bool>()) || (j.contains("active") && j["active"].is_boolean() && j.contains("allow") && j["allow"].is_array()));
    if (!good) { Stmt d(db_.handle(), "DELETE FROM agent_ufw WHERE user_id=?"); d.num(1, uid); d.done(); return; }                // no usable ufw data: not known, nothing is hidden because of it
    json keep = json::object(); keep["installed"] = j.value("installed", true); keep["active"] = j.value("active", false); keep["complete"] = j.value("complete", false); keep["allow"] = json::array();
    if (j["allow"].is_array()) { int n = 0; for (auto& e : j["allow"]) { if (++n > 2000) { keep["complete"] = false; break; } if (e.is_object() && e.contains("port") && e["port"].is_number_integer() && (e.value("proto", "") == "tcp" || e.value("proto", "") == "udp")) { json a = {{"proto", e["proto"]}, {"port", e["port"]}}; if (e.contains("to") && e["to"].is_number_integer()) a["to"] = e["to"]; keep["allow"].push_back(a); } } }
    { Stmt s(db_.handle(), "INSERT OR REPLACE INTO agent_ufw(user_id,ts,info) VALUES(?,?,?)"); s.num(1, uid).text(2, isoTime(clock_())).text(3, keep.dump()); s.done(); }
    checkUfwOverrides(uid);
}
// A local "ufw allow" for a port the Console blocked cannot undo the block (the Console's rule is in its own nftables table); the attempt is written to the audit log once, until it goes away and comes back.
void OrgService::checkUfwOverrides(long long uid) {
    UserRow u; if (!repo_.find(uid, u)) return; AgentView v = agentView(uid); const auto blocked = repo_.blockedPorts(uid);
    std::set<std::pair<std::string, int>> seen; { Stmt s(db_.handle(), "SELECT proto,port FROM ufw_override_seen WHERE user_id=?"); s.num(1, uid); while (s.row()) seen.insert({s.str(0), (int)s.i64(1)}); }
    for (auto& k : seen) { if (!blocked.count(k) || (v.ufwKnown && !v.ufwAllows(k.first, k.second))) { Stmt d(db_.handle(), "DELETE FROM ufw_override_seen WHERE user_id=? AND proto=? AND port=?"); d.num(1, uid).text(2, k.first).num(3, k.second); d.done(); } }   // the rule is gone (or the block is): a new one may be written later
    if (!v.ufwKnown || !v.ufwActive) return;
    for (auto& k : blocked) { if (!v.ufwAllows(k.first, k.second) || seen.count(k)) continue;
        { Stmt i(db_.handle(), "INSERT OR IGNORE INTO ufw_override_seen(user_id,proto,port) VALUES(?,?,?)"); i.num(1, uid).text(2, k.first).num(3, k.second); i.done(); }
        auditOnly("ufw_override_attempt", "Local firewall allows " + std::to_string(k.second) + "/" + k.first + " on " + u.name + " (" + u.ip + "), which the Console blocked. The block still holds."); }
}
void OrgService::ufwChangedByHelper(long long uid, const std::string& proto, int port, const std::string& what) {
    if (proto != "tcp" && proto != "udp") return;
    if (what == "restored" || what == "removed") {
        Stmt g(db_.handle(), "SELECT info FROM agent_ufw WHERE user_id=?"); g.num(1, uid);
        if (g.row()) { json j = json::parse(g.str(0), nullptr, false); if (j.is_object() && j.contains("allow") && j["allow"].is_array()) {
            json out = json::array(); for (auto& e : j["allow"]) { const bool same = e.is_object() && e.value("proto", "") == proto && e.contains("port") && e["port"].is_number_integer() && e["port"].get<int>() == port && !e.contains("to"); if (!(same && what == "removed")) out.push_back(e); }
            if (what == "restored") { bool have = false; for (auto& e : out) if (e.value("proto", "") == proto && e.value("port", 0) == port) have = true; if (!have) out.push_back({{"proto", proto}, {"port", port}}); }
            j["allow"] = out; Stmt w(db_.handle(), "UPDATE agent_ufw SET info=? WHERE user_id=?"); w.text(1, j.dump()).num(2, uid); w.done(); } }
    }
}
void OrgService::crossCheck(long long uid) {
    UserRow u; if (!repo_.find(uid, u)) return; waitingForReport_.erase(uid); double before = risk().orgScore; CrossInput in;
    { Stmt d(db_.handle(), "SELECT 1 FROM devices WHERE user_id=?"); d.num(1, uid); in.hasAgent = d.row(); } in.agentOnline = u.status == "online";
    for (auto& p : repo_.ports(uid)) in.nmap.push_back({p.proto, p.port, p.state});
    { Stmt r(db_.handle(), "SELECT ts,listening FROM agent_reports WHERE user_id=?"); r.num(1, uid);
      if (r.row()) { const long long at = parseIsoTime(r.str(0)); in.haveReport = at > 0; in.reportAgeSeconds = at > 0 ? std::max(0ll, clock_() - at) : -1;
          json l = json::parse(r.str(1), nullptr, false); if (l.is_array()) for (auto& e : l) if (e.is_object() && e.value("proto", "") != "" && e.contains("port") && e["port"].is_number_integer()) { std::string pr = e.value("proto", ""); if (pr == "tcp" || pr == "udp") in.agentListening.push_back({pr, e["port"].get<int>()}); } } }
    CrossResult res = cc::crossCheck(in);
    // clear the flags of an earlier check (the severity goes back to the normal table), then set the new ones
    { Stmt a(db_.handle(), "SELECT proto,port FROM ports WHERE user_id=? AND unreported=1"); a.num(1, uid); std::vector<std::pair<std::string, int>> old; while (a.row()) old.push_back({a.str(0), (int)a.i64(1)});
      for (auto& k : old) { Sev sv = classifyPort(k.second, k.first); Stmt w(db_.handle(), "UPDATE ports SET unreported=0, severity=? WHERE user_id=? AND proto=? AND port=?"); w.text(1, sv == Sev::High ? "High" : sv == Sev::Medium ? "Medium" : "Low").num(2, uid).text(3, k.first).num(4, k.second); w.done(); } }
    for (auto& k : res.unreported) { Stmt w(db_.handle(), "UPDATE ports SET unreported=1, severity='High' WHERE user_id=? AND proto=? AND port=? AND state='open'"); w.num(1, uid).text(2, k.proto).num(3, k.port); w.done(); }
    json lo = json::array(), un = json::array(); for (auto& k : res.localOnly) lo.push_back({{"proto", k.proto}, {"port", k.port}}); for (auto& k : res.uncertain) un.push_back({{"proto", k.proto}, {"port", k.port}});
    { Stmt w(db_.handle(), "INSERT OR REPLACE INTO crosscheck(user_id,ts,checked,message,local_only,uncertain) VALUES(?,?,?,?,?,?)"); w.num(1, uid).text(2, isoTime(clock_())).num(3, res.checked ? 1 : 0).text(4, describeCross(res)).text(5, lo.dump()).text(6, un.dump()); w.done(); }
    if (!res.unreported.empty()) finish("crosscheck_unreported", "Unreported open port(s) on " + u.name + " (" + u.ip + "): " + portsText(res.unreported) + ". Nmap sees them open from outside but the Agent's report does not list them. " + kUnreportedTooltip, before, true);
}
void OrgService::agentListenerGone(long long uid, const std::string& proto, int port) {
    Stmt r(db_.handle(), "SELECT listening FROM agent_reports WHERE user_id=?"); r.num(1, uid); if (!r.row()) return; json l = json::parse(r.str(0), nullptr, false); if (!l.is_array()) return;
    json keep = json::array(); for (auto& e : l) if (!(e.is_object() && e.value("proto", "") == proto && e.contains("port") && e["port"].is_number_integer() && e["port"].get<int>() == port)) keep.push_back(e);
    Stmt w(db_.handle(), "UPDATE agent_reports SET listening=? WHERE user_id=?"); w.text(1, keep.dump()).num(2, uid); w.done();
    // the text line under the scan ("Listening on the PC, not seen open by Nmap: ...") comes from the stored cross-check: the stopped program's port goes out of it as well, without a scan and without a new audit entry
    auto cs = crossStatus(uid); if (!cs.known) return; auto drop = [&](std::vector<std::pair<std::string, int>>& v) { const size_t n = v.size(); v.erase(std::remove(v.begin(), v.end(), std::make_pair(proto, port)), v.end()); return v.size() != n; };
    const bool a1 = drop(cs.localOnly), a2 = drop(cs.uncertain); if (!a1 && !a2) return;
    json lo = json::array(), un = json::array(); for (auto& k : cs.localOnly) lo.push_back({{"proto", k.first}, {"port", k.second}}); for (auto& k : cs.uncertain) un.push_back({{"proto", k.first}, {"port", k.second}});
    std::string msg = cs.message; if (cs.checked) { CrossResult r; r.checked = true; for (int i = 0; i < cs.unreported; i++) r.unreported.push_back({"tcp", i + 1}); for (auto& k : cs.localOnly) r.localOnly.push_back({k.first, k.second}); msg = describeCross(r); }
    Stmt u(db_.handle(), "UPDATE crosscheck SET message=?, local_only=?, uncertain=? WHERE user_id=?"); u.text(1, msg).text(2, lo.dump()).text(3, un.dump()).num(4, uid); u.done();
}
void OrgService::closeAndStopRequested(long long uid, const std::string& proto, int port, const std::string& program) {
    UserRow u; if (!repo_.find(uid, u)) return; auditOnly("close_and_stop_requested", "Admin chose 'Close port and stop program' on " + u.name + " (" + u.ip + "): " + (program.empty() ? "the program" : program) + " on " + proto + "/" + std::to_string(port) + ". The port is blocked first, then the program is stopped.");
}
void OrgService::closeAndStopAborted(long long uid, const std::string& proto, int port, const std::string& program, const std::string& reason) {
    UserRow u; if (!repo_.find(uid, u)) return; auditOnly("close_and_stop_aborted", "'Close port and stop program' on " + u.name + " (" + u.ip + ") for " + (program.empty() ? "the program" : program) + " on " + proto + "/" + std::to_string(port) + ": the program was NOT stopped. " + reason.substr(0, 300));
}
const std::set<std::pair<std::string, int>>& OrgService::nmapScannedPorts() { static const auto s = topPortsFromServices("/usr/share/nmap/nmap-services", 100); return s; }
AgentView OrgService::agentView(long long uid) const {
    AgentView v; UserRow u; if (!repo_.find(uid, u)) return v;
    { Stmt d(db_.handle(), "SELECT 1 FROM devices WHERE user_id=?"); d.num(1, uid); v.hasAgent = d.row(); } v.online = u.status == "online";
    { Stmt w(db_.handle(), "SELECT info FROM agent_ufw WHERE user_id=?"); w.num(1, uid);                                 // the PC's ufw at the last report (read only); no row = not known
      if (w.row()) { json j = json::parse(w.str(0), nullptr, false);
          if (j.is_object() && j.value("installed", false) == false && j.contains("installed")) { v.ufwKnown = true; v.ufwActive = false; }              // ufw is not installed: the firewall does not hide anything
          else if (j.is_object() && j.contains("active") && j["active"].is_boolean()) { v.ufwKnown = true; v.ufwActive = j["active"].get<bool>(); v.ufwComplete = j.value("complete", false);
              if (j.contains("allow") && j["allow"].is_array()) for (auto& e : j["allow"]) { if (!e.is_object() || !e.contains("port") || !e["port"].is_number_integer()) continue; AgentView::Allow a; a.proto = e.value("proto", ""); a.from = e["port"].get<int>(); a.to = e.contains("to") && e["to"].is_number_integer() ? e["to"].get<int>() : a.from; if ((a.proto == "tcp" || a.proto == "udp") && a.from >= 1 && a.to >= a.from && a.to <= 65535) v.ufwAllow.push_back(a); } } } }
    Stmt r(db_.handle(), "SELECT ts,listening FROM agent_reports WHERE user_id=?"); r.num(1, uid); if (!r.row()) return v;
    const long long at = parseIsoTime(r.str(0)); v.haveReport = at > 0; v.ageSeconds = at > 0 ? std::max(0ll, clock_() - at) : -1;
    json l = json::parse(r.str(1), nullptr, false); if (!l.is_array()) return v;
    for (auto& e : l) { if (!e.is_object() || !e.contains("port") || !e["port"].is_number_integer()) continue; Listener x; x.proto = e.value("proto", ""); if (x.proto != "tcp" && x.proto != "udp") continue;
        x.port = e["port"].get<int>(); if (x.port < 1 || x.port > 65535) continue;
        if (e.contains("program") && e["program"].is_string()) x.program = e["program"].get<std::string>().substr(0, 64); if (e.contains("unit") && e["unit"].is_string()) x.unit = e["unit"].get<std::string>().substr(0, 100);
        if (e.contains("pid") && e["pid"].is_number_integer()) x.pid = e["pid"].get<int>(); x.loopOnly = e.value("loop", false); v.listeners.push_back(x); }
    return v;
}
PortTable OrgService::portTable(long long uid, const std::set<std::pair<std::string, int>>& scanned) const {
    auto m = repo_.scanMeta(uid); auto rows = repo_.ports(uid); for (auto& r : rows) if (unverified_.count({uid, r.proto, r.port})) r.unverified = true;
    return buildPortTable(rows, agentView(uid), m.extraFiltered, m.extraClosed, scanned);
}
OrgService::CrossStatus OrgService::crossStatus(long long uid) const {
    CrossStatus c; Stmt s(db_.handle(), "SELECT ts,checked,message,local_only,uncertain FROM crosscheck WHERE user_id=?"); s.num(1, uid); if (!s.row()) return c;
    c.known = true; c.ts = s.str(0); c.checked = s.i64(1) != 0; c.message = s.str(2);
    for (int which = 0; which < 2; which++) { json l = json::parse(s.str(which == 0 ? 3 : 4), nullptr, false); if (l.is_array()) for (auto& e : l) if (e.is_object() && e.contains("port") && e["port"].is_number_integer()) (which == 0 ? c.localOnly : c.uncertain).push_back({e.value("proto", ""), e["port"].get<int>()}); }
    Stmt n(db_.handle(), "SELECT COUNT(*) FROM ports WHERE user_id=? AND unreported=1"); n.num(1, uid); if (n.row()) c.unreported = (int)n.i64(0); return c;
}
void OrgService::hashListChanged(const std::string& details) { double before = risk().orgScore; finish("hashlist_updated", details, before, false); }
void OrgService::aclRead(long long userId, const std::string& action) {
    UserRow u; repo_.find(userId, u); audit_.append(actor_, "acl_read", "read '" + action + "' on " + u.name + " (" + u.ip + ")", isoTime(clock_()));
}
void OrgService::aclChanged(long long userId, const std::string& action, const HelperReply& r) {
    if (!r.previous.empty() && r.previous == r.current && r.items <= 1) return;          // NEXT_TASK_26 4e: nothing changed (same rights before and after): no change row, no audit entry, no report
    UserRow u; repo_.find(userId, u); double before = risk().orgScore;
    if (!r.changeId.empty()) { Stmt i(db_.handle(), "INSERT INTO changes(user_id,change_id,kind,key,previous_value,new_value,ts,rolled_back) VALUES(?,?,?,?,?,?,?,0)");
        i.num(1, userId).text(2, r.changeId).text(3, "acl-set").text(4, action).text(5, r.previous).text(6, r.current).text(7, isoTime(clock_())); i.done(); }
    finish("acl_changed", "folder access on " + u.name + " (" + u.ip + "): " + action + "; change " + r.changeId + "; previous: " + (r.previous.empty() ? "-" : r.previous) + ", now: " + r.current
           + " [" + r.method + (r.items > 1 ? ", " + std::to_string(r.items) + " items" : "") + (r.membership.empty() || r.membership == "none" ? "" : ", PC account " + r.membership) + "]" + (r.note.empty() ? "" : "; " + r.note), before, true);
}
void OrgService::aclUndone(long long userId, const std::string& changeId, const HelperReply& r) {
    UserRow u; repo_.find(userId, u); double before = risk().orgScore; std::string action;
    { Stmt g(db_.handle(), "SELECT key FROM changes WHERE user_id=? AND change_id=?"); g.num(1, userId).text(2, changeId); if (g.row()) action = g.str(0); }
    { Stmt m(db_.handle(), "UPDATE changes SET rolled_back=1 WHERE user_id=? AND change_id=?"); m.num(1, userId).text(2, changeId); m.done(); }
    finish("acl_undone", "undo of folder access change " + changeId + " on " + u.name + " (" + u.ip + "): " + (action.empty() ? "unknown action" : action) + "; back to: " + (r.current.empty() ? "-" : r.current) + (r.note.empty() ? "" : "; " + r.note), before, true);
}
bool OrgService::setPcUser(long long userId, const std::string& pcUser, std::string* err) {
    UserRow old; if (!repo_.find(userId, old)) { if (err) *err = "User not found."; return false; }
    double before = risk().orgScore; if (!repo_.setPcUser(userId, pcUser, err)) return false;
    finish("user_edited", "PC account of " + old.name + " (" + old.ip + ") changed from '" + (old.pcUser.empty() ? "(default)" : old.pcUser) + "' to '" + (pcUser.empty() ? "(default)" : pcUser) + "'", before, false);   // previous value kept (S-20)
    return true;
}
std::vector<OrgService::PermRow> OrgService::findings(long long userId) const {
    std::vector<PermRow> v; Stmt s(db_.handle(), "SELECT item,current,status,COALESCE(fix_label,''),COALESCE(fixed_value,'') FROM perm_findings WHERE user_id=? ORDER BY CASE status WHEN 'bad' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END, id"); s.num(1, userId);
    while (s.row()) v.push_back({s.str(0), s.str(1), s.str(2), s.str(3), s.str(4)}); return v;
}
std::string OrgService::lastCheck(long long userId) const {
    Stmt s(db_.handle(), "SELECT value FROM settings WHERE key=?"); s.text(1, "last_check_" + std::to_string(userId)); return s.row() ? s.str(0) : "";
}
void OrgService::auditOnly(const std::string& action, const std::string& details) { audit_.append(actor_, action, details, isoTime(clock_())); }
std::vector<ReportRow> OrgService::reports() const {
    std::vector<ReportRow> v; Stmt s(db_.handle(), "SELECT id,number,ts,trigger_action,audit_ref,json_snapshot FROM reports ORDER BY id DESC");
    while (s.row()) { ReportRow r; r.id = s.i64(0); r.number = s.str(1); r.ts = s.str(2); r.trigger = s.str(3); r.auditRef = s.str(4); r.json = s.str(5); v.push_back(r); } return v;
}
std::vector<OrgService::Activity> OrgService::recentActivity(int n) const {
    std::vector<Activity> v; Stmt s(db_.handle(), "SELECT ts,actor,action,details FROM audit_log ORDER BY id DESC LIMIT ?"); s.num(1, n);
    while (s.row()) v.push_back({s.str(0), s.str(1), s.str(2), s.str(3)}); return v;
}
}

namespace cc {
void OrgService::servicesChecked(long long userId, const std::string& units, const std::string& files) {
    UserRow u; if (!repo_.find(userId, u)) return; const double before = risk().orgScore;
    { Stmt w(db_.handle(), "INSERT OR REPLACE INTO pc_services(user_id,ts,units,files) VALUES(?,?,?,?)"); w.num(1, userId).text(2, isoTime(clock_())).text(3, units).text(4, files); w.done(); }
    finish("services_checked", "services of " + u.name + " (" + u.ip + ") read (read-only)", before, false);
}
OrgService::ServicesData OrgService::servicesOf(long long userId) const {
    ServicesData d; Stmt s(db_.handle(), "SELECT ts,units,files FROM pc_services WHERE user_id=?"); s.num(1, userId); if (s.row()) { d.have = true; d.ts = s.str(0); d.units = s.str(1); d.files = s.str(2); } return d;
}
void OrgService::patchService(long long userId, const std::string& unit, bool active, const std::string& enabled) {
    auto d = servicesOf(userId); if (!d.have) return;
    auto rewrite = [&](const std::string& text, auto fn) { std::string out, ln; std::stringstream ss(text); while (std::getline(ss, ln)) { size_t b = 0; while (b < ln.size() && ln[b] == ' ') b++; out += fn(ln.substr(b)) + "\n"; } return out; };
    std::string units = rewrite(d.units, [&](const std::string& ln) { if (ln.compare(0, unit.size() + 1, unit + " ") != 0) return ln; std::stringstream t(ln); std::string a, b, c, e, rest; t >> a >> b >> c >> e; std::getline(t, rest);
        return a + " " + b + " " + (active ? "active" : "inactive") + " " + (active ? "running" : "dead") + rest; });
    std::string files = d.files; if (!enabled.empty()) files = rewrite(d.files, [&](const std::string& ln) { if (ln.compare(0, unit.size() + 1, unit + " ") != 0) return ln; return unit + " " + enabled; });
    Stmt w(db_.handle(), "UPDATE pc_services SET units=?, files=? WHERE user_id=?"); w.text(1, units).text(2, files).num(3, userId); w.done();
}
}
