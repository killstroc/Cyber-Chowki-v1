#include "report_doc.h"
#include "port_info.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
namespace cc {
using json = nlohmann::json;
std::string htmlEscape(const std::string& s) { std::string o; for (char c : s) { switch (c) { case '&': o += "&amp;"; break; case '<': o += "&lt;"; break; case '>': o += "&gt;"; break; case '"': o += "&quot;"; break; default: if ((unsigned char)c >= 0x20 || c == '\n') o += c; } } return o; }
static const std::map<std::string, std::pair<const char*, const char*>>& actions() {
    static const std::map<std::string, std::pair<const char*, const char*>> m = {
        {"user_added", {"User added", "A PC was registered in the organization."}}, {"user_edited", {"User edited", "A registered PC's name, address or group was changed; the previous values are kept in the audit log."}},
        {"user_removed", {"User removed", "A PC and all of its ports, findings, alerts and keys were removed."}}, {"token_created", {"Enrollment token created", "A one-time enrollment token was issued for a PC (the token itself is never recorded)."}},
        {"scan_finished", {"Network scan", "An Nmap scan of a registered PC finished and its ports were stored."}}, {"scan_failed", {"Network scan failed", "A scan could not be completed."}}, {"scan_cancelled", {"Network scan cancelled", "A scan was cancelled by the admin."}},
        {"tool_run", {"Tool run (old)", "An older version of the Console ran a network tool on a registered PC. The Tools page has been removed; this report is kept as history."}}, {"permissions_checked", {"Permissions check", "The Console checked a PC over SSH (services, sshd options, shared folders) and stored the findings."}},
        {"change_applied", {"Change applied", "The admin changed a setting or blocked/unblocked a port on a PC. The previous value was saved so it can be undone."}}, {"change_rolled_back", {"Change undone", "The admin undid an earlier change; the saved previous value was restored."}},
        {"host_key_pinned", {"SSH host key trusted", "The admin confirmed the PC's SSH host key; later connections are checked against it."}}, {"host_key_forgotten", {"SSH host key forgotten", "The admin removed the pinned SSH host key; it must be confirmed again."}},
        {"host_key_mismatch", {"SSH host key mismatch", "A PC presented a different SSH host key than the one that was confirmed. Nothing was sent."}}, {"agent_enrolled", {"Agent enrolled", "An Agent used a one-time token and received its device identity."}},
        {"agent_online", {"Agent online", "An Agent connected or resumed sending heartbeats."}}, {"agent_offline", {"Agent offline", "No heartbeat arrived for 90 seconds; the PC was marked Offline."}}, {"ip_changed", {"PC address changed", "An Agent connected from a new address; the PC is identified by its device ID, so its address was updated."}},
        {"malware_alert", {"Malware alert", "An Agent reported a suspicious file (metadata only)."}}, {"malware_quarantined", {"File quarantined", "The admin moved a suspicious file into quarantine."}}, {"malware_deleted", {"Quarantined file deleted", "The admin permanently deleted a quarantined file."}},
        {"file_restored", {"File restored", "The admin restored a quarantined file (undo)."}}, {"user_isolated", {"User isolated", "The admin limited a PC's network access to the Console."}}, {"user_released", {"User released", "The admin removed a PC's isolation."}},
        {"isolation_confirmed", {"Isolation confirmed", "An Agent report confirmed that the PC is isolated."}}, {"isolation_ended", {"Isolation ended", "The isolation ended on the PC (automatic revert or restart)."}},
        {"organization_reset", {"Organization reset", "The admin wiped all users, scans, alerts and reports. The audit log was kept; this report is the first one after the reset."}}, {"hashlist_updated", {"Known-bad list updated", "The admin changed the list of known-bad file fingerprints (SHA-256) that the Agents compare files with. An alert is raised only when a file with exactly one of these hashes appears on a PC."}},
        {"crosscheck_unreported", {"Unreported open port", "After a scan, Nmap saw an open port that the PC's own Agent did not list as listening. The port is marked High and adds risk until a later check finds it listed."}},
        {"malware_file_gone", {"Malware file already removed", "The admin chose Delete file but the file was already gone from the PC. The open alerts for that path were closed as file removed."}},
        {"alerts_acknowledged", {"Malware alerts acknowledged", "The admin marked malware alerts as seen. Nothing was deleted or isolated and the files are still on the PCs, so they still count for the risk score."}},
        {"acl_changed", {"Folder access changed", "The admin changed which Linux group may read, write or enter a folder or file on a PC. The previous permissions were saved so the change can be undone."}}, {"acl_undone", {"Folder access change undone", "The admin undid an earlier folder access change; the saved previous permissions were put back."}},
        {"settings_changed", {"Settings changed", "The admin changed a Console setting."}}, {"backup_created", {"Backup created", "The admin exported an encrypted backup."}}, {"backup_restored", {"Backup restored", "The admin restored an encrypted backup."}}};
    return m;
}
std::string actionTitle(const std::string& a) { auto& m = actions(); auto it = m.find(a); if (it != m.end()) return it->second.first; std::string t = a; std::replace(t.begin(), t.end(), '_', ' '); if (!t.empty()) t[0] = (char)toupper((unsigned char)t[0]); return t; }
std::string actionWhy(const std::string& a) { auto& m = actions(); auto it = m.find(a); return it != m.end() ? it->second.second : "An admin action or security event was recorded."; }
static json parse(const std::string& s) { return json::parse(s, nullptr, false); }
ReportListInfo reportListInfo(const std::string& s) {
    ReportListInfo r; json j = parse(s); if (j.is_discarded() || !j.is_object()) return r; r.valid = true;
    const std::string trig = j.value("trigger", ""), det = j.value("details", ""); r.title = actionTitle(trig); r.before = j.value("risk_before", 0.0); r.after = j.value("risk_after", 0.0);
    std::string best;                                                  // the affected PC: the longest user name that appears in the details text
    if (j.contains("users") && j["users"].is_array()) for (auto& u : j["users"]) { std::string n = u.value("name", ""); if (!n.empty() && det.find(n) != std::string::npos && n.size() > best.size()) best = n; }
    if (best.empty()) { size_t p = det.find("name="); if (p != std::string::npos) { size_t e = det.find(' ', p + 5); best = det.substr(p + 5, e == std::string::npos ? std::string::npos : e - p - 5); } }
    r.subject = best.empty() ? "-" : best; return r;
}
std::vector<std::string> reportRecommendations(const std::string& s) {
    std::vector<std::string> out; json j = parse(s); if (j.is_discarded() || !j.is_object()) return out; std::set<std::string> seen;
    auto add = [&](const std::string& t) { if (seen.insert(t).second) out.push_back(t); };
    int unresolved = 0; if (j.contains("alerts")) for (auto& a : j["alerts"]) if (a.value("status", "") == "active") { unresolved++; add("Handle the malware alert on " + a.value("user", "?") + ": quarantine " + a.value("path", "?") + " and review the PC."); }
    if (j.contains("open_ports")) for (auto& p : j["open_ports"]) if (p.value("unreported", false)) add(p.value("user", "?") + ": port " + std::to_string(p.value("port", 0)) + "/" + p.value("proto", "") + " is open according to Nmap but the Agent did not list it. Check that the Agent is up to date, look for a service that hides from the Agent, and treat this PC as possibly compromised until it is explained.");
    if (j.contains("open_ports")) for (auto& p : j["open_ports"]) { if (p.value("severity", "") == "Low") continue; auto info = describePort(p.value("port", 0), p.value("proto", "tcp"), p.value("service", "")); add(p.value("user", "?") + ": port " + std::to_string(p.value("port", 0)) + "/" + p.value("proto", "") + " (" + p.value("severity", "") + "). " + info.fix); }
    if (j.contains("findings")) for (auto& f : j["findings"]) { std::string fx = f.value("fix", ""); add(f.value("user", "?") + ": " + f.value("item", "?") + " is " + f.value("current", "?") + (fx.empty() ? ". Review it manually." : ". Suggested fix: " + fx + ".")); }
    if (out.empty()) out.push_back("No action is needed right now. Keep scanning regularly and keep the Agents online.");
    return out;
}
static std::string levelColor(const std::string& l) { return l == "High" ? "#b3261e" : l == "Medium" ? "#b26a00" : "#1b7f3b"; }
static const char* kTh = " style=\"background-color:#e8edf5;border:1px solid #b8c2d4;padding:3px\"";
static const char* kTd = " style=\"border:1px solid #cfd6e2;padding:3px\"";
static std::string cell(const std::string& v, const std::string& extra = "") { return std::string("<td") + kTd + extra + ">" + htmlEscape(v) + "</td>"; }
static std::string head(std::initializer_list<const char*> h) { std::string o = "<tr>"; for (auto x : h) o += std::string("<th") + kTh + ">" + x + "</th>"; return o + "</tr>"; }
static std::string more(size_t total, int max, int cols) { return total > (size_t)max ? "<tr><td colspan=\"" + std::to_string(cols) + "\" style=\"padding:3px;color:#555\"><i>+ " + std::to_string(total - max) + " more (see the Console)</i></td></tr>" : ""; }
std::string reportHtml(const std::string& s, const ReportContext& ctx) {
    json j = parse(s); if (j.is_discarded() || !j.is_object()) return "<html><body><p>This report snapshot could not be read.</p></body></html>";
    auto str = [&](const char* k) { return j.contains(k) && j[k].is_string() ? j[k].get<std::string>() : std::string("-"); };
    const double before = j.value("risk_before", 0.0), after = j.value("risk_after", 0.0); char b[200];
    auto lvl = [](double v) { return v >= 60 ? "High" : v >= 30 ? "Medium" : "Low"; };
    const size_t nUsers = j.contains("users") ? j["users"].size() : 0, nPorts = j.contains("open_ports") ? j["open_ports"].size() : 0;
    size_t nAlerts = 0, nActive = 0; if (j.contains("alerts")) for (auto& a : j["alerts"]) { nAlerts++; if (a.value("status", "") == "active") nActive++; }
    const int M = ctx.maxRows; std::string o;
    o += "<html><head><meta charset=\"utf-8\"><style>p{margin-top:5px;margin-bottom:2px} ol{margin-top:2px;margin-bottom:2px} li{margin:0} hr{margin:2px}</style></head><body style=\"font-family:'DejaVu Sans',Arial,sans-serif;font-size:" + std::to_string(ctx.fontPx) + "px;color:#1a1f2b\">";
    o += "<table width=\"100%\"><tr><td><span style=\"font-size:" + std::to_string(ctx.fontPx + 8) + "px;font-weight:bold;color:#12305c\">Cyber Chowki Security Report</span><br><span style=\"color:#b3261e;font-weight:bold\">Confidential - Internal use only</span></td>"
         "<td align=\"right\"><span style=\"font-size:" + std::to_string(ctx.fontPx + 4) + "px;font-weight:bold\">" + htmlEscape(str("number")) + "</span></td></tr></table><hr>";
    o += "<table width=\"100%\" cellspacing=\"0\">";
    auto row = [&](const char* k, const std::string& v) { o += std::string("<tr><td width=\"22%\"") + kTh + "><b>" + k + "</b></td>" + cell(v) + "</tr>"; };
    row("Report number", str("number")); row("Date and time (UTC)", str("time")); row("Prepared by", str("prepared_by")); row("Triggering action", actionTitle(str("trigger")) + " (" + str("trigger") + ")");
    row("What was done", str("details")); row("Why this report exists", actionWhy(str("trigger"))); row("Audit log reference", str("audit_ref")); o += "</table>";
    snprintf(b, sizeof b, "%.1f before, %.1f after", before, after);
    o += "<p><b>Executive summary.</b> Organization risk is <b style=\"color:" + levelColor(lvl(after)) + "\">" + lvl(after) + " (" + std::to_string((int)(after + 0.5)) + "/100)</b>; this action moved it from " + std::string(b) + ". The Console monitors " + std::to_string(nUsers) + " user(s) with " + std::to_string(nPorts) + " open port(s), "
         + std::to_string(nActive) + " active malware alert(s) (" + std::to_string(nAlerts) + " recorded) and " + std::to_string(j.contains("findings") ? j["findings"].size() : 0) + " permission finding(s) that need attention.</p>";
    o += "<p><b>Group risk</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"Group", "Average risk", "Level"});
    if (j.contains("groups")) for (auto& g : j["groups"]) { double v = g.value("avg_risk", 0.0); snprintf(b, sizeof b, "%.1f", v); o += "<tr>" + cell(g.value("name", "?")) + cell(b) + cell(lvl(v), std::string(" style=\"border:1px solid #cfd6e2;padding:3px;color:") + levelColor(lvl(v)) + "\"") + "</tr>"; } o += "</table>";
    o += "<p><b>Monitored users</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"User", "Address", "Group", "Risk", "Open ports", "Alerts"}); size_t shown = 0;
    if (j.contains("users")) { std::vector<json> us(j["users"].begin(), j["users"].end()); std::stable_sort(us.begin(), us.end(), [](const json& x, const json& y) { return x.value("risk", 0) > y.value("risk", 0); });
        for (auto& u : us) { if (shown++ >= (size_t)M) break; o += "<tr>" + cell(u.value("name", "?")) + cell(u.value("ip", "?")) + cell(u.value("group", "?")) + cell(std::to_string(u.value("risk", 0)) + " (" + u.value("level", "?") + ")") + cell(std::to_string(u.value("open_ports", 0))) + cell(std::to_string(u.value("alerts", 0))) + "</tr>"; } }
    o += more(nUsers, M, 6) + "</table>";
    if (j.contains("port_table")) {                                                                       // NEXT_TASK_9: same table as the Network Scan page (reports made before it keep the old table below)
        const size_t nT = j["port_table"].size(); o += "<p><b>Ports the firewall lets in</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"User", "Port", "Service", "Firewall", "State", "Behind it", "Severity"}); shown = 0;
        for (auto& p : j["port_table"]) { if (shown++ >= (size_t)M) break; const bool un = p.value("unreported", false); const std::string sev = p.value("severity", "?");
            o += "<tr>" + cell(p.value("user", "?")) + cell(std::to_string(p.value("port", 0)) + "/" + p.value("proto", "")) + cell(p.value("service", "")) + cell(p.value("firewall", "")) + cell(p.value("state", "")) + cell(p.value("behind", "")) +
                 cell(sev + (un ? " - UNREPORTED by the Agent" : ""), std::string(" style=\"border:1px solid #cfd6e2;padding:3px;color:") + (un ? "#b3261e" : (sev == "Info" ? "#555555" : levelColor(sev))) + ";font-weight:" + (un ? "bold" : "normal") + "\"") + "</tr>"; }
        if (!nT) o += "<tr><td colspan=\"7\" style=\"padding:3px;color:#555\">No ports reachable through the firewall were recorded.</td></tr>"; o += more(nT, M, 7) + "</table>";
        if (j.contains("hidden_ports")) for (auto& h : j["hidden_ports"]) o += "<p style=\"color:#555;margin:2px 0\">" + htmlEscape(h.value("user", "?")) + ": " + htmlEscape(h.value("line", "")) + ".</p>";
    } else {
    o += "<p><b>Open port exposure</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"User", "Port", "Service", "Severity"}); shown = 0;
    if (j.contains("open_ports")) for (auto& p : j["open_ports"]) { if (shown++ >= (size_t)M) break; o += "<tr>" + cell(p.value("user", "?")) + cell(std::to_string(p.value("port", 0)) + "/" + p.value("proto", "")) + cell(p.value("service", "")) + cell(p.value("severity", "?") + (p.value("unreported", false) ? " - UNREPORTED by the Agent" : ""), std::string(" style=\"border:1px solid #cfd6e2;padding:3px;color:") + (p.value("unreported", false) ? "#b3261e" : levelColor(p.value("severity", ""))) + ";font-weight:" + (p.value("unreported", false) ? "bold" : "normal") + "\"") + "</tr>"; }
    if (!nPorts) o += "<tr><td colspan=\"4\" style=\"padding:3px;color:#555\">No open ports recorded.</td></tr>"; o += more(nPorts, M, 4) + "</table>";
    }
    o += "<p><b>Malware detections</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"User", "File", "Reason", "Status"}); shown = 0;
    if (j.contains("alerts")) for (auto& a : j["alerts"]) { if (shown++ >= (size_t)std::min(M, 6)) break; o += "<tr>" + cell(a.value("user", "?")) + cell(a.value("path", "?")) + cell(a.value("reason", "")) + cell(a.value("status", "?")) + "</tr>"; }
    if (!nAlerts) o += std::string("<tr><td colspan=\"4\" style=\"padding:3px;color:#555\">") + (j.contains("alerts") ? "No malware detections recorded." : "Not recorded in this report (created before malware detection existed).") + "</td></tr>"; o += more(nAlerts, std::min(M, 6), 4) + "</table>";
    const size_t nF = j.contains("findings") ? j["findings"].size() : 0;
    o += "<p><b>Permission findings</b></p><table width=\"100%\" cellspacing=\"0\">" + head({"User", "Setting", "Current value", "Status"}); shown = 0;
    if (j.contains("findings")) for (auto& f : j["findings"]) { if (shown++ >= (size_t)std::min(M, 8)) break; o += "<tr>" + cell(f.value("user", "?")) + cell(f.value("item", "?")) + cell(f.value("current", "")) + cell(f.value("status", "") == "bad" ? "Risky" : "Warning") + "</tr>"; }
    if (!nF) o += std::string("<tr><td colspan=\"4\" style=\"padding:3px;color:#555\">") + (j.contains("findings") ? "No risky settings recorded (or no SSH check has been run)." : "Not recorded in this report (created before this section existed).") + "</td></tr>"; o += more(nF, std::min(M, 8), 4) + "</table>";
    o += "<p><b>Recommendations</b></p><ol>"; auto rec = reportRecommendations(s); for (size_t i = 0; i < rec.size() && i < (size_t)std::min(M, 6); i++) o += "<li>" + htmlEscape(rec[i]) + "</li>"; if (rec.size() > (size_t)std::min(M, 6)) o += "<li><i>+ " + std::to_string(rec.size() - std::min(M, 6)) + " more</i></li>"; o += "</ol>";
    o += "<p style=\"color:" + std::string(ctx.auditOk ? "#1b7f3b" : "#b3261e") + "\"><b>Verify before export:</b> " + htmlEscape(ctx.auditStatus) + "</p>";
    o += "<table width=\"100%\"><tr><td>Prepared by: ______________________<br>Date: ______________</td><td>Reviewed by: ______________________<br>Date: ______________</td></tr></table>";
    o += "<hr><p style=\"color:#555;font-size:" + std::to_string(std::max(8, ctx.fontPx - 2)) + "px\">" + htmlEscape(ctx.consoleName) + " &middot; Cyber Chowki Console &middot; Confidential - Internal use only &middot; " + htmlEscape(str("number")) + "</p></body></html>";
    return o;
}
}
