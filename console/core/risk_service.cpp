#include "risk_service.h"
#include "sqlhelp.h"
#include <nlohmann/json.hpp>
#include <set>
#include "services_info.h"
namespace cc {
OrgRisk computeOrgRisk(Database& db) {
    OrgRisk o; sqlite3* h = db.handle();
    std::vector<int> scores; std::map<std::string, std::vector<int>> byGroup;
    Stmt us(h, "SELECT id,name,ip,grp FROM users ORDER BY grp,name");
    while (us.row()) {
        UserRisk u; u.userId = us.i64(0); u.name = us.str(1); u.ip = us.str(2); u.group = us.str(3);
        UserRiskInput in;
        // NEXT_TASK_26 5b: an UDP port that Nmap could only call "closed" or "open|filtered" but that the PC itself reports a program listening on (not on 127.0.0.1) is an exposed service and counts like a TCP port
        std::set<int> udpListening; { Stmt ar(h, "SELECT listening FROM agent_reports WHERE user_id=?"); ar.num(1, u.userId); if (ar.row()) { auto j = nlohmann::json::parse(ar.str(0), nullptr, false);
            if (j.is_array()) for (auto& e : j) if (e.is_object() && e.value("proto", "") == "udp" && e.contains("port") && e["port"].is_number_integer() && !e.value("loop", false)) udpListening.insert(e["port"].get<int>()); } }
        { Stmt p(h, "SELECT port,proto,COALESCE(service,''),severity,state FROM ports WHERE user_id=? AND admin_closed=0 AND (state='open' OR (proto='udp' AND state IN ('closed','open|filtered')))"); p.num(1, u.userId);
          while (p.row()) { std::string sv = p.str(3); const bool confirmed = p.str(4) == "open"; if (!confirmed && !udpListening.count((int)p.i64(0))) continue;
              in.openPorts.push_back({(int)p.i64(0), p.str(1), p.str(2), sv == "High" ? Sev::High : sv == "Medium" ? Sev::Medium : Sev::Low}); } }
        { Stmt a(h, "SELECT COUNT(*) FROM alerts WHERE user_id=? AND status IN ('active','acknowledged')"); a.num(1, u.userId); if (a.row()) in.unresolvedMalware = (int)a.i64(0); }
        bool haveServices = false;          // NEXT_TASK_26 B5: the services table (when the PC has one) replaces the old "Service ..." findings
        { Stmt sv(h, "SELECT units,files FROM pc_services WHERE user_id=?"); sv.num(1, u.userId); if (sv.row()) { haveServices = true; for (const auto& r : parseServices(sv.str(0), sv.str(1))) { const int pts = serviceRiskPoints(r); if (pts > 0) in.services.push_back({r.unit.substr(0, r.unit.size() - 8), pts}); } } }
        { Stmt f(h, "SELECT item,status FROM perm_findings WHERE user_id=?"); f.num(1, u.userId);
          while (f.row()) { if (haveServices && f.str(0).rfind("Service ", 0) == 0) continue; std::string st = f.str(1); in.perms.push_back({f.str(0), st == "bad" ? PermState::Risky : st == "warn" ? PermState::Warning : PermState::Fixed}); } }
        u.risk = computeUserRisk(in); u.openPorts = (int)in.openPorts.size(); u.alerts = in.unresolvedMalware;
        { Stmt n(h, "SELECT COUNT(*) FROM ports WHERE user_id=? AND state='open' AND admin_closed=0 AND unreported=1"); n.num(1, u.userId); if (n.row()) u.unreported = (int)n.i64(0); }
        for (const auto& kv : u.risk.factors) o.factors[kv.first] += kv.second;
        for (const auto& p : in.openPorts) o.breakdown["Open ports"] += portWeight(p.sev);
        o.breakdown["Malware"] += 15 * in.unresolvedMalware;
        for (const auto& f : in.perms) o.breakdown["Permissions"] += f.state == PermState::Risky ? 8 : f.state == PermState::Warning ? 3 : 0;
        for (const auto& sv : in.services) o.breakdown["Permissions"] += sv.points;
        scores.push_back(u.risk.score); byGroup[u.group].push_back(u.risk.score); o.users.push_back(u);
    }
    for (const auto& g : byGroup) o.groupAvg[g.first] = averageScore(g.second);
    o.orgScore = averageScore(scores); return o;
}
void recordRiskHistory(Database& db, double score, const std::string& ts) { Stmt s(db.handle(), "INSERT INTO risk_history(ts,org_score) VALUES(?,?)"); s.text(1, ts).real(2, score); s.done(); }
std::vector<RiskPoint> riskHistory(Database& db, int limit) {
    std::vector<RiskPoint> v; Stmt s(db.handle(), "SELECT ts,org_score FROM (SELECT id,ts,org_score FROM risk_history ORDER BY id DESC LIMIT ?) ORDER BY id"); s.num(1, limit);
    while (s.row()) v.push_back({s.str(0), s.dbl(1)}); return v;
}
}
