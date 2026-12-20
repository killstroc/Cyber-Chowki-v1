#include "port_view.h"
#include "stop_rules.h"
#include <algorithm>
#include <fstream>
#include <map>
#include <sstream>
namespace cc {
const char* const kProtectedSshText = "SSH: the Console reaches this PC through it, so it is never closed or stopped.";
bool AgentView::ufwAllows(const std::string& proto, int port) const { for (auto& a : ufwAllow) if (a.proto == proto && port >= a.from && port <= a.to) return true; return false; }
bool AgentView::ufwHides(const std::string& proto, int port) const { return ufwKnown && ufwActive && ufwComplete && !ufwAllows(proto, port); }
bool AgentView::fresh() const { return hasAgent && online && haveReport && ageSeconds >= 0 && ageSeconds <= 300; }
std::string AgentView::whyNotFresh() const {
    if (!hasAgent) return "this PC has no Agent";
    if (!online) return "the Agent is offline";
    if (!haveReport) return "the Agent has not sent its list yet";
    if (ageSeconds < 0 || ageSeconds > 300) return "the Agent's list is " + std::to_string(std::max(1ll, ageSeconds / 60)) + " minutes old; scan again";
    return "";
}
std::string HiddenSummary::line() const {
    std::string s;
    if (hidden > 0) { s = std::to_string(hidden) + (hidden == 1 ? " port is" : " ports are") + " hidden by the firewall"; std::string in;
        if (blockedByConsole > 0) in = std::to_string(blockedByConsole) + " blocked by the Console";
        if (programKnown && withProgram > 0) in += std::string(in.empty() ? "" : ", ") + std::to_string(withProgram) + " of them " + (withProgram == 1 ? "has" : "have") + " a program running";
        if (!in.empty()) s += " (" + in + ")"; }
    if (uncertainUdp > 0) s += std::string(s.empty() ? "" : ". ") + std::to_string(uncertainUdp) + " UDP " + (uncertainUdp == 1 ? "port gave" : "ports gave") + " no answer (open or filtered, Nmap cannot tell)";
    return s;
}
namespace {
const Listener* findListener(const AgentView& a, const std::string& proto, int port, bool includeLoop) {
    const Listener* best = nullptr; for (auto& l : a.listeners) if (l.proto == proto && l.port == port && (includeLoop || !l.loopOnly)) { if (!best || (best->program.empty() && !l.program.empty())) best = &l; } return best;
}
}
PortView classifyView(const PortRow& r, const AgentView& agent) {
    PortView v; const bool fresh = agent.fresh(); const Listener* l = fresh ? findListener(agent, r.proto, r.port, true) : nullptr;
    const bool reachable = l && !l->loopOnly; const std::string prog = l ? l->program : ""; v.program = prog; v.unit = l ? l->unit : "";
    std::string why; if (!fresh) why = agent.whyNotFresh();
    const bool ssh = r.proto == "tcp" && r.port == 22; const bool protectedProg = ssh || (!prog.empty() && ca::protectedProgramName(prog)) || (l && !l->unit.empty() && ca::protectedProgramName(l->unit));
    // UDP: Nmap cannot confirm a silent UDP listener (it answers "closed" when the probe is refused, or open|filtered). The probe still got through the firewall, so when the PC itself reports a program
    // listening (not on 127.0.0.1) the port is shown as open with that program, and it counts for the risk like an open TCP port (NEXT_TASK_26 5b; a UDP port with nothing behind it adds nothing).
    const bool udpReported = !r.adminClosed && r.proto == "udp" && (r.state == "closed" || r.state == "open|filtered") && reachable;
    v.state = r.adminClosed ? "closed" : ((r.state == "open" || udpReported) ? "open" : "closed"); v.firewall = r.adminClosed ? "Blocked by Console" : "Allowed";
    if (r.unverified && !r.adminClosed && !(agent.ufwKnown && (!agent.ufwActive || agent.ufwAllows(r.proto, r.port)))) v.firewall = "unknown";      // reopened, no rescan: "Allowed" only when the PC's ufw says so
    v.severityShown = ((r.state == "open" || udpReported) && !r.adminClosed) ? r.severity : "Info";                // closed ports add nothing to the risk score: shown as information
    v.countsForRisk = (r.state == "open" || udpReported) && !r.adminClosed;          // NEXT_TASK_26 5b: a UDP port with a program behind it counts like a TCP one
    auto nameOr = [&](const char* alt) { return prog.empty() ? std::string(alt) : prog; };
    if (r.adminClosed) {
        v.canReopen = true;
        if (l) {                                          // the Agent still lists a program there
            v.kind = PortKind::BlockedProgram; v.behind = nameOr("a program (name not reported)"); v.label = "Closed by Console, program still running";
            v.tooltip = "The Console blocked this port with a firewall rule, but the program is still running on the PC. Stop it to be sure, or reopen the port.";
            if (protectedProg) v.stopWhy = ssh ? kProtectedSshText : "This program is needed to reach the PC (SSH, the Cyber Chowki programs or the network), so it is never stopped.";
            else if (prog.empty()) v.stopWhy = "The Agent did not say which program this is, so it will not stop it (update the Agent, and it must run as root).";
            else v.canStop = true;
        } else { v.kind = PortKind::BlockedNothing; v.behind = fresh ? "nothing" : "unknown"; v.label = "Closed by Console"; v.tooltip = fresh ? "Blocked by the Console's firewall rule; the Agent sees nothing listening." : "Blocked by the Console's firewall rule. What is behind it is unknown: " + why + "."; }
        return v;
    }
    if (r.state == "open" || udpReported) {
        v.canClose = !ssh;
        if (protectedProg) { v.kind = PortKind::Protected; v.behind = nameOr(ssh ? "sshd" : "protected program"); v.label = "Open, protected"; v.tooltip = std::string(ssh ? kProtectedSshText : "This program is needed to reach the PC (SSH, the Cyber Chowki programs or the network), so it is never closed or stopped.");
            v.canClose = false; v.closeStopWhy = v.tooltip; return v; }
        if (!fresh) { v.kind = PortKind::OpenNoAgentInfo; v.behind = "unknown"; v.label = "Open, behind it unknown"; v.tooltip = "Open from outside. What listens behind it is unknown: " + why + "."; v.closeStopWhy = "Needs the Agent's list: " + why + "."; return v; }
        if (!l) { v.kind = PortKind::Unreported; v.behind = "not reported"; v.label = "Open, Agent does not list it"; v.tooltip = "Nmap sees it open from outside, but the Agent does not list a program listening on it."; v.closeStopWhy = "The Agent does not list a program on this port, so there is nothing it can stop. Use Close port."; return v; }
        if (prog.empty()) { v.kind = PortKind::OpenProgramUnnamed; v.behind = "a program (name not reported)"; v.label = "Open, program listening"; v.tooltip = "A program listens on this port, but the Agent did not say which."; v.closeStopWhy = "The Agent did not say which program this is, so it will not stop it (update the Agent, and it must run as root)."; return v; }
        v.kind = PortKind::OpenProgram; v.behind = prog; v.label = "Open, program listening"; v.tooltip = prog + " listens on this port and the firewall lets traffic in."; v.canCloseStop = true;
        if (udpReported) v.tooltip += " UDP: Nmap cannot confirm silent UDP ports; the PC reports a program listening.";
        return v;
    }
    // Nmap "closed": the probe got through the firewall and nothing answered
    v.canClose = !ssh; if (ssh) v.closeStopWhy = kProtectedSshText;
    if (!fresh) { v.kind = PortKind::AllowedClosed; v.behind = "unknown"; v.label = "Closed, allowed"; v.tooltip = "The firewall lets traffic to this port in and nothing answered. Whether a program is behind it is unknown: " + why + "."; return v; }
    if (r.unverified && !r.adminClosed && !(l && l->loopOnly)) { v.kind = PortKind::AllowedClosed; v.behind = l ? nameOr("a program") : "unknown"; v.label = "Reopened, not rescanned yet"; v.tooltip = "The Console put this port back (Undo or Reopen). The last scan was made while the port was blocked, so its answer is out of date. Press Scan to verify."; return v; }          // NEXT_TASK_26 5: no stale \"local only\" picture
    if (l && l->loopOnly) { v.kind = PortKind::AllowedLocalOnly; v.behind = nameOr("a program") + " (this PC only)"; v.label = "Closed, program listens on this PC only"; v.tooltip = "The firewall lets traffic in, and the program listens only on 127.0.0.1, so nothing from the network can reach it."; return v; }
    if (l) { v.kind = PortKind::AllowedLocalOnly; v.behind = nameOr("a program"); v.label = "Closed, program not reachable"; v.tooltip = "The firewall lets traffic in and the Agent lists a program, but Nmap got no answer."; return v; }
    v.kind = PortKind::AllowedNothing; v.behind = "nothing"; v.label = "Closed, allowed but nothing listening"; v.tooltip = "The firewall has a rule that lets traffic to this port in, but no program listens on it. Closing the port removes a rule that is not needed."; return v;
}
const char* badgeText(PortKind k) {
    switch (k) { case PortKind::Protected: return "PROTECTED"; case PortKind::OpenProgram: case PortKind::OpenProgramUnnamed: return "OPEN";
        case PortKind::OpenNoAgentInfo: return "OPEN ?"; case PortKind::Unreported: return "UNREPORTED"; case PortKind::AllowedNothing: return "NO LISTENER";
        case PortKind::AllowedClosed: return "ALLOWED"; case PortKind::AllowedLocalOnly: return "LOCAL ONLY"; case PortKind::BlockedProgram: return "BLOCKED, RUNNING"; case PortKind::BlockedNothing: return "BLOCKED"; }
    return "";
}
std::vector<LegendEntry> legendEntries() {
    return {{PortKind::OpenProgram, badgeText(PortKind::OpenProgram), "open, a program is listening"}, {PortKind::AllowedNothing, badgeText(PortKind::AllowedNothing), "allowed by the firewall but nothing is listening"},
            {PortKind::BlockedProgram, badgeText(PortKind::BlockedProgram), "closed by the Console, program still running"}, {PortKind::Protected, badgeText(PortKind::Protected), "protected (SSH): never closed or stopped"}};
}
PortTable buildPortTable(const std::vector<PortRow>& rows, const AgentView& agent, int extraFiltered, int extraClosed, const std::set<std::pair<std::string, int>>& scanned) {
    PortTable t; t.agent = agent; std::set<std::pair<std::string, int>> hasRow;
    for (auto& r : rows) {
        const bool filtered = r.state == "filtered" || r.state == "open|filtered"; hasRow.insert({r.proto, r.port});                 // a port Nmap listed one by one is never also counted among the folded ones
        if (filtered && !r.adminClosed && r.state == "open|filtered" && r.proto == "udp" && agent.fresh()) { bool rl = false; for (auto& x : agent.listeners) if (x.proto == r.proto && x.port == r.port && !x.loopOnly) rl = true; if (rl) { t.shown.push_back({r, classifyView(r, agent)}); continue; } }
        if (filtered && !r.adminClosed) { if (r.state == "open|filtered") t.hidden.uncertainUdp++; else { t.hidden.hidden++; if (agent.fresh()) { const Listener* l = nullptr; for (auto& x : agent.listeners) if (x.proto == r.proto && x.port == r.port && !x.loopOnly) l = &x; if (l) t.hidden.withProgram++; } } continue; }
        // NEXT_TASK_14: the table lists only ports the PC's firewall lets traffic into. A port the Console blocked (or reopened since the scan) that ufw keeps out anyway is a hidden port, not a row.
        if ((r.adminClosed || r.unverified) && agent.ufwHides(r.proto, r.port)) { t.hidden.hidden++; if (r.adminClosed) { t.hidden.blockedByConsole++; t.hiddenBlocked.push_back({r.proto, r.port}); }
            if (agent.fresh()) { const Listener* l = nullptr; for (auto& x : agent.listeners) if (x.proto == r.proto && x.port == r.port && !x.loopOnly) l = &x; if (l) t.hidden.withProgram++; } continue; }
        t.shown.push_back({r, classifyView(r, agent)});
    }
    t.hidden.hidden += std::max(0, extraFiltered);
    t.hidden.programKnown = agent.fresh();
    // listening programs behind ports that Nmap folded into "N filtered ports": only when the folded state can only be filtered
    if (agent.fresh() && extraFiltered > 0 && extraClosed == 0 && !scanned.empty()) {
        std::set<std::pair<std::string, int>> seen; for (auto& l : agent.listeners) { if (l.loopOnly) continue; std::pair<std::string, int> k{l.proto, l.port}; if (!scanned.count(k) || hasRow.count(k) || !seen.insert(k).second) continue; t.hidden.withProgram++; }
    }
    if (t.hidden.withProgram > t.hidden.hidden) t.hidden.withProgram = t.hidden.hidden;
    auto rank = [](const ShownPort& s) { if (s.view.kind == PortKind::Unreported) return 0; if (s.view.kind == PortKind::BlockedProgram) return 1; if (s.row.state == "open" && !s.row.adminClosed) return 2; if (s.view.kind == PortKind::AllowedNothing) return 3; return 4; };
    std::stable_sort(t.shown.begin(), t.shown.end(), [&](const ShownPort& a, const ShownPort& b) { const int ra = rank(a), rb = rank(b); if (ra != rb) return ra < rb; if (a.row.proto != b.row.proto) return a.row.proto < b.row.proto; return a.row.port < b.row.port; });
    return t;
}
std::set<std::pair<std::string, int>> topPortsFromServices(const std::string& file, int n) {
    std::set<std::pair<std::string, int>> out; std::ifstream f(file); if (!f) return out; std::string l; std::map<std::string, std::vector<std::pair<double, int>>> by;
    while (std::getline(f, l)) { if (l.empty() || l[0] == '#') continue; std::istringstream is(l); std::string name, pp; double freq = 0; if (!(is >> name >> pp >> freq)) continue; const size_t sl = pp.find('/'); if (sl == std::string::npos) continue;
        const std::string proto = pp.substr(sl + 1); if (proto != "tcp" && proto != "udp") continue; const int port = atoi(pp.c_str()); if (port > 0 && port < 65536) by[proto].push_back({freq, port}); }
    for (auto& kv : by) { auto& v = kv.second; std::stable_sort(v.begin(), v.end(), [](const std::pair<double, int>& a, const std::pair<double, int>& b) { return a.first > b.first; }); for (int i = 0; i < n && i < (int)v.size(); i++) out.insert({kv.first, v[i].second}); }
    return out;
}
}
