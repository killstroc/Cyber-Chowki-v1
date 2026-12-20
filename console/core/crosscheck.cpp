#include "crosscheck.h"
#include <algorithm>
#include <set>
namespace cc {
const char* const kUnreportedTooltip = "The PC answers on this port but its Agent did not list it. The Agent may be outdated, the port may be opened by something hiding from the Agent, or the Agent may be compromised.";
static std::string minutes(long long s) { return std::to_string(s / 60) + " min " + std::to_string(s % 60) + " s"; }
CrossResult crossCheck(const CrossInput& in) {
    CrossResult r;
    if (!in.hasAgent) { r.skipReason = "Cross-check skipped: this PC has no Agent yet, so there is nothing to compare the scan with."; return r; }
    if (!in.agentOnline) { r.skipReason = "Cross-check skipped: the Agent is offline, so its report may be out of date."; return r; }
    if (!in.haveReport || in.reportAgeSeconds < 0) { r.skipReason = "Cross-check skipped: the Agent has not sent a report yet."; return r; }
    if (in.reportAgeSeconds > kMaxReportAgeSeconds) { r.skipReason = "Cross-check skipped: the Agent's last report is " + minutes(in.reportAgeSeconds) + " old (the limit is 5 min)."; return r; }
    r.checked = true; std::set<PortKey> agent(in.agentListening.begin(), in.agentListening.end());                    // IPv4 and IPv6 duplicates collapse here
    std::set<PortKey> nmapSeen, un, loc, unc;
    for (auto& p : in.nmap) {
        const PortKey k{p.proto, p.port}; nmapSeen.insert(k);
        if (p.state == "open") { if (!agent.count(k)) un.insert(k); }                                                    // confirmed open from outside, not listed inside
        else if (p.state == "open|filtered" && !agent.count(k)) unc.insert(k);                                           // uncertain (UDP): never a mismatch
    }
    for (auto& k : agent) { bool nmapOpen = false; for (auto& p : in.nmap) if (p.proto == k.proto && p.port == k.port && (p.state == "open" || p.state == "open|filtered")) nmapOpen = true; if (!nmapOpen) loc.insert(k); }
    r.unreported.assign(un.begin(), un.end()); r.localOnly.assign(loc.begin(), loc.end()); r.uncertain.assign(unc.begin(), unc.end()); return r;
}
std::string describeCross(const CrossResult& r) {
    if (!r.checked) return r.skipReason;
    std::string s = r.unreported.empty() ? "Cross-check: every open port seen by Nmap is also listed by the Agent." : "Cross-check: " + std::to_string(r.unreported.size()) + " open port(s) seen by Nmap are NOT in the Agent's report (red badge).";
    if (!r.localOnly.empty()) s += " " + std::to_string(r.localOnly.size()) + " port(s) listen on the PC but Nmap did not see them open (local only, filtered, or outside the 100 ports Nmap scans): not a risk.";
    return s;
}
}
