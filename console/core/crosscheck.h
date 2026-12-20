#pragma once
// Cross-check (NEXT_TASK_7 step 2): the ports Nmap sees open from OUTSIDE against the listening sockets the Agent reports from INSIDE. Pure logic: no database, no network.
//   open in Nmap, not in the Agent report  -> "Unreported open port" (High): the PC answers, but its Agent did not list it
//   listening in the Agent report, not open in Nmap -> informational "local only or filtered" (never a risk: firewalls and 127.0.0.1 are normal)
// Never a false alarm from missing data: no Agent, offline Agent, no report or a report older than 5 minutes skips the check with a plain message.
// UDP: Nmap's "open|filtered" is uncertain and is never treated as a mismatch.
#include <string>
#include <vector>
namespace cc {
constexpr long long kMaxReportAgeSeconds = 300;
struct PortKey { std::string proto; int port = 0; bool operator<(const PortKey& o) const { return proto != o.proto ? proto < o.proto : port < o.port; } bool operator==(const PortKey& o) const { return proto == o.proto && port == o.port; } };
struct NmapPort { std::string proto; int port = 0; std::string state; };              // state as stored: open | closed | filtered | open|filtered
struct CrossInput {
    std::vector<NmapPort> nmap; std::vector<PortKey> agentListening;                  // agentListening may contain the same port several times (IPv4 and IPv6)
    bool hasAgent = false, agentOnline = false, haveReport = false; long long reportAgeSeconds = -1;
};
struct CrossResult {
    bool checked = false; std::string skipReason;                                      // skipReason: a plain sentence for the admin (empty when checked)
    std::vector<PortKey> unreported, localOnly, uncertain;                             // sorted, without duplicates
};
CrossResult crossCheck(const CrossInput& in);
std::string describeCross(const CrossResult& r);                                       // one-line summary for the pages
extern const char* const kUnreportedTooltip;                                           // the explanation shown next to the red badge
}
