#pragma once
// What the Network Scan table shows for each port (NEXT_TASK_9). Pure logic: no database, no network, no GUI, so every state is unit tested.
// A row exists only for a port whose traffic the firewall LETS IN (Nmap open or closed) or that the Console blocked itself. Ports Nmap calls "filtered" are
// not rows: they are counted in one quiet line ("N ports are hidden by the firewall"). For every row the Agent's own list of listening sockets says what is behind it.
#include "user_repo.h"
#include <set>
#include <string>
#include <vector>
namespace cc {
enum class PortKind {
    Protected,            // SSH (22/tcp), sshd, or the Cyber Chowki Agent itself: never closed-and-stopped
    OpenProgram,          // Nmap open + the Agent sees a program listening
    OpenProgramUnnamed,   // Nmap open + the Agent lists it, but did not say which program (older Agent, or not run as root)
    OpenNoAgentInfo,      // Nmap open, no usable Agent report: cannot say what is behind it
    Unreported,           // Nmap open but the Agent does not list it (existing High finding)
    AllowedNothing,       // Nmap closed (the firewall let the probe in, nothing answered) and the Agent confirms nothing listens
    AllowedClosed,        // Nmap closed, no usable Agent report
    AllowedLocalOnly,     // Nmap closed, but a program listens on this PC only (127.0.0.1)
    BlockedProgram,       // closed by the Console, and the Agent still lists a program listening there
    BlockedNothing,       // closed by the Console, nothing listening (or not known)
};
struct Listener { std::string proto; int port = 0; std::string program, unit; int pid = 0; bool loopOnly = false; };
struct AgentView {
    bool hasAgent = false, online = false, haveReport = false; long long ageSeconds = -1;
    std::vector<Listener> listeners;
    // NEXT_TASK_14: what the PC's ufw allows, from the last Agent report (read only). ufwKnown=false (old Agent, offline PC, report without ufw data): nothing is hidden because of it.
    bool ufwKnown = false, ufwActive = false, ufwComplete = true;
    struct Allow { std::string proto; int from = 0, to = 0; }; std::vector<Allow> ufwAllow;
    bool ufwAllows(const std::string& proto, int port) const;                // an allow rule covers it
    bool ufwHides(const std::string& proto, int port) const;                 // ufw is active, its list is complete and has no allow rule for it: the PC's firewall keeps this port out
    bool fresh() const;                                                    // usable: an online Agent and a report not older than 5 minutes
    std::string whyNotFresh() const;                                       // plain sentence for the admin when it is not
};
struct PortView {
    PortKind kind = PortKind::OpenNoAgentInfo;
    std::string firewall, state, behind, label, tooltip, program, unit, severityShown;  // firewall: "Allowed" / "Blocked by Console"; state: open / closed; behind: program name, "nothing" or "unknown"
    bool canClose = false, canCloseStop = false, canStop = false, canReopen = false;
    std::string closeStopWhy, stopWhy;                                     // why the button is disabled (plain text), when it is
    bool countsForRisk = false;                                            // true only for state open and not blocked: mirrors the risk engine
};
struct ShownPort { PortRow row; PortView view; };
struct HiddenSummary {
    int hidden = 0, withProgram = 0, uncertainUdp = 0, blockedByConsole = 0; bool programKnown = false;   // blockedByConsole: hidden ports that are the Console's own blocks (part of "hidden")
    std::string line() const;                                              // "" when nothing is hidden; e.g. "93 ports are hidden by the firewall (2 of them have a program running)"
};
struct PortTable { std::vector<ShownPort> shown; HiddenSummary hidden; AgentView agent; std::vector<std::pair<std::string, int>> hiddenBlocked; };

PortView classifyView(const PortRow& r, const AgentView& agent);
// extraFiltered/extraClosed come from Nmap's collapsed "extraports" lines; scanned = the ports Nmap was asked to probe (top 100 per protocol), may be empty.
PortTable buildPortTable(const std::vector<PortRow>& rows, const AgentView& agent, int extraFiltered, int extraClosed, const std::set<std::pair<std::string, int>>& scanned);
// The ports nmap probes with --top-ports n, per protocol, read from an nmap-services file ("name port/proto frequency"). Empty set when the file cannot be read.
std::set<std::pair<std::string, int>> topPortsFromServices(const std::string& servicesFile, int n);
extern const char* const kProtectedSshText;
const char* badgeText(PortKind k);                                         // the short badge on the map node and in the legend: every kind has its own text, colour is never the only difference
struct LegendEntry { PortKind kind; std::string badge, meaning; };
std::vector<LegendEntry> legendEntries();                                  // the four states of NEXT_TASK_9 (a) to (d)
}
