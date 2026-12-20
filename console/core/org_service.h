#pragma once
// Admin actions: every action validates, changes the database, appends to the audit log, stores the risk score in
// risk_history (when relevant) and stores a report snapshot (SPEC sections 8, 9, 10). No GUI code.
#include "user_repo.h"
#include "port_view.h"
#include "risk_service.h"
#include "audit.h"
#include "ssh_reply.h"
#include <functional>
#include <string>
#include <set>
#include <tuple>
#include <vector>
namespace cc {
struct ReportRow { long long id = 0; std::string number, ts, trigger, auditRef, json; };
struct AddUserResult { bool ok = false; std::string error; long long id = 0; IssuedToken token; };
class OrgService {
public:
    using Clock = std::function<long long()>;
    OrgService(Database& db, AuditLog& audit, Clock clock, std::string actor);
    void setActor(const std::string& a) { actor_ = a; }        // after the admin was renamed: new audit entries and reports carry the new name
    UserRepo& users() { return repo_; }
    Database& database() { return db_; }                  // for read-only history queries
    OrgRisk risk() { return computeOrgRisk(db_); }

    AddUserResult addUser(const std::string& name, const std::string& ip, const std::string& group, const std::string& site = "HQ");
    bool editUser(long long id, const std::string& name, const std::string& ip, const std::string& group, std::string* err);
    bool removeUser(long long id, std::string* err);
    IssuedToken newToken(long long userId);
    void scanStarted(long long userId);                                  // audit only; the report is made when the scan ends
    void scanFinished(long long userId, const std::vector<ScanPort>& ports, int extraFiltered = 0, int extraClosed = 0);
    void scanFailed(long long userId, const std::string& reason, bool cancelled);

    // ---- Increment 3: SSH checks and changes. All of these are database + audit + report only (no network).
    struct ChangeRow { std::string changeId, action, previous, now, ts; bool rolledBack = false; std::string kind; };
    struct PermRow { std::string item, current, status, fixLabel, fixAction; };
    void servicesChecked(long long userId, const std::string& unitsText, const std::string& filesText);       // NEXT_TASK_26 B: the services of a PC (read-only systemctl output), audit entry without a report
    struct ServicesData { bool have = false; std::string ts, units, files; };
    ServicesData servicesOf(long long userId) const;
    void permissionsChecked(long long userId, const HelperReply& r);                 // replaces findings, syncs closed ports
    void changeApplied(long long userId, const std::string& action, const HelperReply& r);
    // Folder and file access (acl-*): reads are audit-only, changes and undos also produce a report like every other admin action.
    // Cross-check of the latest Nmap scan against the Agent's latest report (see crosscheck.h): flags "unreported" ports (High, adds risk), keeps the result, audit entry + report when something is unreported.
    struct CrossStatus { bool known = false, checked = false; std::string ts, message; std::vector<std::pair<std::string, int>> localOnly, uncertain; int unreported = 0; };
    // NEXT_TASK_9: what the Network Scan table shows (only ports the firewall lets in, what is behind each, and the hidden-ports line)
    static const std::set<std::pair<std::string, int>>& nmapScannedPorts();            // the ports Nmap probes (top 100 per protocol), read once from nmap-services; empty if the file is missing
    AgentView agentView(long long userId) const;
    PortTable portTable(long long userId, const std::set<std::pair<std::string, int>>& scanned) const;
    void crossCheck(long long userId); void checkUfwOverrides(long long userId);
    CrossStatus crossStatus(long long userId) const;
    void storeAgentReport(long long userId, const std::string& listeningJson);        // the Agent's "listening" list from a report reply; also re-checks when a check was waiting for it
    // NEXT_TASK_14: the PC's ufw as the Agent reported it (read only). info = the report's "ufw" object; anything else (null, missing, wrong shape) means "not known".
    void storeAgentUfw(long long userId, const std::string& infoJson);
    // after a Close/Reopen answer from the helper: what it did to ufw ("restored" / "removed"; "" = nothing) updates the remembered ufw state, so the table is right before the next scan
    void ufwChangedByHelper(long long userId, const std::string& proto, int port, const std::string& what);
    void expectCrossCheck(long long userId) { waitingForReport_.insert(userId); }
    void cancelExpectedCrossCheck(long long userId) { waitingForReport_.erase(userId); }
    void hashListChanged(const std::string& details);                    // audit entry + report after the known-bad list was changed (import, download, add, remove, reset)
    void aclRead(long long userId, const std::string& action);
    void aclChanged(long long userId, const std::string& action, const HelperReply& r);
    void aclUndone(long long userId, const std::string& changeId, const HelperReply& r);
    std::vector<ChangeRow> aclChanges(long long userId) const;           // history of the folder-access card (the service card's changes() does not list these)
    bool setPcUser(long long userId, const std::string& pcUser, std::string* err);
    void changeRolledBack(long long userId, const std::string& changeId, const HelperReply& r);
    void sshFailed(long long userId, const std::string& action, const std::string& reason);
    void setOlderInstall(long long userId, bool on) { if (on) older_.insert(userId); else older_.erase(userId); }   // in memory only: this PC refused the Console's key (it still has the install from before the rename)
    bool olderInstall(long long userId) const { return older_.count(userId) != 0; }
    void hostKeyPinned(long long userId, const std::string& fingerprint);
    void hostKeyForgotten(long long userId);
    void hostKeyMismatch(long long userId, const std::string& seen);
    std::vector<ChangeRow> changes(long long userId) const;
    std::vector<PermRow> findings(long long userId) const;
    void patchService(long long userId, const std::string& unit, bool active, const std::string& enabled);         // after a stop/start/undo: the stored list shows the new state at once
    std::string lastCheck(long long userId) const;

    // Generic hooks for other services (AgentService): audit + optional risk history + report snapshot, or audit only.
    void record(const std::string& action, const std::string& details, double riskBefore, bool recordHistory) { finish(action, details, riskBefore, recordHistory); }
    void auditOnly(const std::string& action, const std::string& details);
    // "Close port and stop program" (NEXT_TASK_9): the admin's choice and an early stop are audited here; the close itself and the stop are audited when they finish.
    void agentListenerGone(long long userId, const std::string& proto, int port);       // after a successful stop: drop that listener from the stored Agent list so the row updates at once (a fresh report follows)
    void closeAndStopRequested(long long userId, const std::string& proto, int port, const std::string& program);
    void closeAndStopAborted(long long userId, const std::string& proto, int port, const std::string& program, const std::string& reason);

    std::vector<ReportRow> reports() const;
    struct Activity { std::string ts, actor, action, details; };
    std::vector<Activity> recentActivity(int n) const;
private:
    std::set<long long> older_;
    std::set<long long> waitingForReport_; std::set<std::tuple<long long, std::string, int>> unverified_;      // reopened since the last scan: the firewall state is not confirmed
    // audit + (optional) risk history + report. riskBefore was taken before the change.
    void finish(const std::string& action, const std::string& details, double riskBefore, bool recordHistory);
    std::string auditRef(long long id) const;
    Database& db_; AuditLog& audit_; Clock clock_; std::string actor_; UserRepo repo_;
};
}
