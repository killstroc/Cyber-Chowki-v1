#pragma once
// Everything the Console does with Agents, without any network or GUI code (SPEC 5.8, 7.2 to 7.6, S-11, S-14, S-16).
// Database, audit, risk and report snapshots live here and are tested directly. Main-thread only (the database is).
#include "org_service.h"
#include "proto.h"
#include <functional>
#include <map>
#include <string>
#include <vector>
namespace cc {
struct EnrollResult { bool ok = false; std::string error, deviceId, deviceKey; long long userId = 0; };
struct AuthResult { bool ok = false; long long userId = 0; std::string deviceKey, error; };
struct AlertRow { long long id = 0, userId = 0; std::string userName, path, sha256, filetype, reason, status, quarantineId, createdAt; long long size = 0; double entropy = 0; };
struct Prepared { bool ok = false; std::string error, deviceId, line; long long id = 0; };
struct CommandDone { long long id = 0; bool known = false, ok = false; std::string cmd, message; long long userId = 0; };
constexpr long long kOfflineAfterSeconds = 90;                    // S-14

class AgentService {
public:
    using Clock = std::function<long long()>;
    AgentService(OrgService& org, Clock clock) : org_(org), db_(org.database()), clock_(std::move(clock)) {}
    // ---- enrollment and sessions
    EnrollResult enroll(const std::string& token, const std::string& host, const std::string& os, const std::string& peerIp);   // burns the token on success
    AuthResult authenticate(const std::string& deviceId, const std::string& nonce, const std::string& mac);                      // checks cc::helloMac
    void authFailed(const std::string& peerIp, const std::string& why);                                                          // audited, rate limited per address
    void connected(long long userId, const std::string& host, const std::string& os, const std::string& agentVersion, const std::string& peerIp);   // Online + IP update (S-11)
    void heartbeat(long long userId);
    std::vector<std::string> sweepOffline();                                   // marks PCs without a heartbeat for 90 s Offline (audit + alert); returns their names
    // ---- alerts
    struct AlertOutcome { bool ok = false, duplicate = false; std::string alertId, error; };
    AlertOutcome onAlert(long long userId, const ca::json& msg);               // stores metadata only; duplicate alert_id ignored
    std::vector<AlertRow> alerts(long long userId = 0, bool onlyOpen = false) const;      // userId 0 = all users, newest first
    int activeAlerts() const;                                                          // new alerts that nobody has acknowledged yet
    int acknowledgedAlerts() const;
    // Acknowledge = "I have seen this". It only changes the status (active -> acknowledged), writes ONE audit entry and a report. It never deletes a file, never isolates a PC and sends no command.
    // The file is still on the PC, so the alert still counts for the risk score and can still be quarantined or the PC isolated. userId 0 = every PC; alertId 0 = every new alert in that scope.
    struct AckResult { int count = 0; std::vector<std::string> pcs; };
    AckResult acknowledgeAlerts(long long userId, long long alertId);
    int newAlertsFor(long long userId) const;                                          // how many an "acknowledge all" would change (0 = every PC)
    std::vector<std::string> knownBadHashes() const;
    std::vector<std::pair<std::string, std::string>> knownBadEntries() const;       // (sha256, label) sorted by hash: what is pushed to the Agents
    std::string knownBadVersion() const;                                            // the fingerprint an up-to-date Agent reports in hello and every heartbeat
    void setAgentListVersion(long long userId, const std::string& v);               // from the Agent's hello and heartbeat (memory only)
    std::string agentListVersion(long long userId) const;                           // "" = the Agent did not say (an old Agent)
    std::vector<long long> onlineUsers() const;
    OrgService& org() { return org_; }
    void noteAudit(const std::string& action, const std::string& details) { org_.auditOnly(action, details); }
    // ---- commands (whitelist only; the user must be enrolled and Online, S-11)
    Prepared prepare(long long userId, const std::string& cmd, const ca::json& args, long long alertId = 0);
    CommandDone complete(const std::string& deviceId, const ca::json& reply);                       // Agent reply to a prepared command
    void commandTimedOut(long long commandId);
    bool deviceFor(long long userId, std::string& deviceId) const;
    bool userForDevice(const std::string& deviceId, long long& userId) const;
    std::vector<long long> isolatedUsers() const;
    long long revertAfter(long long userId) const;
private:
    struct Pending { long long userId = 0, alertId = 0; std::string cmd; ca::json args; };
    long long nextCommandId(); void setStatus(long long userId, const char* status); std::string nameOf(long long userId) const;
    std::map<long long, std::string> listVersions_; OrgService& org_; Database& db_; Clock clock_; std::map<long long, Pending> pending_; std::map<std::string, std::pair<int, long long>> authFails_;
};
}
