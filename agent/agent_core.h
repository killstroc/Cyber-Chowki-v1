#pragma once
// The Agent's brain: authenticates and executes Console commands (whitelist), scans files, queues alerts, manages isolation.
// No sockets and no threads of its own; thread-safe public methods. Everything OS-specific goes through IPlatform.
#include "alert_queue.h"
#include "isolation.h"
#include "platform.h"
#include "proto.h"
#include "quarantine.h"
#include "scanner.h"
#include "protocol.h"
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>
namespace ca {
struct AgentConfig {
    std::string deviceId, deviceKey;                 // key: 64 hex chars (256 bit)
    std::string consoleIp; int consolePort = 8443; std::string certFingerprint;
    std::string stateDir = "/var/lib/cyberchowki-agent", logFile = "/var/log/cyberchowki-agent.log";
    std::vector<std::string> watchedDirs;
    std::string agentVersion = "1.0.0";
    // The Agent's OWN files are never reported (they contain detection code). Exact files only: the running program and these two installed files; matching is by SHA-256.
    std::string selfExe = "/proc/self/exe"; std::vector<std::string> selfFiles = {"/usr/local/bin/cyberchowki-agent", "/usr/local/bin/cyberchowki-helper"};
};
class Agent {
public:
    using Clock = std::function<long long()>;
    Agent(AgentConfig cfg, IPlatform& plat, Clock clock);
    bool start(std::string* err);                                   // creates state dirs, loads queue/hashlist/quarantine, recovers isolation
    // One line from the Console (already framed). Returns the reply line ("" = nothing to send, e.g. an ack).
    std::string handleLine(const std::string& line);
    void onFileReady(const std::string& path);                      // called by the watcher thread
    long long tick();                                               // lifts expired isolation; returns seconds until the next tick is useful
    std::vector<QueuedAlert> pendingAlerts() const { return queue_.pending(); }
    std::vector<std::string> watchedDirs() const;
    std::string helloLine(const std::string& nonce) const;
    std::string heartbeatLine() const;
    bool isolated() const;
    size_t hashCount() const;
    std::string listVersion() const;                                // fingerprint of the known-bad list (see hashlistVersion)
    std::function<void(const std::vector<std::string>&)> onWatchedChanged;   // set by the runtime: tells the watcher thread
    std::function<void()> onAlertQueued;                                      // set by the runtime: wakes the sender
    AlertQueue& queue() { return queue_; }
    Quarantine& quarantine() { return quar_; }
    std::string sessionNonce;                                       // not used for security; kept for diagnostics
private:
    json execute(const Command& c);
    json doReport(); json doQuarantine(const Command&); json doDelete(const Command&); json doRestore(const Command&);
    json doStopProgram(const Command&); json doIsolate(const Command&); json doUnisolate(const Command&); json doKeep(const Command&); json doScanFolder(const Command&);
    json doHashlist(const Command&); json doHashlistPart(const Command&); json doConfig(const Command&);
    json rescanWatched(); void scanTree(const std::string& dir, const ScanOptions& o, int& files, int budget, json& matches);
    void log(const std::string& line);
    void persistIsolation(); void persistWatched(); void loadHashlist(); void saveHashlist();
    void refreshSelf(); void loadSelfKnown(); void loadSeen(); void saveSeen(); void forgetAlerts(const std::string& path); static std::string identityOf(const std::string& path);
    bool raiseAlert(const ScanResult& r, const std::string& path);
    bool applyIsolation(std::string& err);
    AgentConfig cfg_; IPlatform& plat_; Clock clock_;
    mutable std::mutex mu_; cc::ReplayGuard guard_{kMaxSkew}; long long lastId_ = 0;
    AlertQueue queue_; Quarantine quar_; IsolationState iso_; ScanOptions scan_; std::vector<std::string> watched_;
    // one alert per file path and SHA-256 and file identity; remembered on disk (alert_seen.json), so rescans, list updates and restarts do not repeat it
    std::vector<std::pair<std::string, std::string>> seen_;
    struct SelfFile { std::string path; long long size = -1, mtimeNs = 0; std::string sha; }; std::vector<SelfFile> self_; std::string exeSha_; std::set<std::string> selfHashes_; std::vector<std::string> selfKnown_;       // selfKnown_: hashes of the Agent's own files seen so far (at most 16, kept on disk), so older copies of its own earlier versions stay excluded
    std::map<std::string, std::string> staged_; std::string stagedVersion_; long long stagedNext_ = 1, stagedParts_ = 0;   // a chunked list update in progress
    std::string listVersion_;
};
std::string makeAlertId();
}
