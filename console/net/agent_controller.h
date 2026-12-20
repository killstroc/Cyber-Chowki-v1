#pragma once
// Sends whitelisted commands to Agents and reports their answers (UI glue; rules live in cc::AgentService).
// Also: pushes the known-bad hash list and asks for a report when an Agent connects, keeps isolation alive (keep_isolated),
// and marks PCs Offline after 90 s without a heartbeat.
#include "agent_server.h"
#include <QHash>
#include <QObject>
#include <QTimer>
class AgentController : public QObject {
    Q_OBJECT
public:
    AgentController(AgentServer& server, QObject* parent = nullptr);
    // alertId links the command to a malware alert card (its status changes with the result).
    bool run(long long userId, const QString& cmd, const ca::json& args, long long alertId = 0, bool silent = false, QString* error = nullptr);
    void pause();                      // stop the sweep/keep-alive timers (before the database is replaced by a restore)
    void resume();
    // The known-bad list goes to an Agent in parts of 5000 entries (a command line is limited to 1 MiB). force=false: only when the Agent's reported version differs.
    // Returns the number of commands sent (0 = the Agent already has the current list or is not online).
    int pushHashlist(long long userId, bool force);
    // After a scan: ask the Agent for a FRESH report (listening sockets) and then compare it with the scan (see OrgService::crossCheck). Without an online Agent the check runs at once and says why it was skipped.
    void crossCheckAfterScan(long long userId);
    void refreshReport(long long userId);                    // silent "report" so the Network Scan page learns what listens now
    int pushHashlistToAll(bool force, int* onlinePcs = nullptr, int* alreadyCurrent = nullptr);     // returns how many PCs got commands
signals:
    void finished(long long userId, const QString& cmd, bool ok, const QString& message);
    void changed();
private:
    void onDone(const cc::CommandDone& d); void sweep(); void keepAlive();
    AgentServer& srv_; QHash<long long, QTimer*> timers_; QHash<long long, bool> silent_; QTimer sweepTimer_, keepTimer_; QHash<long long, qint64> lastPush_;
};
