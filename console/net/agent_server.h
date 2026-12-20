#pragma once
// TLS 1.3 server for the Agents (SPEC 7.2, 7.4, S-15). Qt networking in a worker thread so the UI never freezes.
// This class only moves bytes. Every protocol decision is made by cc::HubSession / cc::AgentService (tested without sockets);
// those touch the database, so each line is handed to the main thread (blocking call worker -> main, never the other way round).
#include "agent_hub.h"
#include "cert.h"
#include "enroll_service.h"
#include <QObject>
#include <QThread>
#include <QString>
class AgentWorker; class QTimer;
Q_DECLARE_METATYPE(cc::CommandDone)
class AgentServer : public QObject {
    Q_OBJECT
public:
    AgentServer(cc::AgentService& svc, cc::ConsoleCert cert, std::function<long long()> clock, QObject* parent = nullptr);
    ~AgentServer() override;
    bool start(const QString& bindAddress, quint16 port, QString* err);       // bindAddress "" = all interfaces
    void stop();                                                               // listener and connections closed; start() may be called again
    void shutdown();                                                           // also ends the worker thread (destructor)
    quint16 port() const { return port_; }
    void sendLine(const QString& deviceId, const QByteArray& line);           // thread-safe; delivered if that device is connected
    cc::AgentService& service() { return svc_; }
    // The one-command Add PC pages (curl over the same TLS port, recognised by ALPN "http/1.1"; Agents offer no ALPN and keep the NDJSON protocol).
    void setEnroll(cc::EnrollService* e) { enroll_ = e; }
signals:
    void agentOnline(long long userId, const QString& deviceId);               // authenticated hello (main thread)
    void commandDone(const cc::CommandDone& d);                                // an Agent answered a command (main thread)
    void dataChanged();                                                        // something visible changed: pages re-read the database
private:
    friend class AgentWorker;
    cc::AgentService& svc_; cc::ConsoleCert cert_; std::function<long long()> clock_; QThread thread_; AgentWorker* worker_ = nullptr; quint16 port_ = 0; QTimer* coalesce_ = nullptr; cc::EnrollService* enroll_ = nullptr;
};
