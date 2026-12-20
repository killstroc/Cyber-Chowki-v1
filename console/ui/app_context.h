#pragma once
namespace cc { class EnrollService; }
#include <functional>
// Shared handles passed to the pages, plus a small signal bus. Pages call OrgService for every change and
// emit bus->changed() so the other pages refresh. No business logic here.
#include "org_service.h"
#include "cert.h"
#include "pc_admin.h"
#include <QObject>
#include <QString>
#include <QColor>
struct DataBus : QObject {
    Q_OBJECT
signals:
    void changed();                       // any data changed: pages re-read the database
    void openScan(long long userId);
    void openMalware();                   // the Overview "Respond" button
    void openAudit();                     // the Overview "Audit log" button      // jump to Network Scan with this PC selected
};
class SshController; class AgentController;
namespace cc { class HashListStore; }
namespace cc { class AgentService; class AuditLog; class AuthService; }
namespace cc { class SessionReports; }
struct AppContext {
    cc::OrgService* org = nullptr; cc::PcAdmin* admin = nullptr; SshController* ssh = nullptr; cc::AgentService* agents = nullptr; cc::AuditLog* audit = nullptr; cc::SessionReports* sessions = nullptr; cc::AuthService* auth = nullptr; cc::HashListStore* hashes = nullptr; cc::EnrollService* enroll = nullptr; AgentController* agentCtl = nullptr; int agentPort = 8443; DataBus* bus = nullptr; class NetStatus* net = nullptr; cc::ConsoleCert cert; QString company; QString reportsDir;   // where exported PDFs go (see cc::defaultReportsDir); empty = ask the admin every time
    std::function<void(bool)> pauseServices;   // true: stop the Agent server and timers (database is about to be replaced by a restore); false: start them again
};
inline QColor levelColor(const QString& level) { return level == "High" ? QColor("#e5736b") : level == "Medium" ? QColor("#e8b84f") : QColor("#7cc08a"); }
inline QString levelFor(double s) { return s >= 60 ? "High" : s >= 30 ? "Medium" : "Low"; }
QString consoleAddress();                 // lab-network IPv4 of this Console (private address), for the enroll command
