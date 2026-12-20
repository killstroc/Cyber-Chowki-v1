// Cyber Chowki Console entry point: first-run wizard -> login (password + OTP) -> main window.
#include "auth_service.h"
#include "registration.h"
#include "legacy_names.h"
#include "sender_file.h"
#include "fsutil.h"
#include "ui/main_window.h"
#include "ui/app_font.h"
#include "ui/setup_wizard.h"
#include "ui/login_dialog.h"
#include "ui/change_dialog.h"
#include "ui/net_status.h"
#include "connectivity.h"
#include "ui/reset_dialog.h"
#include "ui/app_context.h"
#include "ui/users_page.h"
#include "ui/scan_page.h"
#include "registration.h"
#include "ui/window_fit.h"
#include "ui/risk_page.h"
#include "ui/overview_page.h"
#include "ui/reports_page.h"
#include "ui/permissions_page.h"
#include "ui/ssh_controller.h"
#include "ui/malware_page.h"
#include "ui/audit_page.h"
#include "ui/pages.h"
#include "reports_dir.h"
#include "hashlist.h"
#include "builtin_hashlist.h"
#include "ui/settings_page.h"
#include "ui/idle_watcher.h"
#include "session_report.h"
#include "agent_service.h"
#include "net/agent_server.h"
#include "net/agent_controller.h"
#include "pc_ssh_store.h"
#include "pc_admin.h"
#include "cert.h"
#include <QApplication>
#include "extras.h"
#include <QSet>
#include <QTimer>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QMessageBox>
#include <ctime>
#include <cstdio>
#include <sys/stat.h>

#ifdef CC_PACKAGE
#define CC_DEV_TREE ""          // the packaged build has no source path inside it
#else
#define CC_DEV_TREE CC_PROJECT_DIR
#endif
int main(int argc, char** argv) {
    umask(077);                                  // every file we create (db journals included) is private (S-3)
    QApplication app(argc, argv); appfont::load(); app.installEventFilter(new ScreenFitFilter(&app));      // every dialog stays within 90 percent of the screen
    QFile qss(":/theme.qss"); if (qss.open(QIODevice::ReadOnly)) { app.setStyleSheet(QString::fromUtf8(qss.readAll())); appfont::applyAppFont(); }
    // Dev mode: print the OTP to the terminal. A real email sender comes in Increment 5.
    // the product is spelled Chowki everywhere now: an older Console's sender folder (see legacy_names.h) moves to the new folder. Sender files are never lost or deleted.
    if (!(std::getenv("CYBERCHOWKI_SENDER_DIR") && *std::getenv("CYBERCHOWKI_SENDER_DIR"))) { auto m = cc::migrateConfigDir(cc::oldSenderDir(), cc::senderDir()); if (!m.notice.empty()) fprintf(stderr, "[notice] %s\n", m.notice.c_str()); }
    std::string dir = cc::defaultDataDir();
    if (const char* d = std::getenv("CYBERCHOWKI_DATA_DIR")) dir = d;       // lets tests/demos use a throw-away directory
    cc::AuthService auth(dir, cc::defaultKdf(), [] { return (long long)time(nullptr); },
        [](const std::string& to, const std::string& otp) { fprintf(stderr, "[DEV MODE] one-time code for %s: %s (valid 5 minutes)\n", to.c_str(), otp.c_str()); fflush(stderr); });

    // Dev mode (--dev or CYBERCHOWKI_DEV=1) prints codes in the terminal; without it every code is e-mailed from the project sender (cyberchowki-set-sender). There is no setting for it and no silent fallback.
    std::string devNote; bool dev = cc::devFromEnvironment(&devNote); for (int i = 1; i < argc; i++) if (std::string(argv[i]) == "--dev") dev = true;
    if (!devNote.empty()) fprintf(stderr, "[notice] %s\n", devNote.c_str());
    auth.setDevMode(dev);
    NetStatus net([] { return cc::internetReachable(); }); net.checkNow();
    for (;;) {
        if (!auth.isSetUp()) {
            // Registration e-mails a confirmation code from the project sender (cyberchowki-set-sender). Dev mode (--dev or CYBERCHOWKI_DEV=1) prints it in the terminal instead; there is no silent fallback to it.
            cc::RegistrationService reg(auth, [] { return (long long)time(nullptr); }, dev, [](const std::string& to, const std::string& code) { fprintf(stderr, "[DEV MODE] registration code for %s: %s (valid 5 minutes)\n", to.c_str(), code.c_str()); fflush(stderr); });
            SetupWizard w(auth, reg); w.setNetStatus(&net); w.rememberGeometry(true); if (w.exec() != QDialog::Accepted) return 0; }
        { LoginDialog l(auth); l.setNetStatus(&net); l.rememberGeometry(true); if (l.exec() != QDialog::Accepted) return 0; }
        // a second lock within 24 hours: a new password before anything else (the window cannot be skipped)
        while (auth.mustChangePassword()) { ChangeDialog d(auth, ChangeDialog::Password); d.setNetStatus(&net); d.setWindowTitle("Choose a new password (required)"); d.exec(); if (!d.done()) { auth.logout(); return 0; }
            showRecoveryCodes(nullptr, d.newBackupCodes(), "Your password was changed. These 8 recovery codes replace the old ones."); }
        // an organisation made before recovery codes existed: create them now (required, once). The old backup codes stop working when the new ones exist.
        if (auth.needsRecoveryCodes() && !runCreateRecoveryCodes(nullptr, auth)) { auth.logout(); return 1; }
        MainWindow win(QString::fromStdString(auth.company()), QString::fromStdString(auth.username()));
        // Increment 2: services and pages. Everything below the pages is non-GUI code with unit tests.
        cc::ConsoleCert cert; std::string certErr;
        if (!cc::ensureConsoleCert(dir, cert, &certErr)) { QMessageBox::critical(nullptr, "Certificate", QString::fromStdString("Cannot create the Console certificate: " + certErr)); auth.logout(); return 1; }
        cc::OrgService org(auth.db(), *auth.audit(), [] { return (long long)time(nullptr); }, auth.username());
        cc::PcSshStore sshKeys(auth.db(), [] { return (long long)time(nullptr); }); cc::PcAdmin admin(org, sshKeys); SshController sshCtl(admin);
        // Increment 4: the TLS server for the Agents (port from CYBERCHOWKI_AGENT_PORT, default 8443), running in its own thread
        cc::AgentService agents(org, [] { return (long long)time(nullptr); });
        int agentPort = 8443; if (const char* p = std::getenv("CYBERCHOWKI_AGENT_PORT")) { int v = atoi(p); if (v >= 1 && v <= 65535) agentPort = v; }
        cc::EnrollService enroll(org, admin, cc::spkiPin(cert.certPath), cert.fingerprint, agentPort, [] { return (long long)time(nullptr); },
            cc::defaultEnrollAssets(cc::userpcFolders(std::getenv("CYBERCHOWKI_USERPC_DIR"), QCoreApplication::applicationDirPath().toStdString(), "/usr/share/cyberchowki/userpc", CC_DEV_TREE)));       // one-command Add PC: the files come from CYBERCHOWKI_USERPC_DIR, next to the binary, the installed share folder, then the dev tree
        AgentServer agentServer(agents, cert, [] { return (long long)time(nullptr); }); AgentController agentCtl(agentServer); agentServer.setEnroll(&enroll);
        QString listenErr; const bool listening = agentServer.start("", (quint16)agentPort, &listenErr);
        cc::HashListStore hashStore(auth.db(), [] { return (long long)time(nullptr); }); hashStore.ensureBuiltin(cc::builtinHashlistText());          // first run: the built-in list (EICAR) is loaded once
        cc::SessionReports sessions(auth.db(), *auth.audit(), [] { return (long long)time(nullptr); }); sessions.sync(true);          // NEXT_TASK_26 C: the report of this session exists from sign-in on; earlier sessions are finalised (or migrated) here
        DataBus bus; AppContext ctx; ctx.sessions = &sessions; ctx.org = &org; ctx.admin = &admin; ctx.ssh = &sshCtl; ctx.agents = &agents; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.hashes = &hashStore; ctx.enroll = &enroll; ctx.agentCtl = &agentCtl; ctx.agentPort = agentPort; ctx.bus = &bus; ctx.net = &net; QObject::connect(&net, &NetStatus::changed, &win, [&win](bool on) { win.setOffline(!on); }); win.setOffline(!net.online()); ctx.cert = cert; ctx.reportsDir = QString::fromStdString(cc::defaultReportsDir(QCoreApplication::applicationDirPath().toStdString(), QDir::homePath().toStdString())); ctx.company = QString::fromStdString(auth.company());
        ctx.pauseServices = [&](bool pause) { if (pause) { agentCtl.pause(); agentServer.stop(); } else { agentCtl.resume(); agentServer.start("", (quint16)agentPort, nullptr); } };
        InstalledPages pages = installPages(win, ctx); auto* scanPage = pages.scan; auto* settingsPage = pages.settings; win.setPage(0);
        QObject::connect(&bus, &DataBus::openMalware, &win, [&win] { win.setPage(5); }); QObject::connect(&bus, &DataBus::openAudit, &win, [&win] { win.setPage(6); });
        QObject::connect(&bus, &DataBus::openScan, &win, [&win, scanPage](long long id) { scanPage->selectUser(id); win.setPage(3); });
        if (!listening) QMessageBox::warning(&win, "Agent server", QString("The Console could not listen for Agents on port %1: %2\nAgents cannot connect until this is fixed (another program may use the port; set CYBERCHOWKI_AGENT_PORT).").arg(agentPort).arg(listenErr));
        // Agent events refresh every page; the bell and drawer show real alerts (malware, offline PCs)
        QObject::connect(&agentCtl, &AgentController::changed, &bus, &DataBus::changed);
        auto drawer = [&] { QList<MainWindow::DrawerItem> items;
            for (auto& a : agents.alerts(0, true)) if (a.status == "active") items.append({"Malware: " + QString::fromStdString(a.userName), QString::fromStdString(a.path + "\n" + a.reason), true});
            for (auto& u : org.users().all()) { if (u.status == "offline" && !u.lastSeen.empty()) items.append({"Agent offline: " + QString::fromStdString(u.name), "Last heartbeat " + QString::fromStdString(u.lastSeen) + " UTC", false, 2}); if (u.isolated) items.append({"Isolated: " + QString::fromStdString(u.name), "Network access limited to this Console", false, 2}); }
            win.setDrawerItems(items); };
        QObject::connect(&bus, &DataBus::changed, &win, drawer); drawer();
        // first Agent connection of a PC: ask for the SSH host key confirmation now (Increment 3), once per PC per session
        QSet<long long> asked; cc::PcSshStore* keysPtr = &sshKeys;
        QObject::connect(&agentServer, &AgentServer::agentOnline, &win, [&, keysPtr](long long uid, const QString&) {
            if (!keysPtr->hostKey(uid).empty() || asked.contains(uid)) return; asked.insert(uid);
            QTimer::singleShot(500, &win, [&, uid] { sshCtl.run(uid, "list_findings", &win); }); });
        bool signOut = false;
        QObject::connect(&win, &MainWindow::signOutRequested, [&] { signOut = true; win.close(); });
        auto doReset = [&] { const double before = org.risk().orgScore; ResetDialog r(auth, &win); r.setNetStatus(&net); if (r.exec() == QDialog::Accepted) { org.record("organization_reset", "organization data wiped (users, scans, alerts, reports); audit log kept", before, true); QMessageBox::information(&win, "Reset", "Organization data was wiped. The audit log was kept."); emit bus.changed(); } };
        QObject::connect(&win, &MainWindow::resetOrganizationRequested, doReset); QObject::connect(settingsPage, &SettingsPage::resetRequested, doReset); QObject::connect(settingsPage, &SettingsPage::adminRenamed, &win, &MainWindow::setAdminName); QObject::connect(settingsPage, &SettingsPage::signOutRequested, [&] { signOut = true; win.close(); });
        // session timeout (Settings): sign out after N idle minutes
        IdleWatcher idle([] { return (long long)time(nullptr); }, [&] { return auth.sessionTimeoutMinutes(); }); app.installEventFilter(&idle);
        QTimer idleTick; QObject::connect(&idleTick, &QTimer::timeout, [&] { idle.check(); }); idleTick.start(5000);
        QObject::connect(&idle, &IdleWatcher::timedOut, [&] { signOut = true; auth.setLogoutReason("idle timeout"); for (QWidget* w : QApplication::topLevelWidgets()) if (w != &win && w->isModal()) w->close(); win.close(); });
        win.rememberGeometry(true); win.setSidebarCollapsed(true); win.show(); app.exec();        // NEXT_TASK_21: after sign-in the Console opens with the cover down and the sidebar collapsed (the logo button expands it)
        if (!signOut) auth.setLogoutReason("console closed");
        sessions.closeCurrent();                      // NEXT_TASK_26 C: risk at the end of the session is saved before the database is closed
        auth.logout();                                // appends "logout" (with the reason) to the audit log
        if (!signOut) return 0;
    }
}
