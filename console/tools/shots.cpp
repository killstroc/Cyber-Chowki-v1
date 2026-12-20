// Developer tool: renders the real widgets to PNG files for review. Uses a throw-away data directory and
// FIXTURE scan data (tests/fixtures/nmap_sample.xml), so the screenshots show layout only, not a real scan.
#include <sqlite3.h>
#include "auth_service.h"
#include "ui/main_window.h"
#include "ui/app_font.h"
#include "ui/setup_wizard.h"
#include "ui/login_dialog.h"
#include "ui/app_context.h"
#include "ui/users_page.h"
#include "ui/scan_page.h"
#include "ui/risk_page.h"
#include "ui/overview_page.h"
#include "ui/overview_cover.h"
#include <QScrollArea>
#include "ui/reports_page.h"
#include "ui/permissions_page.h"
#include "ui/ssh_controller.h"
#include "ui/malware_page.h"
#include "ui/audit_page.h"
#include "ui/pages.h"
#include "hashlist.h"
#include "builtin_hashlist.h"
#include "ui/settings_page.h"
#include "agent_service.h"
#include "net/agent_server.h"
#include "net/agent_controller.h"
#include "pc_ssh_store.h"
#include "nmap_parser.h"
#include <QApplication>
#include <QFile>
#include <QPixmap>
#include <QMessageBox>
#include <QAbstractButton>
#include "window_fit.h"
#include "login_dialog.h"
#include "setup_wizard.h"
#include <QTimer>
#include <QThread>
#include <ctime>
int main(int argc, char** argv) {
    QApplication app(argc, argv); appfont::load();
    QFile qss(":/theme.qss"); if (!qss.open(QIODevice::ReadOnly)) return 1; { app.setStyleSheet(QString::fromUtf8(qss.readAll())); appfont::applyAppFont(); }
    QString out = argc > 1 ? argv[1] : "."; std::string last; const bool live = argc > 2 && QString(argv[2]) == "live";   // live: empty org, real window, stays open 6 s for an external screen capture
    long long now = time(nullptr); auto clock = [&] { return now; };
    cc::AuthService auth(out.toStdString() + (live ? "/livedata" : "/shotdata"), cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
    if (!auth.isSetUp()) { cc::SetupInput in; in.company = "Acme Corp"; in.username = "admin"; in.email = "a@acme.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 10; auth.setup(in); }
    auth.loginPassword("t7#Vq9!kLm2z"); auth.issueOtp(); auth.verifyOtp(last);
    cc::ConsoleCert cert; cc::ensureConsoleCert(out.toStdString() + "/shotdata", cert);
    cc::OrgService org(auth.db(), *auth.audit(), clock, "admin");
    cc::AgentService agents(org, clock); AgentServer agentServer(agents, cert, clock); AgentController agentCtl(agentServer);
    if (!live && org.users().count() == 0) {
        auto a = org.addUser("Sara Khan", "192.168.100.20", "IT"); org.addUser("Omar Ali", "192.168.100.21", "Finance"); org.addUser("Lina Shah", "192.168.100.22", "HR"); org.addUser("Bilal Raza", "192.168.100.23", "IT");
        QFile f(QString(CC_FIXTURE_DIR) + "/nmap_sample.xml"); f.open(QIODevice::ReadOnly); auto r = cc::parseNmapXml(QString::fromUtf8(f.readAll()));
        { // DEV SCREENSHOT DATA ONLY (this tool, not the app): one alert as an Agent would send it, to show the card layout
          ca::json m = {{"alert_id", "a-demo0001"}, {"path", "/home/sara/Downloads/invoice_2026.pdf.exe"}, {"sha256", std::string(64, 'a')}, {"size", 412000}, {"filetype", "PE"}, {"entropy", 7.82}, {"reason", "type mismatch: .pdf file is really PE; double extension (.pdf.exe)"}};
          agents.onAlert(a.id, m); }
        now += 60; org.scanFinished(a.id, r.ports); now += 60;
        if (getenv("CC_SHOT_PORTS9")) {   // DEV SCREENSHOT DATA ONLY (FIXTURES, not a real scan): the NEXT_TASK_9 states, to look at the table and the map
            auto sp = [&](const char* pr, int port, const char* st, const char* svc) { cc::ScanPort x; x.proto = pr; x.port = port; x.state = st; x.service = svc; return x; };
            org.scanFinished(a.id, {sp("tcp", 22, "open", "ssh"), sp("tcp", 80, "open", "http"), sp("tcp", 3306, "open", "mysql"), sp("tcp", 23, "closed", "telnet"), sp("tcp", 25, "filtered", "smtp"), sp("tcp", 445, "filtered", "microsoft-ds"), sp("udp", 53, "open", "domain"), sp("udp", 161, "open|filtered", "snmp")}, 91, 0);
            org.users().setBlocked(a.id, "tcp", 8080, true);
            sqlite3_exec(auth.db().handle(), ("INSERT OR IGNORE INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(a.id) + ",'dev-shot','k','t')").c_str(), nullptr, nullptr, nullptr);
            sqlite3_exec(auth.db().handle(), ("UPDATE users SET status='online' WHERE id=" + std::to_string(a.id)).c_str(), nullptr, nullptr, nullptr);
            org.storeAgentReport(a.id, R"([{"proto":"tcp","port":22,"program":"sshd","unit":"ssh.service"},{"proto":"tcp","port":80,"program":"apache2","unit":"apache2.service"},{"proto":"tcp","port":3306,"program":"mariadbd","unit":"mariadb.service"},{"proto":"tcp","port":8080,"program":"python3"},{"proto":"tcp","port":25,"program":"postfix"},{"proto":"udp","port":53,"program":"dnsmasq"}])"); }
    }
    cc::PcSshStore sshKeys(auth.db(), clock); cc::PcAdmin admin(org, sshKeys); SshController sshCtl(admin);
    cc::HashListStore hashStore(auth.db(), clock); hashStore.ensureBuiltin(cc::builtinHashlistText());
    DataBus bus; AppContext ctx; ctx.agents = &agents; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.hashes = &hashStore; ctx.agentCtl = &agentCtl; ctx.admin = &admin; ctx.ssh = &sshCtl; ctx.org = &org; ctx.bus = &bus; ctx.cert = cert; ctx.company = "Acme Corp";
    MainWindow m("Acme Corp", "admin"); InstalledPages pages = installPages(m, ctx); auto* scan = pages.scan; if (!live && getenv("CC_SHOT_SCANNED")) scan->markScannedThisSession(1);      // the screenshots show the fixture scan as if it had just been made (the page itself starts empty)
    if (const char* sz = getenv("CC_SHOT_SIZE")) { int w = 0, h = 0; if (sscanf(sz, "%dx%d", &w, &h) == 2 && w > 300 && h > 300) m.resize(w, h); }
    m.show();
    if (live) { m.setPage(2); m.move(40, 40); QTimer::singleShot(6000, &app, &QApplication::quit); app.exec(); auth.logout(); return 0; }
    { m.setPage(0); app.processEvents(); QScrollArea* sa = m.findChild<QScrollArea*>("pageScroll"); (void)sa; if (auto* ov = m.findChild<OverviewPage*>()) { ov->cover()->pullUp(false); app.processEvents(); app.processEvents(); m.grab().save(out + "/p_overview_up.png"); ov->cover()->dropDown(false); } }
    m.setPage(4); app.processEvents(); m.grab().save(out + "/p_permissions.png");
    m.setPage(5); app.processEvents(); m.grab().save(out + "/p_malware.png");
    m.setPage(6); app.processEvents(); m.grab().save(out + "/p_audit.png");
    m.setPage(7); app.processEvents(); m.grab().save(out + "/p_reports.png");
    m.setPage(8); app.processEvents(); for (int i = 0; i < 40; i++) { app.processEvents(); QThread::msleep(33); } m.grab().save(out + "/p_developer.png");
    m.setPage(9); app.processEvents(); m.grab().save(out + "/p_settings.png");
    m.setPage(0); for (auto* b : m.findChildren<QAbstractButton*>()) if (QByteArray(b->metaObject()->className()) == "BellButton") { b->click(); break; } for (int i = 0; i < 20; i++) { app.processEvents(); QThread::msleep(30); } m.grab().save(out + "/p_drawer.png");
    for (auto* b : m.findChildren<QAbstractButton*>()) if (QByteArray(b->metaObject()->className()) == "BellButton") { b->click(); break; } for (int i = 0; i < 20; i++) { app.processEvents(); QThread::msleep(30); }
    { QMessageBox mb(QMessageBox::Warning, "Remove user", "Remove Sara Khan (192.168.100.20)?\nAll its ports, findings, alerts, tokens and changes are deleted. This cannot be undone.", QMessageBox::Yes | QMessageBox::Cancel); mb.setDefaultButton(QMessageBox::Cancel); mb.show(); app.processEvents(); mb.grab().save(out + "/p_msgbox.png"); }
    { LoginDialog ld(auth); ld.resize(1280, 800); ld.show(); for (int i = 0; i < 10; i++) { app.processEvents(); QThread::msleep(30); } ld.grab().save(out + "/p_login.png"); }
    { auto cardsOf = [&](SignInShell& d, const QString& name) { d.resize(1280, 800); d.show(); for (int i = 0; i < 6; i++) { app.processEvents(); QThread::msleep(30); } for (int i = 0; i < d.cards()->count(); i++) { d.swapTo(i); for (int k = 0; k < 4; k++) { app.processEvents(); QThread::msleep(20); } d.grab().save(out + "/p_" + name + QString::number(i) + ".png"); } };
      { LoginDialog ld(auth); cardsOf(ld, "login_c"); } { SetupWizard sw(auth); cardsOf(sw, "setup_c"); } }
    UserDialog ud(ctx, 0); ScreenFitFilter::polish(&ud); ud.show(); app.processEvents(); ud.grab().save(out + "/p_userdialog.png");
    TokenDialog td(ctx, "Sara Khan", "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12", "2026-12-08T17:30:00Z", 1); td.show(); app.processEvents(); td.grab().save(out + "/p_token.png");
    auth.logout(); return 0;
}
