// GUI unit tests: the reusable password field (show/hide toggle) and the dialogs that use it.
#include "ui/app_font.h"
#include "ui/password_edit.h"
#include "ui/setup_wizard.h"
#include "ui/change_dialog.h"
#include "code_hint.h"
#include "ui/net_status.h"
#include "connectivity.h"
#include "registration.h"
#include "ui/widgets.h"
#include <QApplication>
#include <QScrollArea>
#include <QScrollBar>
#include <QHeaderView>
#include "ui/window_fit.h"
#include <QAction>
#include <QDialog>
#include <QVBoxLayout>
#include "ui/login_dialog.h"
#include "ui/reset_dialog.h"
#include "auth_service.h"
#include <QLineEdit>
#include "ui/report_pdf.h"
#include "ui/idle_watcher.h"
#include <QPrinter>
#include "ui/pages.h"
#include "ui/reports_page.h"
#include "timeutil.h"
#include "sqlhelp.h"
#include "session_report.h"
#include <QDateTime>
#include <QStandardItemModel>
#include <QTextBrowser>
#include "ui/table_slider.h"
#include <QScrollBar>
#include <QDir>
static QString shotDir = QString(CC_PROJECT_DIR) + "/tests/screens";
#include <sqlite3.h>
#include "enroll_service.h"
#include "ui/connect_pc_dialog.h"
#include "ui/users_page.h"
#include "ui/malware_page.h"
#include "ui/settings_page.h"
#include "ui/scan_page.h"
#include "nmap_parser.h"
#include "crosscheck.h"
#include "ui/risk_page.h"
#include "ui/main_window.h"
#include "ui/app_context.h"
#include "ui/ssh_controller.h"
#include "net/agent_controller.h"
#include "net/agent_server.h"
#include "agent_service.h"
#include "pc_admin.h"
#include "pc_ssh_store.h"
#include "cert.h"
#include "org_service.h"
#include "keys.h"
#include <QDir>
#include <QDirIterator>
#include <QFontInfo>
#include "audit_page.h"
#include <QThread>
#include <QThreadPool>
#include <QTableWidget>
#include "audit_demo.h"
#include "ui/credits.h"
#include "ui/signin_shell.h"
#include "ui/developer_page.h"
#include "ui/team_photo.h"
#include "ui/folder_access_card.h"
#include "ui/hashlist_card.h"
#include "hashlist.h"
#include "crypto_util.h"
#include "builtin_hashlist.h"
#include "ui/permissions_page.h"
#include "acl_model.h"
#include <QMessageBox>
#include <QTreeWidget>
#include <QCheckBox>
#include <QPainter>
#include <QImage>
#include <QSet>
#include <QFileInfo>
#include <cmath>
#include "ui/audit_page.h"
#include "ui/tamper_editor.h"
#include <QTimer>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QEventLoop>
#include <QElapsedTimer>
#include <atomic>
#include <QSpinBox>
#include <QComboBox>
#include "sender_file.h"
#include <QFile>
#include <QTemporaryDir>
#include <QSettings>
#include <nlohmann/json.hpp>
#include <cstdlib>
#include <cstdio>
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
int main(int argc, char** argv) {
    QApplication app(argc, argv); appfont::load();     // NEXT_TASK_17B: no slide-in while the tests count timer ticks
    
    {   // default hidden, eye toggles both ways, text is untouched by toggling
        PasswordLineEdit e; e.show(); e.setText("s3cret!");
        CHECK(e.echoMode() == QLineEdit::Password && !e.revealed());
        CHECK(e.eyeAction() != nullptr && e.eyeAction()->isCheckable());
        e.eyeAction()->trigger(); CHECK(e.echoMode() == QLineEdit::Normal && e.revealed() && e.text() == "s3cret!");
        e.eyeAction()->trigger(); CHECK(e.echoMode() == QLineEdit::Password && !e.revealed() && e.text() == "s3cret!");
        e.setRevealed(true); CHECK(e.eyeAction()->isChecked()); e.setRevealed(false); CHECK(!e.eyeAction()->isChecked());
    }
    {   // resets to hidden when the dialog closes, and again when it is reopened
        QDialog d; auto* l = new QVBoxLayout(&d); auto* e = new PasswordLineEdit; l->addWidget(e); d.show();
        e->eyeAction()->trigger(); CHECK(e->revealed());
        d.hide(); CHECK(!e->revealed() && e->echoMode() == QLineEdit::Password); d.show(); CHECK(!e->revealed());
    }
    {   // resets when a page of a stacked layout is switched away (login dialog password page)
        QWidget host; auto* e = new PasswordLineEdit(&host); host.show(); e->setRevealed(true); CHECK(e->revealed()); e->hide(); CHECK(!e->revealed());
    }
    {   // every real password field in the app is the reusable widget: no plain QLineEdit left in Password mode
        char tmpl[] = "/tmp/cc_ui_XXXXXX"; std::string dir = mkdtemp(tmpl);
        cc::AuthService auth(dir, cc::fastTestKdf(), [] { return 0LL; }, [](const std::string&, const std::string&) {});
        SetupWizard w(auth); LoginDialog l(auth); ResetDialog r(auth);
        CHECK(w.findChildren<PasswordLineEdit*>().size() == 2);       // password + confirm
        CHECK(l.findChildren<PasswordLineEdit*>().size() == 3 && r.findChildren<PasswordLineEdit*>().size() == 1);
        for (QDialog* d : {(QDialog*)&w, (QDialog*)&l, (QDialog*)&r})
            for (auto* e : d->findChildren<QLineEdit*>()) if (e->echoMode() == QLineEdit::Password) CHECK(dynamic_cast<PasswordLineEdit*>(e) != nullptr);
        auto* pw = l.findChild<PasswordLineEdit*>("loginPw"); l.show(); pw->eyeAction()->trigger(); CHECK(pw->revealed()); l.hide(); CHECK(!pw->revealed());
        std::string cmd = "rm -rf '" + dir + "'"; if (system(cmd.c_str())) {}
    }
    {   // PDF export: valid PDF, exactly one page, even for a big report; refuses an unwritable path without leaving a file
        QTemporaryDir td; nlohmann::json j; j["number"] = "CC-2026-0001"; j["time"] = "2026-12-09T10:00:00Z"; j["prepared_by"] = "admin"; j["trigger"] = "malware_quarantined"; j["details"] = "quarantined /home/sara/Downloads/x.exe"; j["audit_ref"] = "#12 ab12cd34";
        j["risk_before"] = 55.0; j["risk_after"] = 40.0; j["groups"] = nlohmann::json::array(); j["users"] = nlohmann::json::array(); j["open_ports"] = nlohmann::json::array(); j["alerts"] = nlohmann::json::array(); j["findings"] = nlohmann::json::array();
        for (int g = 0; g < 4; g++) j["groups"].push_back({{"name", "Group" + std::to_string(g)}, {"avg_risk", 20.0 + g}});
        for (int u = 0; u < 30; u++) { j["users"].push_back({{"name", "User" + std::to_string(u)}, {"ip", "10.0.0." + std::to_string(u)}, {"group", "IT"}, {"risk", u}, {"level", "Low"}, {"open_ports", 2}, {"alerts", 0}}); j["open_ports"].push_back({{"user", "User" + std::to_string(u)}, {"port", 22}, {"proto", "tcp"}, {"service", "ssh"}, {"severity", "Medium"}}); j["findings"].push_back({{"user", "U"}, {"item", "x"}, {"current", "y"}, {"status", "bad"}, {"fix", "z"}}); j["alerts"].push_back({{"user", "U"}, {"path", "/tmp/a"}, {"reason", "r"}, {"status", "active"}}); }
        cc::ReportContext rc; rc.consoleName = "Acme Corp"; rc.auditStatus = "Audit chain verified at export time: OK (9 entries)."; QString p = td.path() + "/r.pdf";
        PdfResult r = writeReportPdf(p, j.dump(), rc); { QFile pf(p); CHECK((pf.permissions() & (QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOwner)) == 0 && (pf.permissions() & QFileDevice::ReadOwner) && (pf.permissions() & QFileDevice::WriteOwner)); } CHECK(r.ok && r.pages == 1); QFile f(p); CHECK(f.open(QIODevice::ReadOnly)); QByteArray b = f.readAll(); CHECK(b.startsWith("%PDF-") && b.size() > 2000 && b.contains("%%EOF"));
        int pages = 0, at = 0; while ((at = b.indexOf("/Type /Page\n", at)) >= 0) { pages++; at += 5; } if (pages == 0) { at = 0; while ((at = b.indexOf("/Type /Page", at)) >= 0) { if (!b.mid(at, 12).startsWith("/Type /Pages")) pages++; at += 5; } } CHECK(pages == 1);
        PdfResult bad = writeReportPdf("/nonexistent_dir_xyz/r.pdf", j.dump(), rc); CHECK(!bad.ok && !bad.error.isEmpty());
        PdfResult none = writeReportPdf("", j.dump(), rc); CHECK(!none.ok);
    }
    {   // session timeout: signs out exactly once after the idle period; input resets it; a clock jump back never fires
        long long now = 1000; int minutes = 2; IdleWatcher w([&] { return now; }, [&] { return minutes; }); int fired = 0; QObject::connect(&w, &IdleWatcher::timedOut, [&] { fired++; });
        now += 119; CHECK(!w.check() && fired == 0); now += 1; CHECK(w.check() && fired == 1); now += 500; CHECK(!w.check() && fired == 1);
        IdleWatcher w2([&] { return now; }, [&] { return minutes; }); now += 100; w2.poke(); now += 100; CHECK(!w2.check()); now += 21; CHECK(w2.check());        // activity restarts the period
        IdleWatcher w3([&] { return now; }, [&] { return minutes; }); now -= 10000; CHECK(!w3.check()); now += 119; CHECK(!w3.check());
        IdleWatcher w4([&] { return now; }, [&] { return minutes; }); minutes = 1; now += 60; CHECK(w4.check());                                                  // a new setting applies at once
    }
    {   // printing path: a PDF "printer" gets the same one-page document
        QTemporaryDir td; nlohmann::json j; j["number"] = "CC-2026-0002"; j["trigger"] = "user_added"; j["details"] = "name=A"; j["risk_before"] = 0.0; j["risk_after"] = 1.0; j["users"] = nlohmann::json::array(); j["groups"] = nlohmann::json::array();
        for (int u = 0; u < 25; u++) j["users"].push_back({{"name", "U" + std::to_string(u)}, {"ip", "10.0.0.1"}, {"group", "IT"}, {"risk", u}, {"level", "Low"}});
        QPrinter pr(QPrinter::HighResolution); pr.setOutputFormat(QPrinter::PdfFormat); pr.setOutputFileName(td.path() + "/p.pdf"); pr.setPageSize(QPageSize(QPageSize::A4));
        cc::ReportContext rc; rc.consoleName = "Acme"; rc.auditStatus = "OK"; PdfResult r = printReport(&pr, j.dump(), rc); CHECK(r.ok && r.pages == 1); QFile f(td.path() + "/p.pdf"); CHECK(f.size() > 1500); CHECK(!printReport(nullptr, j.dump(), rc).ok);
    }
    {   // REGRESSION (crash right after the one-time code): build EVERY page exactly like the real Console does (installPages), with a real logged-in
        // AuthService, once with an empty organization and once with users and a malware alert. A page that dereferences something not yet created
        // crashed the whole app while the main window was being built; this test makes that fail here instead.
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/data", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; }); auth.setSenderDir(td.path().toStdString() + "/nosender");
        cc::SetupInput in; in.company = "Acme Corp"; in.username = "admin"; in.email = "a@acme.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 10; CHECK(auth.setup(in).ok);
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        cc::ConsoleCert cert; std::string cerr; CHECK(cc::ensureConsoleCert(td.path().toStdString() + "/data", cert, &cerr));
        cc::OrgService org(auth.db(), *auth.audit(), clock, "admin"); cc::PcSshStore keys(auth.db(), clock); cc::PcAdmin admin(org, keys); SshController sshCtl(admin);
        cc::AgentService agents(org, clock); AgentServer server(agents, cert, clock); AgentController agentCtl(server);
        for (int round = 0; round < 2; round++) {
            if (round == 1) { auto a = org.addUser("Sara Khan", "192.168.100.20", "IT"); CHECK(a.ok); org.addUser("Omar Ali", "192.168.100.21", "HR");
                ca::json m = {{"alert_id", "a-regress1"}, {"path", "/home/sara/Downloads/x.pdf.exe"}, {"sha256", std::string(64, 'b')}, {"size", 1000}, {"filetype", "PE"}, {"entropy", 7.5}, {"reason", "type mismatch"}}; agents.onAlert(a.id, m); }
            DataBus bus; AppContext ctx; ctx.org = &org; ctx.admin = &admin; ctx.ssh = &sshCtl; ctx.agents = &agents; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.agentCtl = &agentCtl; ctx.bus = &bus; ctx.cert = cert; ctx.company = "Acme Corp";
            MainWindow win("Acme Corp", "admin"); InstalledPages pages = installPages(win, ctx); CHECK(pages.scan && pages.settings);
            for (int pg = 0; pg < win.pageCount(); pg++) { win.setPage(pg); QApplication::processEvents(); }
            {   // NEXT_TASK_12: every sidebar page (empty and with demo data) inside a 1000 x 650 window: no page raises the minimum above 900 x 600, and none widens the window
                win.resize(1000, 650); win.show(); QApplication::processEvents(); CHECK(win.minimumSizeHint().width() <= 900 && win.minimumSizeHint().height() <= 600 && win.minimumWidth() <= 900 && win.minimumHeight() <= 600);
                for (int pg = 0; pg < win.pageCount(); pg++) { win.setPage(pg); QApplication::processEvents(); QApplication::processEvents(); CHECK(win.minimumSizeHint().width() <= 900 && win.minimumSizeHint().height() <= 600); CHECK(win.width() == 1000 && win.height() == 650); }
                CHECK(win.findChildren<QScrollArea*>("pageScroll").size() == win.pageCount());          // every page is inside a scroll area
                win.hide();
            }
            {   // NEXT_TASK_26 4b/4c/4d: the Permissions tables sit in slider cards; the Fix and Undo columns fit their buttons; the table is as wide as the card (or slides inside it)
                PermissionsPage* pp = nullptr; for (auto* w : win.findChildren<PermissionsPage*>()) pp = w; auto sliders = pp ? pp->findChildren<TableSlider*>() : QList<TableSlider*>(); CHECK(sliders.size() >= 4);          // findings, changes, folder: current access, folder changes
                for (QSize sz : {QSize(1000, 650), QSize(1920, 1080)}) { win.resize(sz); win.setPage(4); QApplication::processEvents(); QApplication::processEvents();
                    for (auto* sl : sliders) { sl->refit(); QApplication::processEvents(); auto* tb = sl->table(); CHECK(tb->textElideMode() == Qt::ElideNone && sl->horizontalScrollBar()->maximum() >= 0);
                        CHECK(sl->naturalWidth() > sl->viewport()->width() ? sl->horizontalScrollBar()->maximum() > 0 : tb->width() >= sl->viewport()->width() - 1);            // wide: slides inside the card; narrow: the table fills the card
                        const QString last = tb->horizontalHeaderItem(tb->columnCount() - 1)->text(); if (last == "Undo") CHECK(tb->columnWidth(tb->columnCount() - 1) >= 90); if (last == "Fix") CHECK(tb->columnWidth(tb->columnCount() - 1) >= 120); }
                    QPushButton ub("Undo"); QPushButton* tbn = tableButton("Undo", 58); CHECK(tbn->minimumWidth() >= tbn->fontMetrics().horizontalAdvance("Undo") + 32); delete tbn;
                    for (auto* sl : sliders) if (sl->maximumHeight() > 0) CHECK(sl->maximumHeight() <= 440 || sl->table()->rowCount() < 3); }
                win.resize(1000, 650); }
            { PermissionsPage* pp = nullptr; for (auto* w : win.findChildren<PermissionsPage*>()) pp = w; CHECK(pp != nullptr); QStringList titles; if (pp) for (auto* lb : pp->findChildren<QLabel*>()) titles << lb->text();
              CHECK(titles.contains("Service permissions") && titles.contains("Folder and file access") && titles.contains("Findings") && titles.contains("Changes made from this Console") && titles.contains("Folder access changes made from this Console")); }      // both cards, the service card unchanged
            {   // NEXT_TASK_21: every status badge (real ones on the pages, and one per status text) is wide enough for its whole text
                const QFontMetrics bm(appfont::font(11, 600)); int seen = 0;
                for (auto* b : win.findChildren<QLabel*>("statusBadge")) { seen++; CHECK(b->minimumWidth() >= bm.horizontalAdvance(b->text()) + 20); b->show(); QApplication::processEvents(); if (b->isVisible()) CHECK(b->width() >= bm.horizontalAdvance(b->text()) + 20); }
                for (const char* s : {"Warning", "OK", "Warn", "Medium", "High", "Low", "Critical", "Threat", "Acknowledged", "Quarantined", "Isolated", "Offline", "Online"}) {
                    QLabel b(s); b.setStyleSheet("padding:3px 10px;font-family:'Sora SemiBold';font-size:11px;border-radius:7px"); b.setAlignment(Qt::AlignCenter); fitBadge(&b); b.show(); QApplication::processEvents();
                    CHECK(b.width() >= bm.horizontalAdvance(s) + 20 && b.width() >= 64); }
                (void)seen; }
            if (round == 1) {   // cross-check (NEXT_TASK_7 step 2): the red badge, its tooltip, the status line and the Risk page
                auto us = org.users().all(); const long long uid = us[0].id; sqlite3_exec(auth.db().handle(), ("INSERT INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(uid) + ",'dev-ui','k','t')").c_str(), nullptr, nullptr, nullptr);
                sqlite3_exec(auth.db().handle(), ("UPDATE users SET status='online' WHERE id=" + std::to_string(uid)).c_str(), nullptr, nullptr, nullptr);
                std::vector<cc::ScanPort> sp; for (auto t : {std::make_tuple("tcp", 22, "open"), std::make_tuple("tcp", 31337, "open")}) { cc::ScanPort q; q.proto = std::get<0>(t); q.port = std::get<1>(t); q.state = std::get<2>(t); q.service = "x"; sp.push_back(q); }
                org.scanFinished(uid, sp); org.expectCrossCheck(uid); org.storeAgentReport(uid, R"([{"proto":"tcp","port":22},{"proto":"tcp","port":631}])"); emit bus.changed(); QApplication::processEvents();
                ScanPage* scanPg = nullptr; for (auto* w : win.findChildren<ScanPage*>()) scanPg = w; CHECK(scanPg != nullptr);
                if (scanPg) {   // NEXT_TASK_13: the database holds a stored scan and a blocked port, but this run has scanned nothing: the page starts empty and starts no scan
                    auto scanStarts13 = [&] { int n = 0; for (auto& e : auth.audit()->all()) if (e.action == "scan_started") n++; return n; }; const int started0 = scanStarts13(); const double risk0 = org.risk().orgScore; const size_t reports0 = org.reports().size();
                    org.users().setBlocked(uid, "tcp", 8080, true); CHECK(!org.users().ports(uid).empty() && org.users().blockedPorts(uid).count({"tcp", 8080}));
                    scanPg->selectUser(uid); win.setPage(3); QApplication::processEvents(); emit bus.changed(); QApplication::processEvents();
                    { QTableWidget* t0 = nullptr; for (auto* x : scanPg->findChildren<QTableWidget*>()) t0 = x; auto* el = scanPg->findChild<QLabel*>("noScanLabel");
                      CHECK(t0 && t0->rowCount() == 0 && el && !el->isHidden() && el->text() == "No scan in this session yet. Pick a PC and press Scan." && !scanPg->scannedThisSession(uid));
                      auto* hl0 = scanPg->findChild<QLabel*>("hiddenLabel"); auto* cl0 = scanPg->findChild<QLabel*>("crossLabel"); CHECK(hl0 && hl0->isHidden() && cl0 && cl0->isHidden());
                      CHECK(scanStarts13() == started0 && org.risk().orgScore == risk0 && org.reports().size() == reports0); }                                              // nothing scanned, nothing changed in the risk score or the reports
                    scanPg->markScannedThisSession(uid); QApplication::processEvents();                                                                               // what a finished scan does
                    { QTableWidget* t1 = nullptr; for (auto* x : scanPg->findChildren<QTableWidget*>()) t1 = x; bool blocked = false, has22 = false; for (int r = 0; t1 && r < t1->rowCount(); r++) { if (t1->item(r, 1)->text() == "8080" && t1->item(r, 3)->text() == "Blocked by Console") blocked = true; if (t1->item(r, 1)->text() == "22") has22 = true; }
                      auto* el = scanPg->findChild<QLabel*>("noScanLabel"); CHECK(blocked && has22 && el && el->isHidden());                                                // after a scan: the ports, and the ports the Console blocked earlier
                      win.setPage(0); QApplication::processEvents(); win.setPage(3); QApplication::processEvents(); bool still = false; for (int r = 0; t1 && r < t1->rowCount(); r++) if (t1->item(r, 1)->text() == "8080") still = true; CHECK(still);   // leave the page and come back: still there
                      ScanPage restarted(ctx); restarted.selectUser(uid); QApplication::processEvents(); QTableWidget* t2 = nullptr; for (auto* x : restarted.findChildren<QTableWidget*>()) t2 = x; auto* el2 = restarted.findChild<QLabel*>("noScanLabel");
                      CHECK(t2 && t2->rowCount() == 0 && el2 && !el2->isHidden() && !restarted.scannedThisSession(uid));                                                    // a new page on the same database: empty again
                      org.users().setBlocked(uid, "tcp", 8080, false); emit bus.changed(); QApplication::processEvents(); bool gone = true; for (int r = 0; t1 && r < t1->rowCount(); r++) if (t1->item(r, 1)->text() == "8080") gone = false; CHECK(gone);      // Reopen port: the block is removed and the row follows
                      CHECK(scanStarts13() == started0 && org.risk().orgScore == risk0); }
                    {   // NEXT_TASK_14: a Console-blocked port that the PC's ufw keeps out is no row; it is counted in the hidden line and can be reopened from "Manage blocked ports…"
                        auto tb14 = [&] { QTableWidget* x = nullptr; for (auto* y : scanPg->findChildren<QTableWidget*>()) x = y; return x; }; auto has14 = [&](int port) { auto* t = tb14(); for (int r = 0; t && r < t->rowCount(); r++) if (t->item(r, 1)->text() == QString::number(port)) return true; return false; };
                        org.users().setBlocked(uid, "tcp", 8080, true); org.storeAgentUfw(uid, R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22}]})"); emit bus.changed(); QApplication::processEvents();
                        auto* hl14 = scanPg->findChild<QLabel*>("hiddenLabel"); auto* mb14 = scanPg->findChild<QPushButton*>("manageBlockedBtn");
                        CHECK(!has14(8080) && hl14 && !hl14->isHidden() && hl14->text().contains("(1 blocked by the Console") && mb14 && !mb14->isHidden());
                        QString dlgText; bool asked14 = false, clicked14 = false; QTimer drv; drv.setInterval(20); QObject::connect(&drv, &QTimer::timeout, [&] {
                            if (auto* mbx = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) { asked14 = true; dlgText = mbx->text(); mbx->button(QMessageBox::No)->click(); return; }
                            if (auto* dg = QApplication::activeModalWidget()) if (dg->objectName() == "manageBlockedDialog") { for (auto* b : dg->findChildren<QPushButton*>("reopenListBtn")) if (b->property("port").toInt() == 8080 && b->property("proto").toString() == "tcp") { if (!clicked14) { clicked14 = true; dlgText = "listed"; QTimer::singleShot(0, b, [b] { b->click(); }); } return; } dg->close(); } });          // the click is posted: a timer's own handler must not run the nested message box
                        drv.start(); mb14->click(); drv.stop(); QApplication::processEvents();
                        CHECK(dlgText.contains("8080") && dlgText.contains("Remove the Console's block") && asked14);                                                            // the hidden block is listed and Reopen asks the usual question (answered No: nothing changed)
                        CHECK(org.users().blockedPorts(uid).count({"tcp", 8080}) == 1);
                        org.storeAgentUfw(uid, R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22},{"proto":"tcp","port":8080}]})"); emit bus.changed(); QApplication::processEvents();
                        CHECK(has14(8080) && scanPg->findChild<QPushButton*>("manageBlockedBtn")->isHidden());                                                                  // allowed again: the row is back as Blocked by Console, no Manage button
                        org.storeAgentUfw(uid, "null"); org.users().setBlocked(uid, "tcp", 8080, false); emit bus.changed(); QApplication::processEvents(); }
                    bool badge = false, plain22 = false; QString tip; for (auto* tb : scanPg->findChildren<QTableWidget*>()) for (int r = 0; r < tb->rowCount(); r++) { auto* it = tb->item(r, 6); auto* port = tb->item(r, 1); if (!it || !port) continue;
                        if (port->text() == "31337" && it->text() == "High - UNREPORTED") { badge = true; tip = it->toolTip(); CHECK(it->foreground().color() == QColor("#ff6b6b")); } if (port->text() == "22" && !it->text().contains("UNREPORTED")) plain22 = true; }
                    CHECK(badge && plain22 && tip == QString::fromUtf8(cc::kUnreportedTooltip) && tip.contains("Agent may be outdated"));
                    auto* cl = scanPg->findChild<QLabel*>("crossLabel"); CHECK(cl && !cl->isHidden() && cl->text().contains("NOT in the Agent's report") && cl->text().contains("631/tcp") && cl->text().contains("not a risk")); }
                RiskPage* riskPg = nullptr; for (auto* w : win.findChildren<RiskPage*>()) riskPg = w; CHECK(riskPg != nullptr);
                if (riskPg) { win.setPage(1); QApplication::processEvents(); bool seen = false; for (auto* lb : riskPg->findChildren<QLabel*>()) if (lb->text().contains("1 unrep.")) { seen = true; CHECK(lb->text().contains("#ff6b6b") && lb->toolTip().contains("compromised")); } CHECK(seen); }          // the red "unreported" mark in the Live Now row
                if (scanPg) {   // NEXT_TASK_9: the table shows only ports the firewall lets in, what is behind each, and one button set per state
                    cc::ScanPort q; auto sp9 = [&](const char* pr, int port, const char* st) { cc::ScanPort x; x.proto = pr; x.port = port; x.state = st; x.service = "svc"; return x; };
                    org.scanFinished(uid, {sp9("tcp", 22, "open"), sp9("tcp", 80, "open"), sp9("tcp", 23, "closed"), sp9("tcp", 25, "filtered"), sp9("tcp", 110, "filtered")}, 93, 0);
                    org.users().setBlocked(uid, "tcp", 8080, true);                                                       // closed by the Console; the Agent still lists a program there
                    org.storeAgentReport(uid, R"([{"proto":"tcp","port":22,"program":"sshd","unit":"ssh.service"},{"proto":"tcp","port":80,"program":"apache2","unit":"apache2.service"},{"proto":"tcp","port":8080,"program":"python3"},{"proto":"tcp","port":25,"program":"postfix"}])");
                    scanPg->selectUser(uid); win.setPage(3); emit bus.changed(); QApplication::processEvents(); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
                    QTableWidget* tb = nullptr; for (auto* x : scanPg->findChildren<QTableWidget*>()) tb = x; CHECK(tb && tb->columnCount() == 10);
                    CHECK(tb && tb->horizontalScrollBarPolicy() == Qt::ScrollBarAlwaysOff && tb->horizontalHeader()->sectionResizeMode(9) == QHeaderView::Fixed && tb->columnWidth(9) >= 200);          // NEXT_TASK_20: the Action column is always inside the table
                    { AuditPage* ap = nullptr; for (auto* x : win.findChildren<AuditPage*>()) ap = x; CHECK(ap != nullptr); if (ap) { bool hasSearch = false, hasFrom = false, hasTo = false; for (auto* le : ap->findChildren<QLineEdit*>()) { if (le->placeholderText().startsWith("Search")) hasSearch = true; if (le->placeholderText().startsWith("From")) hasFrom = true; if (le->placeholderText().startsWith("To")) hasTo = true; }
                        bool sim = false, ver = false; for (auto* b : ap->findChildren<QPushButton*>()) { if (b->text() == "Simulate tampering") sim = true; if (b->text() == "Verify chain") ver = true; } CHECK(hasSearch && hasFrom && hasTo && sim && ver && ap->findChildren<QComboBox*>().size() == 1); } }          // NEXT_TASK_20: Audit Log search, action filter, dates, demo tools
                    { QPushButton pb("x"); QLabel lb("x"); QTableWidget tw(1, 1); tw.setItem(0, 0, new QTableWidgetItem("x")); CHECK(QFontInfo(QApplication::font()).family() == "Sora" && QFontInfo(pb.font()).family() == "Sora" && QFontInfo(lb.font()).family() == "Sora" && QFontInfo(tw.item(0, 0)->font().family().isEmpty() ? tw.font() : tw.item(0, 0)->font()).family() == "Sora"); }          // NEXT_TASK_20: Sora is loaded and used
                    for (QSize sz : {QSize(1000, 650), QSize(1920, 1080)}) {          // NEXT_TASK_26 A6: the scan table with the longest texts: nothing elided, nothing clipped, the slider only inside the card
                        win.resize(sz); win.setPage(3); QApplication::processEvents(); QApplication::processEvents(); QApplication::processEvents();
                        auto* sl = scanPg->findChild<TableSlider*>(); QWidget wideHost; if (sz.width() > 1500) { auto* wl = new QVBoxLayout(&wideHost); wl->addWidget(sl); wideHost.resize(1920 - 220 - 56, 900); wideHost.show(); for (int k = 0; k < 4; k++) QApplication::processEvents(); }          // the main window is clamped to this machine's screen: for 1920 the table card gets the width it has in a 1920 window
 CHECK(sl && sl->table() == tb && tb->textElideMode() == Qt::ElideNone && tb->wordWrap());
                        const int mins[10] = {70, 70, 130, 100, 230, 120, 100, 300, 340, 290}; bool widthsOk = true, headOk = true, cellOk = true, btnOk = true;
                        for (int c = 0; c < 10; c++) { if (tb->columnWidth(c) < mins[c]) widthsOk = false; if (tb->columnWidth(c) < QFontMetrics(tb->horizontalHeader()->font()).horizontalAdvance(tb->horizontalHeaderItem(c)->text()) + 16) headOk = false; }
                        for (int r = 0; r < tb->rowCount(); r++) { int need = 0; for (int c = 0; c < 9; c++) if (auto* it = tb->item(r, c)) { const QFontMetrics fm(it->font()); const QRect br = fm.boundingRect(QRect(0, 0, tb->columnWidth(c) - 16, 100000), Qt::TextWordWrap, it->text()); need = qMax(need, br.height()); if (!c || c == 1) { if (fm.horizontalAdvance(it->text()) + 16 > tb->columnWidth(c)) { cellOk = false; printf("  narrow col %d\n", c); } } }
                            if (need + 2 > tb->rowHeight(r)) { cellOk = false; printf("  row %d need %d have %d\n", r, need, tb->rowHeight(r)); }
                            if (QWidget* cw = tb->cellWidget(r, 9)) for (auto* b : cw->findChildren<QPushButton*>()) { if (b->width() < b->fontMetrics().horizontalAdvance(b->text()) + 16 || b->sizeHint().width() > b->width() + 1) btnOk = false; }
                            if (QWidget* cw = tb->cellWidget(r, 9)) if (cw->sizeHint().height() > tb->rowHeight(r)) btnOk = false; }
                        if (!(widthsOk && headOk && cellOk && btnOk)) printf("  scan table %dx%d: widths=%d head=%d cell=%d btn=%d natural=%d vp=%d\n", sz.width(), sz.height(), widthsOk, headOk, cellOk, btnOk, sl->naturalWidth(), sl->viewport()->width());
                        CHECK(widthsOk && headOk && cellOk && btnOk);
                        { const auto pg = win.findChildren<QScrollArea*>("pageScroll"); bool pageH = false; for (auto* a : pg) if (a->horizontalScrollBar()->isVisible() && a->horizontalScrollBar()->maximum() > 0) pageH = true; CHECK(!pageH); }
                        CHECK(sl->naturalWidth() <= sl->viewport()->width() || sl->horizontalScrollBar()->maximum() > 0);          // wider than the card: the slider has range, inside the card
                        sl->grab().save(shotDir + QString("/scan_table_%1.png").arg(sz.width() == 1000 ? "1000" : "1920")); if (sz.width() > 1500) { wideHost.hide(); sl->setParent(scanPg); scanPg->layout()->addWidget(sl); sl->show(); } }
                    win.resize(1000, 650); QApplication::processEvents();
                    {   // NEXT_TASK_26 4f: an answer to a port action from Network Scan never shows on the Malware page, and the Malware status line is its own
                        emit ctx.agentCtl->finished(uid, "stop_program", true, "stopped python3 (process 18340); nothing listens on tcp/23 now"); QApplication::processEvents();
                        win.setPage(5); QApplication::processEvents(); bool stale = false; for (auto* lb : win.findChildren<MalwarePage*>().value(0)->findChildren<QLabel*>()) if (lb->isVisibleTo(&win) && lb->text().contains("stopped python3")) stale = true; CHECK(!stale); win.setPage(3); QApplication::processEvents(); }
                    {   // NEXT_TASK_26 B: the services card with the real service names of the live test
                        PermissionsPage* pp = nullptr; for (auto* w : win.findChildren<PermissionsPage*>()) pp = w; const long long svId = uid;
                        org.servicesChecked(svId, "apache2.service loaded active running The Apache HTTP Server\nssh.service loaded active running OpenBSD Secure Shell server\ncyberchowki-agent.service loaded active running Cyber Chowki Agent\ninetd.service loaded active running Internet superserver\ncups.service loaded active running CUPS Scheduler\nfoobar.service loaded active running A strange thing with a long description that must wrap\nsmbd.service loaded inactive dead Samba SMB Daemon\ngetty@tty1.service loaded active running Getty on tty1\n",
                            "apache2.service enabled enabled\nssh.service enabled enabled\ncyberchowki-agent.service enabled enabled\ninetd.service enabled enabled\ncups.service enabled enabled\nsmbd.service disabled enabled\ngetty@.service enabled enabled\n");
                        emit bus.changed(); QApplication::processEvents(); if (pp) { pp->selectUser(svId); QApplication::processEvents(); }
                        auto* svc = pp ? pp->findChild<QTableWidget*>("servicesTable") : nullptr; CHECK(svc && svc->columnCount() == 8);
                        if (svc) { QStringList heads; for (int c = 0; c < 8; c++) heads << svc->horizontalHeaderItem(c)->text(); CHECK(heads == QStringList({"Service", "State", "Enabled", "What it is for", "Needed?", "Severity", "Recommended fix", "Action"}));
                            auto rowOf = [&](const QString& n) { for (int r = 0; r < svc->rowCount(); r++) if (svc->item(r, 0)->text() == n) return r; return -1; };
                            const int ra = rowOf("apache2"), rs = rowOf("ssh"), rg = rowOf("getty@tty1"), rf = rowOf("foobar");
                            CHECK(ra >= 0 && rs >= 0 && rg >= 0 && rf >= 0 && rowOf("smbd") < 0);                                                    // smbd is inactive and disabled: only in "show all"
                            CHECK(ra >= 0 && svc->cellWidget(ra, 7)->findChild<QPushButton*>("stopUnitBtn") && svc->item(ra, 4)->text() == "Not needed, risky" && svc->item(ra, 5)->text() == "Medium");
                            CHECK(rs >= 0 && !svc->cellWidget(rs, 7)->findChild<QPushButton*>() && svc->cellWidget(rs, 7)->findChild<QLabel*>("protectedNote")->text() == "Protected, never stopped");
                            CHECK(rg >= 0 && !svc->cellWidget(rg, 7)->findChild<QPushButton*>() && rf >= 0 && svc->item(rf, 3)->text().startsWith("Unknown service:") && !svc->cellWidget(rf, 7)->findChild<QPushButton*>());
                            auto* allBox = pp->findChild<QCheckBox*>("servicesShowAll"); CHECK(allBox); allBox->setChecked(true); QApplication::processEvents(); CHECK(rowOf("smbd") >= 0); allBox->setChecked(false); QApplication::processEvents();
                            auto* sum = pp->findChild<QLabel*>("servicesSummary"); CHECK(sum && sum->text().contains("services running") && sum->text().contains("attention") && sum->text().contains("shown") && sum->text().contains("unknown"));
                            TableSlider* sl = nullptr; for (auto* x : pp->findChildren<TableSlider*>()) if (x->table() == svc) sl = x; CHECK(sl != nullptr);
                            QWidget wideHost; QVBoxLayout* origLay = sl ? qobject_cast<QVBoxLayout*>(sl->parentWidget()->layout()) : nullptr; const int origIdx = origLay ? origLay->indexOf(sl) : 0; if (sl) { for (int pass = 0; pass < 2; pass++) { if (pass == 1) { auto* wl = new QVBoxLayout(&wideHost); wl->addWidget(sl); wideHost.resize(1920 - 220 - 56, 900); wideHost.show(); for (int k = 0; k < 4; k++) QApplication::processEvents(); } else { win.resize(1000, 650); win.show(); win.setPage(4); for (int k = 0; k < 4; k++) QApplication::processEvents(); }
                                sl->refit(); QApplication::processEvents(); CHECK(svc->textElideMode() == Qt::ElideNone);
                                bool btnOk = true, cellOk = true; for (int r = 0; r < svc->rowCount(); r++) { if (QWidget* cw = svc->cellWidget(r, 7)) for (auto* b : cw->findChildren<QPushButton*>()) if (b->sizeHint().width() > b->width() + 1) btnOk = false;
                                    int need = 0; for (int c : {3, 6}) if (auto* it = svc->item(r, c)) need = qMax(need, QFontMetrics(svc->font()).boundingRect(QRect(0, 0, svc->columnWidth(c) - 16, 100000), Qt::TextWordWrap, it->text()).height()); if (need + 2 > svc->rowHeight(r)) cellOk = false; }
                                { QLabel* ch = nullptr; for (auto* lb : pp->findChildren<QLabel*>()) if (lb->text() == "Changes made from this Console") ch = lb; if (pass == 0) CHECK(ch && ch->mapTo(pp, QPoint(0, 0)).y() > sl->mapTo(pp, QPoint(0, 0)).y() + sl->height()); }          // the next card part starts below the services card (no overlap)
                                CHECK(btnOk && cellOk && svc->columnWidth(1) >= 110 && svc->columnWidth(7) >= 190); if (pass == 0) { auto pgs = win.findChildren<QScrollArea*>("pageScroll"); for (int k = 0; k < 4; k++) QApplication::processEvents(); if (pgs.size() > 4) { pgs[4]->ensureWidgetVisible(sl, 0, 20); for (int k = 0; k < 4; k++) QApplication::processEvents(); } win.show(); win.grab().save(shotDir + "/services_card.png"); } else { QImage im(sl->size(), QImage::Format_ARGB32); im.fill(QColor("#0b1017")); QPainter ph(&im); sl->render(&ph, QPoint(), QRegion(), QWidget::DrawChildren); ph.end(); im.save(shotDir + "/services_card_1920.png"); } }
                                wideHost.hide(); if (origLay) { origLay->insertWidget(origIdx, sl); sl->show(); } } }
                        {   // NEXT_TASK_27: every section of the Permissions page is its own card: border, 16 px padding, at least 20 px apart (24 by design)
                            for (QSize sz : {QSize(1000, 650), QSize(1920, 1080)}) { win.resize(sz); win.setPage(4); for (int k = 0; k < 4; k++) QApplication::processEvents();
                                QList<QFrame*> cards; for (auto* f : pp->findChildren<QFrame*>()) if (f->objectName() == "card") cards.append(f);
                                CHECK(cards.size() == 6);                                                                    // permissions, findings, services, changes, folder access ... plus the folder changes card
                                std::sort(cards.begin(), cards.end(), [&](QFrame* a, QFrame* b) { return a->mapTo(pp, QPoint(0, 0)).y() < b->mapTo(pp, QPoint(0, 0)).y(); });
                                bool gapOk = true; for (int i = 1; i < cards.size(); i++) { const int prevBottom = cards[i - 1]->mapTo(pp, QPoint(0, 0)).y() + cards[i - 1]->height(); if (cards[i]->mapTo(pp, QPoint(0, 0)).y() - prevBottom < 20) gapOk = false; }
                                CHECK(gapOk); { QFile q(QString(CC_PROJECT_DIR) + "/console/ui/theme.qss"); CHECK(q.open(QIODevice::ReadOnly)); const QString qs = q.readAll(); CHECK(qs.contains("QFrame#card, QFrame#drawer { background: #080d13; border: 1px solid #121b26")); } }
                            win.resize(1000, 650); win.setPage(4); for (int k = 0; k < 4; k++) QApplication::processEvents(); { auto pgs = win.findChildren<QScrollArea*>("pageScroll"); if (pgs.size() > 4) { pgs[4]->verticalScrollBar()->setValue(0); } for (int k = 0; k < 4; k++) QApplication::processEvents(); win.grab().save(shotDir + "/permissions_cards.png"); } }
                        win.setPage(3); QApplication::processEvents(); }
                    QStringList heads; if (tb) for (int c = 0; c < tb->columnCount(); c++) heads << tb->horizontalHeaderItem(c)->text(); CHECK(heads == QStringList({"Type", "Port", "Service", "Firewall", "State", "Behind it", "Severity", "What it is", "Recommended fix", "Action"}));
                    auto rowOf = [&](const QString& port) { for (int r = 0; tb && r < tb->rowCount(); r++) if (tb->item(r, 1) && tb->item(r, 1)->text() == port) return r; return -1; };
                    auto btn = [&](int r, const char* name) { return r < 0 ? nullptr : tb->cellWidget(r, 9)->findChild<QPushButton*>(name); };
                    CHECK(tb && tb->rowCount() == 4 && rowOf("25") < 0 && rowOf("110") < 0 && rowOf("31337") < 0);                      // 22, 80, 23 and the blocked 8080; filtered 25 and 110 are not rows; 31337 from the older scan is gone
                    const int r22 = rowOf("22"), r80 = rowOf("80"), r23 = rowOf("23"), r8080 = rowOf("8080");
                    CHECK(r22 >= 0 && r80 >= 0 && r23 >= 0 && r8080 >= 0);
                    if (r22 >= 0 && r80 >= 0 && r23 >= 0 && r8080 >= 0) {
                        CHECK(tb->item(r80, 3)->text() == "Allowed" && tb->item(r80, 4)->text() == "Open, program listening" && tb->item(r80, 5)->text() == "apache2");
                        CHECK(btn(r80, "closeBtn") && btn(r80, "closeBtn")->isEnabled() && btn(r80, "closeStopBtn") && btn(r80, "closeStopBtn")->isEnabled() && !btn(r80, "stopBtn") && !btn(r80, "reopenBtn"));        // (a) open with a program
                        CHECK(tb->item(r23, 4)->text().contains("allowed but nothing listening") && tb->item(r23, 5)->text() == "nothing" && tb->item(r23, 6)->text() == "Info" && btn(r23, "closeBtn") && !btn(r23, "closeStopBtn") && !btn(r23, "stopBtn"));   // (b) allowed, nothing listening
                        CHECK(tb->item(r8080, 3)->text() == "Blocked by Console" && tb->item(r8080, 4)->text().contains("program still running") && tb->item(r8080, 5)->text() == "python3" && btn(r8080, "stopBtn") && btn(r8080, "stopBtn")->isEnabled() && btn(r8080, "reopenBtn") && !btn(r8080, "closeBtn"));   // (c)
                        CHECK(tb->item(r22, 4)->text() == "Open, protected" && !btn(r22, "closeStopBtn") && tb->cellWidget(r22, 9)->findChild<QLabel*>("sshNote") && tb->cellWidget(r22, 9)->findChild<QLabel*>("sshNote")->text().contains("never closed or stopped") && !btn(r22, "closeBtn"));            // (d) protected: disabled, with the reason
                        std::set<QString> texts; for (int r : {r22, r80, r23, r8080}) texts.insert(tb->item(r, 4)->text()); CHECK(texts.size() == 4);                                                                       // each state has its own text, not only its own colour
                        CHECK(tb->item(r23, 4)->foreground().color() != tb->item(r80, 4)->foreground().color() && tb->item(r8080, 4)->foreground().color() != tb->item(r22, 4)->foreground().color());
                        // the popup names the program and the port; answering No changes nothing (no audit entry, no SSH, nothing pending)
                        const size_t auditN = auth.audit()->all().size(); bool asked = false; QString askText; QTimer poll; poll.setInterval(5);
                        QObject::connect(&poll, &QTimer::timeout, [&] { if (auto* mb = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) { asked = true; askText = mb->text(); mb->button(QMessageBox::No)->click(); } }); poll.start();
                        btn(r80, "closeStopBtn")->click(); poll.stop(); QApplication::processEvents();
                        CHECK(asked && askText.startsWith("Stop apache2 and block port 80?") && auth.audit()->all().size() == auditN && !sshCtl.busy());
                        asked = false; QObject::connect(&poll, &QTimer::timeout, [&] { if (auto* mb = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) { asked = true; askText = mb->text(); mb->button(QMessageBox::No)->click(); } }); poll.start();
                        btn(r8080, "stopBtn")->click(); poll.stop(); QApplication::processEvents(); CHECK(asked && askText.startsWith("Stop python3 on") && auth.audit()->all().size() == auditN && !sshCtl.busy()); }
                    auto* hl = scanPg->findChild<QLabel*>("hiddenLabel"); CHECK(hl && !hl->isHidden() && hl->text().startsWith("95 ports are hidden by the firewall (1 of them has a program running)"));
                    {   // NEXT_TASK_12: at 1000 x 650 the Network Scan page does not widen the window and the Action buttons are reachable by scrolling the table
                        win.resize(1000, 650); win.show(); win.setPage(3); QApplication::processEvents(); QApplication::processEvents(); CHECK(win.width() == 1000 && win.minimumSizeHint().width() <= 900);
                        QTableWidget* tbs = nullptr; for (auto* x : scanPg->findChildren<QTableWidget*>()) tbs = x; CHECK(tbs != nullptr);
                        if (tbs) { int r = -1; for (int k = 0; k < tbs->rowCount(); k++) if (tbs->item(k, 1) && tbs->item(k, 1)->text() == "80") r = k; QPushButton* b = r >= 0 ? tbs->cellWidget(r, 9)->findChild<QPushButton*>("closeStopBtn") : nullptr; CHECK(b != nullptr);
                            tbs->horizontalScrollBar()->setValue(tbs->horizontalScrollBar()->maximum()); QApplication::processEvents();
                            if (b) { const QPoint right = b->mapTo(tbs->viewport(), QPoint(b->width() - 1, b->height() / 2)); CHECK(right.x() >= 0 && right.x() < tbs->viewport()->width()); }                     // the last button's right edge is inside the visible table after scrolling
                            CHECK(tbs->horizontalScrollBar()->maximum() > 0 || tbs->viewport()->width() >= tbs->horizontalHeader()->length()); }
                        auto* hl2 = scanPg->findChild<QLabel*>("hiddenLabel"); auto* nt = scanPg->findChild<QLabel*>("notRescannedLabel"); auto* rs = scanPg->findChild<QLabel*>("actionResult"); auto* cl2 = scanPg->findChild<QLabel*>("crossLabel");
                        CHECK(hl2 && hl2->wordWrap() && nt && nt->wordWrap() && rs && rs->wordWrap() && cl2 && cl2->wordWrap());                               // long text lines wrap instead of widening the page
                        win.hide(); }
                    CHECK(scanPg->findChild<QLabel*>("legendLabel") == nullptr);                                                                          // the text legend was a duplicate of the chips drawn on the map: gone
                    {   // NEXT_TASK_10 Fix A: no scan starts by itself after Close, Reopen or Stop; the row, the note and the result line come from the action
                        auto scanStarts = [&] { int n = 0; for (auto& e : auth.audit()->all()) if (e.action == "scan_started") n++; return n; }; const int before = scanStarts();
                        auto* res = scanPg->findChild<QLabel*>("actionResult"); auto* note = scanPg->findChild<QLabel*>("notRescannedLabel"); CHECK(res && note && note->isHidden());
                        QProgressBar* bar = nullptr; for (auto* b : scanPg->findChildren<QProgressBar*>()) bar = b; QPushButton* scanBtn = nullptr; for (auto* b : scanPg->findChildren<QPushButton*>()) if (b->text() == "Scan") scanBtn = b;
                        auto noScan = [&] { QApplication::processEvents(); return scanStarts() == before && bar && bar->isHidden() && scanBtn && scanBtn->isEnabled(); };
                        auto firewallOf = [&](const QString& port) { for (auto* x : scanPg->findChildren<QTableWidget*>()) for (int r = 0; r < x->rowCount(); r++) if (x->item(r, 1) && x->item(r, 1)->text() == port) return x->item(r, 3)->text(); return QString("(no row)"); };
                        // close 80 (what PcAdmin::complete stores, then the controller's finished signal)
                        org.users().setBlocked(uid, "tcp", 80, true); emit sshCtl.finished(uid, "close_port 80 tcp", true, "Done. also removed ufw allow 80/tcp (IPv4 and IPv6)", false); emit bus.changed(); CHECK(noScan());
                        CHECK(!res->isHidden() && res->text().contains("also removed ufw allow 80/tcp (IPv4 and IPv6)") && !note->isHidden() && note->text() == "Updated from the last action, not rescanned. Press Scan to verify." && firewallOf("80") == "Blocked by Console");
                        // reopen 80
                        org.users().setBlocked(uid, "tcp", 80, false); emit sshCtl.finished(uid, "open_port 80 tcp", true, "Done. also restored ufw allow 80/tcp (IPv4 and IPv6)", false); emit bus.changed(); CHECK(noScan());
                        CHECK(res->text().contains("also restored ufw allow 80/tcp") && !note->isHidden() && firewallOf("80") == "Allowed");
                        // a failed action leaves the result visible too (and still starts no scan)
                        emit sshCtl.finished(uid, "close_port 80 tcp", false, "SSH from the Console looks blocked (check the PC's firewall). x", false); emit bus.changed(); CHECK(noScan() && res->text().startsWith("Not changed: SSH from the Console looks blocked"));
                        // stop program on the blocked 8080: confirm, the command is queued, the Agent's answer arrives
                        QTableWidget* tb2 = nullptr; for (auto* x : scanPg->findChildren<QTableWidget*>()) tb2 = x; int r8080 = -1; for (int r = 0; tb2 && r < tb2->rowCount(); r++) if (tb2->item(r, 1) && tb2->item(r, 1)->text() == "8080") r8080 = r;
                        QPushButton* stopB = r8080 >= 0 ? tb2->cellWidget(r8080, 9)->findChild<QPushButton*>("stopBtn") : nullptr; CHECK(stopB != nullptr);
                        QTimer yes; yes.setInterval(5); QObject::connect(&yes, &QTimer::timeout, [&] { if (auto* mb = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) mb->button(QMessageBox::Yes)->click(); }); yes.start();
                        if (stopB) stopB->click(); yes.stop(); QApplication::processEvents(); CHECK(noScan());
                        org.agentListenerGone(uid, "tcp", 8080); emit agentCtl.finished(uid, "stop_program", true, "stopped python3; nothing listens on tcp/8080 now"); emit bus.changed(); CHECK(noScan());
                        CHECK(res->text().startsWith("Stopped: stopped python3") && !note->isHidden()); int r2 = -1; for (int r = 0; r < tb2->rowCount(); r++) if (tb2->item(r, 1) && tb2->item(r, 1)->text() == "8080") r2 = r;
                        CHECK(r2 >= 0 && tb2->item(r2, 4)->text() == "Closed by Console" && tb2->item(r2, 5)->text() == "nothing");                                   // the row now says nothing is behind the blocked port, without a scan
                        CHECK(scanStarts() == before);                                                                                                               // no action in this whole block started a scan
                        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
                    } }
                MalwarePage* mp = nullptr; for (auto* w : win.findChildren<MalwarePage*>()) mp = w; CHECK(mp != nullptr);      // acknowledge-all: click the real button, answer the real confirmation
                if (mp) { win.setPage(5); emit bus.changed(); QApplication::processEvents(); QPushButton* all = nullptr; for (auto* b : mp->findChildren<QPushButton*>()) if (b->text().startsWith("Acknowledge all")) all = b;
                    CHECK(all && all->isEnabled() && all->text() == "Acknowledge all (1)"); QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete); int perAlert = 0, deleteBtns = 0; for (auto* b : mp->findChildren<QPushButton*>()) { if (b->text() == "Acknowledge") perAlert++; if (b->text() == "Delete file") deleteBtns++; } CHECK(perAlert == 1 && deleteBtns == 1);
                    const size_t auditBefore = auth.audit()->all().size(); bool asked = false; QString askText;
                    QTimer poll; poll.setInterval(5); QObject::connect(&poll, &QTimer::timeout, [&] { if (auto* mb = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) { asked = true; askText = mb->text(); mb->button(QMessageBox::Yes)->click(); } }); poll.start();
                    if (all) all->click(); poll.stop(); QApplication::processEvents();
                    CHECK(asked && askText.contains("No file is deleted") && askText.contains("no PC is isolated"));
                    CHECK(ctx.agents->activeAlerts() == 0 && ctx.agents->acknowledgedAlerts() == 1 && auth.audit()->all().size() == auditBefore + 1);
                    all = nullptr; for (auto* b : mp->findChildren<QPushButton*>()) if (b->text().startsWith("Acknowledge all")) all = b; CHECK(all && !all->isEnabled() && all->text() == "Acknowledge all (0)");
                    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete); bool badge = false; int perAlert2 = 0, deleteBtns2 = 0; for (auto* l : mp->findChildren<QLabel*>()) if (l->text() == "Acknowledged") badge = true; for (auto* b : mp->findChildren<QPushButton*>()) { if (b->text() == "Acknowledge") perAlert2++; if (b->text() == "Delete file") deleteBtns2++; }
                    CHECK(badge && perAlert2 == 0 && deleteBtns2 == 1); }                                     // still deletable afterwards
                {   // one-command Add PC: the dialog shows the short command and follows the PC's progress; cancelling invalidates the code
                    cc::EnrollAssets eas{"AGENT", "HELPER", "SETUP"}; std::string fpr; for (int i = 0; i < 32; i++) fpr += std::string(i ? ":" : "") + "AB";
                    cc::EnrollService enr(org, admin, std::string(43, 'A') + "=", fpr, 8443, [&] { return clock(); }, [&](cc::EnrollAssets& o, std::string*) { o = eas; return true; }); ctx.enroll = &enr;
                    auto st = enr.begin("Qasim", "192.168.100.77", "IT", "", "192.168.100.10"); CHECK(st.ok && st.command.size() < 80);
                    { ConnectPcDialog dlg(ctx, st, "Qasim"); auto* cmd = dlg.findChild<QLineEdit*>("enrollCommand"); auto* pinned = dlg.findChild<QLineEdit*>("pinnedCommand");
                      CHECK(cmd && cmd->text().toStdString() == st.command && cmd->isReadOnly() && cmd->text().size() < 80 && pinned && pinned->isHidden() && pinned->text().contains("--pinnedpubkey"));
                      auto rowText = [&](int i) { return dlg.findChild<QLabel*>(QString("enrollRow%1").arg(i))->text(); };
                      for (int i = 0; i < 4; i++) CHECK(rowText(i).startsWith("☐"));
                      auto get = [&](const std::string& path, const std::string& method = "GET", const std::string& body = "") { cc::PageRequest r; r.method = method; r.path = path; r.body = body; return enr.handle(r, "192.168.100.77"); };
                      auto settle = [&] { QElapsedTimer t; t.start(); while (t.elapsed() < 1300) { QApplication::processEvents(QEventLoop::AllEvents, 20); QThread::msleep(5); } };
                      CHECK(get("/e/" + st.code).status == 200); settle(); CHECK(rowText(0).startsWith("✔") && rowText(1).startsWith("☐") && rowText(3).startsWith("☐"));
                      CHECK(get("/a/" + st.code).status == 200 && get("/h/" + st.code).status == 200 && get("/s/" + st.code).status == 200); settle(); CHECK(rowText(1).startsWith("✔") && rowText(2).startsWith("☐"));
                      CHECK(get("/d/" + st.code, "POST", "SHA256:" + std::string(43, 'B')).status == 200); settle(); CHECK(rowText(2).startsWith("✔") && rowText(3).startsWith("☐"));
                      CHECK(dlg.findChild<QLabel*>("enrollMessage")->text().isEmpty());
                      auto tok = org.newToken(st.userId); auto en = agents.enroll(tok.token, "pc-q", "Linux", "192.168.100.77"); CHECK(en.ok); settle();
                      CHECK(rowText(3).startsWith("✔")); QPushButton* done = nullptr; for (auto* b : dlg.findChildren<QPushButton*>()) if (b->text() == "Done") done = b; CHECK(done != nullptr);
                      dlg.reject(); CHECK(enr.progress(st.code).agentOnline); cc::UserRow u; CHECK(org.users().find(st.userId, u)); }                  // a finished PC stays when the window closes
                    auto st2 = enr.begin("Rania", "192.168.100.78", "HR", "", "192.168.100.10"); CHECK(st2.ok);
                    { ConnectPcDialog dlg(ctx, st2, "Rania"); dlg.reject(); }                                                                                // closing early cancels: the code is dead and the Pending PC is gone
                    { cc::PageRequest r; r.method = "GET"; r.path = "/e/" + st2.code; CHECK(enr.handle(r, "192.168.100.78").status == 404); cc::UserRow u; CHECK(!org.users().find(st2.userId, u)); }
                    auto st3 = enr.begin("Sana", "192.168.100.79", "HR", "", "192.168.100.10"); CHECK(st3.ok);
                    { ConnectPcDialog dlg(ctx, st3, "Sana"); QPushButton* adv = nullptr; for (auto* b : dlg.findChildren<QPushButton*>()) if (b->text().startsWith("Advanced")) adv = b; CHECK(adv != nullptr); if (adv) adv->click(); CHECK(dlg.manualRequested() && dlg.userId() == st3.userId); }
                    { cc::UserRow u; CHECK(org.users().find(st3.userId, u) && u.status == "pending"); cc::PageRequest r; r.method = "GET"; r.path = "/e/" + st3.code; CHECK(enr.handle(r, "192.168.100.79").status == 404); }   // manual way: the PC stays, the code is dead
                    { auto rc = enr.beginForExisting(st.userId, "192.168.100.10"); CHECK(rc.ok); ConnectPcDialog dlg(ctx, rc, "Qasim"); dlg.reject(); cc::UserRow u; CHECK(org.users().find(st.userId, u));                // Reconnect: closing the window keeps the PC
                      cc::PageRequest r; r.method = "GET"; r.path = "/e/" + rc.code; CHECK(enr.handle(r, "192.168.100.77").status == 404); }
                    { UsersPage up(ctx); bool rec = false; for (auto* b : up.findChildren<QPushButton*>()) if (b->text() == "Reconnect") rec = true; CHECK(rec); }
                    {   // NEXT_TASK_15: a PC that still has the older install shows the one-line message on its card (and it goes away when the login works again)
                        { UsersPage up(ctx); CHECK(up.findChild<QLabel*>("olderInstall") == nullptr); }
                        org.setOlderInstall(st.userId, true); { UsersPage up(ctx); auto* ol = up.findChild<QLabel*>("olderInstall"); CHECK(ol && ol->text() == "This PC runs an older install. Press Reconnect to update it."); bool rec = false; for (auto* b : up.findChildren<QPushButton*>()) if (b->text() == "Reconnect") rec = true; CHECK(rec); }
                        org.setOlderInstall(st.userId, false); { UsersPage up(ctx); CHECK(up.findChild<QLabel*>("olderInstall") == nullptr); }
                    }
                    ctx.enroll = nullptr;
                }
            }                                         // show every page too, not only construct it
            emit bus.changed(); QApplication::processEvents();
            // input validation: every editable text field in the whole window has a length limit
            int editable = 0, unlimited = 0; for (auto* e : win.findChildren<QLineEdit*>()) { if (e->isReadOnly() || qobject_cast<QAbstractSpinBox*>(e->parent())) continue; editable++; if (e->maxLength() >= 32767) { unlimited++; printf("  no length limit: placeholder='%s'\n", e->placeholderText().toStdString().c_str()); } }
            CHECK(editable >= 1 && unlimited == 0);        // NEXT_TASK_15: the sender and e-mail fields left Settings, so fewer editable fields exist in the main window
            // the settings page has its password fields (and they hold what is typed)
            int pw = 0; for (auto* e : pages.settings->findChildren<PasswordLineEdit*>()) { pw++; CHECK(e->maxLength() == 256 || e->maxLength() == 64 || e->maxLength() == 200); } CHECK(pw == 0);
            {   // NEXT_TASK_11: the two cards open two-step dialogs; the sender card is a status card (address only, no app password)
                CHECK(pages.settings->findChild<QPushButton*>("changePasswordBtn") && pages.settings->findChild<QPushButton*>("changeNameBtn") && pages.settings->findChild<QPushButton*>("sendTestBtn") && pages.settings->findChild<QPushButton*>("changeEmailBtn"));
                CHECK(!pages.settings->findChild<QPushButton*>("replaceSenderBtn") && !pages.settings->findChild<QComboBox*>());                                              // NEXT_TASK_15: no second way to set the sender, no code-mode card
                for (auto* b : pages.settings->findChildren<QPushButton*>()) CHECK(b->text() != "Save sender" && b->text() != "Replace sender…");
                auto* st = pages.settings->findChild<QLabel*>("senderStatus"); CHECK(st && !st->text().isEmpty() && !st->text().contains("app password"));
                CHECK(pages.settings->findChildren<PasswordLineEdit*>().isEmpty());                                                                                               // Settings has NO password field for a sender (the two-step dialogs hold the password fields)
                { auto* sl = pages.settings->findChild<QLabel*>("senderStatus"); CHECK(sl->text().startsWith("No sender is set on this machine. Run cyberchowki-set-sender in a terminal")); }
            }
            pages.settings->refresh(); win.hide();
        }
        auth.logout();
    }
    {   // Login with a slow or failing Gmail: the window stays alive, the banner matches the real mode, one plain message, retry and backup codes work (NEXT_TASK_6 step 1)
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "boss@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; auto sr = auth.setup(in); CHECK(sr.ok);
        std::atomic<int> mode{0}; std::atomic<bool> wrongThread{false}; QThread* mainThread = QThread::currentThread(); std::atomic<int> calls{0}; std::string mailed;
        auth.setMailer([&](const cc::SmtpConfig&, const std::string&, const std::string&, const std::string& body) { cc::MailResult r; calls++; if (QThread::currentThread() == mainThread) wrongThread = true;
            QThread::msleep(700); if (mode == 1) { r.kind = cc::MailFailure::Unreachable; r.detail = "Operation timed out after 10000 milliseconds with 0 bytes received"; return r; } mailed = body; r.ok = true; return r; });
        auto signIn = [&] { CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); };   // issueOtp in dev mode only; Gmail mode is set below
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        std::string err; auth.setSenderDir(td.path().toStdString() + "/sender"); CHECK(cc::writeSenderFile(td.path().toStdString() + "/sender", {"me@gmail.com", "abcdefghijklmnop"}, &err)); CHECK(auth.sendTestEmail(&err)); CHECK(auth.setOtpMode("gmail", &err)); auth.logout(); (void)signIn;
        auto findBtn = [](QWidget* w, const QString& t) -> QPushButton* { for (auto* b : w->findChildren<QPushButton*>()) if (b->text() == t && b->isVisible()) return b; for (auto* b : w->findChildren<QPushButton*>()) if (b->text() == t && !b->objectName().startsWith("forgot")) return b; return nullptr; };      // NEXT_TASK_17: the Forgot password cards live in the same window; prefer the shown button, never a Forgot card button
        auto banner = [](QWidget* w) -> QLabel* { for (auto* l : w->findChildren<QLabel*>()) if (l->objectName() == "banner") return l; return nullptr; };
        auto waitDone = [&](LoginDialog& l, int ms) { QElapsedTimer t; t.start(); while (l.sending() && t.elapsed() < ms) { QApplication::processEvents(QEventLoop::AllEvents, 20); QThread::msleep(5); } };   // sleep like a real event loop would: a hot loop starves the worker on a loaded 2-CPU VM
        wrongThread = false;                                                                                            // (the set-up above sent a test e-mail on this thread)
        for (int round = 0; round < 2; round++) {
            mode = round == 0 ? 0 : 1; calls = 0;
            LoginDialog l(auth); l.show(); QApplication::processEvents(); CHECK(banner(&l) && !banner(&l)->isVisible());                  // password step: mode unknown, no DEV banner
            l.findChild<QLineEdit*>("userEdit")->setText("boss"); auto* pw = l.findChild<PasswordLineEdit*>("loginPw"); pw->setText("t7#Vq9!kLm2z"); findBtn(&l, "Continue")->click();
            int ticks = 0; QTimer tick; QObject::connect(&tick, &QTimer::timeout, [&] { ticks++; }); tick.start(50);
            CHECK(l.sending()); QElapsedTimer t; t.start(); while (l.sending() && t.elapsed() < 400) { QApplication::processEvents(QEventLoop::AllEvents, 10); QThread::msleep(5); }
            if (!(ticks >= 4 && l.sending())) printf("ticks=%d sending=%d\n", ticks, (int)l.sending()); CHECK(ticks >= 4 && l.sending());                                                                                         // the event loop kept running while the mail was being sent
            waitDone(l, 5000); tick.stop(); CHECK(!l.sending() && calls == 1 && !wrongThread);                                        // sent on another thread
            CHECK(!banner(&l)->isVisible());                                                                                          // Gmail mode: never the DEV banner
            QString all; for (auto* lb : l.findChildren<QLabel*>()) if (lb->isVisible()) all += lb->text() + "\n";
            if (round == 0) { CHECK(all.contains("sent to")); std::string code; size_t p = mailed.find("code is "); CHECK(p != std::string::npos); code = mailed.substr(p + 8, 6); l.findChild<QLineEdit*>("loginCode")->setText(QString::fromStdString(code)); findBtn(&l, "Verify")->click(); CHECK(l.result() == QDialog::Accepted); auth.logout(); }
            else {
                CHECK(all.contains("Could not reach Gmail. Check the internet connection, or use a backup code.")); CHECK(!all.contains("timed out") && !all.contains("0 bytes") && !all.contains("DEV MODE") && !all.contains("could not be sent:"));   // one plain message, no technical text
                CHECK(findBtn(&l, "Send a new code") && findBtn(&l, "Send a new code")->isVisible() && findBtn(&l, "Send a new code")->isEnabled());   // retry stays available
                mode = 0; calls = 0; findBtn(&l, "Send a new code")->click(); CHECK(l.sending()); waitDone(l, 5000); CHECK(calls == 1 && !l.sending());   // retry works
                { std::string code; size_t p = mailed.find("code is "); CHECK(p != std::string::npos); code = mailed.substr(p + 8, 6); l.findChild<QLineEdit*>("loginCode")->setText(QString::fromStdString(code)); findBtn(&l, "Verify")->click(); CHECK(l.result() == QDialog::Accepted); }
                auth.logout();
            }
        }
        // a failed send never blocks the backup code
        { mode = 1; LoginDialog l(auth); l.show(); l.findChild<QLineEdit*>("userEdit")->setText("boss"); l.findChild<PasswordLineEdit*>("loginPw")->setText("t7#Vq9!kLm2z"); findBtn(&l, "Continue")->click(); waitDone(l, 5000);
          l.findChild<QLineEdit*>("loginCode")->setText(QString::fromStdString(sr.backupCodes[0])); findBtn(&l, "Verify")->click(); CHECK(l.result() == QDialog::Accepted); auth.logout(); }
        // dev mode: the banner is shown, the code is printed (sink), nothing is e-mailed
        { std::string e2; CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); CHECK(auth.verifyBackupCode(sr.backupCodes[1])); CHECK(auth.setOtpMode("dev", &e2)); auth.logout();
          calls = 0; last.clear(); LoginDialog l(auth); l.show(); l.findChild<QLineEdit*>("userEdit")->setText("boss"); l.findChild<PasswordLineEdit*>("loginPw")->setText("t7#Vq9!kLm2z"); findBtn(&l, "Continue")->click(); QApplication::processEvents();
          CHECK(!l.sending() && calls == 0 && last.size() == 6 && banner(&l)->isVisible()); }
    }
    {   // NEXT_TASK_15 part B: every window that asks for an e-mailed code shows the Spam-folder hint in e-mail mode, and the terminal line in dev mode
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; }); auth.setSenderDir(td.path().toStdString() + "/sender");
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(auth.setup(in).ok);
        const QString SPAM = QString::fromStdString(cc::spamHintText()), DEVT = QString::fromStdString(cc::devHintText());
        CHECK(SPAM == "Didn't get the code? Check your Spam folder. It can take up to a minute." && DEVT == "The code was printed in the terminal that started the Console.");
        auto hintOf = [](QWidget* w) -> QString { QString all; for (auto* l : w->findChildren<QLabel*>("codeHint")) all += l->text() + "|"; return all; };
        std::string e; CHECK(cc::writeSenderFile(td.path().toStdString() + "/sender", {"me@gmail.com", "abcdefghijklmnop"}, &e));
        auth.setMailer([&](const cc::SmtpConfig&, const std::string&, const std::string&, const std::string&) { cc::MailResult r; r.ok = true; return r; });
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        for (int pass = 0; pass < 2; pass++) {
            const bool dev = pass == 1; if (dev) CHECK(auth.setOtpMode("dev", &e)); else CHECK(auth.setOtpMode("gmail", &e));
            const QString want = dev ? DEVT : SPAM, other = dev ? SPAM : DEVT;
            for (auto k : {ChangeDialog::Password, ChangeDialog::AdminName, ChangeDialog::Email}) { ChangeDialog d(auth, k); d.show(); QApplication::processEvents(); const QString h = hintOf(&d); CHECK(h.contains(want) && !h.contains(other)); }
            { ResetDialog r(auth); r.show(); const QString h = hintOf(&r); CHECK(h.contains(want) && !h.contains(other)); }
            { cc::RegistrationService reg(auth, clock, dev, nullptr); SetupWizard w(auth, reg); w.show(); const QString h = hintOf(&w); CHECK(h.contains(want) && !h.contains(other)); }
            { QLabel* l = makeCodeHint(dev); CHECK(l->text() == want && l->objectName() == "codeHint"); delete l; }
            CHECK(cc::testMailSentText("b@k.pk", dev) == (dev ? "Test e-mail sent to b@k.pk." : "Test e-mail sent to b@k.pk. Check the inbox and the Spam folder."));
        }
        auth.logout();
        {   // login, second step: the hint is there in e-mail mode (hidden for backup codes) and replaced in dev mode
            auth.setOtpMode("gmail", &e); { LoginDialog l(auth); l.show(); l.findChild<QLineEdit*>("userEdit")->setText("boss"); l.findChild<PasswordLineEdit*>("loginPw")->setText("t7#Vq9!kLm2z"); for (auto* b : l.findChildren<QPushButton*>()) if (b->text() == "Continue") b->click();
              for (int i = 0; i < 100; i++) { QApplication::processEvents(QEventLoop::AllEvents, 20); QThread::msleep(5); } bool vis = false; for (auto* h : l.findChildren<QLabel*>("codeHint")) if (h->isVisible() && h->text() == SPAM) vis = true; CHECK(vis); }
            auth.logout(); auth.setOtpMode("dev", &e); { LoginDialog l(auth); l.show(); l.findChild<QLineEdit*>("userEdit")->setText("boss"); l.findChild<PasswordLineEdit*>("loginPw")->setText("t7#Vq9!kLm2z"); for (auto* b : l.findChildren<QPushButton*>()) if (b->text() == "Continue") b->click();
              QApplication::processEvents(); bool vis = false; for (auto* h : l.findChildren<QLabel*>("codeHint")) if (h->isVisible() && h->text() == DEVT) vis = true; CHECK(vis); }
            auth.logout(); }
        {   // Settings: the test e-mail result line (e-mail mode) names the address and the Spam folder
            CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok); auth.setOtpMode("gmail", &e);
            DataBus bus; AppContext ctx; ctx.auth = &auth; ctx.bus = &bus; SettingsPage sp(ctx); sp.show(); auto* btn = sp.findChild<QPushButton*>("sendTestBtn"); CHECK(btn); btn->click();
            for (int i = 0; i < 150 && !sp.findChild<QLabel*>("testMsg")->text().startsWith("Test e-mail"); i++) { QApplication::processEvents(QEventLoop::AllEvents, 20); QThread::msleep(5); }
            CHECK(sp.findChild<QLabel*>("testMsg")->text() == "Test e-mail sent to b@k.pk. Check the inbox and the Spam folder.");
            auto* st = sp.findChild<QLabel*>("senderStatus"); CHECK(st->text() == "Codes are sent from me@gmail.com (project sender)."); auth.logout(); }
    }
    {   // NEXT_TASK_8 blocks 2b and 8: the login card asks the admin name; offline shows the line, keeps the send buttons off (no try, no timer) and goes away when the connection is back
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; }; std::atomic<int> mails{0};
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; }); auth.setSenderDir(td.path().toStdString() + "/sender");
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(auth.setup(in).ok);
        auth.setMailer([&](const cc::SmtpConfig&, const std::string&, const std::string&, const std::string&) { cc::MailResult r; mails++; r.ok = true; return r; });
        std::string e; CHECK(cc::writeSenderFile(td.path().toStdString() + "/sender", {"me@gmail.com", "abcdefghijklmnop"}, &e)); CHECK(auth.setOtpMode("gmail", &e));
        NetStatus ns([] { return true; }, 3600000); ns.setOnlineForTests(false);
        auto findBtn = [](QWidget* w, const QString& t) -> QPushButton* { for (auto* b : w->findChildren<QPushButton*>()) if (b->text() == t && b->isVisible()) return b; for (auto* b : w->findChildren<QPushButton*>()) if (b->text() == t && !b->objectName().startsWith("forgot")) return b; return nullptr; };      // NEXT_TASK_17: the Forgot password cards live in the same window; prefer the shown button, never a Forgot card button
        {   LoginDialog l(auth); l.setNetStatus(&ns); l.show(); QApplication::processEvents(); auto* off = l.findChild<QLabel*>("offlineLine"); CHECK(off && off->isVisible() && off->text() == cc::offlineLine());
            l.findChild<QLineEdit*>("userEdit")->setText("nobody"); l.findChild<PasswordLineEdit*>("loginPw")->setText("wrong-1"); findBtn(&l, "Continue")->click(); QApplication::processEvents();
            auto* m = l.findChild<QLabel*>(); (void)m; bool same = false; for (auto* lb : l.findChildren<QLabel*>()) if (lb->text().startsWith("Wrong admin name or password.")) same = true; CHECK(same);          // an unknown name and a wrong password say the same
            l.findChild<QLineEdit*>("userEdit")->setText("BOSS"); l.findChild<PasswordLineEdit*>("loginPw")->setText("t7#Vq9!kLm2z"); findBtn(&l, "Continue")->click(); QApplication::processEvents();
            auto* resend = findBtn(&l, "Send a new code"); CHECK(resend && !resend->isEnabled() && mails == 0);                                    // offline: nothing was sent, no try used
            bool msg = false; for (auto* lb : l.findChildren<QLabel*>()) if (lb->text() == cc::offlineCodeText()) msg = true; CHECK(msg);
            ns.setOnlineForTests(true); QApplication::processEvents(); CHECK(!off->isVisible() && resend->isEnabled()); }                       // back online: the line goes away by itself
        {   MainWindow w("Co", "boss"); w.show(); auto* off = w.findChild<QLabel*>("offlineLine"); CHECK(off && !off->isVisible()); w.setOffline(true); CHECK(off->isVisible() && off->text() == cc::offlineLine()); w.setOffline(false); CHECK(!off->isVisible()); }
        {   // the unlock card: three wrong passwords with the real name show "Account locked"; offline blocks the resend; the code from the mail unlocks
            auth.setOtpMode("dev", &e); LoginDialog l(auth); l.show(); QApplication::processEvents(); auto login = [&](const char* pw) { l.findChild<QLineEdit*>("userEdit")->setText("boss"); l.findChild<PasswordLineEdit*>("loginPw")->setText(pw); findBtn(&l, "Continue")->click(); QApplication::processEvents(); };
            login("bad-1"); login("bad-2"); login("bad-3"); auto* uc = l.findChild<QLineEdit*>("unlockCode"); CHECK(uc && uc->isVisible() && auth.accountLocked() && last.size() == 8);
            uc->setText("00000000"); l.findChild<QPushButton*>("unlockGo")->click(); auto* um = l.findChild<QLabel*>("unlockMsg"); CHECK(um->text().startsWith("Wrong code. 2"));
            uc->setText(QString::fromStdString(last)); l.findChild<QPushButton*>("unlockGo")->click(); CHECK(!auth.accountLocked() && !uc->isVisible()); }
    }
    {   // NEXT_TASK_26 Part C: the Reports page lists login sessions (current first, older per-action reports hidden by default), Export writes a PDF named after the session
        QTemporaryDir td; std::string last; long long now = (long long)time(nullptr); auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
        cc::SetupInput in; in.company = "Acme"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(auth.setup(in).ok);
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        cc::OrgService org(auth.db(), *auth.audit(), clock, "boss"); cc::SessionReports sr(auth.db(), *auth.audit(), clock); sr.sync(true);
        for (int i = 0; i < 3; i++) org.addUser("PC" + std::to_string(i), "192.168.100." + std::to_string(40 + i), "IT");
        // two earlier finished sessions (appended to the audit log as a past Console would have), and two old per-action reports
        auto ap = [&](const char* act, const char* det) { auth.audit()->append("boss", act, det, cc::isoTime(now)); };
        ap("logout", "signed out"); ap("login_success", "password + e-mail code"); ap("settings_changed", "x"); ap("logout", "idle timeout"); ap("login_success", "password + e-mail code"); ap("scan_started", "scan of PC0");
        for (int i = 1; i <= 2; i++) { cc::Stmt ins(auth.db().handle(), "INSERT INTO reports(number,ts,trigger_action,audit_ref,json_snapshot) VALUES(?,?,?,?,?)"); ins.text(1, "CC-2020-000" + std::to_string(i)).text(2, "2020-01-01T00:00:00Z").text(3, "user_added").text(4, "AUD-1").text(5, R"({"trigger":"user_added","details":"name=Old","users":[]})"); CHECK(ins.done()); }
        sr.sync(true);
        DataBus bus; AppContext ctx; ctx.org = &org; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.sessions = &sr; ctx.bus = &bus; ctx.company = "Acme";
        ReportsPage page(ctx); page.resize(1000, 650); page.show(); QApplication::processEvents(); QApplication::processEvents();
        auto* pick = page.findChild<QComboBox*>(); auto* det = page.findChild<QTextBrowser*>(); auto* older = page.findChild<QCheckBox*>("showOlder"); CHECK(pick && det && older);
        if (pick && det && older) {
            CHECK(pick->count() == 3 && pick->itemText(0).startsWith("Current session (in progress) - CC-") && pick->itemText(0).contains("boss") && pick->itemText(0).contains("action"));       // current first, then newest first
            CHECK(pick->itemText(1).contains(" to ") && pick->itemText(1).contains(QString::number(QDateTime::currentDateTimeUtc().date().year())) && pick->itemText(1).contains(" - boss - ") && pick->itemText(2).endsWith("actions") && pick->itemText(1).endsWith("1 action"));
            CHECK(det->toPlainText().contains("Cyber Chowki Session Report") && det->toPlainText().contains("In progress") && det->toPlainText().contains("Activity timeline"));
            bool hasOld = false; for (int i = 0; i < pick->count(); i++) if (pick->itemText(i).contains("CC-2020-")) hasOld = true; CHECK(!hasOld && older->text().contains("(2)"));    // older per-action reports are hidden by default
            auto lab = page.findChildren<QLabel*>(); bool count = false; for (auto* l : lab) if (l->text() == "3 session report(s)") count = true; CHECK(count);
            older->setChecked(true); QApplication::processEvents(); CHECK(pick->count() == 3 + 1 + 2);                                                                                     // a separator line and the two old reports
            { auto* m = qobject_cast<QStandardItemModel*>(pick->model()); CHECK(m && !m->item(3)->isEnabled() && pick->itemText(3).contains("Older per-action reports (2)")); }
            pick->setCurrentIndex(4); QApplication::processEvents(); CHECK(det->toPlainText().contains("Security Report") && page.exportFileName().isEmpty());                                // an old report still opens as before
            older->setChecked(false); QApplication::processEvents(); pick->setCurrentIndex(1); QApplication::processEvents(); CHECK(det->toPlainText().contains("Idle timeout") && !det->toPlainText().contains("In progress"));
            const QString fn = page.exportFileName(); CHECK(fn.startsWith("CyberChowki_Session_CC-") && fn.endsWith(".pdf") && fn.contains(QDateTime::currentDateTimeUtc().toString("yyyy-MM-dd")));
            // the PDF itself: written with the same text as the screen, one or more A4 pages, mode 0600
            cc::ReportContext rc; rc.consoleName = "Acme"; rc.auditOk = true; rc.auditStatus = "ok"; pick->setCurrentIndex(0); QApplication::processEvents();
            const QString pdf = td.path() + "/" + page.exportFileName(); auto res = writeHtmlPdf(pdf, QString::fromStdString(sr.html(sr.list()[0].rec.id, rc)), "t", "Cyber Chowki v1.0, Air University CY104"); CHECK(res.ok && res.pages >= 1);
            QFile f(pdf); CHECK(f.open(QIODevice::ReadOnly) && f.read(5) == "%PDF-" && (QFile::permissions(pdf) & (QFileDevice::ReadOther | QFileDevice::ReadGroup)) == 0);
            pick->setCurrentIndex(0); QApplication::processEvents(); page.grab().save(shotDir + "/reports_session.png");
        }
    }
    {   // Audit page + tamper editor (NEXT_TASK_6B step 1): the popup edits every cell; after Apply, Verify chain shows a RED banner naming the first entry and the count,
        // with the edited rows red; after the restore the banner is green. The page itself has no way to edit or delete real entries.
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(auth.setup(in).ok);
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        cc::OrgService org(auth.db(), *auth.audit(), clock, "boss"); for (int i = 0; i < 4; i++) { now += 60; org.addUser("U" + std::to_string(i), "10.0.3." + std::to_string(10 + i), "IT"); }
        // --- the editor popup on its own
        { auto rows = auth.audit()->all(); TamperEditorDialog dlg(rows); CHECK(dlg.windowTitle() == "Simulate tampering" && dlg.table()->rowCount() == (int)rows.size() && dlg.table()->columnCount() == 6);
          QStringList heads; for (int c = 0; c < 6; c++) heads << dlg.table()->horizontalHeaderItem(c)->text(); CHECK(heads == QStringList({"#", "Time (UTC)", "Actor", "Action", "Details", "Hash"}));
          for (int r = 0; r < dlg.table()->rowCount(); r++) for (int c = 0; c < 6; c++) CHECK(dlg.table()->item(r, c)->flags() & Qt::ItemIsEditable);                      // every cell is editable
          CHECK(dlg.edits().empty() && dlg.changedRows() == 0);
          dlg.apply(); CHECK(dlg.result() != QDialog::Accepted);                                                                                                           // nothing typed: Apply does not close the window
          dlg.table()->item(3, 4)->setText("typed details"); dlg.table()->item(5, 2)->setText("mallory"); dlg.table()->item(7, 0)->setText("77"); dlg.table()->item(8, 5)->setText(std::string(64, 'f').c_str()); dlg.table()->item(2, 1)->setText("2001-01-01T00:00:00Z"); dlg.table()->item(4, 3)->setText("fake_action");
          CHECK(dlg.changedRows() == 6); auto ed = dlg.edits(); CHECK(ed.size() == 6 && ed[0].originalId == rows[2].id && ed[0].values.ts == "2001-01-01T00:00:00Z" && ed[1].values.details == "typed details" && ed[2].values.action == "fake_action" && ed[3].values.actor == "mallory" && ed[4].originalId == rows[7].id && ed[4].values.id == 77 && ed[5].values.hash == std::string(64, 'f'));
          CHECK(dlg.table()->item(3, 4)->background().color() == QColor("#4a3a12"));                                                                                         // edited cells are marked
          dlg.table()->item(3, 4)->setText(QString::fromStdString(rows[3].details)); CHECK(dlg.changedRows() == 5);                                                          // typing the original back un-marks it
          dlg.table()->item(7, 0)->setText("abc"); QString e; CHECK(dlg.edits(&e).empty() && e.contains("positive whole number")); dlg.apply(); CHECK(dlg.result() != QDialog::Accepted);
          dlg.table()->item(7, 0)->setText("77"); dlg.apply(); CHECK(dlg.result() == QDialog::Accepted);
          TamperEditorDialog cancelled(rows); cancelled.table()->item(3, 4)->setText("x"); cancelled.reject(); CHECK(cancelled.result() == QDialog::Rejected); }
        // --- the page
        DataBus bus; AppContext ctx; ctx.org = &org; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.bus = &bus; ctx.company = "K";
        AuditPage page(ctx); page.show(); QApplication::processEvents();
        auto buttons = page.findChildren<QPushButton*>(); auto btn = [&](const QString& t) -> QPushButton* { for (auto* b : buttons) if (b->text() == t) return b; return nullptr; };
        auto banner = [&]() -> QString { for (auto* lb : page.findChildren<QLabel*>()) if (lb->text().contains("Audit chain OK") || lb->text().contains("AUDIT CHAIN BROKEN")) return lb->text(); return ""; };
        auto* table = page.findChild<QTableWidget*>(); CHECK(table && btn("Verify chain") && btn("Simulate tampering") && btn("Restore log") && btn("Restore from encrypted backup..."));
        for (auto* b : buttons) CHECK(!b->text().contains("Delete") && !b->text().contains("Edit entry"));                       // no edit or delete buttons for real entries
        CHECK(btn("Simulate tampering")->isEnabled() && !btn("Restore log")->isEnabled());                                        // nothing to restore yet
        bool sawTitle = false; for (auto* lb : page.findChildren<QLabel*>()) if (lb->text() == "Demo tools (shows how tampering is detected)") sawTitle = true; CHECK(sawTitle);
        btn("Verify chain")->click(); CHECK(banner().contains("Audit chain OK"));
        cc::AuditDemo demo(auth); std::string err; auto rows = auth.audit()->all(); cc::AuditEdit e1, e2; e1.originalId = rows[4].id; e1.values = rows[4]; e1.values.details = "edited one"; e2.originalId = rows[9].id; e2.values = rows[9]; e2.values.actor = "mallory";
        CHECK(demo.simulateTamper("t7#Vq9!kLm2z", {e1, e2}, &err)); emit bus.changed(); QApplication::processEvents();
        CHECK(btn("Restore log")->isEnabled());                                                                                   // enabled while any backup exists
        btn("Verify chain")->click(); QString b = banner(); CHECK(b.contains("AUDIT CHAIN BROKEN") && b.contains("First problem: entry #" + QString::number(rows[4].id)) && b.contains("2 entries flagged"));
        int red = 0; QSet<int> redIds; for (int r = 0; r < table->rowCount(); r++) { auto* it = table->item(r, 0); if (it && it->background().color() == QColor(229, 115, 107, 48)) { red++; redIds.insert(it->text().toInt()); } } CHECK(red == 2 && redIds.contains((int)rows[4].id) && redIds.contains((int)rows[9].id));
        CHECK(demo.restore("t7#Vq9!kLm2z", &err)); emit bus.changed(); QApplication::processEvents(); btn("Verify chain")->click(); CHECK(banner().contains("Audit chain OK"));
        red = 0; for (int r = 0; r < table->rowCount(); r++) { auto* it = table->item(r, 0); if (it && it->background().color() == QColor("#3a1418")) red++; } CHECK(red == 0 && !btn("Restore log")->isEnabled());
        bool linkSignal = false; QObject::connect(&page, &AuditPage::restoreFromBackupRequested, [&] { linkSignal = true; }); btn("Restore from encrypted backup...")->click(); CHECK(linkSignal);
        auth.logout();
    }
    {   // credits (NEXT_TASK_17): the sign-in window shows DEVELOPED BY, the four names on ONE line, the course line and the university (the title block is hidden below 1000 px)
        QTemporaryDir td; cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), [] { return 1800000000LL; }, nullptr); LoginDialog l(auth); l.resize(1280, 800); l.show(); QApplication::processEvents();
        auto* by = l.findChild<QLabel*>("creditBy"); auto* nm = l.findChild<FitLabel*>("creditNames"); auto* co = l.findChild<QLabel*>("creditCourse"); auto* un = l.findChild<QLabel*>("creditUni");
        CHECK(by && nm && co && un && by->isVisible() && nm->isVisible() && by->text() == "DEVELOPED BY" && co->text() == "1st Year · Intro to Cyber Security Project" && un->text() == "Air University");
        CHECK(nm->text().contains("Ahmad Abdullah") && nm->text().contains("Yahya Salman") && nm->text().contains("Hamza Naveed") && nm->text().contains("Abdul Raffay") && !nm->wordWrap());
        CHECK(nm->geometry().top() > by->geometry().top() && co->geometry().top() > nm->geometry().top());
    }
    {   // Developer page (NEXT_TASK_6 step 5; NEXT_TASK_20: no rain, no timer)
        DeveloperPage page; page.resize(1000, 700); page.show(); QApplication::processEvents();
        CHECK(page.findChildren<QTimer*>().isEmpty());
        // content
        QString all; for (auto* lb : page.findChildren<QLabel*>()) all += lb->text() + "\n";
        for (const char* t : {"DEVELOPER", "Ahmad Abdullah", "Muhammad Hamza Naveed", "1st Year students · BS Cyber Security, BSCYS-1-B, Fall 2026 · Air University", "ABOUT CYBER CHOWKI", "CY104 Introduction to Cyber Security", "TLS 1.3 with a pinned certificate", "hash-chained audit log", "TEAM", "Cyber Chowki v1.0 · Air University"}) CHECK(all.contains(t));
        CHECK(!all.contains(QString("Cho") + "ki") && !all.contains("Group:"));                                                        // the "Group:" line is login-page only; right spelling of the name
        CHECK(!all.contains("antivirus software that") && DeveloperPage::aboutText().contains("not a replacement for an antivirus"));      // no claims beyond what the app does
        // the page renders something other than a flat background
        QImage img = page.grab().toImage(); int bright = 0; for (int y = 0; y < img.height(); y += 3) for (int x = 0; x < img.width(); x += 3) if (qGreen(img.pixel(x, y)) > 60) bright++; CHECK(bright > 50);
    }
    {   // group names appear on the login page and in the Developer page's closing paragraph, and nowhere else in the app
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(auth.setup(in).ok);
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        cc::ConsoleCert cert; std::string cerr; CHECK(cc::ensureConsoleCert(td.path().toStdString() + "/d", cert, &cerr));
        cc::OrgService org(auth.db(), *auth.audit(), clock, "boss"); cc::PcSshStore keys(auth.db(), clock); cc::PcAdmin admin(org, keys); SshController sshCtl(admin); cc::AgentService agents(org, clock); AgentServer server(agents, cert, clock); AgentController agentCtl(server);
        DataBus bus; AppContext ctx; ctx.org = &org; ctx.admin = &admin; ctx.ssh = &sshCtl; ctx.agents = &agents; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.agentCtl = &agentCtl; ctx.bus = &bus; ctx.cert = cert; ctx.company = "K";
        MainWindow win("K", "boss"); installPages(win, ctx); win.show(); int devIdx = -1, setIdx = -1; QStringList names;
        for (auto* b : win.findChildren<QPushButton*>("navBtn")) names << b->text().mid(b->text().indexOf("   ") + 3).trimmed();
        { QPushButton *dev = nullptr, *set = nullptr, *rep = nullptr; for (auto* b : win.findChildren<QPushButton*>("navBtn")) { if (b->text().contains("Developer")) dev = b; if (b->text().contains("Settings")) set = b; if (b->text().contains("Reports")) rep = b; } QWidget* prof = win.findChild<QWidget*>("profile");
          CHECK(dev && set && rep && prof); if (dev && set && rep && prof) { const int dy = dev->mapTo(&win, QPoint(0, 0)).y(), sy = set->mapTo(&win, QPoint(0, 0)).y(), ry = rep->mapTo(&win, QPoint(0, 0)).y(), py = prof->mapTo(&win, QPoint(0, 0)).y();
              CHECK(dy < sy && sy + set->height() <= py && sy + set->height() >= py - 40);                                  // Developer first, then Settings, directly above the profile block
              CHECK(ry + rep->height() < dy - 20); } }                                                                    // and clearly apart from the main navigation above
          // NEXT_TASK_8 Block 1: line icons, the preview's group names, the logo goes to Overview, collapsed shows icons only
          { QStringList groups; for (auto* g : win.findChildren<QLabel*>("groupLabel")) groups << g->text(); CHECK(groups == QStringList({"GENERAL", "RESPONSE", "RECORDS"}));
            int withIcon = 0; for (auto* b : win.findChildren<QPushButton*>("navBtn")) if (!b->icon().isNull() && !b->icon().pixmap(20, 20).isNull()) withIcon++; CHECK(withIcon == 10);
            CHECK(names == QStringList({"Overview", "Risk Analysis", "Users && Groups", "Network Scan", "Permissions", "Malware Detection", "Audit Log", "Reports", "Developer", "Settings"}));
            win.setPage(5); auto* logo = win.findChild<QPushButton*>("logo"); CHECK(logo && logo->text() == "Cyber Chowki" && win.findChild<QPushButton*>("logoMark") && !win.findChild<QPushButton*>("logoMark")->icon().isNull()); if (logo) logo->click(); CHECK(win.findChildren<QPushButton*>("navBtn").first()->isChecked());
            // the preview: collapsed = the whole sidebar is hidden and the floating button (#sbo) at 14/14 shows it again; the logo mark hides it
            win.setSidebarCollapsed(true, false); { auto* sbw = win.findChild<QWidget*>("sidebar"); CHECK(sbw && sbw->isHidden() && sbw->width() == 0 && win.sidebarCollapsed()); }
            win.setSidebarCollapsed(false, false); for (auto* b : win.findChildren<QPushButton*>("navBtn")) CHECK(!b->text().isEmpty() && !b->icon().isNull());
            { auto* sbw = win.findChild<QWidget*>("sidebar"); CHECK(sbw && sbw->width() == 220); win.findChild<QPushButton*>("logoMark")->click(); CHECK(win.sidebarCollapsed()); win.setSidebarCollapsed(false, false); }
            QStringList sg; for (auto* g : win.findChildren<QLabel*>("settingsGroup")) sg << g->text(); CHECK(sg == QStringList({"ACCOUNT", "E-MAIL AND ONE-TIME CODES", "MALWARE DETECTION", "FOLDER ACCESS", "SESSION AND BACKUP", "DANGER ZONE"}));
            bool dangerCard = false; for (auto* f : win.findChildren<QFrame*>("card")) if (f->property("danger").toBool()) dangerCard = true; CHECK(dangerCard && win.findChild<QPushButton*>("resetOrgBtn"));
            win.resize(1000, 650); QApplication::processEvents(); CHECK(win.minimumSizeHint().width() <= 900 && win.minimumSizeHint().height() <= 600); }
          devIdx = names.indexOf("Developer"); setIdx = names.indexOf("Settings"); CHECK(devIdx >= 0 && setIdx == devIdx + 1 && names.last() == "Settings");        // "Developer" sits right above Settings, near the bottom
        for (int pg = 0; pg < win.pageCount(); pg++) { win.setPage(pg); QApplication::processEvents(); }
        {   // NEXT_TASK_19: no timers run on any page except the slow Overview cover (it stops when the page is not visible); the Developer rain and the Scan reactor are stills while idle
            win.resize(1000, 650); for (int pg = 1; pg < win.pageCount(); pg++) { win.setPage(pg); QApplication::processEvents(); int active = 0; for (auto* t : win.findChildren<QTimer*>()) if (t->isActive()) active++; CHECK(active == 0); }
            // minimum sizes at 1000 x 650 and the key widgets of the rebuilt pages
            for (int pg = 0; pg < win.pageCount(); pg++) { win.setPage(pg); QApplication::processEvents(); CHECK(win.minimumSizeHint().width() <= 900 && win.minimumSizeHint().height() <= 600); }
            win.setPage(3); { auto* sp = win.findChild<ScanPage*>(); CHECK(sp != nullptr); }
            win.setPage(5); CHECK(win.findChildren<QFrame*>("mwk").size() + win.findChildren<QFrame*>("mwkHot").size() == 4 && win.findChild<QFrame*>("mwPanel"));            // Malware Detection: panel and four stat tiles
            win.setPage(2); CHECK(win.findChild<QFrame*>("ugPanel") && win.findChildren<QComboBox*>().size() >= 3);                                                                  // Users & Groups: the glass panel and the three filters
            {   // the sidebar state is remembered (a temp settings folder, never the real one) and the app starts expanded
                QTemporaryDir cfg; QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, cfg.path());
                { MainWindow w1("Acme", "admin"); w1.rememberGeometry(true); CHECK(!w1.sidebarCollapsed()); w1.setSidebarCollapsed(true); CHECK(w1.sidebarCollapsed()); }
                { MainWindow w2("Acme", "admin"); w2.rememberGeometry(true); CHECK(w2.sidebarCollapsed()); w2.setSidebarCollapsed(false); }
                { MainWindow w3("Acme", "admin"); w3.rememberGeometry(true); CHECK(!w3.sidebarCollapsed()); }
            }
            win.setPage(0); { auto* ovc = win.findChild<QWidget*>("overviewContent"); CHECK(ovc && ovc->findChildren<QFrame*>("ovCard").size() >= 3); }                          // Overview: map, risk and alert panels
            { auto* tb = win.findChild<ParallelogramToggle*>(); CHECK(tb && tb->width() == 40 && tb->height() == 40 && tb->isHidden()); win.setSidebarCollapsed(true, false); CHECK(!tb->isHidden()); win.setSidebarCollapsed(false, false); }   // the floating sidebar button (#sbo, 40 x 40) shows only while the sidebar is hidden
        }
        QWidget* devPage = nullptr; for (auto* d : win.findChildren<DeveloperPage*>()) devPage = d; CHECK(devPage != nullptr);
        int hits = 0; for (auto* lb : win.findChildren<QLabel*>()) { const QString t = lb->text(); if (t.contains("Hamza") || t.contains("Yahya") || t.contains("Raffay") || t.contains("Group:")) { hits++; CHECK(devPage->isAncestorOf(lb)); CHECK(!t.contains("Group:")); } } CHECK(hits == 4);                                                                                                // three team rows with those names + the closing line, all inside the Developer page
        CHECK(win.windowTitle() == "Cyber Chowki Admin Console" && !win.windowTitle().contains("Hamza"));
        auth.logout();
    }
    {   // Team section and photo (NEXT_TASK_6B step 2)
        // 1. the names table, exactly as specified, in this order
        CHECK(std::string(credits::kTeam[0].name) == "Ahmad Abdullah" && std::string(credits::kTeam[0].roll) == "2603686" && std::string(credits::kTeam[1].name) == "Muhammad Yahya Salman" && std::string(credits::kTeam[1].roll) == "2603578"
              && std::string(credits::kTeam[2].name) == "Muhammad Hamza Naveed" && std::string(credits::kTeam[2].roll) == "2603614" && std::string(credits::kTeam[3].name) == "Abdul Raffay Ali" && std::string(credits::kTeam[3].roll) == "2603566");
        CHECK(credits::developerClosing() == "This project was built as a team. Muhammad Hamza Naveed, Muhammad Yahya Salman and Abdul Raffay Ali were part of the group too.");
        CHECK(std::string(credits::kLoginGroupLine) == "Group: Hamza Naveed | Yahya Salman | Abdul Raffay");                                                // the login page keeps its short line
        // 2. the styling: a smooth gradient photo, checked pixel by pixel
        { QImage g(300, 320, QImage::Format_RGB32); for (int y = 0; y < g.height(); y++) for (int x = 0; x < g.width(); x++) { int v = 255 * x / (g.width() - 1); g.setPixel(x, y, qRgb(v, v, v)); }
          QImage o = teamphoto::stylize(g, QSize(280, 300)); CHECK(!o.isNull() && o.size() == QSize(280, 300) && o.hasAlphaChannel());
          CHECK(qAlpha(o.pixel(0, 0)) == 0 && qAlpha(o.pixel(279, 299)) == 0 && qAlpha(o.pixel(140, 150)) == 255);                                           // rounded corners are transparent
          QRgb dark = o.pixel(40, 150), light = o.pixel(235, 150); CHECK(qBlue(light) > qBlue(dark) && qBlue(light) > qRed(light) + 40 && qBlue(light) > 120 && qRed(dark) < 30 && qBlue(dark) < 60);   // duotone: dark navy to light blue
          int cyanish = 0, n = 0; for (int x = 70; x < 220; x += 5) { QRgb p = o.pixel(x, 150); n++; if (qGreen(p) > qRed(p) + 8) cyanish++; } CHECK(cyanish == n);   // the cyan tint: green stays above red everywhere
          long long sa = 0, sb = 0; int ca = 0, cb = 0; for (int y = 100; y < 200; y++) for (int x = 100; x < 180; x++) { int v = qBlue(o.pixel(x, y)); if (y % 3 == 0) { sa += v; ca++; } else { sb += v; cb++; } } CHECK((double)sa / ca < (double)sb / cb * 0.97);   // scanlines: every third row is darker
          QImage flat(300, 320, QImage::Format_RGB32); flat.fill(qRgb(150, 150, 150)); QImage of = teamphoto::stylize(flat, QSize(280, 300)); CHECK(qBlue(of.pixel(140, 151)) >= qBlue(of.pixel(30, 60)) && qBlue(of.pixel(140, 151)) > qBlue(of.pixel(20, 150)) * 1.0);   // vignette: centre not darker than the edges
          CHECK(qBlue(o.pixel(140, 1)) > 150 || qBlue(o.pixel(140, 2)) > 150);                                                                                // glowing blue border line along the edge
          CHECK(teamphoto::stylize(QImage(), QSize(280, 300)).isNull() && teamphoto::stylize(g, QSize(10, 10)).isNull() && teamphoto::stylize(QImage(3, 3, QImage::Format_RGB32), QSize(280, 300)).isNull()); }       // bad input never crashes
        // 3. the real team photo (when it is in the project): stylised but still clearly the same picture
        { const QString real = QString(CC_PROJECT_DIR) + "/design/team.jpg"; if (QFileInfo(real).isFile()) {
              QImage src(real); CHECK(!src.isNull()); QImage o = teamphoto::stylize(src, QSize(280, 300)); CHECK(!o.isNull());
              QImage ref = src.scaled(QSize(280, 300), Qt::KeepAspectRatioByExpanding, Qt::SmoothTransformation); ref = ref.copy((ref.width() - 280) / 2, (ref.height() - 300) / 2, 280, 300);
              double sx = 0, sy = 0, sxx = 0, syy = 0, sxy = 0; int n = 0; for (int y = 40; y < 260; y += 2) for (int x = 40; x < 240; x += 2) { double a = qGray(ref.pixel(x, y)), b = qBlue(o.pixel(x, y)); sx += a; sy += b; sxx += a * a; syy += b * b; sxy += a * b; n++; }
              double corr = (n * sxy - sx * sy) / std::sqrt((n * sxx - sx * sx) * (n * syy - sy * sy)); CHECK(corr > 0.75);                                    // brightness structure of the original survives (faces stay recognisable)
              int distinct = 0; QSet<int> levels; for (int y = 40; y < 260; y += 3) for (int x = 40; x < 240; x += 3) levels.insert(qBlue(o.pixel(x, y)) / 8); distinct = levels.size(); CHECK(distinct > 12);   // not a flat image
          } else printf("  (design/team.jpg not found: real-photo check skipped)\n"); }
        // 4. the page: photo present -> shown; missing or broken -> plain placeholder, no crash
        { qputenv("CYBERCHOWKI_TEAM_PHOTO", QByteArray(CC_PROJECT_DIR "/design/team.jpg")); if (QFileInfo(CC_PROJECT_DIR "/design/team.jpg").isFile()) { DeveloperPage page; page.show(); QApplication::processEvents(); CHECK(page.photoShown() && page.findChild<QLabel*>("teamPhoto") && !page.findChild<QLabel*>("teamPhotoMissing")); }
          qputenv("CYBERCHOWKI_TEAM_PHOTO", QByteArray("/nonexistent/team.jpg")); { DeveloperPage page; page.show(); QApplication::processEvents(); CHECK(!page.photoShown() && page.findChild<QLabel*>("teamPhotoMissing")); }
          QTemporaryDir td; QFile bad(td.path() + "/broken.jpg"); CHECK(bad.open(QIODevice::WriteOnly)); bad.write("this is not a jpeg"); bad.close(); qputenv("CYBERCHOWKI_TEAM_PHOTO", (td.path() + "/broken.jpg").toLocal8Bit()); { DeveloperPage page; page.show(); QApplication::processEvents(); CHECK(!page.photoShown() && page.findChild<QLabel*>("teamPhotoMissing")); }
          QImage tiny(2, 2, QImage::Format_RGB32); tiny.fill(Qt::red); tiny.save(td.path() + "/tiny.jpg"); qputenv("CYBERCHOWKI_TEAM_PHOTO", (td.path() + "/tiny.jpg").toLocal8Bit()); { DeveloperPage page; page.show(); QApplication::processEvents(); CHECK(!page.photoShown()); }
          qunsetenv("CYBERCHOWKI_TEAM_PHOTO"); }
        // 5. the page lists the four people with their roll numbers, in order, in the card
        { DeveloperPage page; page.show(); QApplication::processEvents(); QStringList names, rolls; for (auto* l : page.findChildren<QLabel*>("teamName")) names << l->text(); for (auto* l : page.findChildren<QLabel*>("teamRoll")) rolls << l->text();
          CHECK(names == QStringList({"Ahmad Abdullah", "Muhammad Yahya Salman", "Muhammad Hamza Naveed", "Abdul Raffay Ali"}) && rolls == QStringList({"2603686", "2603578", "2603614", "2603566"}));
          QString all; for (auto* l : page.findChildren<QLabel*>()) all += l->text() + "\n"; CHECK(all.contains("TEAM")); }
    }
    {   // Folder and file access card (NEXT_TASK_6B step 5): the whole flow with scripted helper answers; no network is used
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 6; CHECK(auth.setup(in).ok);
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        cc::OrgService org(auth.db(), *auth.audit(), clock, "boss"); cc::PcSshStore keys(auth.db(), clock); cc::PcAdmin admin(org, keys); SshController sshCtl(admin);
        auto s1 = org.addUser("Sara Khan", "10.0.7.11", "Sales"), s2 = org.addUser("Omar Ali", "10.0.7.12", "Sales"), h1 = org.addUser("Lina Shah", "10.0.7.13", "HR"); CHECK(s1.ok && s2.ok && h1.ok); std::string perr; CHECK(org.setPcUser(s2.id, "oali", &perr));
        DataBus bus; AppContext ctx; ctx.org = &org; ctx.admin = &admin; ctx.ssh = &sshCtl; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.bus = &bus; ctx.company = "K";
        {   // Known-bad file list card (NEXT_TASK_7 step 1): the demo helper computes the hash itself; the card shows the real count
            cc::HashListStore hs(auth.db(), clock); CHECK(hs.ensureBuiltin(cc::builtinHashlistText())); ctx.hashes = &hs; HashListCard hc(ctx); hc.show(); QApplication::processEvents();
            CHECK(HashListCard::demoFileSha256() == cc::sha256Hex(HashListCard::demoFileText()) && cc::validSha256(HashListCard::demoFileSha256()) && HashListCard::demoFileCommand().contains("printf") && HashListCard::demoFileCommand().contains("sha256sum") && HashListCard::demoFileText().find("harmless") != std::string::npos);
            QString all; for (auto* lb : hc.findChildren<QLabel*>()) all += lb->text() + "\n";
            CHECK(all.contains("Known-bad file list") && all.contains("<b>1</b> entries") && all.contains("never downloads anything by itself") && all.contains("exactly") && all.contains("No Auth-Key saved"));
            QStringList buttons; for (auto* b : hc.findChildren<QPushButton*>()) buttons << b->text();
            for (const char* t : {"Import list from file…", "Add one hash…", "Manage list…", "Reset to built-in", "Update from ThreatFox", "Download Linux malware from MalwareBazaar", "Save key", "Remove key", "Push to all PCs now", "Demo malware file…"}) CHECK(buttons.contains(t));
            std::string e; CHECK(!auth.setAbuseChKey("short", &e) && !auth.hasAbuseChKey() && auth.setAbuseChKey("  abcDEF0123456789abcDEF0123456789 \n", &e) && auth.hasAbuseChKey() && auth.abuseChKey() == "abcDEF0123456789abcDEF0123456789");
            { bool leak = false; for (auto& en : auth.audit()->all()) if (en.details.find("abcDEF0123456789") != std::string::npos) leak = true; CHECK(!leak); }                  // the key is never written to the log
            hc.refresh(); all.clear(); for (auto* lb : hc.findChildren<QLabel*>()) all += lb->text() + "\n"; CHECK(all.contains("An Auth-Key is saved") && !all.contains("abcDEF0123456789"));           // and never shown again
            CHECK(auth.clearAbuseChKey() && !auth.hasAbuseChKey());
            ctx.hashes = nullptr;
        }
        FolderAccessCard card(ctx); card.resize(560, 900); card.show(); QApplication::processEvents();
        std::vector<std::pair<long long, QString>> sent; card.setRunnerForTests([&](long long uid, const QString& act) { sent.push_back({uid, act}); });
        auto answerReads = [&] {                                  // a real PC answers every read the card asks for; the card handles one SSH action at a time
            for (int guard = 0; guard < 10 && !sent.empty(); guard++) {
                const auto last = sent.back(); QString raw;
                if (last.second.startsWith("acl-get")) { const bool file = last.second.endsWith(".txt"); raw = QString(R"({"ok":true,"path":"%1","type":"%2","owner":"root","group":"root","mode":"770","method":"getfacl","entries":[{"kind":"user","name":"","perms":"rwx"},{"kind":"group","name":"cc_sales","perms":"rw-"},{"kind":"other","name":"","perms":"---"}]})").arg(last.second.mid(8), file ? "file" : "dir"); }
                else if (last.second.startsWith("list-dir")) raw = R"({"ok":true,"entries":[]})"; else break;
                const size_t n = sent.size(); card.deliverForTests(last.first, last.second, raw, true, "Read."); QApplication::processEvents(); if (sent.size() == n) break;
            }
        };
        auto yes = [] { QTimer::singleShot(50, [] { if (auto* b = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) b->button(QMessageBox::Yes)->click(); }); };
        auto no = [] { QTimer::singleShot(50, [] { if (auto* b = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) b->button(QMessageBox::Cancel)->click(); }); };
        // 1. groups, PCs, roots
        QStringList groups; for (int i = 0; i < card.groupBox()->count(); i++) groups << card.groupBox()->itemText(i); CHECK(groups == QStringList({"HR", "Sales"}));
        card.groupBox()->setCurrentText("Sales"); QApplication::processEvents(); CHECK(card.pcBox()->count() == 3 && card.pcBox()->itemText(0) == "All PCs in this group (2)" && card.pcBox()->itemText(1).contains("Omar Ali") && card.pcBox()->itemText(2).contains("Sara Khan"));
        card.groupBox()->setCurrentText("HR"); QApplication::processEvents(); CHECK(card.pcBox()->count() == 2 && card.pcBox()->itemText(0) == "All PCs in this group (1)"); card.groupBox()->setCurrentText("Sales"); QApplication::processEvents();     // only the PCs of the chosen group are offered
        CHECK(card.tree()->topLevelItemCount() == 1 && card.tree()->topLevelItem(0)->text(0) == "/srv/cyberchowki-share"); CHECK(!card.applyEnabled() && card.previewText().contains("Select a group and a folder"));
        // 2. browsing: expanding a folder asks the PC (read only) with exactly the validated action
        sent.clear(); card.tree()->topLevelItem(0)->setExpanded(true); QApplication::processEvents(); CHECK(sent.size() == 1 && sent[0].first == s2.id && sent[0].second == "list-dir /srv/cyberchowki-share");
        card.deliverForTests(s2.id, "list-dir /srv/cyberchowki-share", R"({"ok":true,"path":"/srv/cyberchowki-share","entries":[{"name":"reports","type":"dir","size":0},{"name":"notes.txt","type":"file","size":55},{"name":"shortcut","type":"link","size":0},{"name":"bad name","type":"file"}],"truncated":false,"skipped":1})", true, "Read.");
        auto* root = card.tree()->topLevelItem(0); QStringList kids; for (int i = 0; i < root->childCount(); i++) kids << root->child(i)->text(0);
        CHECK(kids.size() == 4 && kids[0] == "reports/" && kids[1].startsWith("notes.txt") && kids[2].contains("link, not followed") && kids[3].contains("unusual names"));
        CHECK(!(root->child(2)->flags() & Qt::ItemIsSelectable) && !(root->child(3)->flags() & Qt::ItemIsSelectable));                               // links and notes can not be selected
        // 3. selecting a folder reads its current access and shows it; the boxes start from what the group has now
        sent.clear(); card.tree()->setCurrentItem(root->child(0)); QApplication::processEvents(); CHECK(card.selectedPath() == "/srv/cyberchowki-share/reports" && sent.size() == 1 && sent[0].second == "acl-get /srv/cyberchowki-share/reports");
        card.deliverForTests(s2.id, "acl-get /srv/cyberchowki-share/reports", R"({"ok":true,"path":"/srv/cyberchowki-share/reports","type":"dir","owner":"root","group":"root","mode":"770","method":"getfacl","entries":[{"kind":"user","name":"","perms":"rwx","default":false},{"kind":"group","name":"","perms":"rwx","default":false},{"kind":"group","name":"cc_sales","perms":"rw-","default":false},{"kind":"mask","name":"","perms":"rwx","default":false},{"kind":"other","name":"","perms":"---","default":false}]})", true, "Read.");
        { QStringList who; for (int r = 0; r < card.accessTable()->rowCount(); r++) who << card.accessTable()->item(r, 0)->text() + "=" + card.accessTable()->item(r, 1)->text();
          CHECK(who.contains("Owner (root)=read + write + execute") && who.contains("Group cc_sales=read + write") && who.contains("Everyone else=no access") && who.size() == 5); }
        CHECK(card.readBox()->isChecked() && card.writeBox()->isChecked() && !card.execBox()->isChecked());
        // 4. plain preview, live
        card.recursiveBox()->setChecked(true); CHECK(card.previewText().startsWith("Group Sales: read + write, no execute, on /srv/cyberchowki-share/reports, recursive") && card.previewText().contains("On 2 PCs of this group") && card.previewText().contains("Everyone else gets no access"));
        card.execBox()->setChecked(true); card.writeBox()->setChecked(false); CHECK(card.previewText().startsWith("Group Sales: read + execute, on /srv/cyberchowki-share/reports, recursive")); card.execBox()->setChecked(false); card.writeBox()->setChecked(true);
        CHECK(card.applyEnabled());
        // 5. Cancel at the confirmation: nothing is sent
        sent.clear(); no(); card.applyButton()->click(); QApplication::processEvents(); CHECK(sent.empty());
        // 6. Apply to all PCs of the group: one action per PC, each with that PC's own account, one after the other
        sent.clear(); yes(); card.applyButton()->click(); QApplication::processEvents();
        const QString a1 = "acl-set /srv/cyberchowki-share/reports cc_sales rw- recursive member oali", a2 = "acl-set /srv/cyberchowki-share/reports cc_sales rw- recursive member sara";      // Omar first (sorted by name), each with his own PC account
        CHECK(sent.size() == 1 && sent[0].first == s2.id && sent[0].second == a1);
        { cc::HelperReply r1 = cc::parseHelperReply(R"J({"ok":true,"change_id":"c-0001","previous":"cc_sales: read","current":"cc_sales: read+write (recursive)","method":"setfacl","items":4,"membership":"added"})J"); org.aclChanged(s2.id, a1.toStdString(), r1); }
        card.deliverForTests(s2.id, a1, "", true, "Done: cc_sales: read+write (recursive) (4 items)."); QApplication::processEvents();
        CHECK(sent.size() == 2 && sent[1].first == s1.id && sent[1].second == a2);                                                                    // the second PC is asked only after the first answered
        { cc::HelperReply r2 = cc::parseHelperReply(R"J({"ok":true,"change_id":"c-0001","previous":"cc_sales: read","current":"cc_sales: read+write (recursive)","method":"setfacl","items":4,"membership":"added"})J"); org.aclChanged(s1.id, a2.toStdString(), r2); }
        card.deliverForTests(s1.id, a2, "", true, "Done: cc_sales: read+write (recursive) (4 items)."); QApplication::processEvents();
        CHECK(sent.size() == 3 && sent[2].second == "acl-get /srv/cyberchowki-share/reports");                                                      // after a change the card re-reads the item
        answerReads();
        // 7. the history lists both PCs; Undo asks first, then sends acl-undo for that PC only
        CHECK(card.historyTable()->rowCount() == 2 && card.historyTable()->cellWidget(0, 5) && card.historyTable()->item(0, 3)->text() == "cc_sales: read");
        sent.clear(); no(); card.historyTable()->cellWidget(0, 5)->findChild<QPushButton*>("undoBtn")->click(); QApplication::processEvents(); CHECK(sent.empty());
        yes(); card.historyTable()->cellWidget(0, 5)->findChild<QPushButton*>("undoBtn")->click(); QApplication::processEvents(); CHECK(sent.size() == 1 && sent[0].second == "acl-undo c-0001" && (sent[0].first == s1.id || sent[0].first == s2.id));
        // 8. a refusal from the PC is shown, not hidden
        const long long undoPc = sent[0].first;
        card.deliverForTests(undoPc, "acl-undo c-0001", "", false, "The PC refused or could not do it: change c-0001 was already rolled back");
        { QString all; for (auto* lb : card.findChildren<QLabel*>()) all += lb->text() + "\n"; CHECK(all.contains("already rolled back")); }
        answerReads();
        // 9. choosing another PC reloads the tree from THAT PC (browsing is per PC); a file cannot be 'recursive'
        card.pcBox()->setCurrentIndex(2); QApplication::processEvents(); CHECK(card.selectedPath().isEmpty() && card.previewText().contains("Select a group and a folder"));
        root = card.tree()->topLevelItem(0); sent.clear(); root->setExpanded(true); QApplication::processEvents(); CHECK(sent.size() == 1 && sent[0].first == s1.id && sent[0].second == "list-dir /srv/cyberchowki-share");
        card.deliverForTests(s1.id, "list-dir /srv/cyberchowki-share", R"({"ok":true,"entries":[{"name":"reports","type":"dir","size":0},{"name":"notes.txt","type":"file","size":55}]})", true, "Read.");
        sent.clear(); card.tree()->setCurrentItem(root->child(1)); QApplication::processEvents(); CHECK(card.selectedPath() == "/srv/cyberchowki-share/notes.txt" && !card.recursiveBox()->isEnabled() && !card.recursiveBox()->isChecked());
        answerReads(); card.writeBox()->setChecked(true); CHECK(card.previewText().contains("On 1 PC") && card.previewText().contains("on /srv/cyberchowki-share/notes.txt") && !card.previewText().contains("recursive"));
        sent.clear(); yes(); card.applyButton()->click(); QApplication::processEvents(); CHECK(sent.empty() && card.statusText().contains("Nothing to change: this group already has this access."));          // NEXT_TASK_26 4e: the PC already says rw-: nothing is run, nothing is recorded
        CHECK(card.previewText().contains("To reach this file the group also needs Execute (enter folders) on the folders above it."));
        card.writeBox()->setChecked(false);
        sent.clear(); yes(); card.applyButton()->click(); QApplication::processEvents(); CHECK(sent.size() == 1 && sent[0].first == s1.id && sent[0].second == "acl-set /srv/cyberchowki-share/notes.txt cc_sales r-- member sara");       // ONE PC: that PC's own account
        card.deliverForTests(s1.id, sent[0].second, "", true, "Done."); QApplication::processEvents(); answerReads();
        // 10. a group with a PC that has no usable account name: it is skipped (named, nothing guessed), the others are still done
        { auto bad = org.addUser("!!!", "10.0.7.14", "Sales"); CHECK(bad.ok); card.refresh(); card.pcBox()->setCurrentIndex(0); QApplication::processEvents();
          root = card.tree()->topLevelItem(0); sent.clear(); root->setExpanded(true); QApplication::processEvents(); CHECK(sent.size() == 1); const long long browse = sent[0].first;
          card.deliverForTests(browse, "list-dir /srv/cyberchowki-share", R"({"ok":true,"entries":[{"name":"reports","type":"dir","size":0}]})", true, "Read."); card.tree()->setCurrentItem(root->child(0)); QApplication::processEvents(); answerReads();
          sent.clear(); yes(); card.applyButton()->click(); QApplication::processEvents(); CHECK(sent.size() == 1 && sent[0].second.contains("member oali") && sent[0].second.contains("cc_sales")); }
        auth.logout();
    }
    {   // NEXT_TASK_12: dialogs stay within 90 percent of the screen; content that does not fit scrolls inside
        const QSize av = availableScreenSize(nullptr); const QSize cap(av.width() * 9 / 10, av.height() * 9 / 10);
        QDialog big; auto* bl = new QVBoxLayout(&big); for (int i = 0; i < 60; i++) { auto* lb = new QLabel(QString("Row %1").arg(i)); lb->setMinimumHeight(30); bl->addWidget(lb); } auto* wide = new QLabel("x"); wide->setMinimumWidth(av.width() + 400); bl->addWidget(wide);
        big.setMinimumWidth(av.width() + 200);
        ScreenFitFilter::fit(&big); big.show(); QApplication::processEvents();
        CHECK(big.maximumWidth() <= cap.width() && big.maximumHeight() <= cap.height() && big.width() <= cap.width() && big.height() <= cap.height());
        auto* sa = big.findChild<QScrollArea*>("dialogScroll"); CHECK(sa != nullptr && sa->widget() && sa->widget()->findChildren<QLabel*>().size() >= 61);          // the rows moved into the scroll area
        QDialog fixedD; fixedD.setFixedWidth(av.width() * 3); new QVBoxLayout(&fixedD); ScreenFitFilter::fit(&fixedD); CHECK(fixedD.maximumWidth() <= cap.width() && fixedD.minimumWidth() <= cap.width());
        QDialog small; auto* sl = new QVBoxLayout(&small); sl->addWidget(new QLabel("short")); ScreenFitFilter::fit(&small); CHECK(small.findChild<QScrollArea*>("dialogScroll") == nullptr);   // a dialog that fits is left alone
        MainWindow w2("Co", "admin"); CHECK(w2.width() <= av.width() && w2.height() <= av.height() && w2.minimumWidth() <= 900 && w2.minimumHeight() <= 600);        // opens inside the screen
    }
    {   // NEXT_TASK_20 part 5.7 / 6: drawer with Close and Respond, dialog captions in small capitals (text unchanged)
        MainWindow w3("Co", "admin"); w3.setDrawerItems({{"Malware: Ali", "/tmp/x.exe\nreason", true}}); CHECK(w3.findChildren<QPushButton*>("drawerRespond").size() == 1 && w3.findChildren<QPushButton*>("drawerClose").size() == 1);
        bool hasTitle = false; for (auto* l : w3.findChildren<QLabel*>()) if (l->text() == "Active alerts") hasTitle = true; CHECK(hasTitle);
        QDialog dg; auto* dv = new QVBoxLayout(&dg); auto* cap = new QLabel("Name"); dv->addWidget(cap); dv->addWidget(new QLineEdit); ScreenFitFilter::polish(&dg); CHECK(cap->text() == "Name" && cap->font().capitalization() == QFont::AllUppercase && cap->font().pixelSize() == 11);
    }
    {   // NEXT_TASK_20: no graphics effects (blur, shadow, opacity) anywhere in the Console source
        int hits = 0, files = 0; QDirIterator it(QString(CC_PROJECT_DIR) + "/console", {"*.cpp", "*.h"}, QDir::Files, QDirIterator::Subdirectories); const QByteArray a = QByteArray("QGraphics") + "BlurEffect", b = QByteArray("QGraphics") + "DropShadowEffect", c = QByteArray("QGraphics") + "OpacityEffect", d = QByteArray("setGraphics") + "Effect";
        while (it.hasNext()) { QFile f(it.next()); if (!f.open(QIODevice::ReadOnly)) continue; files++; const QByteArray s = f.readAll(); if (s.contains(a) || s.contains(b) || s.contains(c) || s.contains(d)) hits++; }
        CHECK(files > 20 && hits == 0);
    }
printf("%d checks, %d failed\n", total, fails);
    return fails ? 1 : 0;
}
