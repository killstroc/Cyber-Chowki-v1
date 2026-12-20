// NEXT_TASK_18 part A tests: the Overview curtain (timer rules, light mode, pull, keys), the globe (no timer, drag), nav-to-page mapping, page minimum sizes. Offscreen, temp folders, no network.
#include "ui/app_font.h"
#include "ui/overview_cover.h"
#include "ui/charts.h"
#include <QLabel>
#include "ui/overview_page.h"
#include "ui/main_window.h"
#include "ui/pages.h"
#include "ui/app_context.h"
#include "ui/ssh_controller.h"
#include "net/agent_controller.h"
#include "net/agent_server.h"
#include "agent_service.h"
#include "auth_service.h"
#include "pc_admin.h"
#include "pc_ssh_store.h"
#include "cert.h"
#include "org_service.h"
#include <QApplication>
#include <QElapsedTimer>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPushButton>
#include <QScrollArea>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QDir>
#include <QRegularExpression>
#include <unistd.h>
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static QString shotDir;
static void wait(int ms) { QElapsedTimer t; t.start(); while (t.elapsed() < ms) { QApplication::processEvents(QEventLoop::AllEvents, 10); QThread::msleep(5); } }
static long long cpuTicks() { FILE* f = fopen("/proc/self/stat", "r"); long long u = 0, s = 0; if (f) { char buf[1024]; if (fgets(buf, sizeof buf, f)) { char* p = strrchr(buf, ')'); sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lld %lld", &u, &s); } fclose(f); } return u + s; }
static void mouse(QWidget* w, QEvent::Type t, QPoint p, QPoint g) { QMouseEvent e(t, QPointF(p), QPointF(g), Qt::LeftButton, t == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton, Qt::NoModifier); QApplication::sendEvent(w, &e); }
int main(int argc, char** argv) {
    QApplication app(argc, argv); appfont::load(); shotDir = QString(CC_PROJECT_DIR) + "/tests/screens"; QDir().mkpath(shotDir); QApplication::setCursorFlashTime(0);
    setenv("CC_ANIMATION", "1", 1); unsetenv("CC_NO_ANIMATION"); unsetenv("CC_LIGHT_ANIMATION"); unsetenv("CYBERCHOWKI_REDUCE_MOTION");
    {   // ---- the cover on its own: timer rules
        QWidget host; host.resize(1280, 800); auto* cv = new OverviewCover(&host); host.show(); wait(100); cv->setActiveForTests(true);
        CHECK(cv->geometry() == QRect(0, 0, 1280, 800) && !cv->curtainUp() && cv->timerActive() && cv->intervalMs() == 80 && cv->halfResolution() && !cv->lightMode());          // 12 fps, half resolution
        const int sr = cv->staticRenders(); wait(300); CHECK(cv->staticRenders() == sr);                                                                                            // the background is cached, not redrawn
        for (int i = 0; i < 20; i++) cv->reportFrameMs(45); CHECK(cv->lightMode() && cv->intervalMs() == 125 && !cv->halfResolution());                                             // light mode: 8 fps, one third resolution
        for (int i = 0; i < 20; i++) cv->reportFrameMs(5); CHECK(cv->lightMode()); for (int i = 0; i < 40; i++) cv->reportFrameMs(5); CHECK(!cv->lightMode() && cv->intervalMs() == 80);   // back after 3 s of quick frames
        cv->setModalForTests(true); CHECK(!cv->timerActive()); cv->setModalForTests(false); CHECK(cv->timerActive());                                                            // a modal popup stops it
        cv->expireInactiveForTests(); CHECK(!cv->timerActive()); cv->setActiveForTests(true); CHECK(cv->timerActive());                                                           // 30 s without being the active window
        cv->pullUp(false); CHECK(cv->curtainUp() && !cv->timerActive()); cv->dropDown(false); CHECK(!cv->curtainUp() && cv->timerActive());                                        // curtain up: no timer
        host.hide(); CHECK(!cv->timerActive()); host.show(); wait(50); CHECK(cv->timerActive());
        // pull by click, by keys, by drag
        cv->setFocus(); QKeyEvent en(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier); QApplication::sendEvent(cv, &en); wait(900); CHECK(cv->curtainUp() && !cv->timerActive()); cv->dropDown(false);
        QKeyEvent up(QEvent::KeyPress, Qt::Key_Up, Qt::NoModifier); QApplication::sendEvent(cv, &up); wait(900); CHECK(cv->curtainUp()); cv->dropDown(false);
        QKeyEvent dn(QEvent::KeyPress, Qt::Key_Down, Qt::NoModifier); QApplication::sendEvent(cv, &dn); wait(900); CHECK(cv->curtainUp()); cv->dropDown(false);
        mouse(cv, QEvent::MouseButtonPress, QPoint(640, 700), QPoint(640, 700)); mouse(cv, QEvent::MouseButtonRelease, QPoint(640, 700), QPoint(640, 700)); wait(900); CHECK(cv->curtainUp()); cv->dropDown(false);          // a click
        mouse(cv, QEvent::MouseButtonPress, QPoint(640, 700), QPoint(640, 700)); mouse(cv, QEvent::MouseMove, QPoint(640, 400), QPoint(640, 400)); CHECK(cv->lift() > 0.3 && !cv->timerActive()); mouse(cv, QEvent::MouseButtonRelease, QPoint(640, 400), QPoint(640, 400)); wait(900); CHECK(cv->curtainUp());   // a drag
        cv->dropDown(false); mouse(cv, QEvent::MouseButtonPress, QPoint(640, 700), QPoint(640, 700)); mouse(cv, QEvent::MouseMove, QPoint(640, 650), QPoint(640, 650)); mouse(cv, QEvent::MouseButtonRelease, QPoint(640, 650), QPoint(640, 650)); wait(900); CHECK(!cv->curtainUp() && cv->lift() == 0.0);   // a short drag snaps back
        // paint cost
        for (QSize sz : {QSize(1280, 800), QSize(1920, 1080)}) { host.resize(sz); wait(100); cv->update(); double sum = 0; for (int i = 0; i < 10; i++) { cv->repaint(); sum += cv->lastPaintMs(); } printf("cover paint %dx%d: %.1f ms per frame (software, offscreen)\n", sz.width(), sz.height(), sum / 10); }
        host.resize(1280, 800); wait(100); cv->grab().save(shotDir + "/overview_cover_1280x800.png"); cv->pullUp(false);
        // idle with the curtain up: nothing paints, no CPU
        wait(200); const int pc = cv->paintCount(); const long long c0 = cpuTicks(); wait(2000); const long long c1 = cpuTicks(); CHECK(cv->paintCount() == pc && !cv->timerActive()); printf("idle CPU of the Overview with the curtain up: %.1f %% of one core\n", (c1 - c0) / double(sysconf(_SC_CLK_TCK)) / 2.0 * 100); CHECK(c1 - c0 <= 20);
    }
    {   // CC_NO_ANIMATION=1: the cover is still, no timer
        setenv("CC_NO_ANIMATION", "1", 1); QWidget host; host.resize(800, 600); auto* cv = new OverviewCover(&host); host.show(); wait(80); cv->setActiveForTests(true); CHECK(cv->still() && !cv->timerActive() && cv->intervalMs() == 0); unsetenv("CC_NO_ANIMATION");
        setenv("CC_LIGHT_ANIMATION", "1", 1); QWidget h2; h2.resize(800, 600); auto* c2 = new OverviewCover(&h2); h2.show(); wait(80); c2->setActiveForTests(true); CHECK(c2->lightMode() && c2->intervalMs() == 125); unsetenv("CC_LIGHT_ANIMATION");
    }
    {   // NEXT_TASK_20: by default the cover is a still picture: no timer at all, one cached picture, the curtain leaves a 34 px strip
        unsetenv("CC_ANIMATION"); QWidget host; host.resize(1200, 760); auto* cv = new OverviewCover(&host); cv->setLiveText("5/5 agents online \xC2\xB7 2 active alerts"); host.show(); wait(80); cv->setActiveForTests(true);
        CHECK(cv->still() && !cv->timerActive() && cv->intervalMs() == 0 && cv->findChildren<QTimer*>().isEmpty());
        const int pc = cv->paintCount(); const long long c0 = cpuTicks(); wait(1000); CHECK(cv->paintCount() == pc);                                           // idle: no repaint
        QImage a = cv->grab().toImage(); CHECK(cv->staticRenders() == 1); a.save(shotDir + "/cover_still_1200x760.png");
        // the title is drawn as plain text: the pixel inside the "b" and "k" of the title is filled (colour of the title, no hole)
        int bright = 0; { const QRectF gr = cv->titleGroupRect(); for (int y = int(gr.top()); y < int(gr.top() + gr.height() * .6); y++) for (int x = int(gr.left()); x < int(gr.right()); x++) if (qGray(a.pixel(x, y)) > 190) bright++; } CHECK(bright > 6000);
        cv->pullUp(false); CHECK(cv->geometry() == QRect(0, -(760 - 34), 1200, 760) && cv->handleRect().height() == 34); cv->dropDown(false); CHECK(cv->geometry().y() == 0); (void)c0;
        QWidget h2; h2.resize(1000, 650); auto* c2 = new OverviewCover(&h2); h2.show(); wait(60); c2->grab(); CHECK(c2->staticRenders() == 1);
        {   // NEXT_TASK_21: the network map is a horizontal tree: Admin left, groups to its right, the PCs of the selected group to the right of the groups
            NetMapWidget nm; std::vector<NetMapWidget::Pc> pcs; for (int i = 0; i < 7; i++) pcs.push_back({i + 1, QString("PC-%1").arg(i + 1), QString("192.168.100.%1").arg(20 + i), i < 5 ? "Finance" : i == 5 ? "Sales" : "IT", "online", i == 3, 3, i % 2});
            nm.setData(pcs, 6); nm.resize(690, nm.heightForWidth(690)); nm.show(); wait(60); QImage im = nm.grab().toImage(); im.save(shotDir + "/overview_map_horizontal.png");
            const QRectF ad = nm.adminBox(); const auto gb = nm.groupBoxes(), pb = nm.pcBoxes(); bool ok = gb.size() == 3 && pb.size() == 5; for (auto& g : gb) ok = ok && g.left() > ad.right(); const QRectF sel = gb[0]; for (auto& q : pb) ok = ok && q.left() > sel.right() && q.left() > ad.right(); CHECK(ok);
            CHECK(gb[0].top() < gb[1].top() && gb[1].top() < gb[2].top() && pb[0].top() < pb[1].top());          // columns, top to bottom
            { QWidget big; big.resize(690, 300); NetMapWidget n2; n2.setData(pcs, 6); CHECK(n2.heightForWidth(690) >= 280); } }
        for (QSize sz : {QSize(1000, 650), QSize(1280, 800), QSize(1920, 1080)}) {          // NEXT_TASK_21: the title group (title and chips) is centred in the cover, both ways, within 2 percent; cover crops are saved
            QWidget hh; hh.resize(sz); auto* cc2 = new OverviewCover(&hh); cc2->setLiveText("5/5 agents online"); hh.show(); wait(80); QImage im = cc2->grab().toImage(); im.save(shotDir + QString("/cover_%1x%2.png").arg(sz.width()).arg(sz.height()));
            const QRectF g = cc2->titleGroupRect(); CHECK(!g.isEmpty() && std::abs(g.center().x() - sz.width() / 2.0) <= sz.width() * .02 && std::abs(g.center().y() - sz.height() / 2.0) <= sz.height() * .02);
            CHECK(g.left() >= 0 && g.right() <= sz.width() && g.bottom() < sz.height() - 146 + 20); }
        setenv("CC_ANIMATION", "1", 1);
    }
    {   // ---- the Overview inside the real window: curtain down on start, nav mapping, no timer on other pages
        QTemporaryDir td; std::string last; long long now = 1800000000; auto clock = [&] { return now; };
        cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(auth.setup(in).ok);
        CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        cc::ConsoleCert cert; std::string cerr; CHECK(cc::ensureConsoleCert(td.path().toStdString() + "/d", cert, &cerr));
        cc::OrgService org(auth.db(), *auth.audit(), clock, "boss"); cc::PcSshStore keys(auth.db(), clock); cc::PcAdmin admin(org, keys); SshController sshCtl(admin); cc::AgentService agents(org, clock); AgentServer server(agents, cert, clock); AgentController agentCtl(server);
        DataBus bus; AppContext ctx; ctx.org = &org; ctx.admin = &admin; ctx.ssh = &sshCtl; ctx.agents = &agents; ctx.audit = auth.audit(); ctx.auth = &auth; ctx.agentCtl = &agentCtl; ctx.bus = &bus; ctx.cert = cert; ctx.company = "K";
        MainWindow win("K", "boss"); InstalledPages ip = installPages(win, ctx); win.setPage(0); win.resize(1000, 650); win.show(); wait(150);
        auto* sa = qobject_cast<QScrollArea*>(win.findChildren<QScrollArea*>("pageScroll").first()); OverviewPage* ov = win.findChild<OverviewPage*>(); CHECK(ov && ov->cover());
        OverviewCover* cv = ov->cover(); cv->setActiveForTests(true); wait(50);
        printf("dbg up=%d timer=%d vis=%d live=%s\n", cv->curtainUp(), cv->timerActive(), cv->isVisible(), qPrintable(cv->liveText())); CHECK(!cv->curtainUp() && cv->timerActive() && cv->liveText().contains("agents online") && cv->liveText().contains("active alerts"));          // curtain down on every start, live line from real data
        { QRegularExpression re("^\\d+/\\d+ agents online · \\d+ active alerts$"); CHECK(re.match(cv->liveText()).hasMatch()); }
        { auto* ovp = win.findChild<OverviewPage*>(); CHECK(ovp && ovp->findChildren<GaugeWidget*>().isEmpty() && !ovp->findChild<QWidget*>("globe") && ovp->findChildren<QFrame*>("ovCard").size() >= 3);          // no "Organization risk" gauge card and no globe on the Overview
              bool tls = false; for (auto* lb : ovp->findChildren<QLabel*>()) if (lb->text().contains("TLS")) tls = true; CHECK(!tls); }
        win.setPage(1); wait(80); CHECK(!cv->timerActive()); win.setPage(3); wait(50); CHECK(!cv->timerActive()); win.setPage(0); wait(80); CHECK(cv->timerActive());          // no timer while another page is open
        const QStringList want = {"Overview", "Risk Analysis", "Users && Groups", "Network Scan", "Permissions", "Malware Detection", "Audit Log", "Reports", "Developer", "Settings"}; int k = 0;
        for (auto* b : win.findChildren<QPushButton*>("navBtn")) { b->click(); wait(30); CHECK(b->isChecked() && b->text().trimmed() == want[k]); QScrollArea* cur = nullptr; for (auto* s : win.findChildren<QScrollArea*>("pageScroll")) if (s->isVisible()) cur = s; CHECK(cur != nullptr); k++; }
        win.setPage(0); wait(60); cv->pullUp(false); wait(60); CHECK(ov->findChild<QWidget*>("overviewContent")->isVisible() && !cv->timerActive()); CHECK(ov->tabButton(0)->isChecked() && ov->tab() == 0); ov->tabButton(1)->click(); CHECK(ov->tab() == 1); ov->tabButton(0)->click();
        win.grab().save(shotDir + "/overview_curtain_up_1000x650.png"); win.findChild<QPushButton*>("logo")->click(); wait(60); CHECK(!cv->curtainUp() && cv->timerActive());          // the logo: Overview with the curtain down
        CHECK(win.minimumSizeHint().width() <= 900 && win.minimumSizeHint().height() <= 600); for (int p = 0; p < win.pageCount(); p++) { win.setPage(p); wait(30); CHECK(win.minimumSizeHint().width() <= 900 && win.minimumSizeHint().height() <= 600); }
        win.setPage(0); wait(60); win.grab().save(shotDir + "/overview_curtain_down_1000x650.png"); (void)sa; (void)ip;
    }
    printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0;
}
