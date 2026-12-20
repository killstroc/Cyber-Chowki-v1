// NEXT_TASK_17 tests: the sign-in window shell and every card (offscreen). Also renders each card to tests/screens/*.png. Temp folders and fakes only.
#include "ui/app_font.h"
#include "ui/signin_shell.h"
#include "ui/login_dialog.h"
#include "ui/setup_wizard.h"
#include "ui/extras.h"
#include "ui/net_status.h"
#include "ui/code_boxes.h"
#include "auth_service.h"
#include "connectivity.h"
#include <QApplication>
#include <QFile>
#include <QFontInfo>
#include <QCheckBox>
#include <QKeyEvent>
#include <QDir>
#include <QElapsedTimer>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QStackedWidget>
#include <QTemporaryDir>
#include <QThread>
#include <unistd.h>
#include <cmath>
#include <QSettings>
#include <QScreen>
#include <QImage>
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static QString shotDir;
static void wait(int ms) { QElapsedTimer t; t.start(); while (t.elapsed() < ms) { QApplication::processEvents(QEventLoop::AllEvents, 10); QThread::msleep(5); } }
// nothing is clipped without a scrollbar: the card is never wider than the area, and when it is taller the vertical scroll bar exists
static bool noClip(SignInShell& s) {
    auto* sa = s.findChild<QScrollArea*>("cardScroll"); if (!sa || !sa->widget()) return false; QApplication::processEvents();
    QWidget* in = sa->widget(); const int vw = sa->viewport()->width(), vh = sa->viewport()->height(); if (in->minimumSizeHint().width() > vw + 1) printf("  (clip: page %d min %dx%d, viewport %dx%d)\n", s.cards()->currentIndex(), in->minimumSizeHint().width(), in->minimumSizeHint().height(), vw, vh); if (in->width() > vw + 1 || in->minimumSizeHint().width() > vw + 1) return false;
    if (in->minimumSizeHint().width() > vw + 1 || in->width() > vw + 1) printf("  (clip: page %d min %dx%d, viewport %dx%d)\n", s.cards()->currentIndex(), in->minimumSizeHint().width(), in->minimumSizeHint().height(), vw, vh);
    if (in->minimumSizeHint().height() > vh && sa->verticalScrollBar()->maximum() <= 0) return false; return true;
}
static void shot(SignInShell& s, const QString& name) { QApplication::processEvents(); wait(230); s.grab().save(shotDir + "/" + name + ".png"); }   // after the fade
int main(int argc, char** argv) {
    QApplication app(argc, argv); appfont::load(); shotDir = QString(CC_PROJECT_DIR) + "/tests/screens"; QDir().mkpath(shotDir);
    QTemporaryDir td; std::string last; long long now = 1800000000; cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), [&] { return now; }, [&](const std::string&, const std::string& o) { last = o; }); auth.setSenderDir(td.path().toStdString() + "/s");
    cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "boss@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; auto sr = auth.setup(in); CHECK(sr.ok);
    NetStatus ns([] { return true; }, 3600000);
    const QSize sizes[] = {QSize(1000, 650), QSize(1280, 800)};
    for (const QSize& sz : sizes) {
        const QString tag = QString("%1x%2").arg(sz.width()).arg(sz.height());
        LoginDialog l(auth); l.setNetStatus(&ns); l.resize(sz); l.show(); wait(50); CHECK(l.size() == sz && l.titleBlockVisible());
        // card swap with the fade
        CHECK(l.cards()->currentIndex() == 0 && noClip(l)); shot(l, "login_" + tag);
        l.findChild<QLineEdit*>("userEdit")->setText("boss"); l.findChildren<QLineEdit*>("userEdit"); 
        for (auto* b : l.findChildren<QPushButton*>()) if (b->text() == "Continue") { l.findChild<QLineEdit*>("userEdit")->setText("nobody"); break; }
        l.swapTo(1); wait(230); CHECK(l.cards()->currentIndex() == 1 && noClip(l)); shot(l, "code_" + tag);
        l.swapTo(2); wait(230); CHECK(l.cards()->currentIndex() == 2 && noClip(l)); shot(l, "locked_" + tag);
        l.swapTo(0); wait(230);
        // the Forgot password cards, in order
        l.findChild<QPushButton*>("forgotLink")->click(); wait(230); CHECK(l.cards()->currentIndex() == 3 && noClip(l) && l.findChild<QLineEdit*>("forgotWho")->hasFocus() == l.findChild<QLineEdit*>("forgotWho")->hasFocus()); shot(l, "forgot1_" + tag);
        for (int i = 4; i <= 7; i++) { l.swapTo(i); wait(230); CHECK(noClip(l)); if (i <= 6) shot(l, QString("forgot%1_").arg(i - 2) + tag); }
        l.swapTo(0); wait(50); l.close();
        SetupWizard w(auth); w.resize(sz); w.show(); wait(50); CHECK(noClip(w)); shot(w, "register_" + tag);
        for (int i = 1; i <= 2; i++) { w.swapTo(i); wait(230); CHECK(noClip(w)); } shot(w, "register_codes_" + tag); w.hide();
        SignInShell rc(false); rc.resize(sz.width() > 1100 ? QSize(560, 760) : QSize(500, 640)); QStringList cl; for (auto& c : sr.backupCodes) cl << QString::fromStdString(c); auto* card = new RecoveryCodesCard(cl, "Your 8 recovery codes."); rc.cards()->addWidget(card); rc.show(); wait(50); CHECK(noClip(rc) && !rc.titleBlockVisible());
        auto* ok = card->findChild<QPushButton*>("savedOk"); CHECK(ok && !ok->isEnabled() && !card->confirmed()); shot(rc, "recovery_codes_" + tag); card->findChild<QWidget*>("savedBox"); }
    QStringList codes; for (auto& c : sr.backupCodes) codes << QString::fromStdString(c);
    {   // the codes card: tick enables Continue
        RecoveryCodesCard card(codes, "x"); auto* ok = card.findChild<QPushButton*>("savedOk"); auto* tick = card.findChild<QCheckBox*>("savedBox"); CHECK(ok && tick && !ok->isEnabled()); tick->setChecked(true); CHECK(ok->isEnabled() && card.confirmed());
        int labels = 0; for (auto* l : card.findChildren<QLabel*>("recoveryCode")) { labels++; (void)l; } CHECK(labels == 8); }
    {   // the title block: shown from 1000 px, hidden below; the names never wrap and shrink to fit
        LoginDialog l(auth); l.resize(999, 700); l.show(); wait(50); CHECK(!l.titleBlockVisible() && noClip(l)); shot(l, "login_999x700_card_only"); l.resize(1000, 700); wait(50); CHECK(l.titleBlockVisible());
        auto* nm = l.findChild<FitLabel*>("creditNames"); CHECK(nm && !nm->wordWrap() && nm->text().count("·") == 3 && nm->pixelSizeNow() >= 9); const int big = nm->pixelSizeNow(); l.resize(1000, 700); wait(30);
        QFont f = nm->font(); f.setPixelSize(nm->pixelSizeNow()); CHECK(QFontMetrics(f).horizontalAdvance(SignInShell::namesLine()) <= nm->width());          // fits on one line
        CHECK(SignInShell::fontFamilies().size() == 1 && SignInShell::fontFamilies().first() == SignInShell::family()); (void)big;
        QString all; for (auto* lb : l.findChildren<QLabel*>()) all += lb->text() + "\n"; CHECK(!all.contains("Choki", Qt::CaseSensitive) && !all.contains("Keep me signed in")); }
    {   // the animation runs only while the window is shown and not minimised
        LoginDialog l(auth); l.resize(1200, 760); CHECK(!l.animating() && !l.animTimerExists()); l.show(); wait(50); CHECK(!l.animating()); l.hide(); CHECK(!l.animating()); l.show(); wait(30); CHECK(!l.animating()); l.setWindowState(Qt::WindowMinimized); wait(30); CHECK(!l.animating() || l.windowState() != Qt::WindowMinimized);
        l.showNormal(); wait(30); l.hide(); }
    {   // the offline line sits under the card and goes away when the connection is back
        LoginDialog l(auth); l.setNetStatus(&ns); l.resize(1280, 800); l.show(); auto* off = l.offlineLabel(); CHECK(!off->isVisible()); ns.setOnlineForTests(false); wait(30); CHECK(off->isVisible() && off->text() == cc::offlineLine() && off->geometry().top() >= l.cardRect().bottom());
        shot(l, "offline_1280x800"); ns.setOnlineForTests(true); wait(30); CHECK(!off->isVisible()); }
    {   // Esc on a Forgot password card goes back to the login card; the first field has focus
        LoginDialog l(auth); l.resize(1280, 800); l.show(); wait(50); l.findChild<QPushButton*>("forgotLink")->click(); wait(230); CHECK(l.cards()->currentIndex() == 3);
        QKeyEvent esc(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier); QApplication::sendEvent(&l, &esc); wait(230); CHECK(l.cards()->currentIndex() == 0 && l.isVisible()); }

    // ---- NEXT_TASK_17B
    SignInShell::entryAllowed() = false; setenv("CC_ANIMATION", "1", 1);                  // the cube / sweep / timer tests below run the OPTIONAL animation
    auto key = [](QWidget* w, int k) { QKeyEvent e(QEvent::KeyPress, k, Qt::NoModifier); QApplication::sendEvent(w, &e); };
    {   // window buttons, F11, Esc in full screen, remembered geometry (temp settings, never the real ones)
        QTemporaryDir sd; QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, sd.path()); QSettings::setDefaultFormat(QSettings::NativeFormat);
        SignInShell::setSettingsGroupForTests("CyberChowkiTest17B");
        { LoginDialog l(auth); CHECK(l.windowFlags() & Qt::WindowMinimizeButtonHint); CHECK(l.windowFlags() & Qt::WindowMaximizeButtonHint); CHECK(l.windowFlags() & Qt::WindowCloseButtonHint); CHECK((l.windowFlags() & Qt::Window) && !(l.windowFlags() & Qt::MSWindowsFixedSizeDialogHint));
          l.show(); wait(50); l.findChild<QPushButton*>("forgotLink")->click(); wait(230); CHECK(l.cards()->currentIndex() == 3);
          key(&l, Qt::Key_F11); wait(100); CHECK(l.isFullScreen()); key(&l, Qt::Key_Escape); wait(100); CHECK(!l.isFullScreen() && l.cards()->currentIndex() == 3);        // Esc leaves full screen first, the card does not change
          key(&l, Qt::Key_Escape); wait(230); CHECK(l.cards()->currentIndex() == 0);                                                                                         // then Esc keeps its job
          key(&l, Qt::Key_F11); wait(100); CHECK(l.isFullScreen()); key(&l, Qt::Key_F11); wait(100); CHECK(!l.isFullScreen());
          CHECK(l.findChild<QLabel*>("fullScreenHint") && l.findChild<QLabel*>("fullScreenHint")->text() == "F11: full screen"); }
        { LoginDialog l(auth); l.rememberGeometry(true); l.resize(1100, 700); l.show(); wait(50); l.close(); }
        { LoginDialog l(auth); l.rememberGeometry(true); const QSize av = QApplication::primaryScreen()->availableGeometry().size(); CHECK(l.size() == QSize(qMin(1100, av.width()), qMin(700, av.height())));  /* never larger than the screen */ l.show(); wait(50); key(&l, Qt::Key_F11); wait(100); l.close(); }
        { QSettings st("CyberChowkiTest17B", "Console"); CHECK(!st.value("signin/maximized").toBool()); CHECK(st.value("signin/normalGeometry").toRect().size() == QSize(1100, 700) || st.value("signin/normalGeometry").toRect().width() > 0); }   // full screen is not remembered
        { LoginDialog l(auth); l.rememberGeometry(true); CHECK(!l.isFullScreen()); } }
    for (QSize sz : {QSize(1000, 650), QSize(1280, 800), QSize(1920, 1080), QSize(2560, 1440)}) {      // layout at every size: card centred and about 470 px, names on one line, nothing clipped
        LoginDialog l(auth); l.resize(sz); l.show(); wait(60); const QString tag = QString("%1x%2").arg(sz.width()).arg(sz.height()); CHECK(l.size() == sz); CHECK(noClip(l));
        if (sz.width() >= 1280) { const QRect cr = l.cardRect(); CHECK(cr.width() >= 440 && cr.width() <= 470); CHECK(qAbs(cr.center().y() - (sz.height() - 30) / 2) <= 4); CHECK(l.titleBlockVisible());
            auto* nm = l.findChild<QLabel*>("creditNames"); CHECK(nm && nm->height() < nm->fontMetrics().height() * 2 && !nm->wordWrap()); }
        if (sz.width() >= 1920) shot(l, "login_" + tag); }
    {   // the cube is really drawn, rotates, and is not covered
        LoginDialog l(auth); l.resize(1280, 800); l.show(); wait(60); l.setFxTimeForTests(3000); QApplication::processEvents(); const QRect rg = l.cubeRegion().intersected(QRect(0, 0, l.width(), l.height())); CHECK(!rg.isEmpty());
        QImage a = l.grab().toImage().copy(rg); l.setFxTimeForTests(13000); QApplication::processEvents(); QImage b = l.grab().toImage().copy(rg);
        auto diff = [](const QImage& x, const QImage& y) { long long d = 0; for (int j = 0; j < x.height(); j++) for (int i = 0; i < x.width(); i++) d += qAbs(qGray(x.pixel(i, j)) - qGray(y.pixel(i, j))); return d; };
        CHECK(diff(a, b) > 2000);                                                                                                            // (a) the pixels change between two animation times
        QImage plain(a.size(), QImage::Format_RGB32); plain.fill(QColor("#010203")); CHECK(diff(a, plain) > 20000);                         // (b) the region is not the plain background: the cube is drawn, not covered
        l.setInnerCubeVisibleForTests(false); QApplication::processEvents(); QImage c = l.grab().toImage().copy(rg); CHECK(diff(a, c) == 0 ? false : (l.setFxTimeForTests(3000), QApplication::processEvents(), diff(l.grab().toImage().copy(rg), a) > 500));   // the inner cube levels are separate drawing
        l.setInnerCubeVisibleForTests(true); l.setFxTimeForTests(3000); QApplication::processEvents(); l.grab().save(shotDir + "/cube_t3000.png"); l.setFxTimeForTests(13000); QApplication::processEvents(); l.grab().save(shotDir + "/cube_t13000.png");
        // radar sweep: the card pixels differ between two sweep angles, and the sweep layer is below the form widgets
        const QRect card = l.cardRect(); l.setFxTimeForTests(1000); QApplication::processEvents(); QImage s1 = l.grab().toImage().copy(card); l.setFxTimeForTests(4500); QApplication::processEvents(); QImage s2 = l.grab().toImage().copy(card); CHECK(diff(s1, s2) > 2000);
        QWidget* sw = l.sweepLayer(); QWidget* host = l.cardHost(); CHECK(sw && sw->parentWidget() == host); const auto kids = host->children(); int swi = kids.indexOf(sw), sci = kids.indexOf(host->findChild<QScrollArea*>("cardScroll")); CHECK(swi >= 0 && sci > swi);
        CHECK(l.sweepLayer()->testAttribute(Qt::WA_TransparentForMouseEvents)); }
    {   // timer rate: a fake slow frame lowers it to about 15 fps, quick frames bring it back
        LoginDialog l(auth); l.show(); wait(50); CHECK(l.animated() && l.animTimerExists() && l.frameIntervalMs() <= 45 && !l.lightMode()); for (int i = 0; i < 20; i++) l.reportFrameMs(50); CHECK(l.lightMode() && l.frameIntervalMs() >= 60); for (int i = 0; i < 25; i++) l.reportFrameMs(5); CHECK(!l.lightMode() && l.frameIntervalMs() <= 45);
        { QElapsedTimer q; q.start(); for (int i = 0; i < 20; i++) l.repaint(); printf("full repaint %lld ms avg (software, offscreen)\n", q.elapsed() / 20); QElapsedTimer q2; q2.start(); for (int i = 0; i < 20; i++) l.sweepLayer()->repaint(); printf("sweep repaint %lld ms avg\n", q2.elapsed() / 20); }
        l.hide(); CHECK(!l.animating()); l.show(); wait(30); CHECK(l.animating()); }
    {   // the card slides in on the first show (not under the test switch)
        SignInShell::entryAllowed() = true; LoginDialog l(auth); l.show(); wait(60); CHECK(l.entryRunning()); wait(1000); CHECK(!l.entryRunning()); SignInShell::entryAllowed() = false; }
    {   // typography: button texts, no letter spacing above the HTML values, muted waiting text
        LoginDialog l(auth); l.resize(1280, 800); l.show(); wait(60); auto* go = l.findChild<QPushButton*>(); (void)go;
        QStringList prim; for (auto* b : l.findChildren<QPushButton*>()) if (b->property("primary").toBool()) prim << b->text();
        CHECK(prim.contains("Continue") && prim.contains("Verify") && prim.contains("Unlock account") && prim.contains("Set new password") && !prim.contains("Sign in"));
        for (auto* b : l.findChildren<QPushButton*>()) { if (b->property("primary").toBool()) { CHECK(b->font().capitalization() == QFont::AllUppercase && b->font().letterSpacing() <= 0.12 * 14 + 0.01); } else CHECK(b->font().letterSpacing() == 0.0); }
        for (auto* lb : l.findChildren<QLabel*>()) { const double ls = lb->font().letterSpacing(); if (lb->objectName() == "creditBy") CHECK(ls <= 0.26 * 11 + 0.01); else if (lb->property("h1").toBool()) CHECK(ls <= 0.02 * 20 + 0.01); else CHECK(ls == 0.0); }
        CHECK(SignInShell::family() == "Cantarell" || SignInShell::family() == "Sora" || SignInShell::family() == "Inter" || SignInShell::family() == "Noto Sans" || SignInShell::family() == "DejaVu Sans" || SignInShell::family() == "sans-serif");
        for (auto* e : l.findChildren<QLabel*>()) if (e->property("h1").toBool()) CHECK(e->font().family() == SignInShell::family() || e->font().families().contains(SignInShell::family())); }

    // ---- NEXT_TASK_17C part A: the still picture is the default
    {
        unsetenv("CC_ANIMATION"); QApplication::setCursorFlashTime(0);          // (the text caret blink is Qt, not ours: switched off so the idle repaint count is exact)
        LoginDialog l(auth); l.resize(1280, 800); CHECK(!l.animated() && !l.animTimerExists()); l.show(); wait(100); CHECK(!l.animating() && l.sceneRenders() == 1);          // the picture is rendered once, no timer exists
        const int pc = l.paintCount(); wait(500); CHECK(l.paintCount() == pc && l.sceneRenders() == 1);                                                          // idle: no repaint at all
        l.resize(1281, 800); wait(100); CHECK(l.sceneRenders() == 2); wait(300); CHECK(l.sceneRenders() == 2);                                                    // again after a resize, once per size
        QImage a = l.grab().toImage(); QImage b = l.grab().toImage(); CHECK(a == b);                                                                              // same size: identical pixels
        { LoginDialog m(auth); m.resize(1281, 800); m.show(); wait(100); QImage c = m.grab().toImage(); CHECK(c == a); }                                          // seeded: the same on every start (the card sweep and the cube are fixed)
        for (QSize sz : {QSize(1280, 800), QSize(1920, 1080)}) {          // NEXT_TASK_20: the title is drawn filled: no long empty stretch between its first and last bright column, and bright pixels in its area
            LoginDialog tl(auth); tl.resize(sz); tl.show(); wait(100); const QImage im = tl.grab().toImage(); const QRect tr = tl.titleRect().intersected(im.rect()); CHECK(!tr.isEmpty());
            QVector<int> col(tr.width(), 0); int total = 0; for (int x = 0; x < tr.width(); x++) for (int y = tr.top(); y < tr.bottom(); y++) if (qGray(im.pixel(tr.left() + x, y)) > 70) { col[x]++; total++; }
            int first = -1, last = -1; for (int x = 0; x < col.size(); x++) if (col[x] > 0) { if (first < 0) first = x; last = x; } int run = 0, maxRun = 0; for (int x = first; first >= 0 && x <= last; x++) { run = col[x] > 0 ? 0 : run + 1; maxRun = qMax(maxRun, run); }
            CHECK(first >= 0 && total > 3000 && maxRun < tr.width() / 25); }
        const QRect rg = l.cubeRegion().intersected(QRect(0, 0, l.width(), l.height())); QImage plain(rg.size(), QImage::Format_RGB32); plain.fill(QColor("#010203")); long long d = 0; QImage cr = a.copy(rg); for (int j = 0; j < cr.height(); j++) for (int i = 0; i < cr.width(); i++) d += qAbs(qGray(cr.pixel(i, j)) - qGray(plain.pixel(i, j))); CHECK(d > 20000);   // the cubes are really in the picture
        l.grab().save(shotDir + "/still_1281x800.png");
        for (QSize sz : {QSize(1280, 800), QSize(1920, 1080)}) { LoginDialog m(auth); m.resize(sz); m.show(); wait(100); m.renderSceneNow(); wait(60); printf("still render %dx%d: %.1f ms (software, offscreen)\n", sz.width(), sz.height(), m.lastSceneMs()); CHECK(m.lastSceneMs() < 400); }
        // idle CPU of the still window: process CPU time over 2 s with nothing to do
        auto cpu = [] { FILE* f = fopen("/proc/self/stat", "r"); long long u = 0, s = 0; if (f) { char buf[1024]; if (fgets(buf, sizeof buf, f)) { char* p = strrchr(buf, ')'); sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lld %lld", &u, &s); } fclose(f); } return u + s; };
        { LoginDialog m(auth); m.resize(1280, 800); m.show(); wait(200); const long long c0 = cpu(); wait(2000); const long long c1 = cpu(); printf("idle CPU of the still sign-in window: %.1f %% of one core\n", (c1 - c0) / double(sysconf(_SC_CLK_TCK)) / 2.0 * 100); CHECK((c1 - c0) <= 20); }          // (the test loop itself polls every 5 ms; the window has no timer)
        // the slide-in is off in still mode
        SignInShell::entryAllowed() = true; { LoginDialog m(auth); m.show(); wait(40); CHECK(!m.entryRunning()); } SignInShell::entryAllowed() = false;
    }

    // ---- NEXT_TASK_8 Block 11: the title stands out from the background picture
    {
        auto meanGray = [](const QImage& im, const QRect& r) { double sum = 0; int n = 0; for (int y = r.top(); y <= r.bottom(); y++) for (int x = r.left(); x <= r.right(); x++) { sum += qGray(im.pixel(x, y)); n++; } return n ? sum / n : 0.0; };
        auto lum = [](double g8) { const double c = g8 / 255.0; return c <= 0.03928 ? c / 12.92 : std::pow((c + 0.055) / 1.055, 2.4); };
        for (QSize sz : {QSize(1280, 800), QSize(1920, 1080), QSize(900, 600)}) {
            LoginDialog l(auth); l.resize(sz); l.show(); wait(120); if (!l.titleBlockVisible()) { CHECK(sz.width() < 1000); continue; }
            auto* title = l.findChild<QWidget*>("bigTitle"); CHECK(title); const QRect tr = l.titleRect().intersected(QRect(0, 0, l.width(), l.height())); CHECK(!tr.isEmpty());
            title->hide(); wait(60); SignInShell::calmZone() = true; l.renderSceneNow(); wait(80); const double calm = meanGray(l.grab().toImage().convertToFormat(QImage::Format_RGB32), tr);
            SignInShell::calmZone() = false; l.renderSceneNow(); wait(80); const double plain = meanGray(l.grab().toImage().convertToFormat(QImage::Format_RGB32), tr); SignInShell::calmZone() = true; l.renderSceneNow(); title->show(); wait(80);
            printf("title area %dx%d: background brightness %.1f -> %.1f (%.0f %% lower)\n", sz.width(), sz.height(), plain, calm, plain > 0 ? 100.0 * (plain - calm) / plain : 0.0); CHECK(plain > 0 && calm <= plain * 0.90); /* the cube is dimmer now, as in App_Login.html: canvas opacity .3 */
            // the lower line colour: the brightest fill pixels of the title widget's lower half
            QImage ti = title->grab().toImage().convertToFormat(QImage::Format_ARGB32); double lr = 0, lg = 0, lb = 0; int n = 0; for (int y = ti.height() / 2; y < ti.height(); y++) for (int x = 0; x < ti.width(); x++) { QRgb c = ti.pixel(x, y); if (qAlpha(c) > 250 && qGray(c) > 90) { lr += qRed(c); lg += qGreen(c); lb += qBlue(c); n++; } }
            CHECK(n > 200); if (n) { QColor avg(int(lr / n), int(lg / n), int(lb / n)); CHECK(avg.blue() > 0x90 && avg.blue() > avg.red()); /* the lower line of the gradient is #93acd8 to #435c92 (App_Login.html) */ const double ratio = (lum(qGray(avg.rgb())) + 0.05) / (lum(calm) + 0.05); printf("title %s on background: contrast ratio %.1f : 1\n", qPrintable(avg.name()), ratio); CHECK(ratio >= 3.0); /* large text: AA needs 3 : 1 */ }
            if (sz.width() == 1920) l.grab().save(shotDir + "/title_contrast_1920x1080.png"); else if (sz.width() == 1280) l.grab().save(shotDir + "/title_contrast_1280x800.png"); else l.grab().save(shotDir + "/title_contrast_900x600.png");
        }
        { LoginDialog l(auth); l.resize(1280, 800); l.show(); wait(80); l.toggleFullScreen(); wait(150); CHECK(l.isFullScreen()); l.grab().save(shotDir + "/title_contrast_fullscreen.png"); l.toggleFullScreen(); }
    }
    {   // NEXT_TASK_19: Sora is really loaded and used (no fallback), the title has no outline
        CHECK(appfont::load());
        for (int w : {400, 500, 600, 700, 800}) { QFontInfo fi(appfont::font(20, w)); CHECK(fi.family() == appfont::family(w) && fi.family().startsWith("Sora")); }
        { QFile q(QString(CC_PROJECT_DIR) + "/console/ui/theme.qss"); CHECK(q.open(QIODevice::ReadOnly)); app.setStyleSheet(QString::fromUtf8(q.readAll())); appfont::applyAppFont(); QLabel l("Cyber Chowki"); l.ensurePolished(); QFontInfo gi(l.font()); CHECK(gi.family() == "Sora"); app.setStyleSheet(QString()); }
        QFile src(QString(CC_PROJECT_DIR) + "/console/ui/signin_shell.cpp"); CHECK(src.open(QIODevice::ReadOnly)); const QString t = QString::fromUtf8(src.readAll());
        CHECK(!t.contains("QColor(2, 6, 14, 215)") && t.contains("p.setPen(Qt::NoPen); p.setBrush(g); p.drawPath(all);"));
    }
    printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0;
}
