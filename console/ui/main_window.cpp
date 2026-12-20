#include "connectivity.h"
#include "main_window.h"
#include "widgets.h"
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QStackedWidget>
#include <QPushButton>
#include <QLabel>
#include <QFrame>
#include <QPropertyAnimation>
#include <QEvent>
#include <QCloseEvent>
#include <QScreen>
#include <QSettings>
#include <QScrollArea>
#include "window_fit.h"
#include "app_font.h"
#include "nav_icons.h"
#include "overview_page.h"
#include "overview_cover.h"
#include <QIcon>
#include <QStyle>

static const int SB_OPEN = 220, DRAWER_W = 300;

MainWindow::MainWindow(const QString& company, const QString& admin, QWidget* parent) : QWidget(parent) {
    setWindowTitle("Cyber Chowki Admin Console");
    // Opens at 1200 x 760, or smaller on a smaller screen (never larger than the usable screen); never smaller than 900 x 600. No page may raise this minimum: every page sits in a scroll area.
    { const QSize avail = availableScreenSize(this); setMinimumSize(qMin(900, avail.width()), qMin(600, avail.height())); resize(qMin(1200, avail.width()), qMin(760, avail.height())); }
    auto* root = new QHBoxLayout(this); root->setContentsMargins(0, 0, 0, 0); root->setSpacing(0);

    // ---- sidebar
    sidebar_ = new QWidget; sidebar_->setObjectName("sidebar"); sidebar_->setFixedWidth(SB_OPEN); sidebar_->setAttribute(Qt::WA_StyledBackground);
    auto* sl = new QVBoxLayout(sidebar_); sl->setContentsMargins(12, 16, 12, 16); sl->setSpacing(2);          // #sb: padding 16px 12px, gap 2px
    // .lg: the mark (hides the sidebar) and the name (goes to Overview), 700 18px, gap 9px, padding 4px 8px 14px
    auto* lgRow = new QWidget; lgRow->setObjectName("wrap"); auto* lgl = new QHBoxLayout(lgRow); lgl->setContentsMargins(0, 0, 0, 0); lgl->setSpacing(0);
    logoMark_ = new QPushButton; logoMark_->setObjectName("logoMark"); logoMark_->setFlat(true); logoMark_->setIcon(QIcon(navicons::pixmap("mark", "#4282da", 26))); logoMark_->setIconSize(QSize(26, 26)); logoMark_->setCursor(Qt::PointingHandCursor); logoMark_->setToolTip("Hide sidebar");
    logoMark_->setStyleSheet("QPushButton#logoMark{background:transparent;border:none;padding:4px 0px 14px 8px;} QPushButton#logoMark:hover{background:transparent;}");
    connect(logoMark_, &QPushButton::clicked, this, [this] { setSidebarCollapsed(true); }); lgl->addWidget(logoMark_);
    logo_ = new QPushButton("Cyber Chowki"); logo_->setObjectName("logo"); logo_->setCursor(Qt::PointingHandCursor); logo_->setToolTip("Go to Overview"); logo_->setFlat(true);
    { QFont lf = appfont::font(17, 700); lf.setLetterSpacing(QFont::AbsoluteSpacing, -0.34); logo_->setFont(lf); }
    connect(logo_, &QPushButton::clicked, this, [this] { setPage(0); if (auto* sa = qobject_cast<QScrollArea*>(stack_->widget(0))) if (auto* ov = qobject_cast<OverviewPage*>(sa->widget())) ov->cover()->dropDown(false); });          // the name goes to Overview
    lgl->addWidget(logo_, 1); sl->addWidget(lgRow);
    struct Item { const char* group; const char* name; const char* glyph; };
    const Item items[] = {          // glyph = the key of the line icon (nav_icons.cpp)
        {"GENERAL", "Overview", "ov"}, {nullptr, "Risk Analysis", "rk"}, {nullptr, "Users & Groups", "us"},
        {"RESPONSE", "Network Scan", "ns"}, {nullptr, "Permissions", "pm"}, {nullptr, "Malware Detection", "mw"},
        {"RECORDS", "Audit Log", "al"}, {nullptr, "Reports", "rp"}, {nullptr, "Developer", "dv"}, {nullptr, "Settings", "st"}};
    stack_ = new QStackedWidget;
    int idx = 0; QList<QPushButton*> bottomButtons;      // Developer and Settings sit at the bottom of the sidebar, right above the admin profile block
    for (const auto& it : items) {
        if (it.group) { auto* g = new QLabel(it.group); g->setObjectName("groupLabel"); { QFont gf = appfont::font(10, 400); gf.setLetterSpacing(QFont::AbsoluteSpacing, 0.8); g->setFont(gf); } sl->addWidget(g); groupLabels_ << g; }
        auto* b = new QPushButton; b->setObjectName("navBtn"); b->setCheckable(true); b->setCursor(Qt::PointingHandCursor);
        b->setText(QString("   %1").arg(QString(it.name).replace("&", "&&"))); b->setIcon(navicons::icon(it.glyph)); b->setIconSize(QSize(22, 22)); b->setToolTip(it.name);
        if (QString(it.name) == "Developer" || QString(it.name) == "Settings") bottomButtons << b; else sl->addWidget(b);
        nav_.push_back({b, it.name, it.glyph});
        const int i = idx++; connect(b, &QPushButton::clicked, this, [this, i] { setPage(i); });

        // one separate, empty page per module (content arrives in later increments)
        auto* page = new QWidget; auto* pl = new QVBoxLayout(page); pl->setContentsMargins(28, 24, 28, 24);
        auto* t = new QLabel(it.name); t->setObjectName("pageTitle"); pl->addWidget(t);
        if (QString(it.name) == "Settings") {
            auto* card = new QFrame; card->setObjectName("card"); auto* cl = new QVBoxLayout(card);
            auto* h = new QLabel("Reset organization"); h->setStyleSheet("font-weight:600"); cl->addWidget(h);
            auto* d = new QLabel("Wipes users, scans, alerts and reports. The audit log is kept and a \"reset\" entry is added. Needs your password, a fresh code and the company name.");
            d->setWordWrap(true); d->setProperty("muted", true); cl->addWidget(d);
            auto* rb = new QPushButton("Reset organization…"); rb->setProperty("danger", true); rb->setCursor(Qt::PointingHandCursor); cl->addWidget(rb, 0, Qt::AlignLeft);
            connect(rb, &QPushButton::clicked, this, &MainWindow::resetOrganizationRequested);
            pl->addWidget(card);
        }
        auto* e = new QLabel(QString("This page is empty in Increment 1.")); e->setObjectName("empty"); pl->addWidget(e); pl->addStretch();
        stack_->addWidget(page);
    }
    sl->addStretch(); for (auto* b : bottomButtons) sl->addWidget(b);
    profile_ = new QWidget; profile_->setObjectName("profile"); profile_->setAttribute(Qt::WA_StyledBackground);
    auto* pr = new QHBoxLayout(profile_); pr->setContentsMargins(8, 10, 8, 10);
    auto* av = new QLabel(admin.left(1).toUpper()); av->setObjectName("avatar"); av->setFixedSize(32, 32); av->setAlignment(Qt::AlignCenter); pr->addWidget(av);
    auto* nm = new QVBoxLayout; adminName_ = new QLabel(admin); adminName_->setStyleSheet("font-family:'Sora';font-weight:bold;font-size:15px"); nm->setSpacing(0); auto* co = new QLabel(company); co->setProperty("muted", true); co->setStyleSheet("font-size:12px"); nm->addWidget(adminName_); nm->addWidget(co); pr->addLayout(nm); pr->addStretch();
    sl->addSpacing(6); sl->addWidget(profile_);
    signOut_ = new QPushButton("   Sign out"); signOut_->setIcon(navicons::icon("out")); signOut_->setIconSize(QSize(22, 22)); signOut_->setObjectName("signOut"); signOut_->setCursor(Qt::PointingHandCursor); signOut_->setToolTip("Sign out");
    connect(signOut_, &QPushButton::clicked, this, &MainWindow::signOutRequested); sl->addWidget(signOut_);
    root->addWidget(sidebar_);

    // ---- content, floating bell, alerts drawer (design v6: no top bar)
    content_ = new QWidget; content_->setObjectName("content"); auto* cl = new QVBoxLayout(content_); cl->setContentsMargins(0, 0, 0, 0); cl->setSpacing(0);
    offline_ = new QLabel(cc::offlineLine()); offline_->setObjectName("offlineLine"); offline_->setWordWrap(true); offline_->setAlignment(Qt::AlignCenter); offline_->setStyleSheet("background:#3a2a10;color:#e8b84f;padding:4px 10px;font-size:12px"); offline_->hide(); cl->addWidget(offline_);
    cl->addWidget(stack_, 1);
    root->addWidget(content_, 1);
    toggle_ = new ParallelogramToggle(content_); toggle_->hide(); connect(toggle_, &QAbstractButton::clicked, this, [this] { setSidebarCollapsed(false); });          // #sbo: shown only while the sidebar is hidden
    bell_ = new BellButton(content_); connect(bell_, &QAbstractButton::clicked, this, &MainWindow::toggleDrawer);
    drawer_ = new QFrame(content_); drawer_->setObjectName("drawer"); drawer_->resize(DRAWER_W, 100);
    auto* dl = new QVBoxLayout(drawer_); dl->setContentsMargins(18, 18, 18, 18);
    dl->setContentsMargins(18, 66, 18, 18); dl->setSpacing(10);          // #dr: padding 18, 66 at the top (the bell sits there)
    auto* dh = new QLabel("Active alerts"); dh->setStyleSheet("font-size:16px;font-weight:700;color:#ffffff"); dl->addWidget(dh);
    { auto* cb = new QPushButton("Close"); cb->setObjectName("drawerClose"); cb->setCursor(Qt::PointingHandCursor); connect(cb, &QPushButton::clicked, this, [this] { if (drawerOpen_) toggleDrawer(); }); auto* r = new QHBoxLayout; r->addWidget(cb); r->addStretch(); dl->addLayout(r); }
    drawerList_ = new QVBoxLayout; drawerList_->setSpacing(10); dl->addLayout(drawerList_); dl->addStretch(); setDrawerItems({});
    drawerAnim_ = new QPropertyAnimation(drawer_, "pos", this); drawerAnim_->setDuration(260); drawerAnim_->setEasingCurve(QEasingCurve::OutCubic);
    connect(drawerAnim_, &QPropertyAnimation::finished, this, [this] { if (!drawerOpen_) drawer_->hide(); });
    drawer_->hide(); content_->installEventFilter(this);
    setPage(0);
}
void MainWindow::replacePage(int i, QWidget* w) {
    if (i < 0 || i >= stack_->count()) return;
    QWidget* old = stack_->widget(i); stack_->removeWidget(old); old->deleteLater();
    if (w->objectName().isEmpty()) w->setObjectName("page" + QString::number(i));
    if (i != 0 && i != 8 && w->layout()) w->layout()->setContentsMargins(20, 60, 20, 20);          // #pg: padding 20px, and 60px at the top (v6: no top bar, the floating buttons sit there)
    wrapLongLabels(w); stack_->insertWidget(i, wrapInScroll(w)); setPage(i);                     // the page scrolls instead of widening the window
}
int MainWindow::pageCount() const { return stack_->count(); }
void MainWindow::setPage(int i) {
    if (i < 0 || i >= stack_->count()) return;
    stack_->setCurrentIndex(i); for (int k = 0; k < nav_.size(); k++) nav_[k].btn->setChecked(k == i);
}
void MainWindow::setAdminName(const QString& n) { adminName_->setText(n); }
void MainWindow::setAlertCount(int n) { bell_->setCount(n); }
void MainWindow::setOffline(bool off) { offline_->setVisible(off); }
void MainWindow::setDrawerItems(const QList<DrawerItem>& items) {
    while (auto* it = drawerList_->takeAt(0)) { if (auto* w = it->widget()) w->deleteLater(); delete it; }
    if (items.isEmpty()) { auto* n = new QLabel("No active alerts."); n->setProperty("muted", true); drawerList_->addWidget(n); }
    for (const auto& i : items) {
        auto* c = new QFrame; c->setObjectName("card"); auto* l = new QVBoxLayout(c); l->setContentsMargins(12, 10, 12, 10); l->setSpacing(2);
        l->setContentsMargins(16, 14, 16, 16); l->setSpacing(4); auto* t = new QLabel(i.title); t->setStyleSheet(QString("font-family:'Sora SemiBold';font-size:14px;color:%1").arg(i.serious ? "#ffffff" : "#e8b84f")); t->setWordWrap(true); l->addWidget(t);
        auto* d = new QLabel(i.detail); d->setProperty("muted", true); d->setWordWrap(true); d->setStyleSheet("font-family:'DejaVu Sans Mono',monospace;font-size:12px;color:#9aa8ba"); l->addWidget(d);
        auto* rb = new QPushButton("Respond"); rb->setObjectName("drawerRespond"); rb->setCursor(Qt::PointingHandCursor); const int pg = i.page; connect(rb, &QPushButton::clicked, this, [this, pg] { setPage(pg); if (drawerOpen_) toggleDrawer(); }); l->addSpacing(6); auto* rr = new QHBoxLayout; rr->addWidget(rb); rr->addStretch(); l->addLayout(rr); drawerList_->addWidget(c);
    }
    bell_->setCount(items.size());
}
void MainWindow::setSidebarCollapsed(bool c, bool) {          // as the preview: "sbc" hides the sidebar (width 0) at once, no slide; the floating #sbo button brings it back. The state is remembered.
    collapsed_ = c; toggle_->setCollapsed(c); toggle_->setVisible(c); toggle_->raise();
    sidebar_->setFixedWidth(c ? 0 : SB_OPEN); sidebar_->setVisible(!c);
    if (remember_) { QSettings st("CyberChowki", "Console"); st.setValue("window/sidebarCollapsed", c); }
}
void MainWindow::placeFloating() {
    toggle_->move(14, 14); toggle_->raise(); bell_->move(content_->width() - bell_->width() - 16, 14); bell_->raise();
    drawer_->resize(DRAWER_W, content_->height());
    if (drawerAnim_->state() != QAbstractAnimation::Running) drawer_->move(drawerOpen_ ? content_->width() - DRAWER_W : content_->width(), 0);
    if (drawerOpen_) drawer_->raise(); bell_->raise();
}
void MainWindow::toggleDrawer() {
    drawerOpen_ = !drawerOpen_; drawer_->show(); drawer_->raise(); bell_->raise();
    drawerAnim_->stop(); drawerAnim_->setStartValue(drawer_->pos());
    drawerAnim_->setEndValue(QPoint(drawerOpen_ ? content_->width() - DRAWER_W : content_->width(), 0)); drawerAnim_->start();
}
void MainWindow::rememberGeometry(bool on) {
    remember_ = on; if (!on) return;
    QSettings s("CyberChowki", "Console"); setSidebarCollapsed(s.value("window/sidebarCollapsed", false).toBool(), false);          // starts expanded the first time, then as the user left it
    const QByteArray g = s.value("window/geometry").toByteArray();
    if (!g.isEmpty()) restoreGeometry(g);
    const QSize avail = availableScreenSize(this);                                                       // a saved size from a bigger screen is brought back inside this one
    resize(qBound(minimumWidth(), width(), avail.width()), qBound(minimumHeight(), height(), avail.height()));
}
void MainWindow::closeEvent(QCloseEvent* e) { if (remember_) { QSettings s("CyberChowki", "Console"); s.setValue("window/geometry", saveGeometry()); } QWidget::closeEvent(e); }
void MainWindow::resizeEvent(QResizeEvent* e) { QWidget::resizeEvent(e); placeFloating(); }
bool MainWindow::eventFilter(QObject* o, QEvent* e) { if (o == content_ && e->type() == QEvent::Resize) placeFloating(); return QWidget::eventFilter(o, e); }
