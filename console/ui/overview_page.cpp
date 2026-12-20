#include "overview_page.h"
#include "agent_service.h"
#include "charts.h"
#include "overview_cover.h"
#include <QStackedWidget>
#include <QPushButton>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QLabel>
#include <QFrame>
#include <QPainter>
#include <QStyle>
#include <QPainterPath>
#include <QMouseEvent>
#include <map>
#include <sqlite3.h>
#include "sqlhelp.h"
#include "app_font.h"
#include "nav_icons.h"
#include <cmath>
#include <QPolygonF>

// ---- the preview's "Network map" SVG (viewBox 690 x H): admin orb, group tiles, user tiles, no chips. Same coordinates, scaled to the widget width.
static const double MAP_W = 690.0;
// NEXT_TASK_21: the tree is horizontal: Admin on the left, the groups in a column to its right, the PCs of the selected group in a column to the right of the groups
static const double GRP_W = 146, GRP_H = 70, GRP_GAP = 16, PC_W = 204, PC_H = 54, PC_GAP = 12, ORB_X = 84, GRP_X = 214, PC_X = 440;
int NetMapWidget::viewHeight() const { int n = 0; std::vector<QString> gn; for (auto& pc : pcs_) { if (pc.group == sel_) n++; bool seen = false; for (auto& g : gn) if (g == pc.group) seen = true; if (!seen) gn.push_back(pc.group); }
    const double gh = gn.size() * GRP_H + qMax(0, int(gn.size()) - 1) * GRP_GAP, ph = n * PC_H + qMax(0, n - 1) * PC_GAP; return int(qMax(280.0, qMax(gh, ph) + 80)); }
QSize NetMapWidget::sizeHint() const { return QSize(int(MAP_W), viewHeight()); }
bool NetMapWidget::hasHeightForWidth() const { return true; }
int NetMapWidget::heightForWidth(int w) const { return int(viewHeight() * w / MAP_W); }
void NetMapWidget::paintEvent(QPaintEvent*) {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::TextAntialiasing); placed_.clear(); groupBoxes_.clear();
    std::vector<QString> names; std::map<QString, std::vector<const Pc*>> gs; for (auto& pc : pcs_) { if (!gs.count(pc.group)) names.push_back(pc.group); gs[pc.group].push_back(&pc); }
    const double k = width() / MAP_W; p.scale(k, k); const double W = MAP_W; const int n = int(names.size()), tot = int(pcs_.size());
    auto F = [](double px, int w) { return appfont::font(int(px + 0.5), w); };
    // admin orb
    const double H = viewHeight(); const QPointF c(ORB_X, H / 2); adminBox_ = QRectF(c.x() - 73, c.y() - 73, 146, 146);
    { QPen dp(QColor(230, 201, 122, 102), 1.0); dp.setDashPattern({1, 5}); p.setPen(dp); p.setBrush(Qt::NoBrush); p.drawEllipse(c, 73, 73); }
    p.setBrush(Qt::NoBrush); p.setPen(QPen(QColor("#ff4d5a"), 5, Qt::SolidLine, Qt::RoundCap)); p.drawArc(QRectF(c.x() - 62, c.y() - 62, 124, 124), 90 * 16, 180 * 16);
    p.setPen(QPen(QColor("#4d8dff"), 5, Qt::SolidLine, Qt::RoundCap)); p.drawArc(QRectF(c.x() - 62, c.y() - 62, 124, 124), 90 * 16, -180 * 16);
    p.setPen(QPen(QColor("#e6c97a"), 2)); p.setBrush(QColor("#0b101e")); p.drawEllipse(c, 52, 52);
    { QPainterPath sh; const double ox = c.x() - 345, oy = c.y() - 76; sh.moveTo(345 + ox, 40 + oy); sh.lineTo(373 + ox, 51 + oy); sh.lineTo(373 + ox, 77 + oy); sh.cubicTo(373 + ox, 95 + oy, 359 + ox, 106 + oy, 345 + ox, 112 + oy); sh.cubicTo(331 + ox, 106 + oy, 317 + ox, 95 + oy, 317 + ox, 77 + oy); sh.lineTo(317 + ox, 51 + oy); sh.closeSubpath(); p.setPen(QPen(QColor("#e6c97a"), 1.8)); p.setBrush(QColor(230, 201, 122, 31)); p.drawPath(sh); }
    { QPolygonF star; for (int i = 0; i < 10; i++) { const double r = i % 2 ? 4.8 : 11.5, t = (i * 36 - 90) * M_PI / 180; star << QPointF(c.x() + r * std::cos(t), c.y() - 6 + r * std::sin(t)); } p.setPen(Qt::NoPen); p.setBrush(QColor("#e6c97a")); p.drawPolygon(star); }
    { QFont f = F(10, 700); f.setLetterSpacing(QFont::AbsoluteSpacing, 1.4); p.setFont(f); p.setPen(QColor("#e6c97a")); p.drawText(QRectF(c.x() - 60, c.y() + 15 - 12, 120, 16), Qt::AlignHCenter | Qt::AlignVCenter, "ADMIN");
      p.setFont(F(13, 700)); p.setPen(Qt::white); p.drawText(QRectF(c.x() - 60, c.y() + 29 - 13, 120, 18), Qt::AlignHCenter | Qt::AlignVCenter, QString("%1/%2").arg(online_).arg(tot)); }
    if (n == 0) { p.setFont(F(13, 400)); p.setPen(QColor("#748599")); p.drawText(QRectF(0, H / 2 - 15, W, 30), Qt::AlignCenter, "No PCs registered yet."); return; }
    if (!gs.count(sel_)) sel_ = names[0];
    auto link = [&](QPointF a, QPointF b, QColor col, bool iso, QPointF chip) {
        const double m = (b.x() - a.x()) * 0.55; QPainterPath path; path.moveTo(a); path.cubicTo(QPointF(a.x() + m, a.y()), QPointF(b.x() - m, b.y()), b);
        if (iso) { QPen dp(QColor(255, 107, 107, 178), 1.0); dp.setDashPattern({4, 7}); p.setPen(dp); p.setBrush(Qt::NoBrush); p.drawPath(path); return; }
        QColor soft = col; soft.setAlpha(77); p.setPen(QPen(soft, 1.3)); p.setBrush(Qt::NoBrush); p.drawPath(path);
        QPen dots(col, 2.4, Qt::SolidLine, Qt::RoundCap); dots.setDashPattern({0.01, 10.8}); p.setPen(dots); p.drawPath(path);           // the preview's animated "3 26" dashes, still
        (void)chip;
    };
    const double colH = n * GRP_H + (n - 1) * GRP_GAP, top0 = H / 2 - colH / 2;
    for (int gi = 0; gi < n; gi++) {
        const QString g = names[gi]; const auto& us = gs[g]; const bool sl = g == sel_; const double cy = top0 + gi * (GRP_H + GRP_GAP) + GRP_H / 2, dw = GRP_W;
        link(QPointF(ORB_X + 62, H / 2), QPointF(GRP_X, cy), QColor("#e6c97a"), false, QPointF());
        QRectF tile(GRP_X, cy - GRP_H / 2, dw, GRP_H); groupBoxes_.push_back({tile, g});
        p.setPen(Qt::NoPen); p.setBrush(QColor(75, 130, 231, sl ? 255 : 128)); p.drawRoundedRect(QRectF(tile.x() + dw / 2 - 12, tile.y() - 7, 24, 3), 1.5, 1.5);
        if (sl) { p.setPen(QPen(QColor("#efe0b0"), 2.2)); p.setBrush(QColor("#1c222a")); } else { p.setPen(QPen(QColor(109, 143, 202, 64), 1)); p.setBrush(QColor("#0c111e")); }
        p.drawRoundedRect(tile, 14, 14);
        p.setFont(F(27, 600)); p.setPen(Qt::white); p.drawText(QRectF(tile.x() + 16, tile.y() + 8, dw - 20, 34), Qt::AlignLeft | Qt::AlignVCenter, QString::number(us.size()));
        p.setFont(F(12.5, 500)); p.setPen(QColor(sl ? "#efe0b0" : "#8e9db4")); p.drawText(QRectF(tile.x() + 16, tile.y() + 44, dw - 20, 18), Qt::AlignLeft | Qt::AlignVCenter, g + " PCs");
        if (sl) { const int m = int(us.size()); const double pcH = m * PC_H + (m - 1) * PC_GAP, pt = H / 2 - pcH / 2;
          for (int i = 0; i < m; i++) {
            const Pc& x = *us[i]; const double px = PC_X, py = pt + i * (PC_H + PC_GAP);
            const QColor col = x.isolated ? QColor("#ff6b6b") : x.alerts ? QColor("#ffb02e") : QColor("#4b82e7");
            link(QPointF(GRP_X + dw, cy), QPointF(px, py + PC_H / 2), QColor("#4b82e7"), x.isolated, QPointF());
            QRectF b(px, py, PC_W, PC_H); p.setPen(QPen(QColor(109, 143, 202, 64), 1)); p.setBrush(QColor("#0c111e")); p.drawRoundedRect(b, 14, 14); placed_.push_back({b, x.id});
            p.setPen(Qt::NoPen); p.setBrush(col); p.drawEllipse(QPointF(px + 18, py + 27), 5, 5);
            p.setFont(F(12.5, 600)); p.setPen(QColor("#eaf0fa")); p.drawText(QRectF(px + 33, py + 9, 150, 18), Qt::AlignLeft | Qt::AlignVCenter, QFontMetricsF(p.font()).elidedText(x.name, Qt::ElideRight, 100));
            QFont mf("monospace"); mf.setStyleHint(QFont::Monospace); mf.setPixelSize(11); p.setFont(mf); p.setPen(QColor("#7e92b4"));
            p.drawText(QRectF(px + 33, py + 30, 160, 16), Qt::AlignLeft | Qt::AlignVCenter, x.ip); p.drawText(QRectF(px + 90, py + 9, 102, 18), Qt::AlignRight | Qt::AlignVCenter, x.isolated ? QString("ISOLATED") : QString("%1 ports").arg(x.ports));
          } }
    }
}
void NetMapWidget::resizeEvent(QResizeEvent* e) { QWidget::resizeEvent(e); const int h = heightForWidth(width()); if (minimumHeight() != h) setMinimumHeight(h); }
void NetMapWidget::mousePressEvent(QMouseEvent* e) { const QPointF q = e->position() / (width() / MAP_W); for (auto& pl : placed_) if (pl.box.contains(q)) { emit pcClicked(pl.id); return; } for (auto& g : groupBoxes_) if (g.box.contains(q)) { sel_ = g.name; updateGeometry(); update(); emit groupChanged(); return; } }
void NetMapWidget::mouseMoveEvent(QMouseEvent* e) { bool on = false; const QPointF q = e->position() / (width() / MAP_W); for (auto& pl : placed_) if (pl.box.contains(q)) on = true; for (auto& g : groupBoxes_) if (g.box.contains(q)) on = true; setCursor(on ? Qt::PointingHandCursor : Qt::ArrowCursor); }
QString NetMapWidget::footerText() const { int n = 0, ports = 0, al = 0; for (auto& pc : pcs_) if (pc.group == sel_) { n++; ports += pc.ports; al += pc.alerts; } return n ? QString("%1 · %2 PCs · %3 open ports · %4 alerts").arg(sel_).arg(n).arg(ports).arg(al) : QString(); }

// ---- .ovc: a stat card (gradient, 1px border, 44 px icon tile with radius 14, label 12px #698ebb, number 30px 600 #eff6ff)
class StatTile : public QWidget {
public:
    StatTile(const QString& label, const QString& icon, QWidget* p = nullptr) : QWidget(p), label_(label), icon_(icon) { setFixedHeight(100); setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed); }
    void setValue(const QString& v) { v_ = v; update(); } QString value() const { return v_; } QString label() const { return label_; }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
        QLinearGradient g(r.topLeft(), r.bottomRight()); g.setColorAt(0, QColor(66, 130, 218, 23)); g.setColorAt(1, QColor(3, 8, 14, 217)); p.setBrush(g); p.setPen(QPen(QColor(77, 134, 211, 102), 1)); p.drawRoundedRect(r, 18, 18);
        p.setPen(Qt::NoPen); p.setBrush(QColor(66, 130, 218, 31)); const QRectF tile(18, (height() - 44) / 2.0, 44, 44); p.drawRoundedRect(tile, 14, 14);
        p.drawPixmap(QPointF(tile.x() + 12, tile.y() + 12), navicons::pixmap(icon_, "#7caceb", 20));
        const QFont lf = appfont::font(12, 400); const QRect avail(76, 0, width() - 90, 100); const QRect lb = QFontMetrics(lf).boundingRect(avail, Qt::TextWordWrap, label_); const int lines = qMax(1, lb.height() / qMax(1, QFontMetrics(lf).lineSpacing())), lh = 16 * lines, top = (100 - (lh + 36)) / 2;
        p.setPen(QColor("#698ebb")); p.setFont(lf); p.drawText(QRect(76, top, width() - 90, lh), Qt::AlignLeft | Qt::AlignVCenter | Qt::TextWordWrap, label_);
        p.setPen(QColor("#eff6ff")); p.setFont(appfont::font(30, 600)); p.drawText(QRectF(76, top + lh, width() - 90, 36), Qt::AlignLeft | Qt::AlignVCenter, v_);
    }
private: QString label_, icon_, v_ = "0";
};
// the page body: background radial-gradient(circle at 80% -10%, #081a34 0, #040910 42%, #020407 100%)
class OvBody : public QWidget {
public:
    explicit OvBody(QWidget* p = nullptr) : QWidget(p) { setAutoFillBackground(false); }
protected:
    void paintEvent(QPaintEvent*) override { QPainter p(this); const QPointF c(width() * 0.8, -height() * 0.1); const double R = std::hypot(qMax(c.x(), width() - c.x()), height() - c.y());
        QRadialGradient g(c, R); g.setColorAt(0, QColor("#081a34")); g.setColorAt(0.42, QColor("#040910")); g.setColorAt(1, QColor("#020407")); p.fillRect(rect(), g); }
};
// the Overview pager tab with the red count badge (.ovtab b: #ff5d6c, white, radius 9, 11px, padding 0 6px)
class BadgeTab : public QPushButton {
public:
    BadgeTab(const QString& t, QWidget* p = nullptr) : QPushButton(t, p) {} void setBadge(int n) { badge_ = n; setProperty("badge", n > 0); style()->unpolish(this); style()->polish(this); updateGeometry(); update(); } int badge() const { return badge_; }
protected:
    int badgeW() const { return qMax(18, QFontMetrics(appfont::font(11, 600)).horizontalAdvance(QString::number(badge_)) + 12); }
    void paintEvent(QPaintEvent* e) override { QPushButton::paintEvent(e); if (badge_ <= 0) return; QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const int w = badgeW(); const QRectF r(width() - 16 - w, (height() - 18) / 2.0, w, 18);
        p.setPen(Qt::NoPen); p.setBrush(QColor("#ff5d6c")); p.drawRoundedRect(r, 9, 9); p.setPen(Qt::white); p.setFont(appfont::font(11, 600)); p.drawText(r, Qt::AlignCenter, QString::number(badge_)); }
private: int badge_ = 0;
};
class Timeline : public QWidget {
public:
    explicit Timeline(QWidget* p = nullptr) : QWidget(p) { setObjectName("wrap"); }
protected:
    void paintEvent(QPaintEvent*) override { QPainter p(this); p.setRenderHint(QPainter::Antialiasing); QLinearGradient g(0, 6, 0, height() - 6); g.setColorAt(0, QColor("#3877cc")); g.setColorAt(1, QColor(66, 130, 218, 13)); p.fillRect(QRectF(5, 20, 2, height() - 26), g);
        for (QWidget* c : findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly)) { p.setPen(QPen(QColor("#3877cc"), 2)); p.setBrush(QColor("#040b14")); p.drawEllipse(QPointF(6, c->y() + 11), 5, 5); } }
};
static QLabel* h3(const QString& t, const QString& colour = "#eaf4ff") { auto* l = new QLabel(t); l->setStyleSheet(QString("font-family:'Sora';font-weight:bold;font-size:15px;color:%1;background:transparent").arg(colour)); return l; }
static QPushButton* ovb2(const QString& t) { auto* b = new QPushButton(t); b->setCursor(Qt::PointingHandCursor); b->setStyleSheet("QPushButton{background:rgba(66,130,218,36);color:#7da8de;border:1px solid rgba(66,130,218,89);border-radius:9px;padding:5px 12px;font-size:12px}QPushButton:hover{background:rgba(66,130,218,77);color:#fff}"); return b; }

OverviewPage::OverviewPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* outer = new QVBoxLayout(this); outer->setContentsMargins(0, 0, 0, 0); content_ = new OvBody; content_->setObjectName("overviewContent"); outer->addWidget(content_);
    this->setStyleSheet("QFrame#ovCard{background:qlineargradient(x1:0,y1:0,x2:0.3,y2:1,stop:0 rgba(27,81,153,20),stop:1 rgba(2,6,10,224));border:1px solid rgba(77,134,211,97);border-radius:20px} QWidget#wrap{background:transparent}");
    auto* l = new QVBoxLayout(content_); l->setContentsMargins(22, 62, 22, 26); l->setSpacing(0);
    auto* g = new QGridLayout; g->setHorizontalSpacing(14); g->setContentsMargins(0, 0, 0, 18);                                  // .ovs: 4 columns, gap 14, margin-bottom 18
    const char* lab[4] = {"Monitored users", "Agents online", "Open ports", "Active malware alerts"}; const char* ico[4] = {"us", "pulse", "ns", "mw"};
    for (int i = 0; i < 4; i++) { s_[i] = new StatTile(lab[i], ico[i]); g->addWidget(s_[i], 0, i); g->setColumnStretch(i, 1); }
    l->addLayout(g);
    auto* tr = new QHBoxLayout; tr->setSpacing(8); tr->setContentsMargins(0, 0, 0, 12); const char* tn[2] = {"Network map", "Alerts & activity"};   // .ovt: gap 8, margin-bottom 12
    for (int i = 0; i < 2; i++) { auto* bt = new BadgeTab(i == 1 ? "Alerts && activity" : tn[i]); tabs_[i] = bt; bt->setObjectName("pagerTab"); bt->setCheckable(true); bt->setCursor(Qt::PointingHandCursor); bt->setProperty("tabText", tn[i]); tr->addWidget(bt); connect(bt, &QPushButton::clicked, this, [this, i] { setTab(i); }); }
    tr->addStretch(); tr->setContentsMargins(0, 0, 0, 26); l->addLayout(tr); pager_ = new QStackedWidget; l->addWidget(pager_, 1);
    // tab 0: the map panel (.qp): head, then the globe on the left and the tree on the right (.qg: 1fr / 1.25fr, gap 10), footer line
    auto* t0 = new QWidget; t0->setObjectName("wrap"); auto* t0l = new QVBoxLayout(t0); t0l->setContentsMargins(0, 0, 0, 0); t0l->setSpacing(14);
    auto* mc = new QFrame; mc->setObjectName("ovCard"); auto* ml = new QVBoxLayout(mc); ml->setContentsMargins(18, 16, 18, 16); ml->setSpacing(6);
    auto* qh = new QHBoxLayout; qh->addWidget(h3("Network map", "#eaf0fa")); qh->addStretch(); mapStatus_ = new QLabel; mapStatus_->setProperty("noWrap", true); { QFont f = appfont::font(11, 400); f.setLetterSpacing(QFont::AbsoluteSpacing, 1.32); mapStatus_->setFont(f); } mapStatus_->setStyleSheet("color:#6d89b8;background:transparent"); qh->addWidget(mapStatus_); ml->addLayout(qh);
    ml->addSpacing(10); map_ = new NetMapWidget; map_->setObjectName("wrap"); map_->setMaximumWidth(590); ml->addWidget(map_, 1, Qt::AlignHCenter);          // the tree only (no globe), as wide as the preview's SVG
    mapFoot_ = new QLabel; mapFoot_->setProperty("noWrap", true); { QFont f = appfont::font(11, 400); f.setLetterSpacing(QFont::AbsoluteSpacing, 1.32); mapFoot_->setFont(f); } mapFoot_->setStyleSheet("color:#e6c97a;background:transparent"); ml->addWidget(mapFoot_);
    t0l->addWidget(mc, 1);
    pager_->addWidget(t0);
    // tab 1: .ovp2 section.two: two panels (.ovg: radius 20, padding 18, min-height 300), gap 16
    auto* t1 = new QWidget; t1->setObjectName("wrap"); auto* bot = new QHBoxLayout(t1); bot->setContentsMargins(0, 0, 0, 0); bot->setSpacing(16);
    auto* ac = new QFrame; ac->setObjectName("ovCard"); ac->setMinimumHeight(300); auto* al = new QVBoxLayout(ac); al->setContentsMargins(18, 18, 18, 18);
    auto* ah = new QHBoxLayout; ah->addWidget(h3("Active alerts")); alertCount_ = new QLabel; alertCount_->setStyleSheet("background:#ff5d6c;color:#fff;border-radius:11px;padding:1px 10px;font-family:'Sora SemiBold'"); ah->addWidget(alertCount_); ah->addStretch(); al->addLayout(ah);
    auto* aw = new QWidget; aw->setObjectName("wrap"); alerts_ = new QVBoxLayout(aw); alerts_->setContentsMargins(0, 8, 0, 0); alerts_->setSpacing(10); al->addWidget(aw); al->addStretch(); bot->addWidget(ac, 1);
    auto* rc = new QFrame; rc->setObjectName("ovCard"); rc->setMinimumHeight(300); auto* rl = new QVBoxLayout(rc); rl->setContentsMargins(18, 18, 18, 18);
    auto* rh = new QHBoxLayout; rh->addWidget(h3("Recent activity")); rh->addStretch(); auto* auditBtn = ovb2(QString::fromUtf8("Audit log \xE2\x86\x92")); rh->addWidget(auditBtn); rl->addLayout(rh);
    connect(auditBtn, &QPushButton::clicked, this, [this] { emit ctx_.bus->openAudit(); });
    auto* rw = new Timeline; activity_ = new QVBoxLayout(rw); activity_->setContentsMargins(22, 14, 0, 0); activity_->setSpacing(0); rl->addWidget(rw); rl->addStretch(); bot->addWidget(rc, 1);
    pager_->addWidget(t1);
    setTab(0);
    connect(map_, &NetMapWidget::pcClicked, this, [this](long long id) { emit ctx_.bus->openScan(id); });
    connect(map_, &NetMapWidget::groupChanged, this, [this] { mapFoot_->setText(map_->footerText().toUpper()); });
    // the curtain: covers the page on every start; the content underneath is hidden while it is down
    cover_ = new OverviewCover(this); content_->setVisible(false); cover_->raise();
    connect(cover_, &OverviewCover::liftedChanged, this, [this](bool up) { content_->setVisible(up); if (!up) cover_->setFocus(); });
    connect(cover_, &OverviewCover::liftChangedLive, this, [this] { content_->setVisible(true); });
    connect(ctx.bus, &DataBus::changed, this, &OverviewPage::refresh); refresh();
}
int OverviewPage::tab() const { return pager_->currentIndex(); }
void OverviewPage::setTab(int i) { pager_->setCurrentIndex(i); for (int k = 0; k < 2; k++) tabs_[k]->setChecked(k == i); }
void OverviewPage::showEvent(QShowEvent* e) { QWidget::showEvent(e); if (cover_ && !cover_->curtainUp()) cover_->setFocus(); }
void OverviewPage::resizeEvent(QResizeEvent* e) { QWidget::resizeEvent(e); if (cover_) cover_->setLift(cover_->lift()); }
void OverviewPage::refresh() {
    auto users = ctx_.org->users().all(); auto risk = ctx_.org->risk(); int online = 0, ports = 0, alerts = 0;
    std::vector<NetMapWidget::Pc> pcs; for (auto& u : users) { if (u.status == "online") online++; pcs.push_back({u.id, QString::fromStdString(u.name), QString::fromStdString(u.ip), QString::fromStdString(u.group), QString::fromStdString(u.displayStatus()).toLower(), u.isolated, 0, 0}); }
    { std::map<long long, std::pair<int, int>> pm; for (auto& r : risk.users) pm[r.userId] = {r.openPorts, r.alerts}; for (auto& pc : pcs) { pc.ports = pm[pc.id].first; pc.alerts = pm[pc.id].second; } }
    for (auto& u : risk.users) { ports += u.openPorts; alerts += u.alerts; }
    s_[0]->setValue(QString("%1 / %2").arg(users.size()).arg(ctx_.org->users().maxUsers())); s_[1]->setValue(QString::number(online)); s_[2]->setValue(QString::number(ports)); s_[3]->setValue(QString::number(alerts));
    map_->setData(pcs, online);
    mapStatus_->setText(QString::fromUtf8("\xE2\x97\x8F %1/%2 AGENTS ONLINE").arg(online).arg(users.size())); mapFoot_->setText(map_->footerText().toUpper());
    if (cover_) cover_->setLiveText(QString("%1/%2 agents online · %3 active alerts").arg(online).arg(users.size()).arg(alerts));          // real numbers from the database
    auto clear = [](QVBoxLayout* l) { while (auto* it = l->takeAt(0)) { if (auto* w = it->widget()) w->deleteLater(); delete it; } };
    clear(alerts_); clear(activity_);
    int shown = 0;
    { auto al = ctx_.agents ? ctx_.agents->alerts(0, true) : std::vector<cc::AlertRow>();
      for (auto& a : al) { if (a.status != "active") continue; if (shown++ >= 6) break;
          // .ova: radius 14, rgba(255,93,108,.07), 1px rgba(255,93,108,.25); avatar 38 px circle; name white bold; path mono 12; reason #9bb3ce; the Respond button
          auto* row = new QFrame; row->setObjectName("ovAlert"); row->setStyleSheet("QFrame#ovAlert{background:rgba(255,93,108,18);border:1px solid rgba(255,93,108,64);border-radius:14px} QFrame#ovAlert QLabel{background:transparent}");
          auto* rl = new QHBoxLayout(row); rl->setContentsMargins(12, 12, 12, 12); rl->setSpacing(12);
          auto* av = new QLabel(QString::fromStdString(a.userName).left(1).toUpper()); av->setFixedSize(38, 38); av->setAlignment(Qt::AlignCenter); av->setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #ff9aa4,stop:1 #ff5d6c);border-radius:19px;color:#040b14;font-weight:bold"); rl->addWidget(av);
          auto* tx = new QVBoxLayout; tx->setSpacing(0); auto* nm = new QLabel(QString::fromStdString(a.userName)); nm->setStyleSheet("color:#fff;font-weight:bold"); tx->addWidget(nm);
          auto* pth = new QLabel(QString::fromStdString(a.path)); pth->setStyleSheet("color:#9bb3ce;font-family:monospace;font-size:12px"); pth->setToolTip(QString::fromStdString(a.path)); tx->addWidget(pth);
          auto* rs = new QLabel(QString::fromStdString(a.reason)); rs->setStyleSheet("color:#9bb3ce;font-size:12px"); rs->setToolTip(QString::fromStdString(a.reason)); tx->addWidget(rs); rl->addLayout(tx, 1);
          auto* rb = ovb2("Respond"); connect(rb, &QPushButton::clicked, this, [this] { emit ctx_.bus->openMalware(); }); rl->addWidget(rb); alerts_->addWidget(row); } }
    alertCount_->setVisible(shown > 0); alertCount_->setText(QString::number(shown));
    if (!shown) { const int ak = ctx_.agents ? ctx_.agents->acknowledgedAlerts() : 0;           // .ove: centred, #729acb, a 40px check in #3877cc
        auto* ok = new QLabel(QString::fromUtf8("\xE2\x9C\x93")); ok->setAlignment(Qt::AlignCenter); ok->setStyleSheet("font-size:40px;color:#3877cc;background:transparent"); alerts_->addSpacing(40); alerts_->addWidget(ok);
        auto* t = new QLabel("All clear"); t->setAlignment(Qt::AlignCenter); t->setStyleSheet("color:#729acb;background:transparent"); alerts_->addWidget(t);
        auto* sm = new QLabel(ak ? QString("No new alerts. %1 acknowledged alert(s) are still unresolved (the files are still on the PCs).").arg(ak) : QString("No active malware alerts")); sm->setAlignment(Qt::AlignCenter); sm->setWordWrap(true); sm->setStyleSheet("color:#4d709c;background:transparent"); alerts_->addWidget(sm); }
    // .ovtl: a 2px line (gradient #3877cc to transparent) with 12px dots; time 11px mono #4d709c, text #d3e0f0
    for (auto& a : ctx_.org->recentActivity(7)) {
        auto* row = new QWidget; row->setObjectName("wrap"); auto* rv = new QVBoxLayout(row); rv->setContentsMargins(0, 0, 0, 14); rv->setSpacing(0);
        auto* tm = new QLabel(QString::fromStdString(a.ts).mid(11, 8)); tm->setStyleSheet("color:#4d709c;font-family:monospace;font-size:11px;background:transparent"); rv->addWidget(tm);
        auto* tx = new QLabel(QString("%1  %2").arg(QString::fromStdString(a.action).toHtmlEscaped(), QString::fromStdString(a.details).left(70).toHtmlEscaped())); tx->setStyleSheet("color:#d3e0f0;background:transparent"); tx->setWordWrap(true); rv->addWidget(tx); activity_->addWidget(row); }
    activity_->addStretch(); alerts_->addStretch();
    static_cast<BadgeTab*>(tabs_[1])->setBadge(shown);
}
