#include "risk_page.h"
#include "widgets.h"
#include "crosscheck.h"
#include "charts.h"
#include "app_font.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QLabel>
#include <QFrame>
#include <QPushButton>
#include <QPainter>
#include <QPainterPath>
#include <QMouseEvent>
#include <algorithm>
#include <cmath>

// NEXT_TASK_20: Risk Analysis as in the preview (.rz panel with four .rzg cards). The chart and the ring are painted here; they repaint only when the data changes (no timer).
static const char* GLASS = "QFrame#rzg{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 rgba(75,130,231,18),stop:1 rgba(255,255,255,4));border:1px solid rgba(109,143,202,41);border-radius:18px}";
static QString pillCss(const QString& lvl) {
    const bool h = lvl == "High", m = lvl == "Medium";
    return QString("background:%1;color:%2;border-radius:7px;padding:3px 10px;font-family:'Sora SemiBold';font-size:11px").arg(h ? "rgba(255,92,108,41)" : m ? "rgba(255,180,84,41)" : "rgba(74,222,128,38)", h ? "#ff8794" : m ? "#ffc277" : "#6baaea"); }
static QLabel* pill(const QString& lvl, const QString& text = QString()) { auto* l = new QLabel(text.isEmpty() ? lvl : text); l->setStyleSheet(pillCss(lvl)); l->setAlignment(Qt::AlignCenter); l->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed); l->setObjectName("statusBadge"); fitBadge(l); return l; }
static QLabel* txt(const QString& t, int px, const QString& colour, const char* family = "Sora", bool wrap = false) { auto* l = new QLabel(t); l->setStyleSheet(QString("color:%1;font-family:'%2';font-size:%3px;background:transparent").arg(colour, family).arg(px)); l->setWordWrap(wrap); return l; }

// ---- the activity chart (.rz svg viewBox 640 x 250): grid 0..100, curve coloured by height, area, dashed SAFE LEVEL line, end dot
class RiskChart : public QWidget {
public:
    explicit RiskChart(QWidget* p = nullptr) : QWidget(p) { setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred); }
    void setData(const QVector<double>& v, double safe) { v_ = v; safe_ = safe; update(); }
    bool hasHeightForWidth() const override { return true; } int heightForWidth(int w) const override { return int(250.0 * w / 640.0); }
    QSize sizeHint() const override { return QSize(640, 250); }
    QSize minimumSizeHint() const override { return QSize(300, 117); }
    int paintCount() const { return paints_; }
protected:
    void paintEvent(QPaintEvent*) override {
        paints_++; QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::TextAntialiasing); const double k = width() / 640.0; p.scale(k, k);
        auto Y = [](double v) { return 206 - v * 1.88; };
        p.setFont(appfont::font(11, 400)); for (int v : {0, 25, 50, 75, 100}) { p.setPen(QColor(75, 130, 231, 20)); p.drawLine(QPointF(44, Y(v)), QPointF(620, Y(v))); p.setPen(QColor("#7e92b4")); p.drawText(QRectF(0, Y(v) - 8, 34, 16), Qt::AlignRight | Qt::AlignVCenter, QString::number(v)); }
        QVector<double> v = v_; if (v.isEmpty()) { p.setPen(QColor("#7e92b4")); p.drawText(QRectF(44, 60, 576, 100), Qt::AlignCenter, "No history yet. Register a PC and run a scan."); } else if (v.size() == 1) v.push_back(v[0]);
        QLinearGradient st(0, 18, 0, 206); st.setColorAt(0, QColor("#ff4d5a")); st.setColorAt(.5, QColor("#a855f7")); st.setColorAt(.69, QColor("#7c3aed")); st.setColorAt(.71, QColor("#facc15")); st.setColorAt(.85, QColor("#84cc16")); st.setColorAt(1, QColor("#10b981"));
        QLinearGradient fl(0, 18, 0, 206); fl.setColorAt(0, QColor(255, 77, 90, 191)); fl.setColorAt(.35, QColor(192, 38, 211, 128)); fl.setColorAt(.69, QColor(124, 58, 237, 102)); fl.setColorAt(.71, QColor(163, 163, 26, 97)); fl.setColorAt(.85, QColor(47, 143, 78, 77)); fl.setColorAt(1, QColor(11, 61, 46, 51));
        QPainterPath line; QPointF last(620, 206);
        if (!v.isEmpty()) { const int n = v.size(); auto pt = [&](int i) { return QPointF(44 + 576.0 * i / (n - 1), Y(qBound(0.0, v[i], 100.0))); }; line.moveTo(pt(0)); for (int i = 1; i < n; i++) { const QPointF a = pt(i - 1), b = pt(i); const double m = (a.x() + b.x()) / 2; line.cubicTo(m, a.y(), m, b.y(), b.x(), b.y()); } last = pt(n - 1);
            QPainterPath area = line; area.lineTo(last.x(), 206); area.lineTo(44, 206); area.closeSubpath(); p.fillPath(area, fl); }
        p.setPen(QPen(QColor(75, 130, 231, 179), 1, Qt::CustomDashLine)); { QPen dp(QColor(75, 130, 231, 179), 1); dp.setDashPattern({5, 6}); p.setPen(dp); p.drawLine(QPointF(44, 149.6), QPointF(620, 149.6)); }
        QFont sf = appfont::font(10, 400); sf.setLetterSpacing(QFont::AbsoluteSpacing, 0.84); p.setFont(sf); p.setPen(QColor("#4b82e7")); p.drawText(QRectF(420, 130, 200, 16), Qt::AlignRight | Qt::AlignVCenter, QString("SAFE LEVEL %1").arg(int(safe_)));
        if (!v.isEmpty()) { p.setBrush(Qt::NoBrush); p.setPen(QPen(QBrush(st), 2.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.drawPath(line); p.setPen(Qt::NoPen); p.setBrush(last.y() < 149.6 ? QColor("#a855f7") : QColor("#10b981")); p.drawEllipse(last, 5, 5); }
    }
private: QVector<double> v_; double safe_ = 30; int paints_ = 0;
};
// ---- the breakdown ring (viewBox 140: r 52, width 14, round caps, 4 units gap)
class RiskRing : public QWidget {
public:
    explicit RiskRing(QWidget* p = nullptr) : QWidget(p) { setFixedSize(150, 150); }
    void setData(const QVector<double>& v, double score) { v_ = v; score_ = score; update(); }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::TextAntialiasing); const double k = 150 / 140.0; p.scale(k, k); const QPointF c(70, 70); const double R = 52, C = 2 * M_PI * R;
        p.setBrush(Qt::NoBrush); p.setPen(QPen(QColor(255, 255, 255, 18), 14)); p.drawEllipse(c, R, R);
        static const char* cols[] = {"#4b82e7", "#ff6b7a", "#e6c97a"}; double tt = 0; for (double x : v_) tt += x; double off = 0;
        if (tt > 0) for (int i = 0; i < v_.size(); i++) { const double l = v_[i] / tt * C; if (v_[i] > 0) { p.setPen(QPen(QColor(cols[i % 3]), 14, Qt::SolidLine, Qt::RoundCap)); const double a0 = off / C * 360.0, span = qMax(1.0, l - 4) / C * 360.0; p.drawArc(QRectF(c.x() - R, c.y() - R, 2 * R, 2 * R), int((90 - a0) * 16), int(-span * 16)); } off += l; }
        p.setPen(Qt::white); p.setFont(appfont::font(26, 700)); p.drawText(QRectF(0, 40, 140, 36), Qt::AlignCenter, QString::number(int(std::round(score_)))); p.setPen(QColor("#7e92b4")); p.setFont(appfont::font(10, 400)); p.drawText(QRectF(0, 78, 140, 14), Qt::AlignCenter, "of 100");
    }
private: QVector<double> v_; double score_ = 0;
};
// a clickable row of "Live Now"
class RiskRow : public QFrame { public: std::function<void()> onClick; using QFrame::QFrame; protected: void mousePressEvent(QMouseEvent* e) override { if (e->button() == Qt::LeftButton && onClick) onClick(); } };

static QFrame* glass() { auto* f = new QFrame; f->setObjectName("rzg"); f->setStyleSheet(GLASS); return f; }
RiskPage::RiskPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* l = new QVBoxLayout(this); l->setContentsMargins(20, 66, 20, 20);
    auto* title = new QLabel("Risk Analysis"); title->setObjectName("pageTitle"); title->hide(); l->addWidget(title); l->addSpacing(6);          // the preview has no heading above the panel
    auto* panel = new QFrame; panel->setObjectName("rzPanel"); panel->setStyleSheet("QFrame#rzPanel{background:qradialgradient(cx:0.25,cy:0,radius:1.1,fx:0.25,fy:0,stop:0 #0a1120,stop:0.62 #070d0f,stop:1 #05090a);border:1px solid #1c263b;border-radius:22px}");
    auto* g = new QGridLayout(panel); g->setContentsMargins(16, 16, 16, 16); g->setHorizontalSpacing(14); g->setVerticalSpacing(24); g->setColumnStretch(0, 2); g->setColumnStretch(1, 1);
    // Risk Activity
    auto* c1 = glass(); auto* v1 = new QVBoxLayout(c1); v1->setContentsMargins(18, 16, 18, 16); v1->setSpacing(6);
    auto* h1 = new QHBoxLayout; auto* h1l = new QVBoxLayout; h1l->setSpacing(2); h1l->addWidget(txt("Risk Activity", 15, "#ffffff", "Sora SemiBold")); h1l->addWidget(txt("Live risk score · rises with open ports, falls as you close them", 12, "#7e92b4")); h1->addLayout(h1l, 1);
    auto* h1r = new QVBoxLayout; h1r->setSpacing(0); scoreBig_ = txt("0", 28, "#a855f7", "Sora"); scoreBig_->setAlignment(Qt::AlignRight); scoreBig_->setStyleSheet(scoreBig_->styleSheet() + ";font-weight:bold"); scoreLbl_ = txt("", 12, "#a855f7"); scoreLbl_->setAlignment(Qt::AlignRight); h1r->addWidget(scoreBig_); h1r->addWidget(scoreLbl_); h1->addLayout(h1r); v1->addLayout(h1);
    chart_ = new RiskChart; chart_->setObjectName("wrap"); v1->addWidget(chart_);
    auto* lg = new QHBoxLayout; lg->setSpacing(14); for (auto [t, a, b] : {std::tuple<QString, QString, QString>{"Above safe level (open ports / problems)", "#ff4d5a", "#a855f7"}, {"Safe zone", "#facc15", "#10b981"}}) { auto* dot = new QLabel; dot->setFixedSize(9, 9); dot->setStyleSheet(QString("background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 %1,stop:1 %2);border-radius:4px").arg(a, b)); lg->addWidget(dot); lg->addSpacing(-8); lg->addWidget(txt(t, 12, "#aab2cc")); } lg->addStretch(); v1->addLayout(lg); v1->addStretch();
    g->addWidget(c1, 0, 0);
    // Top Risk Factors
    auto* c2 = glass(); auto* v2 = new QVBoxLayout(c2); v2->setContentsMargins(18, 16, 18, 16); v2->setSpacing(2); v2->addWidget(txt("Top Risk Factors", 15, "#ffffff", "Sora SemiBold")); factSub_ = txt("", 12, "#7e92b4"); v2->addWidget(factSub_); v2->addSpacing(8);
    auto* fw = new QWidget; fw->setObjectName("wrap"); factors_ = new QVBoxLayout(fw); factors_->setContentsMargins(0, 0, 0, 0); factors_->setSpacing(4); v2->addWidget(fw); v2->addStretch(); g->addWidget(c2, 0, 1);
    // Live Now
    auto* c3 = glass(); auto* v3 = new QVBoxLayout(c3); v3->setContentsMargins(18, 16, 18, 12); v3->setSpacing(0);
    auto* h3 = new QHBoxLayout; auto* ln = txt("Live Now <span style='color:#4ade80;font-size:9px'>●</span>", 15, "#ffffff", "Sora SemiBold"); ln->setTextFormat(Qt::RichText); h3->addWidget(ln); h3->addStretch();
    sort_ = new QPushButton("Sort: Risk"); sort_->setCursor(Qt::PointingHandCursor); sort_->setStyleSheet("QPushButton{background:rgba(255,255,255,26);border:1px solid rgba(255,255,255,46);color:#fff;border-radius:10px;padding:8px 14px} QPushButton:hover{background:rgba(255,255,255,51)}"); h3->addWidget(sort_); v3->addLayout(h3); v3->addSpacing(8);
    auto* hdr = new QFrame; hdr->setObjectName("rzHead"); hdr->setStyleSheet("QFrame#rzHead{background:transparent;border-bottom:1px solid rgba(255,255,255,20)}"); auto* hl = new QHBoxLayout(hdr); hl->setContentsMargins(6, 8, 6, 8); hl->setSpacing(8);
    auto cell = [](QBoxLayout* b, QWidget* w, int width, int stretch = 0) { if (width) w->setFixedWidth(width); b->addWidget(w, stretch); };
    cell(hl, txt("PC", 13, "#7e92b4", "Sora Medium"), 0, 3); cell(hl, txt("Group", 13, "#7e92b4", "Sora Medium"), 64); cell(hl, txt("Risk", 13, "#7e92b4", "Sora Medium"), 0, 3); cell(hl, txt("Ports", 13, "#7e92b4", "Sora Medium"), 46); cell(hl, txt("Alerts", 13, "#7e92b4", "Sora Medium"), 46); cell(hl, txt("Level", 13, "#7e92b4", "Sora Medium"), 78); hl->addSpacing(24); v3->addWidget(hdr);
    auto* rw = new QWidget; rw->setObjectName("wrap"); rows_ = new QVBoxLayout(rw); rows_->setContentsMargins(0, 0, 0, 0); rows_->setSpacing(0); v3->addWidget(rw); v3->addStretch(); g->addWidget(c3, 1, 0);
    // Risk Breakdown
    auto* c4 = glass(); auto* v4 = new QVBoxLayout(c4); v4->setContentsMargins(18, 16, 18, 16); v4->setSpacing(2); v4->addWidget(txt("Risk Breakdown", 15, "#ffffff", "Sora SemiBold")); v4->addWidget(txt("Where the points come from", 12, "#7e92b4")); v4->addSpacing(8);
    ring_ = new RiskRing; ring_->setObjectName("wrap"); v4->addWidget(ring_, 0, Qt::AlignHCenter); v4->addSpacing(8); auto* lw = new QWidget; lw->setObjectName("wrap"); legend_ = new QVBoxLayout(lw); legend_->setContentsMargins(0, 0, 0, 0); legend_->setSpacing(0); v4->addWidget(lw); v4->addStretch(); g->addWidget(c4, 1, 1);
    l->addWidget(panel); l->addStretch(1);
    connect(sort_, &QPushButton::clicked, this, [this] { byRisk_ = !byRisk_; sort_->setText(byRisk_ ? "Sort: Risk" : "Sort: Name"); refresh(); });
    connect(ctx.bus, &DataBus::changed, this, &RiskPage::refresh); refresh();
}
void RiskPage::refresh() {
    auto risk = ctx_.org->risk(); auto hist = cc::riskHistory(ctx_.org->database());
    QVector<double> hv; for (auto& h : hist) hv.push_back(h.score); static_cast<RiskChart*>(chart_)->setData(hv, 30);
    const bool above = risk.orgScore > 30; const QString col = above ? "#a855f7" : "#4ade80";
    scoreBig_->setText(QString::number(int(std::round(risk.orgScore)))); scoreBig_->setStyleSheet(QString("color:%1;font-family:'Sora';font-size:28px;font-weight:bold;background:transparent").arg(col));
    scoreLbl_->setText(above ? "ABOVE SAFE LEVEL" : "within safe level"); scoreLbl_->setStyleSheet(QString("color:%1;font-family:'Sora';font-size:12px;background:transparent").arg(col));
    // Top Risk Factors
    auto clear = [](QLayout* l) { while (auto* it = l->takeAt(0)) { if (auto* w = it->widget()) w->deleteLater(); delete it; } };
    clear(factors_); std::vector<std::pair<std::string, int>> f(risk.factors.begin(), risk.factors.end()); std::sort(f.begin(), f.end(), [](auto& a, auto& b) { return a.second > b.second; });
    int total = 0; for (auto& x : f) total += x.second; factSub_->setText(QString("%1 risk points in total").arg(total));
    if (f.empty()) { auto* e = txt("No risk factors found. Run a scan to look for open ports.", 13, "#7e92b4", "Sora", true); e->setObjectName("empty"); factors_->addWidget(e); }
    for (size_t i = 0; i < f.size() && i < 5; i++) {
        const QString lvl = f[i].second >= 25 ? "High" : f[i].second >= 10 ? "Medium" : "Low"; const QColor lc = lvl == "High" ? QColor("#ff6b7a") : lvl == "Medium" ? QColor("#ffb454") : QColor("#4ade80");
        auto* row = new QFrame; row->setObjectName("wrap"); auto* rl = new QHBoxLayout(row); rl->setContentsMargins(8, 9, 8, 9); rl->setSpacing(12);
        auto* dot = new QLabel; dot->setFixedSize(10, 10); dot->setStyleSheet(QString("background:%1;border-radius:5px").arg(lc.name())); rl->addWidget(dot);
        auto* tx = new QVBoxLayout; tx->setSpacing(0); tx->addWidget(txt(QString::fromStdString(f[i].first).toHtmlEscaped(), 14, "#ffffff", "Sora SemiBold")); tx->addWidget(txt(QString("%1 pts").arg(f[i].second), 12, "#7e92b4")); rl->addLayout(tx, 1); rl->addWidget(pill(lvl)); factors_->addWidget(row);
    }
    // Live Now
    clear(rows_); auto users = risk.users; std::sort(users.begin(), users.end(), [this](auto& a, auto& b) { return byRisk_ ? a.risk.score > b.risk.score : a.name < b.name; });
    for (auto& u : users) {
        const QString lvl = QString::fromStdString(u.risk.level); const QColor lc = lvl == "High" ? QColor("#ff6b7a") : lvl == "Medium" ? QColor("#ffb454") : QColor("#4ade80"); const long long uid = u.userId; const bool open = expanded_.count(uid);
        auto* wrapW = new QWidget; wrapW->setObjectName("wrap"); auto* wv = new QVBoxLayout(wrapW); wv->setContentsMargins(0, 0, 0, 0); wv->setSpacing(0);
        auto* row = new RiskRow; row->setObjectName("rzRow"); row->setCursor(Qt::PointingHandCursor); row->setStyleSheet("QFrame#rzRow{background:transparent;border-bottom:1px solid rgba(255,255,255,13)} QFrame#rzRow:hover{background:rgba(255,255,255,10)}"); row->onClick = [this, uid] { if (!expanded_.erase(uid)) expanded_.insert(uid); refresh(); };
        auto* rl = new QHBoxLayout(row); rl->setContentsMargins(6, 10, 6, 10); rl->setSpacing(8);
        auto* pc = new QWidget; pc->setObjectName("wrap"); auto* pl = new QHBoxLayout(pc); pl->setContentsMargins(0, 0, 0, 0); pl->setSpacing(10); auto* av = new QLabel(QString::fromStdString(u.name).left(1).toUpper()); av->setFixedSize(32, 32); av->setAlignment(Qt::AlignCenter); av->setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #4b82e7,stop:1 #274c92);border-radius:16px;color:#fff;font-weight:bold"); pl->addWidget(av);
        auto* nm = new QVBoxLayout; nm->setSpacing(0); nm->addWidget(txt(QString::fromStdString(u.name).toHtmlEscaped(), 13, "#ffffff", "Sora SemiBold")); nm->addWidget(txt(QString::fromStdString(u.ip), 11, "#7e92b4")); pl->addLayout(nm); pl->addStretch(); rl->addWidget(pc, 3);
        auto* gl = txt(QString::fromStdString(u.group).toHtmlEscaped(), 13, "#d5e0f0"); gl->setFixedWidth(64); rl->addWidget(gl);
        auto* rk = new QWidget; rk->setObjectName("wrap"); auto* kl = new QHBoxLayout(rk); kl->setContentsMargins(0, 0, 0, 0); kl->setSpacing(8); auto* bar = new QFrame; bar->setFixedHeight(6); bar->setMinimumWidth(60); bar->setStyleSheet(QString("background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 %1,stop:%2 %1,stop:%3 rgba(255,255,255,20),stop:1 rgba(255,255,255,20));border-radius:3px").arg(lc.name()).arg(qBound(0.001, u.risk.score / 100.0, 0.998), 0, 'f', 3).arg(qBound(0.002, u.risk.score / 100.0 + 0.001, 0.999), 0, 'f', 3)); kl->addWidget(bar, 1); kl->addWidget(txt(QString::number(int(std::round(u.risk.score))), 13, "#ffffff", "Sora SemiBold")); rl->addWidget(rk, 3);
        auto* pt = txt(u.unreported ? QString("%1 <span style='color:#ff6b6b'>(%2 unrep.)</span>").arg(u.openPorts).arg(u.unreported) : QString::number(u.openPorts), 13, "#d5e0f0"); pt->setTextFormat(Qt::RichText); pt->setFixedWidth(46); if (u.unreported) { pt->setToolTip(QString::fromUtf8(cc::kUnreportedTooltip)); pt->setFixedWidth(88); } rl->addWidget(pt);
        auto* al = txt(QString::number(u.alerts), 13, "#d5e0f0"); al->setFixedWidth(46); rl->addWidget(al); auto* pl2 = pill(lvl); pl2->setFixedWidth(78); rl->addWidget(pl2);
        auto* ch = txt(open ? "⌃" : "⌄", 14, "#7e92b4"); ch->setFixedWidth(24); ch->setAlignment(Qt::AlignCenter); rl->addWidget(ch); wv->addWidget(row);
        if (open) { int pts = 0, mal = 0, perm = 0; for (auto& kv : u.risk.factors) { const QString k = QString::fromStdString(kv.first); if (k.contains("alert", Qt::CaseInsensitive) || k.contains("malware", Qt::CaseInsensitive)) mal += kv.second; else if (k.contains("permission", Qt::CaseInsensitive) || k.contains("ACL", Qt::CaseSensitive) || k.contains("writable", Qt::CaseInsensitive)) perm += kv.second; else pts += kv.second; }
            auto* ex = txt(QString("Open ports <b>+%1</b> · Malware alerts <b>+%2</b> · Permission findings <b>+%3</b>").arg(pts).arg(mal).arg(perm), 13, "#9eb4d9"); ex->setTextFormat(Qt::RichText); ex->setObjectName("rzExpand"); ex->setStyleSheet("color:#9eb4d9;background:rgba(75,130,231,18);border-radius:8px;padding:10px 12px;font-family:'Sora';font-size:13px"); wv->addWidget(ex); }
        rows_->addWidget(wrapW);
    }
    if (users.empty()) rows_->addWidget(txt("No PCs registered yet.", 13, "#7e92b4"));
    // Risk Breakdown
    QVector<double> d; static const char* names[] = {"Open ports", "Malware", "Permissions"}; for (const char* k : names) d.push_back(risk.breakdown.count(k) ? risk.breakdown[k] : 0); static_cast<RiskRing*>(ring_)->setData(d, risk.orgScore);
    clear(legend_); static const char* cols[] = {"#4b82e7", "#ff6b7a", "#e6c97a"};
    for (int i = 0; i < 3; i++) { auto* r = new QWidget; r->setObjectName("wrap"); auto* rl = new QHBoxLayout(r); rl->setContentsMargins(0, 5, 0, 5); auto* dot = new QLabel; dot->setFixedSize(9, 9); dot->setStyleSheet(QString("background:%1;border-radius:4px").arg(cols[i])); rl->addWidget(dot); rl->addSpacing(2); rl->addWidget(txt(names[i], 13, "#d5e0f0")); rl->addStretch(); rl->addWidget(txt(QString("%1 pts").arg(int(d[i])), 13, "#ffffff", "Sora SemiBold")); legend_->addWidget(r); }
}
