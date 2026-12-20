#include "scan_page.h"
#include "agent_controller.h"
#include "crosscheck.h"
#include "port_view.h"
#include "nmap_parser.h"
#include "port_info.h"
#include "tool_jobs.h"
#include <QComboBox>
#include <QLineEdit>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QTableWidget>
#include "table_slider.h"
#include "status_clear.h"
#include <QMessageBox>
#include "ssh_controller.h"
#include "ssh_actions.h"
#include <QHeaderView>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QDialog>
#include <QPainter>
#include <QPainterPath>
#include <QFontMetricsF>
#include <QMouseEvent>
#include <QToolTip>
#include <QMessageBox>
#include <QCompleter>
#include <QFontDatabase>
#include "app_font.h"
#include <cmath>
#include <functional>
#include <set>

static const QColor TCP_C("#4fd1e5"), UDP_C("#e8b84f");
static QColor sevColor(const std::string& s) { return levelColor(QString::fromStdString(s)); }
static int stateRank(const std::string& s) { return s == "open" ? 0 : s == "closed" ? 1 : 2; }
// One colour AND one badge text per state (NEXT_TASK_9): colour is never the only difference.
static QColor kindColor(cc::PortKind k) {
    switch (k) { case cc::PortKind::OpenProgram: case cc::PortKind::OpenProgramUnnamed: return QColor("#4fd1a5"); case cc::PortKind::AllowedNothing: case cc::PortKind::AllowedClosed: case cc::PortKind::AllowedLocalOnly: return QColor("#e8b84f");
        case cc::PortKind::BlockedProgram: return QColor("#ff8a4f"); case cc::PortKind::Protected: return QColor("#6c9edf"); case cc::PortKind::Unreported: return QColor("#ff6b6b"); case cc::PortKind::OpenNoAgentInfo: return QColor("#a6ccf7"); case cc::PortKind::BlockedNothing: return QColor("#748599"); }
    return QColor("#748599");
}
static const std::set<std::pair<std::string, int>>& scannedPorts() { return cc::OrgService::nmapScannedPorts(); }   // the ports nmap --top-ports 100 probes

// ---------------------------------------------------------------- port map
PortMapWidget::PortMapWidget(QWidget* p) : QWidget(p) { setMinimumHeight(640); setMouseTracking(true); }          // a still picture: no timer, repainted only when the data changes
void PortMapWidget::setTarget(const QString& n, const QString& ip, int r, bool has) { name_ = n; ip_ = ip; risk_ = r; hasTarget_ = has; update(); }
void PortMapWidget::setPorts(const std::vector<cc::ShownPort>& p) { ports_ = p; update(); }
static QFont monoFont(int px, double spacingEm) { QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont); f.setPixelSize(px); f.setLetterSpacing(QFont::AbsoluteSpacing, spacingEm * px); return f; }
static QColor lineColour(const cc::PortView& v, const cc::PortRow& r) {          // open: by severity as the preview (H red, M yellow, L green); every other state keeps its own colour
    const bool open = v.kind == cc::PortKind::OpenProgram || v.kind == cc::PortKind::OpenProgramUnnamed || v.kind == cc::PortKind::OpenNoAgentInfo;
    if (open) return r.severity == "High" ? QColor("#ff6b78") : r.severity == "Medium" ? QColor("#ffb02e") : QColor("#3de08a"); return kindColor(v.kind); }
static QString legendBadge(cc::PortKind k) { for (auto& e : cc::legendEntries()) if (e.kind == k) return QString::fromUtf8(e.badge.c_str()); return QString::fromUtf8(cc::badgeText(k)); }
// the card (as the preview .stg): 16 px radius, 1 px border, dark radial background, header line, ring in the middle, TCP ports left, UDP ports right, footer line
QRectF PortMapWidget::cardRect() const { return QRectF(0.5, 0.5, width() - 1, qMax(480, height() - legendH()) - 1); }
int PortMapWidget::legendH() const {
    QFont f = appfont::font(10, 400); QFontMetrics fm(f); const auto entries = cc::legendEntries(); const qreal maxW = qMax<qreal>(200, width()); int rows = 1; qreal x = 0;
    for (auto& e : entries) { const qreal w = fm.horizontalAdvance(QString::fromUtf8(e.badge.c_str())) + 12 + fm.horizontalAdvance(QString::fromUtf8(e.meaning.c_str())) + 29; if (x > 0 && x + w > maxW) { rows++; x = 0; } x += w; }
    return 14 + rows * 22; }
void PortMapWidget::layoutNodes() {
    nodes_.clear(); const QRectF card = cardRect(); const QPointF c(card.center().x(), card.top() + 262);
    for (const char* proto : {"tcp", "udp"}) {
        std::vector<cc::ShownPort> side; for (auto& p : ports_) if (p.row.proto == proto) side.push_back(p);
        if (side.size() > 8) side.resize(8);
        const bool left = std::string(proto) == "tcp"; const int n = int(side.size()); const double step = n > 1 ? qMin(125.0, 375.0 / (n - 1)) : 0, mid = n > 1 ? c.y() - 9.5 : c.y();
        for (int i = 0; i < n; i++) { const double y = mid + (i - (n - 1) / 2.0) * step, dx = left ? card.left() + 174 : card.right() - 174;
            nodes_.push_back({QRectF(left ? dx - 190 : dx - 8, y - 22, 198, 44), side[i], QPointF(dx, y)}); }
    }
}
void PortMapWidget::paintEvent(QPaintEvent*) {
    layoutNodes(); QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::TextAntialiasing);
    const QRectF card = cardRect(); const QPointF c(card.center().x(), card.top() + 262);
    // card background
    { QPainterPath cp; cp.addRoundedRect(card, 16, 16); p.setClipPath(cp); QRadialGradient bg(QPointF(card.center().x(), card.top() + card.height() * 0.45), qMax(card.width(), card.height()) * 0.68); bg.setColorAt(0, QColor("#0b2236")); bg.setColorAt(0.68, QColor("#04070d")); bg.setColorAt(1, QColor("#04070d")); p.fillPath(cp, bg);
      p.setPen(QColor(10, 28, 43, 150)); for (qreal x = card.left(); x < card.right(); x += 38) p.drawLine(QPointF(x, card.top()), QPointF(x, card.bottom())); for (qreal y = card.top(); y < card.bottom(); y += 38) p.drawLine(QPointF(card.left(), y), QPointF(card.right(), y)); p.setClipping(false);
      p.setPen(QPen(QColor("#12344a"), 1)); p.setBrush(Qt::NoBrush); p.drawRoundedRect(card, 16, 16); }
    int tcpOpen = 0, tcpOther = 0, udpOpen = 0, udpOther = 0; for (auto& n : nodes_) { const bool open = n.sp.row.state == "open" && !n.sp.row.adminClosed; (n.sp.row.proto == "tcp" ? (open ? tcpOpen : tcpOther) : (open ? udpOpen : udpOther))++; }
    const bool shown = hasTarget_ && !ports_.empty(); const QFont hf = monoFont(11, 0.16); p.setFont(hf);
    p.setPen(QColor("#5b93e8")); p.drawText(QRectF(card.left() + 28, card.top() + 16, 260, 24), Qt::AlignLeft | Qt::AlignVCenter, shown ? QString("TCP · %1 open · %2 other").arg(tcpOpen).arg(tcpOther) : QString("TCP · —"));
    p.setPen(QColor("#7f95b8")); p.drawText(QRectF(card.left(), card.top() + 16, card.width(), 24), Qt::AlignHCenter | Qt::AlignVCenter, "TARGET ACQUISITION // PORT SCANNER");
    p.setPen(QColor("#ffb02e")); p.drawText(QRectF(card.right() - 288, card.top() + 16, 260, 24), Qt::AlignRight | Qt::AlignVCenter, shown ? QString("UDP · %1 open · %2 other").arg(udpOpen).arg(udpOther) : QString("UDP · —"));
    // lines from the ring to every port: open = three thin lines (a soft band) with a bright core and a dot, closed = dotted line and a hollow dot
    const double r = 68;
    for (int side = 0; side < 2; side++) {
        std::vector<const Node*> ns; for (auto& n : nodes_) if ((n.sp.row.proto == "tcp") == (side == 0)) ns.push_back(&n);
        for (size_t j = 0; j < ns.size(); j++) { const Node& n = *ns[j]; const bool left = side == 0; const double t = ns.size() > 1 ? double(j) / (ns.size() - 1) : 0.5, a = (left ? M_PI : 0.0) + (left ? 0.5 - t : t - 0.5) * 1.2;
            const bool open = n.sp.row.state == "open" && !n.sp.row.adminClosed; const QColor col = lineColour(n.sp.view, n.sp.row); const double x2 = n.dot.x(), y2 = n.dot.y(), dx = qAbs(x2 - c.x()) * 0.45 * (left ? -1 : 1);
            for (int f : open ? std::vector<int>{-1, 0, 1} : std::vector<int>{0}) { const double aa = a + f * 0.05, xa = c.x() + r * std::cos(aa), ya = c.y() + r * std::sin(aa), yb = y2 + f * 4; QPainterPath path; path.moveTo(xa, ya); path.cubicTo(xa + dx, ya, x2 - dx, yb, x2, yb);
                if (open) { QColor w = col; w.setAlphaF(f ? 0.5 : 0.95); p.setPen(QPen(w, f ? 0.7 : 1.8)); p.setBrush(Qt::NoBrush); p.drawPath(path);
                    if (!f) { QPen wp(QColor(255, 255, 255, 217), 1.4); wp.setDashPattern({3, 22}); p.setPen(wp); p.drawPath(path); } }
                else { QPen dp(QColor(col.red(), col.green(), col.blue(), 150), 1); dp.setDashPattern({2, 5}); p.setPen(dp); p.setBrush(Qt::NoBrush); p.drawPath(path); } }
            if (open) { p.setPen(Qt::NoPen); p.setBrush(col); p.drawEllipse(n.dot, 6, 6); } else { p.setPen(QPen(col, 1.6)); p.setBrush(QColor("#04070d")); p.drawEllipse(n.dot, 4.5, 4.5); } }
    }
    // the ring: glow, thin outer circle, dotted circle, six arcs, the disc
    { QRadialGradient gl(c, 140); gl.setColorAt(0, QColor(60, 110, 200, 70)); gl.setColorAt(1, QColor(60, 110, 200, 0)); p.setPen(Qt::NoPen); p.setBrush(gl); p.drawEllipse(c, 140, 140);
      p.setBrush(Qt::NoBrush); p.setPen(QPen(QColor(64, 100, 170, 46), 1)); p.drawEllipse(c, 125, 125);
      QPen dots(QColor(61, 106, 181, 210), 3.2, Qt::SolidLine, Qt::RoundCap); dots.setDashPattern({0.01, 5.2}); p.setPen(dots); p.drawEllipse(c, 110, 110);
      QPen arc(QColor(61, 106, 181), 4.2, Qt::SolidLine, Qt::RoundCap); p.setPen(arc); for (int k = 0; k < 6; k++) p.drawArc(QRectF(c.x() - 90, c.y() - 90, 180, 180), int((90 - (14 + k * 60) - 46) * 16), int(46 * 16));
      QRadialGradient dg(c, r); dg.setColorAt(0, QColor("#0a1736")); dg.setColorAt(0.62, QColor("#0d2250")); dg.setColorAt(1, QColor("#2f5aa8")); p.setBrush(dg); p.setPen(QPen(QColor("#4d86e3"), 1.6)); p.drawEllipse(c, r, r); }
    p.setPen(QColor("#7f94b8")); p.setFont(monoFont(10, 0.2)); p.drawText(QRectF(c.x() - 64, c.y() - 38, 128, 14), Qt::AlignCenter, "TARGET");
    if (hasTarget_) {
        QFont nf = appfont::font(17, 700); p.setFont(nf); p.setPen(Qt::white); p.drawText(QRectF(c.x() - 62, c.y() - 24, 124, 24), Qt::AlignCenter, QFontMetrics(nf).elidedText(name_, Qt::ElideRight, 120));
        p.setFont(monoFont(12, 0.04)); p.setPen(QColor("#b3c4de")); p.drawText(QRectF(c.x() - 64, c.y() + 2, 128, 16), Qt::AlignCenter, ip_);
        if (risk_ >= 0) { p.setFont(appfont::font(11, 400)); p.setPen(levelColor(levelFor(risk_))); p.drawText(QRectF(c.x() - 64, c.y() + 18, 128, 14), Qt::AlignCenter, QString("risk %1").arg(risk_)); }
        p.setFont(monoFont(10, 0.14)); p.setPen(QColor("#e3c36f")); p.drawText(QRectF(c.x() - 64, c.y() + 34, 128, 14), Qt::AlignCenter, scanning_ ? "SCANNING…" : hasScan() ? "CLICK TO RESCAN" : "CLICK TO SCAN");
    } else { p.setFont(appfont::font(12, 400)); p.setPen(QColor("#748599")); p.drawText(QRectF(c.x() - 56, c.y() - 20, 112, 50), Qt::AlignCenter | Qt::TextWordWrap, "Register a PC on the Users page"); }
    if (!shown) { p.setFont(monoFont(11, 0.1)); p.setPen(QColor("#6f93ad")); const QString w = scanning_ ? "SCANNING…" : "AWAITING SCAN"; p.drawText(QRectF(card.left() + 24, c.y() - 10, 170, 20), Qt::AlignRight | Qt::AlignVCenter, w); p.drawText(QRectF(card.right() - 194, c.y() - 10, 170, 20), Qt::AlignLeft | Qt::AlignVCenter, w); }
    // port labels: "TCP/23" (bold) over "TELNET · OPEN" (small, in the colour of the line); closed ports are dimmed
    for (auto& n : nodes_) {
        const bool left = n.sp.row.proto == "tcp", open = n.sp.row.state == "open" && !n.sp.row.adminClosed; const QColor col = lineColour(n.sp.view, n.sp.row); const cc::PortRow& rw = n.sp.row; const cc::PortView& v = n.sp.view;
        const QRectF tr(left ? n.dot.x() - 15 - 175 : n.dot.x() + 15, n.dot.y() - 20, 175, 40); const int al = (left ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignVCenter;
        p.setFont(appfont::font(13, 700)); p.setPen(open ? QColor("#ffffff") : QColor("#8a9bb0")); p.drawText(QRectF(tr.left(), tr.top(), tr.width(), 20), al, QString("%1/%2").arg(QString::fromStdString(rw.proto).toUpper()).arg(rw.port));
        QString svc = QString::fromStdString(v.behind.empty() || v.behind == "nothing" || v.behind == "unknown" || v.behind == "not reported" ? rw.service : v.behind).toUpper(); if (svc.isEmpty()) svc = "?";
        const QString line2 = svc + " · " + legendBadge(v.kind); p.setFont(monoFont(10, 0.08)); p.setPen(col); p.drawText(QRectF(tr.left(), tr.top() + 20, tr.width(), 16), al, QFontMetrics(p.font()).elidedText(line2, Qt::ElideLeft, int(tr.width())));
    }
    // footer: "> last scan ..." left, the nmap command right
    p.setFont(monoFont(11, 0.08)); p.setPen(QColor("#7f95b8")); const QString left = status_.isEmpty() ? (hasTarget_ ? "> idle. Pick a PC, then click the reactor" : "") : "> " + status_;
    p.drawText(QRectF(card.left() + 16, card.bottom() - 40, card.width() * 0.6, 24), Qt::AlignLeft | Qt::AlignVCenter, QFontMetrics(p.font()).elidedText(left, Qt::ElideRight, int(card.width() * 0.6)));
    if (hasTarget_ && hasScan()) p.drawText(QRectF(card.right() - 16 - card.width() * 0.4, card.bottom() - 40, card.width() * 0.4, 24), Qt::AlignRight | Qt::AlignVCenter, QString("nmap -sS -sU -Pn %1").arg(ip_));
    // legend: the states, each with its own badge text. The chip row wraps onto more lines when the window is narrow, so nothing is cut off.
    { QFont f = appfont::font(10, 700); p.setFont(f); const auto entries = cc::legendEntries(); std::vector<qreal> bws, tws; for (auto& e : entries) bws.push_back(p.fontMetrics().horizontalAdvance(QString::fromUtf8(e.badge.c_str())) + 12);
      QFont f2 = appfont::font(10, 400); p.setFont(f2); for (auto& e : entries) tws.push_back(p.fontMetrics().horizontalAdvance(QString::fromUtf8(e.meaning.c_str())));
      const qreal maxW = qMax<qreal>(200, width()); qreal x = 0, y = card.bottom() + 12;
      for (size_t i = 0; i < entries.size(); i++) { const auto& e = entries[i]; const qreal w = bws[i] + tws[i] + 29; if (x > 0 && x + w > maxW) { x = 0; y += 22; }
          const QColor kc = kindColor(e.kind); const QString b = QString::fromUtf8(e.badge.c_str()), m = QString::fromUtf8(e.meaning.c_str());
          p.setFont(f); QRectF chip(x, y, bws[i], 18); QColor bg = kc; bg.setAlpha(45); p.setPen(QPen(kc, 1)); p.setBrush(bg); p.drawRoundedRect(chip, 9, 9); p.setPen(kc); p.drawText(chip, Qt::AlignCenter, b);
          p.setFont(f2); p.setPen(QColor("#748599")); p.drawText(QRectF(x + bws[i] + 5, y, tws[i] + 4, 18), Qt::AlignVCenter | Qt::AlignLeft, m); x += w; } }
}
void PortMapWidget::mouseMoveEvent(QMouseEvent* e) {
    QPointF pos = e->position(); bool hand = hasTarget_ && QLineF(pos, ringCentre()).length() < 70;
    for (auto& n : nodes_) if (n.box.contains(pos)) {
        const cc::PortRow& r = n.sp.row; const cc::PortView& v = n.sp.view; auto info = cc::describePort(r.port, r.proto, r.service);
        int pts = v.countsForRisk ? cc::portWeight(r.severity == "High" ? cc::Sev::High : r.severity == "Medium" ? cc::Sev::Medium : cc::Sev::Low) : 0;
        QString tip = QString("<b>%1/%2 %3</b><br><b>%4</b><br>Firewall: %5<br>Behind it: %6<br>Severity: %7<br>Risk points added: %8<br>%9<br>%10<br><i>Fix: %11</i>")
            .arg(r.port).arg(QString::fromStdString(r.proto), QString::fromStdString(r.service).toHtmlEscaped(), QString::fromStdString(v.label).toHtmlEscaped(), QString::fromStdString(v.firewall), QString::fromStdString(v.behind).toHtmlEscaped())
            .arg(QString::fromStdString(v.severityShown)).arg(pts).arg(QString::fromStdString(v.tooltip).toHtmlEscaped(), QString::fromStdString(info.description).toHtmlEscaped(), QString::fromStdString(info.fix).toHtmlEscaped());
        QToolTip::showText(e->globalPosition().toPoint(), "<div style='width:320px'>" + tip + "</div>", this); setCursor(Qt::ArrowCursor); return;
    }
    QToolTip::hideText(); setCursor(hand ? Qt::PointingHandCursor : Qt::ArrowCursor);
}
void PortMapWidget::mousePressEvent(QMouseEvent* e) { if (hasTarget_ && !scanning_ && QLineF(e->position(), ringCentre()).length() < 70) emit circleClicked(); }

// ---------------------------------------------------------------- page
ScanPage::ScanPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx), runner_(new cc::ToolRunner(this)) {
    auto* l = new QVBoxLayout(this); l->setContentsMargins(28, 24, 28, 24);
    auto* t = new QLabel("Network Scan"); t->setObjectName("pageTitle"); l->addWidget(t);
    auto* sub = new QLabel("Shows what is visible from the network (a firewall on the PC can hide ports). Only registered private-IP PCs can be scanned."); sub->setProperty("muted", true); sub->setWordWrap(true); l->addWidget(sub);
    auto* row = new QHBoxLayout; target_ = new QComboBox; target_->setEditable(true); target_->lineEdit()->setMaxLength(64); target_->setInsertPolicy(QComboBox::NoInsert); target_->setMinimumWidth(280); target_->lineEdit()->setPlaceholderText("Pick a PC or type its name / IP");
    scan_ = new QPushButton("Scan"); scan_->setProperty("primary", true); cancel_ = new QPushButton("Cancel"); cancel_->setEnabled(false);
    row->addWidget(new QLabel("Target")); row->addWidget(target_); row->addWidget(scan_); row->addWidget(cancel_); row->addStretch(); l->addLayout(row);
    bar_ = new QProgressBar; bar_->setRange(0, 100); bar_->setTextVisible(true); bar_->setFixedHeight(16); bar_->hide(); l->addWidget(bar_);
    status_ = new QLabel; status_->setProperty("muted", true); status_->setWordWrap(true); l->addWidget(status_);
    // The result of the last Close / Reopen / Stop action lives in its own line: a scan (progress, finished, failed) never overwrites it.
    result_ = new QLabel; result_->setObjectName("actionResult"); result_->setWordWrap(true); result_->setTextInteractionFlags(Qt::TextSelectableByMouse); result_->hide(); l->addWidget(result_); new StatusAutoClear(this, result_, true);
    note_ = new QLabel("Updated from the last action, not rescanned. Press Scan to verify."); note_->setObjectName("notRescannedLabel"); note_->setProperty("muted", true); note_->hide(); l->addWidget(note_);
    empty_ = new QLabel("No scan in this session yet. Pick a PC and press Scan."); empty_->setObjectName("noScanLabel"); empty_->setWordWrap(true); empty_->setProperty("muted", true); l->addWidget(empty_);
    cross_ = new QLabel; cross_->setWordWrap(true); cross_->setObjectName("crossLabel"); cross_->setTextInteractionFlags(Qt::TextSelectableByMouse); l->addWidget(cross_);
    map_ = new PortMapWidget; l->addWidget(map_, 1);
    hidden_ = new QLabel; hidden_->setObjectName("hiddenLabel"); hidden_->setProperty("muted", true); hidden_->setWordWrap(true); hidden_->hide();
    { auto* hr = new QHBoxLayout; hr->setContentsMargins(0, 0, 0, 0); hr->addWidget(hidden_, 1);
      manage_ = new QPushButton("Manage blocked ports…"); manage_->setObjectName("manageBlockedBtn"); manage_->setToolTip("The ports the Console blocked, including the ones the PC's own firewall hides. Each can be reopened here."); manage_->setCursor(Qt::PointingHandCursor); manage_->hide();
      connect(manage_, &QPushButton::clicked, this, &ScanPage::manageBlocked); hr->addWidget(manage_, 0, Qt::AlignTop); l->addLayout(hr); }
    table_ = new QTableWidget(0, 10); table_->setHorizontalHeaderLabels({"Type", "Port", "Service", "Firewall", "State", "Behind it", "Severity", "What it is", "Recommended fix", "Action"});
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers); table_->verticalHeader()->hide(); table_->setSelectionMode(QAbstractItemView::NoSelection); table_->setObjectName("scanTable");
    table_->setStyleSheet("QTableWidget{background:#0a0f15;border:1px solid #141e2a;gridline-color:#141e2a} QHeaderView::section{background:#0f161f;color:#748599;border:none;padding:4px 8px;text-align:left}");
    slider_ = new TableSlider(table_); slider_->setMinWidths({70, 70, 130, 100, 230, 120, 100, 300, 340, 290}); slider_->setWrapColumns({4, 7, 8}); slider_->setStretchColumns({7, 8});          // NEXT_TASK_26 A1: a slider card, no elided text
    l->addSpacing(14); l->addWidget(slider_);          // NEXT_TASK_27: 24 px between the radar/ports area and the results table
    connect(scan_, &QPushButton::clicked, this, &ScanPage::start); connect(cancel_, &QPushButton::clicked, this, &ScanPage::cancel); connect(map_, &PortMapWidget::circleClicked, this, &ScanPage::start);
    connect(target_, &QComboBox::currentIndexChanged, this, [this] { note_->hide(); result_->clear(); result_->hide(); showStored(); });
    connect(runner_, &cc::ToolRunner::outputChunk, this, [this](const QString& so) {
        double pc = cc::nmapProgressPercent(so); QString task = cc::nmapProgressTask(so);
        if (pc >= 0) { bar_->setValue((int)pc); map_->setStatus(QString("%1  %2%").arg(task.isEmpty() ? "Scanning" : task).arg((int)pc)); } else map_->setStatus("Resolving target and probing ports…"); });
    connect(runner_, &cc::ToolRunner::failedToStart, this, [this](const QString& m) { if (scanning_) { ctx_.org->scanFailed(scanning_, m.toStdString(), false); scanning_ = 0; } map_->setScanning(false, m); status_->setText(m); scan_->setEnabled(true); cancel_->setEnabled(false); bar_->hide(); emit ctx_.bus->changed(); });
    connect(runner_, &cc::ToolRunner::finished, this, &ScanPage::onFinished);
    connect(ctx.bus, &DataBus::changed, this, &ScanPage::refresh); connect(ctx.bus, &DataBus::openScan, this, &ScanPage::selectUser);
    connect(ctx.ssh, &SshController::finished, this, [this](long long uid, const QString& a, bool ok, const QString& msg, bool) { onSshDone(uid, a, ok, msg); });
    if (ctx.agentCtl) connect(ctx.agentCtl, &AgentController::finished, this, [this](long long uid, const QString& cmd, bool ok, const QString& msg) { onAgentDone(uid, cmd, ok, msg); });
    refresh();
}
long long ScanPage::currentUser() const {
    QString txt = target_->currentText().trimmed(); int i = target_->findText(txt, Qt::MatchFixedString);
    if (i >= 0) return target_->itemData(i).toLongLong();
    for (auto& u : ctx_.org->users().all()) if (QString::fromStdString(u.ip) == txt || QString::fromStdString(u.name).compare(txt, Qt::CaseInsensitive) == 0) return u.id;   // typed name or IP, registered PCs only
    return 0;
}
void ScanPage::refresh() {
    if (scanning_) return;
    long long keep = currentUser(); target_->blockSignals(true); target_->clear();
    for (auto& u : ctx_.org->users().all()) target_->addItem(QString::fromStdString(u.name) + "  (" + QString::fromStdString(u.ip) + ")", (qlonglong)u.id);
    int i = target_->findData((qlonglong)keep); target_->setCurrentIndex(i); if (i < 0 && target_->count()) target_->setCurrentIndex(0);
    if (target_->count() == 0) target_->setEditText(""); target_->blockSignals(false); showStored();
}
void ScanPage::selectUser(long long id) { int i = target_->findData((qlonglong)id); if (i >= 0) target_->setCurrentIndex(i); }
void ScanPage::markScannedThisSession(long long userId) { sessionScanned_.insert(userId); showStored(); }
void ScanPage::showStored() {
    long long id = currentUser(); cc::UserRow u; bool has = id && ctx_.org->users().find(id, u);
    // NEXT_TASK_13: what is stored from an earlier run is not shown as current. Only a PC scanned during this run of the Console shows its result.
    const bool fresh = has && sessionScanned_.count(id);
    int risk = -1; if (fresh) for (auto& r : ctx_.org->risk().users) if (r.userId == id) risk = r.risk.score;
    map_->setTarget(has ? QString::fromStdString(u.name) : "", has ? QString::fromStdString(u.ip) : "", risk, has);
    cc::PortTable pt; if (fresh) pt = ctx_.org->portTable(id, scannedPorts());
    map_->setPorts(pt.shown); QString last = fresh ? QString::fromStdString(ctx_.org->users().lastScan(id)) : QString();
    map_->setStatus(last.isEmpty() ? "" : "last scan " + QString(last).replace("T", " ").remove("Z"));
    empty_->setVisible(!fresh && !scanning_);
    { const QString hl = QString::fromStdString(pt.hidden.line()); hidden_->setText(hl + (hl.isEmpty() ? "" : ". Nmap probes the 100 most common ports of each protocol.")); hidden_->setVisible(!hl.isEmpty()); manage_->setVisible(pt.hidden.blockedByConsole > 0); }
    table_->setRowCount(0);
    for (auto& sp : pt.shown) {
        const cc::PortRow& p = sp.row; const cc::PortView& v = sp.view; auto info = cc::describePort(p.port, p.proto, p.service); int r = table_->rowCount(); table_->insertRow(r);
        QStringList cells = {QString::fromStdString(p.proto).toUpper(), QString::number(p.port), p.service.empty() ? QString("-") : QString::fromStdString(p.service), QString::fromStdString(v.firewall), QString::fromStdString(v.label), QString::fromStdString(v.behind),
                             QString::fromStdString(v.severityShown), QString::fromStdString(info.description), QString::fromStdString(info.fix)};
        if (p.unreported && v.countsForRisk) cells[6] = "High - UNREPORTED";
        const QColor kc = kindColor(v.kind);
        for (int c = 0; c < cells.size(); c++) { auto* it = new QTableWidgetItem(cells[c]); it->setToolTip(QString::fromStdString(v.tooltip));
            if (c == 4) { it->setForeground(kc); QFont bf = it->font(); bf.setBold(true); it->setFont(bf); }
            else if (c == 6 && v.countsForRisk) it->setForeground(sevColor(p.severity)); else if (!v.countsForRisk) it->setForeground(QColor("#8a9bb0"));
            if (c == 6 && p.unreported && v.countsForRisk) { it->setForeground(QColor("#ff6b6b")); QFont bf = it->font(); bf.setBold(true); it->setFont(bf); it->setToolTip(QString::fromUtf8(cc::kUnreportedTooltip)); }        // red badge
            table_->setItem(r, c, it); }
        // Actions: Close port / Close port and stop program / Stop program / Reopen port. A button that cannot be used is shown disabled with the reason.
        table_->setItem(r, 9, new QTableWidgetItem(""));
        auto* cell = new QWidget; auto* hl = new QVBoxLayout(cell); hl->setContentsMargins(4, 3, 4, 3); hl->setSpacing(4); const bool busy = ctx_.ssh->busy() || pending_.waitingClose || pending_.waitingStop;
        const QString proto = QString::fromStdString(p.proto); const int port = p.port; cc::ShownPort copy = sp;
        const bool sshRow = p.port == 22 && p.proto == "tcp";
        auto add = [&](const QString& text, bool enabled, const QString& tip, std::function<void()> fn, const char* name) { if (sshRow && !enabled) return; auto* b = new QPushButton(text); b->setMinimumWidth(b->fontMetrics().horizontalAdvance(text) + 40); b->setObjectName(name); b->setEnabled(enabled); b->setToolTip(tip); if (enabled) connect(b, &QPushButton::clicked, this, fn); hl->addWidget(b); };
        if (v.canClose) add("Close port", !busy, "Block this port with a firewall rule on the PC (reversible: Reopen port).", [this, port, proto] { changePort(port, proto, false); }, "closeBtn");
        if (v.canCloseStop) add("Close port and stop the program", !busy, "Block the port, then stop " + QString::fromStdString(v.program) + " on the PC.", [this, copy] { closeAndStop(copy); }, "closeStopBtn");
        else if (!v.closeStopWhy.empty() && (v.kind == cc::PortKind::Protected || v.kind == cc::PortKind::OpenProgramUnnamed || v.kind == cc::PortKind::OpenNoAgentInfo || v.kind == cc::PortKind::Unreported))
            add("Close port and stop the program", false, QString::fromStdString(v.closeStopWhy), nullptr, "closeStopBtn");
        if (v.canStop) add("Stop program", !busy, "Stop " + QString::fromStdString(v.program) + " on the PC (the port stays blocked).", [this, copy] { stopOnly(copy); }, "stopBtn");
        else if (v.kind == cc::PortKind::BlockedProgram) add("Stop program", false, QString::fromStdString(v.stopWhy), nullptr, "stopBtn");
        if (v.canReopen) add("Reopen port", !busy, "Remove the Console's block on this port.", [this, port, proto] { changePort(port, proto, true); }, "reopenBtn");
        if (p.port == 22 && p.proto == "tcp" && !v.canReopen) { auto* lb = new QLabel("SSH is never closed or stopped."); lb->setObjectName("sshNote"); lb->setWordWrap(true); lb->setStyleSheet("color:#5d6f86"); hl->addWidget(lb); }
        table_->setCellWidget(r, 9, cell);
    }
    { QString t; if (fresh) { auto cs = ctx_.org->crossStatus(id); if (cs.known) { t = QString::fromStdString(cs.message);
            if (cs.unreported) t = "<b style='color:#ff6b6b'>" + t.toHtmlEscaped() + "</b>"; else t = t.toHtmlEscaped();
            if (!cs.localOnly.empty()) { QStringList l; for (auto& k : cs.localOnly) l << QString("%1/%2").arg(k.second).arg(QString::fromStdString(k.first)); t += "<br>Listening on the PC, not seen open by Nmap (local only or filtered, not a risk): " + l.join(", ").toHtmlEscaped(); }
            if (!cs.uncertain.empty()) t += "<br>UDP ports that Nmap could only call open|filtered are uncertain and are never counted as a mismatch."; } }
      cross_->setTextFormat(Qt::RichText); cross_->setText(t); cross_->setVisible(!t.isEmpty()); }
    for (int r = 0; r < table_->rowCount(); r++) for (int c : {7, 8}) if (auto* it = table_->item(r, c)) it->setToolTip(it->text());
    slider_->refit();
}
void ScanPage::setResult(const QString& text, bool rowsUpdated) {
    result_->setText(text); result_->setVisible(!text.isEmpty()); if (rowsUpdated) note_->show();           // the note stays until the next scan or another PC
}
// "Manage blocked ports…": every port the Console blocked on this PC (also the ones the PC's firewall hides, which have no row), each with Reopen port. Reopen goes through the same confirmation and SSH path as the table button.
void ScanPage::manageBlocked() {
    long long id = currentUser(); cc::UserRow u; if (!id || !ctx_.org->users().find(id, u)) return;
    const auto blocked = ctx_.org->users().blockedPorts(id); const auto pt = ctx_.org->portTable(id, scannedPorts()); std::set<std::pair<std::string, int>> hid(pt.hiddenBlocked.begin(), pt.hiddenBlocked.end());
    QDialog d(this); d.setObjectName("manageBlockedDialog"); d.setWindowTitle("Blocked ports on " + QString::fromStdString(u.name)); auto* dl = new QVBoxLayout(&d); d.setMinimumWidth(560);
    auto* intro = new QLabel("Ports the Console blocked on " + QString::fromStdString(u.name) + " (" + QString::fromStdString(u.ip) + "). The block stays until you press Reopen port."); intro->setWordWrap(true); dl->addWidget(intro);
    if (blocked.empty()) dl->addWidget(new QLabel("No ports are blocked by the Console."));
    for (auto& k : blocked) { auto* row = new QHBoxLayout; const bool hidden = hid.count(k) != 0;
        auto* t = new QLabel(QString("%1/%2   %3").arg(k.second).arg(QString::fromStdString(k.first), hidden ? "hidden by the PC's firewall (no row in the table)" : "shown in the table")); t->setProperty("muted", true); t->setWordWrap(true); row->addWidget(t, 1);
        auto* b = new QPushButton("Reopen port"); b->setObjectName("reopenListBtn"); b->setMinimumWidth(b->fontMetrics().horizontalAdvance("Reopen port") + 40); b->setProperty("port", k.second); b->setProperty("proto", QString::fromStdString(k.first));
        connect(b, &QPushButton::clicked, &d, [this, &d, k] { d.accept(); changePort(k.second, QString::fromStdString(k.first), true); }); row->addWidget(b); dl->addLayout(row); }
    auto* close = new QPushButton("Close"); connect(close, &QPushButton::clicked, &d, &QDialog::accept); dl->addWidget(close, 0, Qt::AlignRight);
    d.exec();
}
void ScanPage::changePort(int port, const QString& proto, bool reopen) {
    long long id = currentUser(); cc::UserRow u; if (!id || !ctx_.org->users().find(id, u)) return;
    std::string action, err; bool ok = reopen ? cc::actOpenPort(port, proto.toStdString(), action, &err) : cc::actClosePort(port, proto.toStdString(), action, &err);
    if (!ok) { setResult("Refused: " + QString::fromStdString(err)); return; }
    if (QMessageBox::question(this, reopen ? "Open port" : "Close port", QString("%1 %2/%3 on %4 (%5)?\n\nThis is done over SSH by the PC's helper with a firewall rule. The previous state is saved so you can undo it on the Permissions page.\nVerify it afterwards with a new scan.")
            .arg(reopen ? "Remove the Console's block on" : "Block", QString::number(port), proto, QString::fromStdString(u.name), QString::fromStdString(u.ip))) != QMessageBox::Yes) return;
    setResult("Working…", false); ctx_.ssh->run(id, QString::fromStdString(action), this);
}
// "Close port and stop program": ask first (naming the program and the port), block the port (safe, reversible), then ask the Agent to stop the program. Each result is shown as it really was.
void ScanPage::closeAndStop(const cc::ShownPort& sp) {
    long long id = currentUser(); cc::UserRow u; if (!id || !ctx_.org->users().find(id, u) || !ctx_.agentCtl || pending_.waitingClose || pending_.waitingStop) return;
    const cc::PortRow& r = sp.row; const QString prog = QString::fromStdString(sp.view.program), proto = QString::fromStdString(r.proto);
    std::string action, err; if (!cc::actClosePort(r.port, r.proto, action, &err)) { setResult("Refused: " + QString::fromStdString(err)); return; }
    if (QMessageBox::question(this, "Close port and stop program", QString("Stop %1 and block port %2?\n\nOn %3 (%4) the Console will block %2/%5 with a firewall rule, then ask the Agent to stop %1 (its systemd service if it has one, otherwise the process). The program is asked to stop politely; nothing is forced.\nThe SSH port, the Cyber Chowki Agent and what the Console connection depends on are refused.")
            .arg(prog, QString::number(r.port), QString::fromStdString(u.name), QString::fromStdString(u.ip), proto)) != QMessageBox::Yes) return;
    pending_ = {}; pending_.uid = id; pending_.proto = r.proto; pending_.port = r.port; pending_.program = sp.view.program; pending_.unit = sp.view.unit; pending_.waitingClose = true;
    ctx_.org->closeAndStopRequested(id, r.proto, r.port, sp.view.program); setResult("Blocking the port…"); ctx_.ssh->run(id, QString::fromStdString(action), this);
}
void ScanPage::stopOnly(const cc::ShownPort& sp) {
    long long id = currentUser(); cc::UserRow u; if (!id || !ctx_.org->users().find(id, u) || !ctx_.agentCtl || pending_.waitingClose || pending_.waitingStop) return;
    const cc::PortRow& r = sp.row; const QString prog = QString::fromStdString(sp.view.program);
    if (QMessageBox::question(this, "Stop program", QString("Stop %1 on %2 (%3)?\n\nIt is listening on %4/%5, which the Console already blocked. The Agent stops its systemd service if it has one, otherwise the process (asked politely, never forced).")
            .arg(prog, QString::fromStdString(u.name), QString::fromStdString(u.ip), QString::number(r.port), QString::fromStdString(r.proto))) != QMessageBox::Yes) return;
    pending_ = {}; pending_.uid = id; pending_.proto = r.proto; pending_.port = r.port; pending_.program = sp.view.program; pending_.unit = sp.view.unit; pending_.waitingStop = true;
    QString e; setResult("Asking the Agent to stop " + prog + "…");
    if (!ctx_.agentCtl->run(id, "stop_program", {{"proto", r.proto}, {"port", r.port}, {"expect", sp.view.program}}, 0, false, &e)) { setResult("Not stopped: " + e); pending_ = {}; }
}
void ScanPage::onSshDone(long long uid, const QString& a, bool ok, const QString& msg) {
    if (a.startsWith("rollback ")) {          // NEXT_TASK_26 5: Undo (from Permissions > Changes made from this Console) of a port change: the picture is the old scan, say so like after Close
        const QString cid = a.mid(9).trimmed(); bool portChange = false; for (auto& c : ctx_.org->changes(uid)) if (QString::fromStdString(c.changeId) == cid && (c.action.rfind("close_port", 0) == 0 || c.action.rfind("open_port", 0) == 0)) portChange = true;
        if (portChange && ok) { setResult("Undone: " + msg, true); if (ctx_.agentCtl) ctx_.agentCtl->refreshReport(uid); emit ctx_.bus->changed(); } return; }
    if (!a.startsWith("close_port") && !a.startsWith("open_port")) return;
    const bool mine = pending_.waitingClose && pending_.uid == uid;
    if (mine) { pending_.waitingClose = false;
        if (!ok) { ctx_.org->closeAndStopAborted(uid, pending_.proto, pending_.port, pending_.program, "The port could not be blocked: " + msg.toStdString()); setResult("Not changed: " + msg + " The program was NOT stopped."); pending_ = {}; emit ctx_.bus->changed(); return; }
        pending_.waitingStop = true; setResult(msg + " Now asking the Agent to stop " + QString::fromStdString(pending_.program) + "…", true); QString e;
        if (!ctx_.agentCtl->run(uid, "stop_program", {{"proto", pending_.proto}, {"port", pending_.port}, {"expect", pending_.program}}, 0, false, &e)) {
            ctx_.org->closeAndStopAborted(uid, pending_.proto, pending_.port, pending_.program, "The port is blocked, but the Agent could not be asked: " + e.toStdString());
            setResult("Port blocked, but the program was NOT stopped: " + e, true); pending_ = {}; }
        emit ctx_.bus->changed(); return; }
    setResult((ok ? "" : "Not changed: ") + msg, ok); if (ok && ctx_.agentCtl) ctx_.agentCtl->refreshReport(uid); emit ctx_.bus->changed();         // a fresh Agent list shows whether a program still listens behind the port
}
void ScanPage::onAgentDone(long long uid, const QString& cmd, bool ok, const QString& msg) {
    if (cmd != "stop_program" || !pending_.waitingStop || pending_.uid != uid) return;
    const QString prog = QString::fromStdString(pending_.program); pending_ = {};
    setResult(ok ? "Stopped: " + msg + " (the port is blocked as well). Verify with a new scan." : "NOT stopped: " + msg + " The port stays blocked.", true);          // the port is blocked in both cases: the row changed
    if (ctx_.agentCtl) ctx_.agentCtl->refreshReport(uid); emit ctx_.bus->changed();
}
void ScanPage::start() {
    if (scanning_ || runner_->running()) return;
    long long id = currentUser(); cc::UserRow u;
    if (!id || !ctx_.org->users().find(id, u)) { status_->setText("Pick a registered PC first (name or IP of a registered PC)."); return; }
    cc::ToolJob job; std::string err;
    if (!cc::buildNmapJob(u.ip, job, &err)) { status_->setText(QString::fromStdString(err)); return; }      // validates the private IP again
    ctx_.org->scanStarted(id); scanning_ = id; status_->clear(); note_->hide(); empty_->hide();        // the result of the last action stays: only the note goes (a scan is about to replace what it described) bar_->setValue(0); bar_->show(); scan_->setEnabled(false); cancel_->setEnabled(true); target_->setEnabled(false);
    map_->setScanning(true, "Resolving target…");
    if (!runner_->start(job, 900)) { scanning_ = 0; scan_->setEnabled(true); }
}
void ScanPage::cancel() { map_->setStatus("Cancelling…"); runner_->cancel(); }
void ScanPage::onFinished(int code, bool crashed, bool cancelled, bool timedOut, const QString& out, const QString& err) {
    long long id = scanning_; scanning_ = 0; bar_->hide(); scan_->setEnabled(true); cancel_->setEnabled(false); target_->setEnabled(true);
    cc::ScanResult r; std::string reason;
    map_->setScanning(false, "Parsing XML…");
    if (id && cc::interpretNmapRun(code, crashed, cancelled, timedOut, out, err, r, reason)) {
        ctx_.org->scanFinished(id, r.ports, r.extraFiltered, r.extraClosed); sessionScanned_.insert(id); if (ctx_.agentCtl) ctx_.agentCtl->crossCheckAfterScan(id); else ctx_.org->crossCheck(id);        // compare with the Agent's own list of listening sockets
        status_->setText(QString::fromStdString("Scan finished. " + cc::summarizeScan(r))); map_->setStatus("");
    } else if (id) { ctx_.org->scanFailed(id, reason, cancelled); status_->setText(QString::fromStdString("Scan did not complete: " + reason)); map_->setStatus(""); }
    emit ctx_.bus->changed(); showStored();
}
