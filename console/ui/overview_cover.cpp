#include "overview_cover.h"
#include <QApplication>
#include <QElapsedTimer>
#include <QEvent>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPropertyAnimation>
#include <QTimer>
#include <QWindow>
#include <QtMath>
#include <QFontDatabase>
#include "app_font.h"
#include <QFontMetrics>
#include <QLinearGradient>
#include <QRadialGradient>
#include <algorithm>
#include <cmath>

static QString fam() { return "Sora"; }
static const int STRIP = 34;          // the curtain, when up, leaves this strip with the handle (preview .cuh)

OverviewCover::OverviewCover(QWidget* page) : QWidget(page) {
    setObjectName("overviewCover"); setFocusPolicy(Qt::StrongFocus); setMouseTracking(true); clock_.start();
    still_ = qEnvironmentVariable("CC_ANIMATION") != "1" || qEnvironmentVariable("CC_NO_ANIMATION") == "1" || qEnvironmentVariable("CYBERCHOWKI_REDUCE_MOTION") == "1"; light_ = qEnvironmentVariable("CC_LIGHT_ANIMATION") == "1";
    anim_ = new QPropertyAnimation(this, "lift", this); anim_->setDuration(400); anim_->setEasingCurve(QEasingCurve::OutCubic);
    connect(anim_, &QPropertyAnimation::finished, this, [this] { up_ = lift_ >= 1.0; emit liftedChanged(up_); evaluate(); });
    if (!still_) {          // one timer, created only when the cover may animate at all; it is STARTED only while the cover is really on screen
        timer_ = new QTimer(this); timer_->setInterval(light_ ? 125 : 80); connect(timer_, &QTimer::timeout, this, [this] { update(layerRect()); });          // dirty rectangle of the animated layer only
        inactive_ = new QTimer(this); inactive_->setSingleShot(true); inactive_->setInterval(30000); connect(inactive_, &QTimer::timeout, this, [this] { inactiveExpired_ = true; evaluate(); });
    }
    page->installEventFilter(this);
    if (window() && window() != this) window()->installEventFilter(this);
    place(); show();
}
double OverviewCover::now() const { return double(clock_.elapsed()); }
void OverviewCover::setLiveText(const QString& t) { if (t == live_) return; live_ = t; overlayDirty_ = stillDirty_ = true; update(); }
void OverviewCover::place() { if (!parentWidget()) return; const int h = parentWidget()->height(); setGeometry(0, int(-lift_ * (h - STRIP)), parentWidget()->width(), h); }
void OverviewCover::setLift(double v) { const double o = lift_; lift_ = qBound(0.0, v, 1.0); place(); if (o <= 0.0 && lift_ > 0.0) { emit liftChangedLive(); evaluate(); } if (lift_ <= 0.0 && o > 0.0) evaluate(); }
void OverviewCover::pullUp(bool animate) { anim_->stop(); if (!animate) { setLift(1); up_ = true; emit liftedChanged(true); evaluate(); return; } up_ = false; anim_->setStartValue(lift_); anim_->setEndValue(1.0); anim_->start(); }
void OverviewCover::dropDown(bool animate) { anim_->stop(); setFocus(); if (!animate) { setLift(0); up_ = false; emit liftedChanged(false); evaluate(); return; } anim_->setStartValue(lift_); anim_->setEndValue(0.0); anim_->start(); }
bool OverviewCover::animating() const { return anim_->state() == QAbstractAnimation::Running; }
bool OverviewCover::timerActive() const { return timer_ && timer_->isActive(); }
int OverviewCover::intervalMs() const { return timer_ ? timer_->interval() : 0; }
bool OverviewCover::halfResolution() const { return !light_; }
bool OverviewCover::lightMode() const { return light_; }
// the cover animates only when: it is visible (curtain down, Overview is the open page, window shown), the window is not minimised, no modal popup is open, and the window was active within the last 30 s
void OverviewCover::evaluate() {
    if (!timer_) return; QWidget* w = window(); const bool active = forcedActive_ >= 0 ? forcedActive_ == 1 : (w && w->isActiveWindow());
    if (active) { inactiveExpired_ = false; inactive_->stop(); } else if (!inactive_->isActive() && !inactiveExpired_ && isVisible()) inactive_->start();
    const bool run = isVisible() && !up_ && lift_ <= 0.0 && !anim_->state() && w && !w->isMinimized() && !modalOpen_ && !inactiveExpired_;
    if (run && !timer_->isActive()) timer_->start(); else if (!run && timer_->isActive()) timer_->stop();
}
void OverviewCover::showEvent(QShowEvent* e) { QWidget::showEvent(e); if (window() && window() != this) window()->installEventFilter(this); evaluate(); }
void OverviewCover::hideEvent(QHideEvent* e) { QWidget::hideEvent(e); evaluate(); }
bool OverviewCover::eventFilter(QObject* o, QEvent* e) {
    if (o == parentWidget() && e->type() == QEvent::Resize) { place(); bgDirty_ = overlayDirty_ = stillDirty_ = true; }
    else if (o == window() && (e->type() == QEvent::ActivationChange || e->type() == QEvent::WindowStateChange)) {
        QTimer::singleShot(0, this, [this] { modalOpen_ = QApplication::activeModalWidget() && QApplication::activeModalWidget() != window(); evaluate(); });          // a modal popup stops the timer at once
    }
    return QWidget::eventFilter(o, e);
}
void OverviewCover::resizeEvent(QResizeEvent* e) { QWidget::resizeEvent(e); bgDirty_ = overlayDirty_ = stillDirty_ = true; }
void OverviewCover::reportFrameMs(int ms) {                // rolling average of 20 frames: above 30 ms -> light mode (8 fps, one third resolution, 15 particles); back after 3 s below 15 ms
    frames_.push_back(ms); if (frames_.size() > 20) frames_.pop_front(); if (frames_.size() < 20) return; long long sum = 0; for (int f : frames_) sum += f; const double avg = sum / 20.0;
    if (!light_ && avg > 30) { light_ = true; lowMs_ = 0; if (timer_) timer_->setInterval(125); }
    else if (light_ && qEnvironmentVariable("CC_LIGHT_ANIMATION") != "1") { if (avg < 15) { lowMs_ += timer_ ? timer_->interval() : 125; if (lowMs_ >= 3000) { light_ = false; lowMs_ = 0; if (timer_) timer_->setInterval(80); } } else lowMs_ = 0; }
}
QRect OverviewCover::layerRect() const { const int S = qBound(80, int(qMin(width(), height()) * 0.22), 240); const QPoint c(width() / 2, int(height() * 0.40)); const int r = int(S * 3.0); return QRect(c.x() - r, c.y() - r, 2 * r, 2 * r).intersected(rect()); }
QRect OverviewCover::handleRect() const { return still_ ? QRect(width() / 2 - 70, height() - STRIP, 140, STRIP) : QRect(width() / 2 - 34, height() - 86, 68, 60); }

void OverviewCover::rebuildStatic() {          // grid, glow and vignette: drawn once per size
    const qreal dpr = devicePixelRatioF(); bg_ = QPixmap(size() * dpr); bg_.setDevicePixelRatio(dpr); bg_.fill(QColor("#030507")); QPainter p(&bg_); p.setRenderHint(QPainter::Antialiasing);
    QRadialGradient g1(QPointF(width() * 0.5, height() * 0.42), qMax(width(), height()) * 0.55); g1.setColorAt(0, QColor(45, 100, 190, 60)); g1.setColorAt(0.6, QColor(30, 70, 150, 16)); g1.setColorAt(1, QColor(30, 70, 150, 0)); p.fillRect(rect(), g1);
    p.setPen(QColor(90, 145, 225, 14)); for (int x = 0; x < width(); x += 54) p.drawLine(x, 0, x, height()); for (int y = 0; y < height(); y += 54) p.drawLine(0, y, width(), y);
    QRadialGradient v(QPointF(width() / 2.0, height() / 2.0), qMax(width(), height()) * 0.72); v.setColorAt(0.55, QColor(0, 0, 0, 0)); v.setColorAt(1.0, QColor(0, 0, 0, 200)); p.fillRect(rect(), v);          // vignette
    bgDirty_ = false; staticRenders_++;
}
void OverviewCover::rebuildOverlay() {          // title, pill, chips, live line, handle: text is never repainted by the timer
    const qreal dpr = devicePixelRatioF(); overlay_ = QPixmap(size() * dpr); overlay_.setDevicePixelRatio(dpr); overlay_.fill(Qt::transparent); QPainter p(&overlay_); p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::TextAntialiasing);
    const int W = width(), H = height(); int px = qBound(48, int(qMin(W * 0.12, H * 0.18)), 190);
    QFont f = appfont::font(px, 800); f.setLetterSpacing(QFont::PercentageSpacing, 95); { QFontMetrics fm(f); while (px > 40 && fm.horizontalAdvance("Chowki") > W - 60) { px -= 4; f.setPixelSize(px); fm = QFontMetrics(f); } }
    const double lh = px * 0.88, top = H * 0.40 - lh; QPainterPath all; all.addText((W - QFontMetrics(f).horizontalAdvance("Cyber")) / 2.0, top + lh - px * 0.10, f, "Cyber"); all.addText((W - QFontMetrics(f).horizontalAdvance("Chowki")) / 2.0, top + lh * 2 - px * 0.10, f, "Chowki");
    QLinearGradient g(0, top, 0, top + lh * 2); g.setColorAt(0, QColor("#ffffff")); g.setColorAt(1, QColor("#dbe7ff"));
    for (int r = 6; r >= 1; r--) { p.setPen(QPen(QColor(0, 0, 0, 24), r * 2.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(Qt::NoBrush); p.save(); p.translate(0, 2); p.drawPath(all); p.restore(); }
    p.setPen(QPen(QColor(2, 6, 14, 215), 1.0)); p.setBrush(g); p.drawPath(all);
    QFont pf = appfont::font(12, 600); pf.setLetterSpacing(QFont::AbsoluteSpacing, 3.0); p.setFont(pf);
    const QString pill = "SECURITY COMMAND CENTER"; const int pw = QFontMetrics(pf).horizontalAdvance(pill) + 36; const QRect pr(W / 2 - pw / 2, int(top - 44), pw, 28);
    p.setPen(QPen(QColor(108, 158, 223, 110), 1)); p.setBrush(QColor(20, 40, 80, 90)); p.drawRoundedRect(pr, 14, 14); p.setPen(QColor("#b4ccf4")); p.drawText(pr, Qt::AlignCenter, pill);
    const QStringList chips = {"Network Scan", "Risk Analysis", "Live Response"}; QFont cf = pf; cf.setPixelSize(11); cf.setLetterSpacing(QFont::AbsoluteSpacing, 1.8); p.setFont(cf); QFontMetrics cm(cf); int tw = 0; for (auto& c : chips) tw += cm.horizontalAdvance(c.toUpper()) + 46; tw += 14 * (chips.size() - 1);
    int x = W / 2 - tw / 2; const int cy = int(top + lh * 2 + 26); for (auto& c : chips) { const int w = cm.horizontalAdvance(c.toUpper()) + 46; const QRect r(x, cy, w, 28); p.setPen(QPen(QColor(108, 158, 223, 90), 1)); p.setBrush(QColor(15, 30, 60, 110)); p.drawRoundedRect(r, 14, 14);
        p.setPen(Qt::NoPen); p.setBrush(QColor("#6fa8ff")); p.drawEllipse(QPointF(r.left() + 16, r.center().y()), 3, 3); p.setPen(QColor("#b4ccf4")); p.drawText(r.adjusted(28, 0, 0, 0), Qt::AlignVCenter | Qt::AlignLeft, c.toUpper()); x += w + 14; }
    QFont lf = pf; lf.setPixelSize(13); lf.setLetterSpacing(QFont::AbsoluteSpacing, 0.3); lf.setWeight(QFont::Normal); p.setFont(lf); p.setPen(QColor("#9fb4d4")); p.drawText(QRect(0, cy + 44, W, 24), Qt::AlignCenter, live_);
    // the handle: a glowing arrow
    const QRect hr = handleRect(); for (int r = 5; r >= 1; r--) { p.setPen(QPen(QColor(80, 150, 255, 18 * (6 - r)), r * 3.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.drawLine(QPointF(hr.center().x() - 14, hr.center().y() + 6), QPointF(hr.center().x(), hr.center().y() - 8)); p.drawLine(QPointF(hr.center().x(), hr.center().y() - 8), QPointF(hr.center().x() + 14, hr.center().y() + 6)); }
    p.setPen(QPen(QColor("#dbe9ff"), 2.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.drawLine(QPointF(hr.center().x() - 14, hr.center().y() + 6), QPointF(hr.center().x(), hr.center().y() - 8)); p.drawLine(QPointF(hr.center().x(), hr.center().y() - 8), QPointF(hr.center().x() + 14, hr.center().y() + 6));
    QFont hf = pf; hf.setPixelSize(10); p.setFont(hf); p.setPen(QColor("#6f87ad")); p.drawText(QRect(0, hr.bottom() - 6, W, 16), Qt::AlignCenter, "PULL UP OR PRESS ENTER");
    overlayDirty_ = false;
}
static void rot(double& x, double& y, double& z, double a, double b, double c) { double t = y * cos(a) - z * sin(a); z = y * sin(a) + z * cos(a); y = t; t = x * cos(b) + z * sin(b); z = -x * sin(b) + z * cos(b); x = t; t = x * cos(c) - y * sin(c); y = x * sin(c) + y * cos(c); x = t; }
void OverviewCover::renderLayer(QImage& img, double scale, double t, int particles) {          // slow: one turn in about 60 s, glow pulse 8 s, particles drift slowly
    img.fill(Qt::transparent); QPainter p(&img); p.setRenderHint(QPainter::Antialiasing); const QRect lr = layerRect(); p.scale(scale, scale); p.translate(-lr.topLeft());
    const int S = qBound(80, int(qMin(width(), height()) * 0.22), 240); const QPointF c(width() / 2.0, height() * 0.40); const double D = 4.4;
    const double a = 0.55 + 0.18 * sin(t * 2 * M_PI / 60000.0 * 0.7), b = t * 2 * M_PI / 60000.0, c2 = t * 2 * M_PI / 150000.0; const double pulse = 0.8 + 0.2 * sin(t * 2 * M_PI / 8000.0);
    p.setCompositionMode(QPainter::CompositionMode_Plus);
    QRadialGradient gl(c, S * 2.6); gl.setColorAt(0, QColor(60, 125, 230, int(80 * pulse))); gl.setColorAt(1, QColor(30, 80, 170, 0)); p.setPen(Qt::NoPen); p.setBrush(gl); p.drawEllipse(c, S * 2.6, S * 2.6);
    struct V3 { double x, y, z; }; V3 v[8]; QPointF pt[8], mid[8]; for (int i = 0; i < 8; i++) { double x = i & 1 ? 1 : -1, y = i & 2 ? 1 : -1, z = i & 4 ? 1 : -1; rot(x, y, z, a, b, c2); v[i] = {x, y, z}; const double k = D / (D + z); pt[i] = QPointF(c.x() + x * S * k, c.y() + y * S * k); const double k2 = D / (D + z * 0.55); mid[i] = QPointF(c.x() + x * 0.55 * S * k2, c.y() + y * 0.55 * S * k2); }
    for (int i = 0; i < 8; i++) for (int bit = 1; bit < 8; bit <<= 1) if (!(i & bit)) { const int j = i | bit; const double z = (v[i].z + v[j].z) / 2; const double w = S * 0.05;
        QPen pen; pen.setCapStyle(Qt::RoundCap); pen.setColor(QColor(60, 130, 235, z > 0 ? 40 : 70)); pen.setWidthF(w * 2.6); p.setPen(pen); p.drawLine(pt[i], pt[j]); pen.setColor(QColor(110, 170, 255, z > 0 ? 120 : 230)); pen.setWidthF(w * 0.8); p.setPen(pen); p.drawLine(pt[i], pt[j]);
        p.setPen(QPen(QColor(130, 190, 255, 150), 1.2)); p.drawLine(mid[i], mid[j]); }
    p.setPen(QPen(QColor(100, 165, 245, 80), 1)); for (int i = 0; i < 8; i++) p.drawLine(pt[i], mid[i]);
    // the faceted sphere: six meridians and four parallels of a wire globe, turning with the cube
    { const QPointF sc(c.x() + S * 1.9, c.y() + S * 0.7); const double R = S * 0.62; p.setPen(QPen(QColor(120, 180, 255, 120), 1.1));
        for (int m = 0; m < 6; m++) { const double ang = b * 1.3 + m * M_PI / 6; QPainterPath path; for (int k = 0; k <= 24; k++) { const double th = k * M_PI * 2 / 24; double x = cos(th) * cos(ang) * R, z = cos(th) * sin(ang) * R, y = sin(th) * R; if (k == 0) path.moveTo(sc.x() + x, sc.y() + y); else path.lineTo(sc.x() + x, sc.y() + y); Q_UNUSED(z); } p.drawPath(path); }
        for (int l = -2; l <= 2; l++) { const double y = l * R / 3.0, rr = std::sqrt(std::max(0.0, R * R - y * y)); p.drawEllipse(QPointF(sc.x(), sc.y() + y), rr, rr * 0.28); } p.setPen(QPen(QColor(130, 190, 255, 160), 1.4)); p.setBrush(Qt::NoBrush); p.drawEllipse(sc, R, R); }
    QRadialGradient core(c, S * 0.45 * pulse); core.setColorAt(0, QColor(235, 246, 255, 220)); core.setColorAt(0.4, QColor(110, 175, 255, 110)); core.setColorAt(1, QColor(40, 100, 200, 0)); p.setPen(Qt::NoPen); p.setBrush(core); p.drawEllipse(c, S * 0.45 * pulse, S * 0.45 * pulse);
    for (int i = 0; i < particles; i++) { const double u = fmod(i * 0.6180339, 1.0), vv = fmod(i * 0.7548777, 1.0), ph = fmod(t * 0.000006 * (0.4 + u) + vv * 9, 1.0); const double x = lr.left() + u * lr.width() + sin(t * 0.0003 + i) * 8, y = lr.bottom() - lr.height() * ph; const double al = sin(ph * M_PI) * (0.3 + 0.6 * fmod(i * 0.37, 1.0));
        p.setBrush(QColor(150, 200, 255, int(255 * al))); p.drawEllipse(QPointF(x, y), 0.8 + 1.4 * vv, 0.8 + 1.4 * vv); }
}
// ---- the still cover (as the preview, no timer): one cached picture, redrawn only when the size or the live text changes
static void drawStillCube(QPainter& g, QPointF c, double S) {          // the preview's cube at t = 3200: outer, middle and inner cube, soft blue edges, connecting lines, glow
    const double t = 3200, D = 4.4, a = .55 + .18 * sin(t * .0004), b = t * .0004, c2 = t * .00016; struct P { double x, y, z; };
    P cr[8]; QPointF cp[8], mid[8], inn[8]; double kk[8];
    for (int i = 0; i < 8; i++) { double x = i & 1 ? 1 : -1, y = i & 2 ? 1 : -1, z = i & 4 ? 1 : -1; rot(x, y, z, a, b, c2); cr[i] = {x, y, z}; const double k = D / (D + z); kk[i] = k; cp[i] = QPointF(c.x() + x * S * k, c.y() + y * S * k);
        const double k2 = D / (D + z * .58), k3 = D / (D + z * .3); mid[i] = QPointF(c.x() + x * .58 * S * k2, c.y() + y * .58 * S * k2); inn[i] = QPointF(c.x() + x * .3 * S * k3, c.y() + y * .3 * S * k3); }
    g.save(); g.setRenderHint(QPainter::Antialiasing); g.setCompositionMode(QPainter::CompositionMode_Plus);
    QRadialGradient sl(c, S * 2.6); sl.setColorAt(0, QColor(60, 125, 230, int(255 * .35 * .6))); sl.setColorAt(1, QColor(30, 80, 170, 0)); g.setPen(Qt::NoPen); g.setBrush(sl); g.drawEllipse(c, S * 2.6, S * 2.6);
    struct E { int i, j; double z; }; QList<E> es; for (int i = 0; i < 8; i++) for (int bit = 1; bit < 8; bit <<= 1) if (!(i & bit)) es.push_back({i, i | bit, (cr[i].z + cr[i | bit].z) / 2});
    std::sort(es.begin(), es.end(), [](const E& p, const E& q) { return p.z > q.z; });
    for (const E& e : es) { const double w = S * .12 * (kk[e.i] + kk[e.j]) / 2; QPen pen; pen.setCapStyle(Qt::RoundCap);
        pen.setColor(QColor(60, 130, 235, int(255 * (e.z > 0 ? .12 : .22) * .6))); pen.setWidthF(w * 2.4); g.setPen(pen); g.drawLine(cp[e.i], cp[e.j]);
        pen.setColor(QColor(80, 145, 235, int(255 * (e.z > 0 ? .45 : .85) * .6))); pen.setWidthF(w); g.setPen(pen); g.drawLine(cp[e.i], cp[e.j]); }
    g.setPen(QPen(QColor(130, 190, 255, int(255 * .7 * .6)), 1.6)); for (const E& e : es) g.drawLine(mid[e.i], mid[e.j]);
    g.setPen(QPen(QColor(210, 235, 255, int(255 * .85 * .6)), 1.4)); for (const E& e : es) g.drawLine(inn[e.i], inn[e.j]);
    g.setPen(QPen(QColor(100, 165, 245, int(255 * .3 * .6)), 1)); for (int i = 0; i < 8; i++) { g.drawLine(cp[i], mid[i]); g.drawLine(mid[i], inn[i]); }
    QRadialGradient cg(c, S * .5); cg.setColorAt(0, QColor(235, 246, 255, int(255 * .9 * .6))); cg.setColorAt(.4, QColor(110, 175, 255, int(255 * .45 * .6))); cg.setColorAt(1, QColor(40, 100, 200, 0)); g.setPen(Qt::NoPen); g.setBrush(cg); g.drawEllipse(c, S * .5, S * .5);
    g.restore();
}
void OverviewCover::rebuildStill() {
    const qreal dpr = devicePixelRatioF(); const int W = width(), H = height(); stillPm_ = QPixmap(size() * dpr); stillPm_.setDevicePixelRatio(dpr); stillPm_.fill(QColor("#010204"));
    QPainter p(&stillPm_); p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::TextAntialiasing);
    const QPointF c0(W * .5, H * .38); QRadialGradient bg(c0, std::hypot(std::max(c0.x(), W - c0.x()), std::max(c0.y(), H - c0.y()))); bg.setColorAt(0, QColor("#061427")); bg.setColorAt(.42, QColor("#03080e")); bg.setColorAt(.8, QColor("#010204")); bg.setColorAt(1, QColor("#010204")); p.fillRect(rect(), bg);
    p.setPen(QColor(90, 145, 225, 14)); for (int x = 0; x < W; x += 54) p.drawLine(x, 0, x, H); for (int y = 0; y < H; y += 54) p.drawLine(0, y, W, y);
    p.setPen(Qt::NoPen); for (int i = 0; i < 60; i++) { const double u = fmod(i * .6180339, 1.0), v = fmod(i * .7548777, 1.0), al = .15 + .5 * fmod(i * .37, 1.0); p.setBrush(QColor(150, 200, 255, int(255 * al * .6))); p.drawEllipse(QPointF(u * W, v * H), .6 + 1.4 * v, .6 + 1.4 * v); }          // 60 fixed particles
    QLinearGradient fade(0, H * .48, 0, H); fade.setColorAt(0, QColor(1, 5, 10, 0)); fade.setColorAt(1, QColor(1, 5, 10, 224)); p.fillRect(QRect(0, int(H * .48), W, H - int(H * .48)), fade);
    // title "Cyber [cube] Chowki": Sora ExtraBold, 13.2 % of the width (52 to 210 px), letter spacing -0.045 em, one solid colour
    // NEXT_TASK_21: title 15 % larger, cube 1.4 times larger, chips 1.3 times larger; the group (title and chips) is centred in the cover both ways; everything scales together
    int px = qBound(52, int((window() && window() != this ? window()->width() : W) * .0817 * 1.15), 240);
    auto fontFor = [](int q) { QFont f = appfont::font(q, 800); f.setLetterSpacing(QFont::AbsoluteSpacing, -0.045 * q); return f; };
    for (; px > 40; px -= 2) { const QFontMetrics m(fontFor(px)); if (m.horizontalAdvance("Cyber") + m.horizontalAdvance("Chowki") + px * 1.9 <= W * .94) break; }
    const QFont f = fontFor(px); const QFontMetrics fm(f);
    const double gap = px * 1.9, wA = fm.horizontalAdvance("Cyber"), wB = fm.horizontalAdvance("Chowki"), x0 = (W - (wA + gap + wB)) / 2.0, capH = fm.capHeight();
    const double cpx = std::max(10.5, 13.0 * px / 113.0); QFont cf = appfont::font(int(std::round(cpx)), 600); cf.setLetterSpacing(QFont::AbsoluteSpacing, .16 * cpx); const QFontMetrics cm(cf); const QStringList chips = {"Network Scan", "Risk Analysis", "Live Response"};
    const int chH = int(std::round(cpx * 2.4)), padL = int(std::round(cpx * 4.0)), chGap = int(std::round(cpx * .8)); const double chipsGap = px * .68, G = capH + chipsGap + chH, top = H / 2.0 - G / 2.0, cy = top + capH / 2.0, base = top + capH, chY = top + capH + chipsGap + chH / 2.0;
    p.setFont(f); p.setPen(QColor("#e6eeff")); p.drawText(QPointF(x0, base), "Cyber"); p.drawText(QPointF(x0 + wA + gap, base), "Chowki");
    drawStillCube(p, QPointF(x0 + wA + gap / 2, cy), px * .56);
    int tw = 0; for (auto& c : chips) tw += cm.horizontalAdvance(c.toUpper()) + padL; tw += chGap * (chips.size() - 1); int x = W / 2 - tw / 2; p.setFont(cf); const int chipLeft = x;
    for (auto& c : chips) { const int w = cm.horizontalAdvance(c.toUpper()) + padL; const QRect r(x, int(std::round(chY - chH / 2.0)), w, chH); p.setPen(QPen(QColor(91, 147, 232, int(255 * .45)), 1)); p.setBrush(QColor(8, 18, 36, 150)); p.drawRoundedRect(QRectF(r).adjusted(.5, .5, -.5, -.5), chH / 2.0, chH / 2.0);
        p.setPen(Qt::NoPen); p.setBrush(QColor("#5b93e8")); const double dr = cpx * .31; p.drawEllipse(QPointF(r.left() + cpx * 1.1, r.center().y() + .5), dr, dr); p.setPen(QColor("#b4ccf4")); p.drawText(r.adjusted(int(cpx * 1.9), 0, 0, 0), Qt::AlignVCenter | Qt::AlignLeft, c.toUpper()); x += w + chGap; }
    groupRect_ = QRectF(std::min(x0, double(chipLeft)), top, std::max(x0 + wA + gap + wB, double(x - chGap)) - std::min(x0, double(chipLeft)), G);
    // pill "Security Command Center" and the live line
    QFont pf = appfont::font(15, 600); pf.setLetterSpacing(QFont::AbsoluteSpacing, .15); p.setFont(pf); const QString pill = "Security Command Center"; const int pw = QFontMetrics(pf).horizontalAdvance(pill) + 36; const QRect pr(W / 2 - pw / 2, H - 129 - 17, pw, 34);
    p.setPen(QPen(QColor(108, 158, 223, int(255 * .75)), 1)); p.setBrush(QColor(3, 10, 18, 184)); p.drawRoundedRect(QRectF(pr).adjusted(.5, .5, -.5, -.5), 17, 17); p.setPen(QColor("#e6f2ff")); p.drawText(pr, Qt::AlignCenter, pill);
    QFont lf = appfont::font(14, 500); p.setFont(lf); p.setPen(QColor("#bed2ea")); p.drawText(QRect(0, H - 88 - 12, W, 24), Qt::AlignCenter, live_);
    p.setPen(QPen(QColor(108, 158, 223, int(255 * .8)), 1)); p.drawLine(0, H - 1, W, H - 1);          // border-bottom of the curtain
    stillDirty_ = false; staticRenders_++;
}
void OverviewCover::paintEvent(QPaintEvent* ev) {
    if (still_) { paintCount_++; if (stillDirty_ || stillPm_.isNull()) rebuildStill(); QPainter p(this); p.drawPixmap(0, 0, stillPm_);
        const QRect hr = handleRect(); p.setRenderHint(QPainter::Antialiasing);          // the handle (.cuh): only the chevron shows; up when the curtain is down, turned down when it is up
        const QPointF m(hr.center().x(), hr.center().y() + 1); const double d = lift_ > .5 ? -1 : 1; p.setPen(QPen(QColor("#b4ceed"), 2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.drawLine(QPointF(m.x() - 7, m.y() + 3.5 * d), QPointF(m.x(), m.y() - 3.5 * d)); p.drawLine(QPointF(m.x(), m.y() - 3.5 * d), QPointF(m.x() + 7, m.y() + 3.5 * d));
        return; }
    paintCount_++; QElapsedTimer ft; ft.start(); if (bgDirty_ || bg_.isNull()) rebuildStatic(); if (overlayDirty_ || overlay_.isNull()) rebuildOverlay();
    QPainter p(this); p.setClipRegion(ev->region()); p.drawPixmap(0, 0, bg_);
    if (!still_ || true) {
        const double scale = light_ ? 1.0 / 3.0 : 0.5; const QRect lr = layerRect(); const QSize want(qMax(1, int(lr.width() * scale)), qMax(1, int(lr.height() * scale)));
        if (layer_.isNull() || layerSize_ != want) { layer_ = QImage(want, QImage::Format_ARGB32_Premultiplied); layerSize_ = want; }
        renderLayer(layer_, scale, still_ ? 12000.0 : now(), light_ ? 15 : 30);                  // the still cover draws one fixed frame
        p.setCompositionMode(QPainter::CompositionMode_Plus); p.setRenderHint(QPainter::SmoothPixmapTransform); p.drawImage(lr, layer_); p.setCompositionMode(QPainter::CompositionMode_SourceOver);
    }
    p.drawPixmap(0, 0, overlay_); lastPaintMs_ = ft.nsecsElapsed() / 1e6; if (timer_ && timer_->isActive()) reportFrameMs(int(lastPaintMs_ + 0.5));
}
// ---- drag, click and keys
void OverviewCover::mousePressEvent(QMouseEvent* e) {
    if (e->button() != Qt::LeftButton) return; dragging_ = true; dragStartY_ = e->globalPosition().toPoint().y(); dragStartLift_ = lift_; anim_->stop(); dragClock_.start(); lastLift_ = lift_; velocity_ = 0; lastMoveMs_ = 0;
}
void OverviewCover::mouseMoveEvent(QMouseEvent* e) {
    if (!dragging_) { setCursor(handleRect().contains(e->position().toPoint()) ? Qt::PointingHandCursor : Qt::ArrowCursor); return; }
    const double h = qMax(1, (parentWidget() ? parentWidget()->height() : height()) - STRIP); const double v = qBound(0.0, dragStartLift_ + (dragStartY_ - e->globalPosition().toPoint().y()) / h, 1.0);
    const qint64 t = dragClock_.elapsed(); if (t > lastMoveMs_) { velocity_ = (v - lastLift_) / double(t - lastMoveMs_); lastLift_ = v; lastMoveMs_ = t; } setLift(v);
}
void OverviewCover::mouseReleaseEvent(QMouseEvent* e) {
    if (e->button() != Qt::LeftButton || !dragging_) return; dragging_ = false; const double moved = qAbs(lift_ - dragStartLift_);
    if (moved < 0.01) { if (!up_) pullUp(true); else if (handleRect().contains(e->position().toPoint())) dropDown(true); return; }                                    // a click raises the curtain
    const bool goUp = velocity_ > 0.0008 ? true : velocity_ < -0.0008 ? false : lift_ > 0.3;      // velocity snap, else halfway
    if (goUp) pullUp(true); else dropDown(true);
}
void OverviewCover::keyPressEvent(QKeyEvent* e) { if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter || e->key() == Qt::Key_Up || e->key() == Qt::Key_Down) { if (!up_) pullUp(true); return; } QWidget::keyPressEvent(e); }

