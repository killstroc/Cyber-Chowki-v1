#include "signin_shell.h"
#include "connectivity.h"
#include "credits.h"
#include <QPushButton>
#include <QApplication>
#include <QImage>
#include <QCoreApplication>
#include <QCloseEvent>
#include <QElapsedTimer>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QSettings>
#include <QConicalGradient>
#include <QEasingCurve>
#include <QGuiApplication>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPropertyAnimation>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QStackedWidget>
#include <QTimer>
#include <QTextDocument>
#include <QVBoxLayout>
#include <QWindow>
#include <cmath>
#include "app_font.h"
#include <QVariantAnimation>
#include <algorithm>

QString SignInShell::family() { return "Sora"; }                          // the bundled font (appfont::load)
QStringList SignInShell::fontFamilies() { return {family()}; }           // ONE family on every sign-in screen
QString SignInShell::namesLine() { QStringList p; for (const char* n : credits::kShortNames) p << QString::fromUtf8(n); return p.join(QString::fromUtf8(" · ")); }
QString SignInShell::cardStyle() {
    return QStringLiteral(
    "SignInShell * { font-family: '%1'; }"
    "SignInShell QWidget { background: transparent; }"                    // nothing may cover the cube set painted by the window (the app theme paints every QWidget opaque)
    "SignInShell QLabel { background: transparent; color: #c3d3ea; font-size: 13px; }"
    "SignInShell QLabel[cap=\"true\"] { color: #c3d3ea; font-size: 12px; font-weight: 600; }"
    "SignInShell QLabel[rule=\"true\"] { font-size: 11.5px; }"
    "SignInShell QLabel[h1=\"true\"] { color: #ffffff; font-size: 20px; font-weight: 700; }"
    "SignInShell QLabel[muted=\"true\"] { color: #7e96bb; font-size: 13px; }"
    "SignInShell QLabel[ok=\"true\"] { color: #8fe6ac; font-size: 12px; }"
    "SignInShell QLabel[bad=\"true\"] { color: #f0968f; font-size: 12px; }"
    "SignInShell QLabel#banner { background: rgba(240,150,143,0.12); color: #f0968f; border: 1px solid rgba(240,150,143,0.5); border-radius: 8px; padding: 6px 10px; }"
    "SignInShell QLabel#codes { background: rgba(4,9,18,0.8); border: 1px solid rgba(109,143,202,0.28); border-radius: 10px; padding: 12px; color: #eaf0fa; font-family: 'DejaVu Sans Mono', monospace; font-size: 13px; }"
    "SignInShell QLineEdit { background: rgba(4,9,18,0.8); color: #eaf0fa; border: 1px solid rgba(109,143,202,0.28); border-radius: 10px; padding: 11px 14px; font-size: 14px; selection-background-color: #2a63b8; }"
    "SignInShell QSpinBox { background: rgba(4,9,18,0.8); color: #eaf0fa; border: 1px solid rgba(109,143,202,0.28); border-radius: 10px; padding: 8px 12px; }"
    "SignInShell QLineEdit:focus { border: 1px solid #5b98ee; background: rgba(18,34,60,0.85); }"
    "SignInShell QLineEdit::placeholder { color: #55688a; }"
    "SignInShell QPushButton { background: transparent; color: #6fb0ff; border: none; padding: 2px; font-size: 12.5px; text-decoration: underline; }"
    "SignInShell QPushButton:hover { color: #ffffff; }"
    "SignInShell QPushButton[primary=\"true\"] { color: #ffffff; border: none; text-decoration: none; border-radius: 10px; padding: 13px; font-size: 14px; font-weight: 700; background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #2a63b8,stop:1 #4a90f0); }"
    "SignInShell QPushButton[primary=\"true\"]:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #3472cc,stop:1 #5ca0ff); }"
    "SignInShell QPushButton[primary=\"true\"]:disabled { color: #8fa6c8; background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 rgba(42,99,184,0.4),stop:1 rgba(74,144,240,0.4)); }"
    "SignInShell QPushButton[danger=\"true\"] { color: #f0968f; }"
    "SignInShell QPushButton[red=\"true\"] { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #a8322b,stop:1 #e5675f); color: #ffffff; text-decoration: none; padding: 13px; font-size: 14px; font-weight: 700; border: none; }"
    "SignInShell QPushButton[link=\"true\"] { background: transparent; border: none; color: #6fb0ff; padding: 2px; text-decoration: underline; }"
    "SignInShell QPushButton[link=\"true\"]:hover { color: #ffffff; }"
    "SignInShell QPushButton[link=\"true\"]:disabled { color: #4a5f80; }"
    "SignInShell QCheckBox { color: #8fa6c8; spacing: 8px; font-size: 12px; background: transparent; }"
    "SignInShell QCheckBox::indicator { width: 15px; height: 15px; border: 1.5px solid #3d5379; border-radius: 4px; background: rgba(4,9,18,0.8); }"
    "SignInShell QCheckBox::indicator:checked { background: #4282da; border-color: #4282da; }"
    "SignInShell QScrollBar:vertical { background: transparent; width: 8px; }"
    "SignInShell QScrollBar::handle:vertical { background: #2a4a7a; border-radius: 4px; min-height: 24px; }"
    "SignInShell QScrollBar::add-line:vertical, SignInShell QScrollBar::sub-line:vertical { height: 0; }"
    "SignInShell QPlainTextEdit, SignInShell QTextBrowser { background: rgba(4,9,18,0.8); color: #b4c4de; border: 1px solid rgba(109,143,202,0.28); border-radius: 10px; }"
    "SignInShell QTabWidget::pane { border: none; } SignInShell QTabBar::tab { background: transparent; color: #5583c4; padding: 8px 14px; font-weight: 700; } SignInShell QTabBar::tab:selected { color: #ffffff; }").arg(family());
}

FitLabel::FitLabel(QWidget* parent) : QLabel(parent) { setWordWrap(false); setMinimumWidth(0); setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); }
void FitLabel::setFit(const QString& plain, const QString& html, int maxPx, int minPx) { plain_ = plain; max_ = maxPx; min_ = minPx; setText(html); refit(); }
void FitLabel::resizeEvent(QResizeEvent* e) { QLabel::resizeEvent(e); refit(); }
void FitLabel::paintEvent(QPaintEvent*) {          // painted here with the fitted size: the shell style sheet (13 px for labels) and the platform theme font cannot change it
    QPainter p(this); p.setRenderHint(QPainter::TextAntialiasing); QTextDocument doc; QFont f = font(); f.setPixelSize(cur_); doc.setDefaultFont(f); doc.setDocumentMargin(0); doc.setHtml(text());
    p.translate(0, (height() - doc.size().height()) / 2.0); doc.drawContents(&p);
}
void FitLabel::changeEvent(QEvent* e) { QLabel::changeEvent(e); if (e->type() == QEvent::FontChange && !fixing_ && !plain_.isEmpty() && font().pixelSize() != cur_) { QFont f = font(); f.setPixelSize(cur_); fixing_ = true; setFont(f); fixing_ = false; } }          // the platform theme font update must not undo the fitted size
void FitLabel::refit(int w) {
    if (plain_.isEmpty()) return; QFont f = font(); int px = max_; if (w < 0) w = width();
    for (; px > min_; px--) { f.setPixelSize(px); if (QFontMetrics(f).horizontalAdvance(plain_) <= qMax(1, w - 2)) break; }
    cur_ = px; f.setPixelSize(px); fixing_ = true; setFont(f); fixing_ = false; setMinimumHeight(int(px * 1.45)); update();
}

class TitleWidget : public QWidget {                  // the giant two-line title with the vertical gradient (transparent: the cube set shows behind it)
public:
    explicit TitleWidget(QWidget* p = nullptr) : QWidget(p) { setObjectName("bigTitle"); setAttribute(Qt::WA_TranslucentBackground); setAutoFillBackground(false); setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding); setMinimumHeight(0); }
    QFont titleFont(int px) const { QFont f = appfont::font(px, 800); f.setLetterSpacing(QFont::PercentageSpacing, 95); f.setPixelSize(px); return f; }     // letter spacing -0.05em
    int fitPx() const { int px = 230; for (; px > 40; px -= 4) { QFontMetrics m(titleFont(px)); if (m.horizontalAdvance("Chowki") <= width() - 4 && int(px * 0.86 * 2 + px * 0.14) <= height()) break; } return px; }
    void fixHeight(int w, int maxH) { int px = 230; for (; px > 40; px -= 4) { QFontMetrics m(titleFont(px)); if (m.horizontalAdvance("Chowki") <= w - 4 && int(px * 0.86 * 2 + px * 0.14) <= maxH) break; } setFixedHeight(int(px * 0.86 * 2 + px * 0.14) + 2); }
    int textHeight() const { const int px = fitPx(); return int(px * 0.86 * 2); }          // the height of the two lines (the HTML's .ttl box)
protected:
    void paintEvent(QPaintEvent*) override {          // cached: the soft shadow costs several passes, so it is drawn once per size
        const qreal dpr = devicePixelRatioF(); if (cache_.isNull() || cacheSize_ != size() || cacheDpr_ != dpr) { cacheSize_ = size(); cacheDpr_ = dpr; cache_ = QPixmap(size() * dpr); cache_.setDevicePixelRatio(dpr); cache_.fill(Qt::transparent); QPainter q(&cache_); render(q); }
        QPainter p(this); p.drawPixmap(0, 0, cache_);
    }
private:
    void render(QPainter& p) {
        p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::TextAntialiasing);
        const int px = fitPx(); const QFont f = titleFont(px); const double lh = px * 0.86; const double top = (height() - (lh * 2 + px * 0.14)) / 2.0;
        QLinearGradient g(0, top, 0, top + lh * 2); g.setColorAt(0.0, QColor("#e6eefc")); g.setColorAt(0.12, QColor("#e6eefc")); g.setColorAt(0.6, QColor("#93acd8")); g.setColorAt(1.0, QColor("#435c92"));          // App_Login.html .ttl: linear-gradient(180deg,#e6eefc 12%,#93acd8 60%,#435c92 100%)
        const char* lines[2] = {"Cyber", "Chowki"}; QPainterPath all; all.setFillRule(Qt::WindingFill);          // winding fill: where the glyph outlines overlap there is no hole
        for (int i = 0; i < 2; i++) { const double base = top + lh * (i + 1) - px * 0.10; all.addText(0, base, f, lines[i]); }
        p.setPen(Qt::NoPen);
        for (int r = 5; r >= 1; r--) { p.setPen(QPen(QColor(70, 120, 215, 8), r * 6.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(Qt::NoBrush); p.drawPath(all); }          // drop-shadow(0 0 28px rgba(70,120,215,.26)) as a few soft strokes, drawn once into the cache
        p.setPen(Qt::NoPen); p.setBrush(g); p.drawPath(all);          // plain filled text with the gradient; NO outline (it cut notches into the letters)
    }
    QPixmap cache_; QSize cacheSize_; qreal cacheDpr_ = 0;
};

class SweepLayer : public QWidget {                   // the radar sweep inside the card: a conic gradient (.layer:before / @keyframes sp), clipped to the rounded card. Pre-rendered ONCE into a pixmap; animated mode only rotates it, the still picture uses a fixed angle
public:
    explicit SweepLayer(SignInShell* s, QWidget* p) : QWidget(p), shell_(s) { setObjectName("sweepLayer"); setAttribute(Qt::WA_TransparentForMouseEvents); setAttribute(Qt::WA_TranslucentBackground); }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this); p.setRenderHint(QPainter::Antialiasing); QPainterPath clip; clip.addRoundedRect(QRectF(rect()).adjusted(1, 1, -1, -1), 25, 25); p.setClipPath(clip);
        const int d = int(std::ceil(std::hypot(width(), height()))) + 2;
        if (cache_.isNull() || cacheD_ != d) { cacheD_ = d; cache_ = QPixmap(d, d); cache_.fill(Qt::transparent); QPainter q(&cache_); QConicalGradient g(QPointF(d / 2.0, d / 2.0), 0);
            g.setColorAt(0.0, QColor(110, 170, 255, 0)); g.setColorAt(0.70, QColor(110, 170, 255, 0)); g.setColorAt(0.80, QColor(110, 170, 255, 31)); g.setColorAt(0.90, QColor(110, 170, 255, 0)); g.setColorAt(1.0, QColor(110, 170, 255, 0)); q.fillRect(cache_.rect(), g); }
        const double turn = shell_->animated() ? std::fmod(double(shell_->fxTime()) / 9000.0, 1.0) : 0.62;        // still: a pleasant fixed angle
        p.translate(width() / 2.0, height() / 2.0); p.rotate(-turn * 360.0); p.drawPixmap(-d / 2, -d / 2, cache_);
    }
private: SignInShell* shell_; QPixmap cache_; int cacheD_ = 0;
};

SignInShell::SignInShell(bool withTitle, QWidget* parent) : QDialog(parent), titled_(withTitle) {
    setProperty("ccFitted", true);                       // the shell fits itself; the generic dialog filter must leave it alone
    // a normal top-level window with Minimize, Maximize/Restore and Close (not a fixed-size dialog)
    setWindowFlags(Qt::Window | Qt::WindowTitleHint | Qt::WindowSystemMenuHint | Qt::WindowMinMaxButtonsHint | Qt::WindowCloseButtonHint); setSizeGripEnabled(false);
    setObjectName("signInShell"); setWindowTitle("Cyber Chowki: sign in"); setStyleSheet(cardStyle());
    QFont base; base.setFamilies({family()}); setFont(base);
    QSize avail = QGuiApplication::primaryScreen() ? QGuiApplication::primaryScreen()->availableGeometry().size() : QSize(1280, 800);
    if (titled_) { setMinimumSize(qMin(900, avail.width()), qMin(600, avail.height())); resize(qMin(1200, avail.width()), qMin(760, avail.height())); }
    else { setMinimumSize(qMin(480, avail.width()), qMin(560, avail.height())); resize(qMin(560, avail.width()), qMin(720, avail.height())); }
    clock_ = new QElapsedTimer; clock_->start();
    // the card: a host widget (slides in on the first show) holding the sweep layer (lowest), the scroll area with the stack, and the footer
    host_ = new QWidget(this); host_->setObjectName("cardHost"); host_->setAttribute(Qt::WA_TranslucentBackground);
    sweep_ = new SweepLayer(this, host_);
    scroll_ = new QScrollArea(host_); scroll_->setObjectName("cardScroll"); scroll_->setWidgetResizable(true); scroll_->setFrameShape(QFrame::NoFrame); scroll_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    scroll_->setAttribute(Qt::WA_TranslucentBackground); scroll_->viewport()->setAutoFillBackground(false);
    stack_ = new QStackedWidget; stack_->setObjectName("cardStack"); auto* inner = new QWidget; inner->setObjectName("cardInner"); auto* il = new QVBoxLayout(inner); il->setContentsMargins(0, 0, 4, 0); il->addStretch(1); il->addWidget(stack_); il->addSpacing(16); scroll_->setWidget(inner);          // the card content is centred vertically (App_Login.html: margin auto 0); the footer follows it
    auto* fw = new QWidget(inner); fw->setObjectName("cardFooterRow"); auto* fl = new QHBoxLayout(fw); fl->setContentsMargins(0, 8, 0, 0);
    fw->setStyleSheet("QWidget#cardFooterRow{border-top:1px solid rgba(108,158,223,0.2)}");
    il->addWidget(fw); il->addStretch(1);
    auto* dot = new QLabel("●"); dot->setStyleSheet("color:#4ade80;font-size:9px"); fl->addWidget(dot); fl->addSpacing(2); footer_ = new QLabel("Secure · TLS 1.3"); footer_->setObjectName("cardFooter"); footer_->setStyleSheet("color:#5a77a3;font-family:'DejaVu Sans Mono',monospace;font-size:10px;");
    auto* fk = new QLabel("F11: full screen"); fk->setObjectName("fullScreenHint"); fk->setStyleSheet("color:#7e96bb;font-size:10px"); fl->addWidget(footer_); fl->addStretch(1); fl->addWidget(fk);
    sweep_->lower();
    offline_ = new QLabel(cc::offlineLine(), this); offline_->setObjectName("offlineLine"); offline_->setWordWrap(true); offline_->setAlignment(Qt::AlignCenter); offline_->setStyleSheet("color:#7e96bb;font-size:11px;background:rgba(9,19,40,0.8);border:1px solid rgba(108,158,223,0.3);border-radius:8px;padding:4px 10px"); offline_->hide();
    if (titled_) {
        left_ = new QWidget(this); left_->setObjectName("leftBlock"); left_->setAttribute(Qt::WA_TranslucentBackground); auto* ll = new QVBoxLayout(left_); ll->setContentsMargins(0, 0, 0, 0); ll->setSpacing(0);
        ll->addStretch(1); title_ = new TitleWidget; ll->addWidget(title_);          // the group (title, line, credits) is centred, as .mid in App_Login.html
        auto* ln = new QLabel; ln->setFixedSize(170, 2); ln->setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #5b93e8,stop:1 transparent);border-radius:1px"); ll->addSpacing(32); ll->addWidget(ln); ll->addSpacing(26);
        auto* by = new QLabel("DEVELOPED BY"); by->setObjectName("creditBy"); by->setStyleSheet("color:#5d7fb0;font-size:11px;font-weight:600"); ll->addWidget(by); ll->addSpacing(6);
        names_ = new FitLabel; names_->setObjectName("creditNames"); const QString dim = "<span style='color:#3d5a8c'>&nbsp;&nbsp; · &nbsp;&nbsp;</span>"; QStringList parts; for (const char* n : credits::kShortNames) parts << QString::fromUtf8(n);
        names_->setFit(parts.join(QString::fromUtf8("\u00a0\u00a0 · \u00a0\u00a0")), "<span style='color:#dbe5f4;font-weight:600'>" + parts.join(dim) + "</span>", 22, 9); ll->addWidget(names_);
        auto* course = new QLabel("1st Year · Intro to Cyber Security Project"); course->setObjectName("creditCourse"); course->setStyleSheet("color:#7d90ab;font-size:14px"); ll->addSpacing(12); ll->addWidget(course);
        auto* uni = new QLabel("Air University"); uni->setObjectName("creditUni"); uni->setStyleSheet("color:#5f7190;font-size:14px"); ll->addWidget(uni); ll->addStretch(1);
    }
    anim_ = nullptr; animate_ = animationWanted();
    if (animate_) {      // the old animation: ONLY when asked for. In the default (still) mode no timer, no clock and no update() calls exist at all
        anim_ = new QTimer(this); anim_->setInterval(42);          // 24 fps target
        connect(anim_, &QTimer::timeout, this, [this] {
            if (QApplication::activeModalWidget() && QApplication::activeModalWidget() != this) return;          // paused while a modal popup is open
            update(QRect(0, 0, qMax(0, cardRect_.left()), height())); if (sweep_ && (++tickNo_ % 3) == 0) sweep_->update(); });
        inactive_ = new QTimer(this); inactive_->setSingleShot(true); inactive_->setInterval(30000); connect(inactive_, &QTimer::timeout, this, [this] { anim_->stop(); });          // paused after 30 s without the window being active
    }
    relayout(); polishTypography();
}
bool SignInShell::animationWanted() { return qEnvironmentVariable("CC_ANIMATION") == "1" || QCoreApplication::arguments().contains("--animate"); }
qint64 SignInShell::fxTime() const { return frozen_ >= 0 ? frozen_ : clock_->elapsed(); }
void SignInShell::setFxTimeForTests(qint64 ms) { frozen_ = ms; update(); if (sweep_) sweep_->update(); }
int SignInShell::frameIntervalMs() const { return anim_ ? anim_->interval() : 0; }
void SignInShell::reportFrameMs(int ms) {              // rolling average of the last 20 frames: above 35 ms -> light mode (15 fps, one third resolution, 30 particles); back below 24 ms
    frames_.push_back(ms); if (frames_.size() > 20) frames_.pop_front(); if (frames_.size() < 20) return; long long sum = 0; for (int f : frames_) sum += f; const double avg = sum / 20.0;
    if (!light_ && avg > 35) { light_ = true; if (anim_) anim_->setInterval(66); } else if (light_ && avg < 24) { light_ = false; if (anim_) anim_->setInterval(42); }
}
bool SignInShell::titleBlockVisible() const { return left_ && !left_->isHidden(); }
bool SignInShell::animating() const { return anim_ && anim_->isActive(); }
bool SignInShell::entryRunning() const { return entry_ < 1.0; }
void SignInShell::finishEntryForTests() { entry_ = 1.0; relayout(); update(); }
QRect SignInShell::cubeRegion() const { if (!titleBlockVisible()) return QRect(); const int S = int(fxScale() * 1.3); const QPoint c = titleCentre(); return QRect(c.x() - S, c.y() - S, 2 * S, 2 * S); }
QRect SignInShell::titleRect() const { if (!title_ || !titleBlockVisible()) return QRect(); const int th = static_cast<TitleWidget*>(title_)->textHeight(); const QPoint c = titleCentre(); const QRect g = title_->geometry(); const QPoint tl = left_->mapTo(const_cast<SignInShell*>(this), g.topLeft()); return QRect(tl.x(), c.y() - th / 2, g.width(), th); }
QPoint SignInShell::titleCentre() const { return title_ ? left_->mapTo(const_cast<SignInShell*>(this), title_->geometry().center()) : QPoint(width() / 4, height() / 2); }
double SignInShell::fxScale() const { const double th = title_ ? title_->textHeight() : height() / 3; return qBound(80.0, th * 0.42, 260.0); }
void SignInShell::relayout() {
    const int W = width(), H = height(); const bool showLeft = titled_ && W >= 1000;
    const int mv = qMax(12, H / 20); int cw, cx;
    if (titled_ && showLeft) { cw = qBound(380, int(W * 0.40), 470); cx = W - cw - qMax(16, W / 25); } else { cw = qMin(W - 24, 470); cx = (W - cw) / 2; }
    const int offH = 30; const int ch = qMin(H - 2 * mv - offH, 780); cardRect_ = QRect(cx, (H - offH - ch) / 2, cw, ch);          // a comfortable fixed width, vertically centred
    const QRect cur = cardRect_.translated(int((1.0 - entry_) * 40), 0); host_->setGeometry(cur); sweep_->setGeometry(host_->rect());
    const int pad = 30; scroll_->setGeometry(pad, pad - 6, cur.width() - 2 * pad + 4, cur.height() - 2 * pad - 22 + 6);
    offline_->setGeometry(cardRect_.left(), cardRect_.bottom() + 6, cardRect_.width(), 24);
    if (left_) { left_->setVisible(showLeft); if (showLeft) { const int lx = qMax(24, W / 16); left_->setGeometry(lx, H / 12, cardRect_.left() - lx - qMax(24, W / 24), H - H / 6); if (title_) static_cast<TitleWidget*>(title_)->fixHeight(left_->width(), int((H - H / 6) * 0.62)); if (names_) names_->refit(left_->width()); } }
    fitStack(); staticDirty_ = true; sweep_->lower(); offline_->raise();
}
void SignInShell::resizeEvent(QResizeEvent* e) { QDialog::resizeEvent(e); relayout(); }
void SignInShell::startStop() { if (!anim_) return; const bool run = isVisible() && !(windowState() & Qt::WindowMinimized); if (run && !anim_->isActive()) anim_->start(); else if (!run) anim_->stop(); }
void SignInShell::showEvent(QShowEvent* e) {
    QDialog::showEvent(e); fitStack(); polishTypography(); startStop();
    const bool noEntry = !animate_ || !entryAllowed(); if (entry_ >= 1.0 && !property("entryDone").toBool() && !noEntry) {          // the card slides in from the right with a fade (about 0.8 s, ease-out)
        setProperty("entryDone", true); entry_ = 0.0;
        auto* a = new QVariantAnimation(this); a->setDuration(800); a->setStartValue(0.0); a->setEndValue(1.0); a->setEasingCurve(QEasingCurve::OutCubic);
        connect(a, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { entry_ = v.toDouble(); relayout(); update(); });
        connect(a, &QVariantAnimation::finished, this, [this] { entry_ = 1.0; relayout(); update(); }); a->start(QAbstractAnimation::DeleteWhenStopped); }
}
void SignInShell::hideEvent(QHideEvent* e) { QDialog::hideEvent(e); startStop(); }
void SignInShell::changeEvent(QEvent* e) { QDialog::changeEvent(e); if (e->type() == QEvent::ActivationChange && inactive_) { if (isActiveWindow()) { inactive_->stop(); startStop(); } else inactive_->start(); } if (e->type() == QEvent::WindowStateChange) { startStop(); if (!isFullScreen() && !isMinimized()) wasMax_ = isMaximized(); } }
void SignInShell::fitStack() {          // the stack is exactly as high as the shown card (short cards stay short and are centred); a card whose content changes tells us with a layout request
    if (fitting_) return; fitting_ = true;
    for (int i = 0; i < stack_->count(); i++) if (QWidget* w = stack_->widget(i)) { if (!w->property("fitWatched").toBool()) { w->setProperty("fitWatched", true); w->installEventFilter(this); } w->setSizePolicy(QSizePolicy::Preferred, i == stack_->currentIndex() ? QSizePolicy::Fixed : QSizePolicy::Ignored); }
    QWidget* cur = stack_->currentWidget(); if (cur) { const int w = qMax(200, (scroll_ && scroll_->viewport()->width() > 50 ? scroll_->viewport()->width() : cardRect_.width() - 60) - 4); int h = cur->sizeHint().height(); if (cur->layout()) h = qMax(cur->layout()->minimumSize().height(), cur->layout()->hasHeightForWidth() ? cur->layout()->totalHeightForWidth(w) : cur->layout()->sizeHint().height()); if (stack_->minimumHeight() != h || stack_->maximumHeight() != h) stack_->setFixedHeight(h); }
    fitting_ = false;
}
bool SignInShell::eventFilter(QObject* o, QEvent* e) { if (e->type() == QEvent::LayoutRequest && stack_ && o == stack_->currentWidget()) fitStack(); return QDialog::eventFilter(o, e); }
void SignInShell::swapTo(int index) {
    if (index == stack_->currentIndex()) return; stack_->setCurrentIndex(index); fitStack(); scroll_->verticalScrollBar()->setValue(0);
    if (!isVisible()) return;
}          // the card changes at once: no fade, no effect (NEXT_TASK_20)
// ---- window behaviour
void SignInShell::toggleFullScreen() { if (isFullScreen()) { if (wasMax_) showMaximized(); else showNormal(); } else { wasMax_ = isMaximized(); showFullScreen(); } }
void SignInShell::keyPressEvent(QKeyEvent* e) {
    if (e->key() == Qt::Key_F11) { toggleFullScreen(); return; }
    if (e->key() == Qt::Key_Escape && isFullScreen()) { toggleFullScreen(); return; }       // Esc leaves full screen first; the card does not change
    QDialog::keyPressEvent(e);
}
void SignInShell::rememberGeometry(bool on) {
    remember_ = on; if (!on) return; QSettings s(settingsOrg_(), "Console"); const QRect r = s.value("signin/normalGeometry").toRect(); const bool mx = s.value("signin/maximized").toBool();
    const QSize avail = QGuiApplication::primaryScreen() ? QGuiApplication::primaryScreen()->availableGeometry().size() : QSize(1280, 800);
    if (r.isValid() && !r.isEmpty()) { resize(qBound(minimumWidth(), r.width(), avail.width()), qBound(minimumHeight(), r.height(), avail.height())); if (QGuiApplication::primaryScreen()) { const QRect ag = QGuiApplication::primaryScreen()->availableGeometry(); move(qBound(ag.left(), r.x(), ag.right() - width()), qBound(ag.top(), r.y(), ag.bottom() - height())); } }
    if (mx) setWindowState(windowState() | Qt::WindowMaximized);
}
void SignInShell::saveGeometryNow() {
    if (!remember_) return; QSettings s(settingsOrg_(), "Console"); const bool mx = isFullScreen() ? wasMax_ : isMaximized();          // full screen is never remembered
    s.setValue("signin/maximized", mx); if (!mx && !isFullScreen()) s.setValue("signin/normalGeometry", geometry()); else if (!s.contains("signin/normalGeometry")) s.setValue("signin/normalGeometry", normalGeometry()); s.sync();
}
void SignInShell::closeEvent(QCloseEvent* e) { saveGeometryNow(); QDialog::closeEvent(e); }
void SignInShell::done(int r) { saveGeometryNow(); QDialog::done(r); }
// ---- typography: letter spacing, sizes and capitals as in the HTML (a style sheet cannot set letter spacing)
void SignInShell::polishTypography() {
    auto spacing = [](QWidget* w, double px) { QFont f = w->font(); f.setLetterSpacing(QFont::AbsoluteSpacing, px); w->setFont(f); };
    for (QLabel* l : findChildren<QLabel*>()) {
        if (l->objectName() == "creditBy") { QFont f = l->font(); f.setPixelSize(11); f.setWeight(QFont::DemiBold); f.setLetterSpacing(QFont::AbsoluteSpacing, 0.26 * 11); l->setFont(f); continue; }        // 0.26em, capitals as typed
        spacing(l, l->property("h1").toBool() ? 0.4 : 0.0);                  // headings 0.02em of 20 px, everything else 0
    }
    for (QPushButton* b : findChildren<QPushButton*>()) {
        QFont f = b->font(); if (b->property("primary").toBool()) { f.setCapitalization(QFont::AllUppercase); f.setLetterSpacing(QFont::AbsoluteSpacing, 0.12 * 14); } else { f.setCapitalization(QFont::MixedCase); f.setLetterSpacing(QFont::AbsoluteSpacing, 0.0); } b->setFont(f); }   // 0.12em ONLY on the capitals buttons
    for (QWidget* w : findChildren<QWidget*>()) if (!qobject_cast<QLabel*>(w) && !qobject_cast<QPushButton*>(w)) { QFont f = w->font(); if (f.letterSpacing() != 0.0 && f.letterSpacingType() == QFont::AbsoluteSpacing) { f.setLetterSpacing(QFont::AbsoluteSpacing, 0.0); w->setFont(f); } }
}
// ---- painting
static void drawStatic(QPixmap& pm, const QSize& size, const QRect& left, const QPointF& lc, double S, bool titled) {
    const qreal dpr = qApp->devicePixelRatio(); pm = QPixmap(size * dpr); pm.setDevicePixelRatio(dpr); pm.fill(QColor("#010203")); QPainter p(&pm); p.setRenderHint(QPainter::Antialiasing);
    // .bg: two soft blue radial glows
    { QRadialGradient g(QPointF(size.width() * 0.28, size.height() * 0.45), qMax(size.width(), size.height()) * 0.5); g.setColorAt(0, QColor(45, 90, 175, 26)); g.setColorAt(0.72, QColor(45, 90, 175, 0)); p.fillRect(QRect(QPoint(), size), g); }
    { QRadialGradient g(QPointF(size.width(), 0), qMax(size.width(), size.height()) * 0.6); g.setColorAt(0, QColor(45, 90, 175, 15)); g.setColorAt(0.70, QColor(45, 90, 175, 0)); p.fillRect(QRect(QPoint(), size), g); }
    if (titled) {
        // .bg:before: the 54 px grid, masked by an ellipse around the left block
        QPixmap grid(size * dpr); grid.setDevicePixelRatio(dpr); grid.fill(Qt::transparent); { QPainter q(&grid); q.setPen(QColor(90, 145, 225, 18)); for (int x = 0; x < size.width(); x += 54) q.drawLine(x, 0, x, size.height()); for (int y = 0; y < size.height(); y += 54) q.drawLine(0, y, size.width(), y);
            q.setCompositionMode(QPainter::CompositionMode_DestinationIn); QRadialGradient m(QPointF(size.width() * 0.30, size.height() * 0.46), size.height() * 0.60); m.setColorAt(0, QColor(0, 0, 0, 255)); m.setColorAt(0.75, QColor(0, 0, 0, 0)); q.setTransform(QTransform().translate(size.width() * 0.30, size.height() * 0.46).scale(size.width() * 0.42 / (size.height() * 0.60), 1.0).translate(-size.width() * 0.30, -size.height() * 0.46)); q.fillRect(QRect(-size.width(), -size.height(), size.width() * 4, size.height() * 4), m); }
        p.drawPixmap(0, 0, grid);
        // the big glow behind the cube (radius 2.6 S), drawn once
        p.setCompositionMode(QPainter::CompositionMode_Plus); p.setOpacity(0.5); QRadialGradient sl(lc, S * 2.6); sl.setColorAt(0, QColor(60, 125, 230, 50)); sl.setColorAt(1, QColor(30, 80, 170, 0)); p.setBrush(sl); p.setPen(Qt::NoPen); p.drawEllipse(lc, S * 2.6, S * 2.6);
    }
    Q_UNUSED(left);
}
static void drawCard(QPainter& p, const QRect& cr, double entry);
void SignInShell::rebuildStatic() {
    QElapsedTimer t; t.start(); drawStatic(static_, size(), QRect(0, 0, cardRect_.left(), height()), QPointF(titleCentre()), fxScale(), titled_ && titleBlockVisible());
    if (!animate_ && titled_ && titleBlockVisible()) {          // the still cube set is rendered into a transparent layer (so the calm zone can dim it) and added onto the picture
        const qreal dpr = qApp->devicePixelRatio(); QImage img(QSize(qMax(1, cardRect_.left() + 10), height()) * dpr, QImage::Format_ARGB32_Premultiplied); img.setDevicePixelRatio(dpr); img.fill(Qt::transparent);
        { QPainter q(&img); drawFx(q, 9000.0, 60, 0.3); } QPainter q(&static_); q.setCompositionMode(QPainter::CompositionMode_Plus); q.drawImage(0, 0, img); }
    if (!animate_) { QPainter q(&static_); drawCard(q, cardRect_, 1.0); }          // the still picture: cubes, frozen core, 60 particles (the HTML formula, so the same on every start)
    staticDirty_ = false; sceneRenders_++; lastSceneMs_ = t.elapsed();
}
static QVector<double> rot3(double x, double y, double z, double a, double b, double c) {
    double t = y * cos(a) - z * sin(a); z = y * sin(a) + z * cos(a); y = t; t = x * cos(b) + z * sin(b); z = -x * sin(b) + z * cos(b); x = t; t = x * cos(c) - y * sin(c); y = x * sin(c) + y * cos(c); return {t, y, z};
}
void SignInShell::drawFx(QPainter& p, double t, int particles, double opacity) {
        p.setClipRect(QRect(0, 0, qMax(0, cardRect_.left() + 10), height())); p.setRenderHint(QPainter::Antialiasing); p.setCompositionMode(QPainter::CompositionMode_Plus); p.setOpacity(opacity);          // canvas#fx opacity (the HTML has .3; raised so the cube is clearly visible)
        const double S = fxScale(); const QPoint c0 = titleCentre(); const double cx = c0.x(), cy = c0.y(), D = 4.4;
        const double a = 0.55 + 0.18 * sin(t * 0.0004), b = t * 0.0004, c2 = t * 0.00016;
        QPointF cp[8], mid[8], inn[8]; double zc[8], kc[8];
        for (int i = 0; i < 8; i++) { auto r = rot3(i & 1 ? 1 : -1, i & 2 ? 1 : -1, i & 4 ? 1 : -1, a, b, c2); zc[i] = r[2]; auto pj = [&](double f) { const double k = D / (D + r[2] * f); return QPointF(cx + r[0] * f * S * k, cy + r[1] * f * S * k); };
            kc[i] = D / (D + r[2]); cp[i] = pj(1.0); mid[i] = pj(0.58); inn[i] = pj(0.3); }
        // the 12 edges, back to front
        struct Ed { int i, j; double z; }; QVector<Ed> E; for (int i = 0; i < 8; i++) for (int bit = 1; bit < 8; bit <<= 1) if (!(i & bit)) E.push_back({i, i | bit, (zc[i] + zc[i | bit]) / 2});
        std::sort(E.begin(), E.end(), [](const Ed& x, const Ed& y) { return x.z > y.z; });
        // a faint translucent fill on the six faces of the outer cube
        { static const int F[6][4] = {{0,1,3,2},{4,5,7,6},{0,1,5,4},{2,3,7,6},{0,2,6,4},{1,3,7,5}}; p.setPen(Qt::NoPen); p.setBrush(QColor(60, 130, 235, 22)); for (auto& f : F) { QPolygonF poly; for (int k = 0; k < 4; k++) poly << cp[f[k]]; p.drawPolygon(poly); } }
        auto ln = [&](const QPointF& A, const QPointF& B) { p.drawLine(A, B); };
        for (const Ed& e : E) { const double w = S * 0.12 * (kc[e.i] + kc[e.j]) / 2; QPen pen; pen.setCapStyle(Qt::RoundCap); pen.setColor(QColor(60, 130, 235, int(255 * (e.z > 0 ? 0.12 : 0.22) * (calmZone() ? 0.75 : 1.0)))); pen.setWidthF(w * 2.4); p.setPen(pen); ln(cp[e.i], cp[e.j]);
            pen.setColor(QColor(80, 145, 235, int(255 * (e.z > 0 ? 0.45 : 0.85)))); pen.setWidthF(w); p.setPen(pen); ln(cp[e.i], cp[e.j]); }          // back edges dimmer than front ones: e.z > 0 is the far side
        if (innerCube_) {
            p.setPen(QPen(QColor(130, 190, 255, int(255 * 0.7)), 1.6)); for (const Ed& e : E) ln(mid[e.i], mid[e.j]);
            p.setPen(QPen(QColor(210, 235, 255, int(255 * 0.85)), 1.4)); for (const Ed& e : E) ln(inn[e.i], inn[e.j]);
            p.setPen(QPen(QColor(100, 165, 245, int(255 * 0.3)), 1.0)); for (int i = 0; i < 8; i++) { ln(cp[i], mid[i]); ln(mid[i], inn[i]); }
        }
        const double pu = animate_ ? 1 + 0.1 * sin(t * 0.004) : 1.0; QRadialGradient cg(QPointF(cx, cy), S * 0.5 * pu); cg.setColorAt(0, QColor(235, 246, 255, 230)); cg.setColorAt(0.4, QColor(110, 175, 255, 115)); cg.setColorAt(1, QColor(40, 100, 200, 0)); p.setPen(Qt::NoPen); p.setBrush(cg); p.drawEllipse(QPointF(cx, cy), S * 0.5 * pu, S * 0.5 * pu);   // the pulsing core
        // 80 particles rising from the bottom to the top (same formula as the HTML, deterministic from the index)
        const double W = width(), H = height(); for (int i = 0; i < particles; i++) { const double u = fmod(i * 0.6180339, 1.0), v = fmod(i * 0.7548777, 1.0), ph = fmod(t * 0.000022 * (0.4 + u) + v * 9, 1.0); const double x = u * W + sin(t * 0.0004 + i) * 10, y = H * (1 - ph), al = sin(ph * M_PI) * (0.3 + 0.6 * fmod(i * 0.37, 1.0));
            if (x > cardRect_.left()) continue; p.setBrush(QColor(150, 200, 255, int(255 * al))); p.drawEllipse(QPointF(x, y), 0.6 + 1.4 * v, 0.6 + 1.4 * v); }
        if (calmZone()) {          // the calm zone: the picture is dimmed (about 60 percent at the centre, feathered to nothing) behind the title; the layer is transparent, so DestinationOut only lowers the cube set
            const QRect tr = titleRect(); const double rx = tr.width() * 0.70, ry = tr.height() * 0.80; p.setClipping(false); p.setOpacity(1.0); p.setCompositionMode(QPainter::CompositionMode_DestinationOut);
            QRadialGradient cz(QPointF(0, 0), 1.0); cz.setColorAt(0.0, QColor(0, 0, 0, 153)); cz.setColorAt(0.55, QColor(0, 0, 0, 135)); cz.setColorAt(1.0, QColor(0, 0, 0, 0));
            p.save(); p.translate(tr.center()); p.scale(rx, ry); p.setPen(Qt::NoPen); p.setBrush(cz); p.drawEllipse(QPointF(0, 0), 1.0, 1.0); p.restore(); }
        p.setOpacity(1.0); p.setCompositionMode(QPainter::CompositionMode_SourceOver); p.setClipping(false);
    
}
static void drawCard(QPainter& p, const QRect& cr, double entry) {
    // the glass card (the sweep layer and the form are child widgets painted after this)
    p.setOpacity(entry); p.setRenderHint(QPainter::Antialiasing);
    QPainterPath path; path.addRoundedRect(QRectF(cr), 26, 26);
    for (int i = 4; i >= 1; i--) { p.setPen(QPen(QColor(66, 130, 218, 7 * (5 - i)), i * 7)); p.setBrush(Qt::NoBrush); p.drawPath(path); }
    QLinearGradient bg(cr.topLeft(), cr.bottomRight()); bg.setColorAt(0, QColor("#09132a")); bg.setColorAt(0.6, QColor("#04080f")); bg.setColorAt(1, QColor("#060c1a")); p.setPen(Qt::NoPen); p.setBrush(bg); p.drawPath(path);
    QRadialGradient glow(cr.topRight(), cr.width() * 0.9); glow.setColorAt(0, QColor(80, 140, 245, 50)); glow.setColorAt(1, QColor(80, 140, 245, 0)); p.setBrush(glow); p.drawPath(path);
    QRadialGradient glow2(cr.bottomLeft(), cr.width() * 0.8); glow2.setColorAt(0, QColor(45, 100, 215, 41)); glow2.setColorAt(1, QColor(45, 100, 215, 0)); p.setBrush(glow2); p.drawPath(path);
    p.setBrush(Qt::NoBrush); p.setPen(QPen(QColor(108, 158, 223, 107), 1)); p.drawPath(path); p.setOpacity(1.0);
}
void SignInShell::paintEvent(QPaintEvent* ev) {
    paintCount_++; QElapsedTimer ft; ft.start(); QPainter p(this); if (staticDirty_ || static_.isNull()) rebuildStatic(); p.drawPixmap(0, 0, static_);
    if (animate_ && titled_ && titleBlockVisible()) {          // animated mode: the cube set is drawn into a reduced-size off-screen image (half, or one third in light mode) and added onto the cached picture
        const double sc = light_ ? 1.0 / 3.0 : 0.5; const QSize ls(qMax(1, cardRect_.left() + 10), height()); QImage img(QSize(int(ls.width() * sc) + 1, int(ls.height() * sc) + 1), QImage::Format_ARGB32_Premultiplied); img.fill(Qt::transparent);
        { QPainter q(&img); q.scale(sc, sc); drawFx(q, double(fxTime()), light_ ? 30 : 80, 0.3); }
        p.setCompositionMode(QPainter::CompositionMode_Plus); p.setRenderHint(QPainter::SmoothPixmapTransform); p.drawImage(QRect(QPoint(0, 0), ls), img); p.setCompositionMode(QPainter::CompositionMode_SourceOver);
    }
    if (animate_) drawCard(p, cardRect_.translated(int((1.0 - entry_) * 40), 0), entry_);          // the still picture has the glass card cached inside the picture
    Q_UNUSED(ev); if (animate_) reportFrameMs(int(ft.elapsed()));
}
