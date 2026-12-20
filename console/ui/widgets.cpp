#include "code_hint.h"
#include <QLabel>
#include <QSizePolicy>
#include "widgets.h"
#include "app_font.h"
#include <QFontMetrics>
void fitBadge(QLabel* b, int padding, int minWidth) { const QFontMetrics m(appfont::font(11, 600)); b->setMinimumWidth(qMax(minWidth, m.horizontalAdvance(b->text()) + padding + 4)); b->setSizePolicy(QSizePolicy::Fixed, b->sizePolicy().verticalPolicy()); }
#include "app_font.h"
#include <QPainter>
#include <QPainterPath>
// #sbo of the preview: 40 x 40, radius 12, background rgba(8,14,22,.8), 1px rgba(77,134,211,.28), icon colour #6c9edf, hover border #6c9edf
ParallelogramToggle::ParallelogramToggle(QWidget* p) : QAbstractButton(p) { setCursor(Qt::PointingHandCursor); setToolTip("Show sidebar"); setFixedSize(sizeHint()); }
void ParallelogramToggle::paintEvent(QPaintEvent*) {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(hover_ ? QColor("#6c9edf") : QColor(77, 134, 211, 71), 1)); p.setBrush(QColor(8, 14, 22, 204)); p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), 12, 12);
    // the svg of the preview: <path d="M7.2 6.5h14l-4.4 11H2.8z" fill=currentColor fill-opacity=.18/> in a 24 box shown at 20 px (stroke 1.6)
    const qreal k = 20.0 / 24.0; p.translate((width() - 20) / 2.0, (height() - 20) / 2.0); p.scale(k, k);
    QPainterPath path; path.moveTo(7.2, 6.5); path.lineTo(21.2, 6.5); path.lineTo(16.8, 17.5); path.lineTo(2.8, 17.5); path.closeSubpath();
    QColor c("#6c9edf"); p.setPen(QPen(c, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(QColor(108, 158, 223, 46)); p.drawPath(path);
}
// #bell: 42 px circle, same glass, icon #a6ccf7 (hover white), stroke 2 in a 24 box shown at 20 px; #bc badge: min 19 px, top/right -4, #ff4d5e, 700 11px white
BellButton::BellButton(QWidget* p) : QAbstractButton(p) { setCursor(Qt::PointingHandCursor); setToolTip("Alerts"); setFixedSize(sizeHint()); }
void BellButton::paintEvent(QPaintEvent*) {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(hover_ ? QColor("#6c9edf") : QColor(77, 134, 211, 71), 1)); p.setBrush(QColor(8, 14, 22, 204)); p.drawEllipse(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5));
    p.save(); p.translate((width() - 20) / 2.0, (height() - 20) / 2.0); p.scale(20.0 / 24.0, 20.0 / 24.0);
    p.setPen(QPen(QColor(hover_ ? "#ffffff" : "#a6ccf7"), 2.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); p.setBrush(Qt::NoBrush);
    QPainterPath b;     // M18 8 a6 6 0 10-12 0 c0 7-3 9-3 9 h18 s-3-2-3-9
    b.moveTo(18, 8); b.arcTo(QRectF(6, 2, 12, 12), 0, 180); b.cubicTo(6, 15, 3, 17, 3, 17); b.lineTo(21, 17); b.cubicTo(21, 17, 18, 15, 18, 8);
    p.drawPath(b); QPainterPath c; c.moveTo(13.7, 21); c.cubicTo(13.4, 21.6, 12.7, 22, 12, 22); c.cubicTo(11.3, 22, 10.6, 21.6, 10.3, 21); p.drawPath(c); p.restore();
    if (count_ > 0) { const QString t = QString::number(count_); QFont f = appfont::font(11, 700); const int w = qMax(19, QFontMetrics(f).horizontalAdvance(t) + 10); const QRectF r(width() - w + 4, -4 + 4, w, 19);
        p.setPen(Qt::NoPen); p.setBrush(QColor(6, 11, 16)); p.drawRoundedRect(r.adjusted(-2, -2, 2, 2), 11.5, 11.5); p.setBrush(QColor("#ff4d5e")); p.drawRoundedRect(r, 9.5, 9.5);
        p.setPen(Qt::white); p.setFont(f); p.drawText(r, Qt::AlignCenter, t); }
}

QLabel* makeCodeHint(bool dev, QWidget* parent) {
    auto* l = new QLabel(QString::fromStdString(cc::codeHintText(dev)), parent); l->setObjectName("codeHint"); l->setWordWrap(true); l->setProperty("muted", true); l->setStyleSheet("color:#8794a6;font-size:11px"); return l;
}
