#include "charts.h"
#include "app_context.h"
#include <QPainter>
#include <QPainterPath>
#include <cmath>
static const QColor MUTED("#748599"), GRID("#141e2a"), ACCENT("#4282da");
void LineChart::paintEvent(QPaintEvent*) {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing);
    QRectF r = rect().adjusted(34, 10, -10, -22);
    p.setPen(QPen(GRID, 1)); p.setFont(QFont(font().family(), 8));
    for (int g = 0; g <= 100; g += 25) { qreal y = r.bottom() - r.height() * g / 100.0; p.drawLine(QPointF(r.left(), y), QPointF(r.right(), y)); p.setPen(MUTED); p.drawText(QRectF(0, y - 8, 30, 16), Qt::AlignRight | Qt::AlignVCenter, QString::number(g)); p.setPen(QPen(GRID, 1)); }
    qreal sy = r.bottom() - r.height() * safe_ / 100.0;                       // "safe level" line
    p.setPen(QPen(QColor("#7cc08a"), 1, Qt::DashLine)); p.drawLine(QPointF(r.left(), sy), QPointF(r.right(), sy));
    p.setPen(QColor("#7cc08a")); p.drawText(QPointF(r.left() + 4, sy - 4), QString("safe level %1").arg((int)safe_));
    if (v_.isEmpty()) { p.setPen(MUTED); p.drawText(r, Qt::AlignCenter, "No history yet. Register a PC and run a scan."); return; }
    auto pt = [&](int i) { return QPointF(v_.size() == 1 ? r.center().x() : r.left() + r.width() * i / (v_.size() - 1.0), r.bottom() - r.height() * qBound(0.0, v_[i], 100.0) / 100.0); };
    QPainterPath path; path.moveTo(pt(0)); for (int i = 1; i < v_.size(); i++) path.lineTo(pt(i));
    QPainterPath area = path; area.lineTo(pt(v_.size() - 1).x(), r.bottom()); area.lineTo(pt(0).x(), r.bottom()); area.closeSubpath();
    QLinearGradient gr(0, r.top(), 0, r.bottom()); gr.setColorAt(0, QColor(66, 130, 218, 90)); gr.setColorAt(1, QColor(66, 130, 218, 0));
    p.fillPath(area, gr); p.setPen(QPen(ACCENT, 2)); p.drawPath(path);
    bool above = v_.last() > safe_; p.setBrush(above ? QColor("#e5736b") : QColor("#7cc08a")); p.setPen(Qt::NoPen); p.drawEllipse(pt(v_.size() - 1), 4, 4);
    p.setPen(above ? QColor("#e5736b") : QColor("#7cc08a")); p.drawText(QRectF(r.left(), r.bottom() + 4, r.width(), 16), Qt::AlignRight, above ? "above safe level" : "within safe level");
}
void DonutChart::paintEvent(QPaintEvent*) {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing);
    double total = 0; for (auto& x : d_) total += x.second;
    QRectF r(10, 10, qMin(width(), height()) - 20, qMin(width(), height()) - 20);
    if (total <= 0) { p.setPen(QPen(GRID, 14)); p.drawArc(r.adjusted(7, 7, -7, -7), 0, 360 * 16); p.setPen(MUTED); p.drawText(r, Qt::AlignCenter, "no risk"); return; }
    static const QColor cols[] = {QColor("#4282da"), QColor("#e5736b"), QColor("#e8b84f"), QColor("#7cc08a")};
    int start = 90 * 16, i = 0;
    for (auto& x : d_) { if (x.second <= 0) { i++; continue; } int span = (int)(-360.0 * 16 * x.second / total); p.setPen(QPen(cols[i % 4], 14, Qt::SolidLine, Qt::FlatCap)); p.drawArc(r.adjusted(7, 7, -7, -7), start, span); start += span; i++; }
    p.setPen(Qt::white); QFont f = font(); f.setPixelSize(22); f.setBold(true); p.setFont(f); p.drawText(r, Qt::AlignCenter, QString::number((int)total));
}
void GaugeWidget::paintEvent(QPaintEvent*) {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing);
    qreal d = qMin(width() - 20.0, (height() - 10.0) * 2); QRectF r((width() - d) / 2, 10, d, d);
    p.setPen(QPen(GRID, 14, Qt::SolidLine, Qt::RoundCap)); p.drawArc(r, 180 * 16, -180 * 16);
    QColor c = levelColor(levelFor(v_)); p.setPen(QPen(c, 14, Qt::SolidLine, Qt::RoundCap)); p.drawArc(r, 180 * 16, (int)(-180.0 * 16 * qBound(0.0, v_, 100.0) / 100.0));
    p.setPen(Qt::white); QFont f = font(); f.setPixelSize(30); f.setBold(true); p.setFont(f); p.drawText(QRectF(r.left(), r.center().y() - 38, r.width(), 40), Qt::AlignCenter, QString::number(v_, 'f', v_ == (int)v_ ? 0 : 1));
    f.setPixelSize(12); f.setBold(false); p.setFont(f); p.setPen(c); p.drawText(QRectF(r.left(), r.center().y() + 2, r.width(), 18), Qt::AlignCenter, levelFor(v_) + " risk");
}
