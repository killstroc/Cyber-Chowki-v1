#include "nav_icons.h"
#include <QPainter>
#include <QPixmap>
#include <QSvgRenderer>
#include <QGuiApplication>
#include <cmath>
namespace navicons {
static QString gear() {
    QString d = "M"; for (int i = 0; i < 8; i++) { const double a = i * M_PI / 4; const double rs[4][2] = {{7, -.27}, {9.3, -.17}, {9.3, .17}, {7, .27}};
        for (auto& r : rs) d += QString("%1 %2%3").arg(12 + r[0] * std::cos(a + r[1]), 0, 'f', 2).arg(12 + r[0] * std::sin(a + r[1]), 0, 'f', 2).arg(i == 7 && &r == &rs[3] ? "" : "L"); }
    return d + "Z";
}
static QString body(const QString& k) {
    if (k == "ov") return R"(<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M3 8.5h18"/><circle cx="5.9" cy="6.3" r=".5"/><circle cx="8.1" cy="6.3" r=".5"/><path d="M6.2 12h4M6.2 15h4"/><rect x="13" y="11" width="5" height="2.6" rx=".7"/><rect x="13" y="15" width="5" height="2.6" rx=".7"/>)";
    if (k == "rk") return R"(<path d="M4.2 17a8.2 8.2 0 1 1 15.6 0"/><path d="M12 14.2l3.6-4.4"/><circle cx="12" cy="14.4" r="1.3"/><path d="M12 5.6v1.4M6.2 8.2l1 1M17.8 8.2l-1 1"/><path d="M3.5 20.5h17"/>)";
    if (k == "us") return R"(<circle cx="12" cy="8.2" r="3"/><path d="M6.6 19.5v-1.2a5.4 5.4 0 0 1 10.8 0v1.2"/><circle cx="4.9" cy="10.2" r="2"/><path d="M1.8 18.2v-.8a3.3 3.3 0 0 1 3.3-3.3"/><circle cx="19.1" cy="10.2" r="2"/><path d="M22.2 18.2v-.8a3.3 3.3 0 0 0-3.3-3.3"/>)";
    if (k == "ns") return R"(<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5.4"/><path d="M12 12l6.2-6.2"/><circle cx="12" cy="12" r="1"/><circle cx="15.8" cy="16" r=".9"/>)";
    if (k == "pm") return R"(<path d="M12 2.8l7.5 2.9v5.7c0 4.6-3.1 8-7.5 9.8-4.4-1.8-7.5-5.2-7.5-9.8V5.7z"/><circle cx="12" cy="10.3" r="2"/><path d="M12 12.3v4.2M12 14.6h1.9"/>)";
    if (k == "mw") return R"(<path d="M12 2.8l7.5 2.9v5.7c0 4.6-3.1 8-7.5 9.8-4.4-1.8-7.5-5.2-7.5-9.8V5.7z"/><ellipse cx="12" cy="12.8" rx="2.2" ry="3"/><path d="M12 9.8v6M9.8 11.2L8.2 10.3M14.2 11.2l1.6-.9M9.8 14.2l-1.6.9M14.2 14.2l1.6.9"/><path d="M10.6 9.3a1.4 1.4 0 0 1 2.8 0"/>)";
    if (k == "al") return R"(<rect x="5.5" y="3" width="13" height="18" rx="2"/><path d="M9 8h6.5M9 12h6.5M9 16h3.5"/><path d="M3 7h2.5M3 12h2.5M3 17h2.5"/>)";
    if (k == "rp") return R"(<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/><path d="M9.2 17.5v-3M12 17.5v-5.5M14.8 17.5v-2.2"/>)";
    if (k == "st") return "<path d=\"" + gear() + "\"/><circle cx=\"12\" cy=\"12\" r=\"2.9\"/>";
    if (k == "dv") return R"(<circle cx="12" cy="8" r="3.4"/><path d="M5 20c.8-4 3.6-6 7-6s6.2 2 7 6"/>)";
    if (k == "out") return R"(<path d="M9.5 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h3.5"/><path d="M15.5 8l4 4-4 4M19.5 12H9.5"/>)";
    if (k == "pulse") return R"(<path d="M3 12h4l2.4-6 4.2 12 2.4-6H21"/>)";
    if (k == "mark") return R"(<path d="M7.2 6.5h14l-4.4 11H2.8z" fill="currentColor" fill-opacity=".18"/>)";
    if (k == "file") return R"(<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/><path d="M12 11.2v3.6M12 17.4v.2"/>)";
    if (k == "logo") return R"(<path d="M12 2.8l8 4.6v9.2l-8 4.6-8-4.6V7.4z"/><path d="M12 12l8-4.6M12 12v9.2M12 12L4 7.4"/>)";
    return {};
}
QStringList keys() { return {"ov", "rk", "us", "ns", "pm", "mw", "al", "rp", "st", "dv", "out", "logo", "pulse", "mark", "file"}; }
QString svgFor(const QString& key, const QString& colour) {
    return "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\" fill=\"none\" color=\"" + colour + "\" stroke=\"" + colour + "\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\">" + body(key) + "</svg>";
}
static QPixmap draw(const QString& key, const QString& colour, int px) {
    const qreal dpr = qGuiApp ? qGuiApp->devicePixelRatio() : 1.0; QPixmap pm(int(px * dpr), int(px * dpr)); pm.setDevicePixelRatio(dpr); pm.fill(Qt::transparent);
    QSvgRenderer r(svgFor(key, colour).toUtf8()); QPainter p(&pm); p.setRenderHint(QPainter::Antialiasing); r.render(&p, QRectF(0, 0, px, px)); return pm;
}
QPixmap pixmap(const QString& key, const QString& colour, int px) { return draw(key, colour, px); }
QIcon icon(const QString& key) {
    QIcon i; i.addPixmap(draw(key, "#748599", 20), QIcon::Normal, QIcon::Off); i.addPixmap(draw(key, "#4282da", 20), QIcon::Normal, QIcon::On); i.addPixmap(draw(key, "#dce5ef", 20), QIcon::Active, QIcon::Off); i.addPixmap(draw(key, "#4b5866", 20), QIcon::Disabled, QIcon::Off); return i;
}
}
