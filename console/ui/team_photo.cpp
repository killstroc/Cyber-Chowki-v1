#include "team_photo.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QImageReader>
#include <QPainter>
#include <QPainterPath>
#include <algorithm>
#include <cmath>
namespace teamphoto {
QString locate() {
    QStringList c; const QByteArray env = qgetenv("CYBERCHOWKI_TEAM_PHOTO"); if (!env.isEmpty()) return QFileInfo(QString::fromLocal8Bit(env)).isFile() ? QString::fromLocal8Bit(env) : QString();
    const QString bin = QCoreApplication::applicationDirPath(); c << bin + "/design/team.jpg" << QDir::cleanPath(bin + "/../design/team.jpg");
    for (const QString& p : c) if (QFileInfo(p).isFile()) return p; return QString();
}
static float smooth(float a, float b, float x) { float t = std::clamp((x - a) / (b - a), 0.f, 1.f); return t * t * (3 - 2 * t); }
QImage stylize(const QImage& src, QSize size) {
    if (src.isNull() || src.width() < 8 || src.height() < 8 || size.width() < 40 || size.height() < 40) return QImage();
    // 1. scale to fill the target (center crop) and read as grayscale
    QImage sc = src.scaled(size, Qt::KeepAspectRatioByExpanding, Qt::SmoothTransformation); sc = sc.copy((sc.width() - size.width()) / 2, (sc.height() - size.height()) / 2, size.width(), size.height());
    const int W = size.width(), H = size.height(); std::vector<float> L(W * H);
    for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) { QRgb p = sc.pixel(x, y); L[y * W + x] = (0.2126f * qRed(p) + 0.7152f * qGreen(p) + 0.0722f * qBlue(p)) / 255.f; }
    // 2. stretch the contrast (1% .. 99% of the brightness range), slight gamma so faces keep their detail
    std::vector<float> sorted = L; std::sort(sorted.begin(), sorted.end()); const float lo = sorted[sorted.size() / 100], hi = std::max(lo + 0.05f, sorted[sorted.size() * 99 / 100]);
    for (auto& v : L) v = std::pow(std::clamp((v - lo) / (hi - lo), 0.f, 1.f), 0.9f);
    // 3. duotone #040609 -> #4282da, plus a slight cyan tint in the mid tones
    const float s0[3] = {4, 6, 9}, h0[3] = {66, 130, 218}, cy[3] = {40, 200, 230};
    QImage out(W, H, QImage::Format_ARGB32_Premultiplied); std::vector<float> rgb(W * H * 3);
    for (int i = 0; i < W * H; i++) { const float t = L[i], mid = std::sin(3.14159265f * t); for (int c = 0; c < 3; c++) rgb[i * 3 + c] = s0[c] + (h0[c] - s0[c]) * t + (cy[c] - h0[c] * 0.5f) * 0.10f * mid; }
    // 4. soft glow: blur of the bright parts (downscale, upscale smooth) added back
    QImage bright(W, H, QImage::Format_Grayscale8); for (int y = 0; y < H; y++) { uchar* r = bright.scanLine(y); for (int x = 0; x < W; x++) r[x] = (uchar)(255 * std::clamp((L[y * W + x] - 0.55f) / 0.45f, 0.f, 1.f)); }
    QImage glow = bright.scaled(std::max(8, W / 10), std::max(8, H / 10), Qt::IgnoreAspectRatio, Qt::SmoothTransformation).scaled(W, H, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
    for (int y = 0; y < H; y++) { const uchar* g = glow.constScanLine(y); for (int x = 0; x < W; x++) { const float a = g[x] / 255.f * 0.45f; const int i = y * W + x; rgb[i * 3] += (110 - 0) * a * 0.55f; rgb[i * 3 + 1] += (190) * a * 0.55f; rgb[i * 3 + 2] += (255) * a * 0.55f; } }
    // 5. scanlines (every third row a little darker) and vignette
    for (int y = 0; y < H; y++) { const float scan = (y % 3 == 0) ? 0.86f : 1.f; QRgb* row = reinterpret_cast<QRgb*>(out.scanLine(y));
        for (int x = 0; x < W; x++) { const float dx = (x - W / 2.f) / (W / 2.f), dy = (y - H / 2.f) / (H / 2.f), r = std::sqrt(dx * dx + dy * dy) / 1.2f; const float vig = 1.f - 0.62f * smooth(0.42f, 1.0f, r); const int i = y * W + x;
            auto ch = [&](int c) { return (int)std::clamp(rgb[i * 3 + c] * scan * vig, 0.f, 255.f); }; row[x] = qRgba(ch(0), ch(1), ch(2), 255); } }
    // 6. rounded corners, glowing blue border, corner brackets
    QImage result(W, H, QImage::Format_ARGB32_Premultiplied); result.fill(Qt::transparent); QPainter p(&result); p.setRenderHint(QPainter::Antialiasing);
    const qreal rad = 18; QPainterPath clip; clip.addRoundedRect(QRectF(1, 1, W - 2, H - 2), rad, rad); p.setClipPath(clip); p.drawImage(0, 0, out); p.setClipping(false);
    for (int k = 3; k >= 1; k--) { QColor g(66, 130, 218, 22 * k); p.setPen(QPen(g, 2 + (4 - k) * 2.2)); p.setBrush(Qt::NoBrush); p.drawRoundedRect(QRectF(1.5, 1.5, W - 3, H - 3), rad, rad); }       // soft outer glow
    p.setPen(QPen(QColor("#4282da"), 2)); p.drawRoundedRect(QRectF(1.5, 1.5, W - 3, H - 3), rad, rad);                                                                                     // the thin border
    p.setPen(QPen(QColor(150, 200, 255, 230), 2.5, Qt::SolidLine, Qt::RoundCap)); const int in = 12, len = 22;
    p.drawLine(in, in, in + len, in); p.drawLine(in, in, in, in + len); p.drawLine(W - in, in, W - in - len, in); p.drawLine(W - in, in, W - in, in + len);
    p.drawLine(in, H - in, in + len, H - in); p.drawLine(in, H - in, in, H - in - len); p.drawLine(W - in, H - in, W - in - len, H - in); p.drawLine(W - in, H - in, W - in, H - in - len);
    p.end(); return result;
}
QImage load(QSize size) {
    const QString path = locate(); if (path.isEmpty()) return QImage();
    QImageReader rd(path); rd.setAutoTransform(true); QSize s = rd.size(); if (s.isValid() && (s.width() > 6000 || s.height() > 6000 || (qint64)s.width() * s.height() > 40000000)) return QImage();   // refuse absurd sizes
    QImage img = rd.read(); return stylize(img, size);
}
}
