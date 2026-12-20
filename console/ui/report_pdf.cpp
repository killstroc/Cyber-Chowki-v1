#include "report_pdf.h"
#include <QFile>
#include <QPageLayout>
#include <QPageSize>
#include <QPdfWriter>
#include <QPagedPaintDevice>
#include <QTextDocument>
#include <QSaveFile>

PdfResult printReport(QPagedPaintDevice* dev, const std::string& snapshot, cc::ReportContext ctx) {
    PdfResult r; if (!dev) { r.error = "No printer"; return r; }
    static const int fonts[] = {12, 11, 10, 9, 8}; static const int rows[] = {12, 10, 8, 6, 5};
    for (size_t i = 0; i < 5; i++) {
        ctx.fontPx = fonts[i]; ctx.maxRows = rows[i]; QTextDocument doc; doc.setHtml(QString::fromStdString(cc::reportHtml(snapshot, ctx)));
        doc.setPageSize(QSizeF(dev->pageLayout().paintRectPixels(dev->logicalDpiY()).size())); r.pages = doc.pageCount(); r.fontPx = ctx.fontPx;
        if (r.pages <= 1 || i == 4) { doc.print(dev); r.ok = true; return r; }
    }
    return r;
}
PdfResult writeReportPdf(const QString& path, const std::string& snapshot, cc::ReportContext ctx) {
    PdfResult r; if (path.isEmpty()) { r.error = "No file name given."; return r; }
    // Try a normal size first; shrink the font and the table rows until the whole report fits on ONE page.
    static const int fonts[] = {12, 11, 10, 9, 8}; static const int rows[] = {12, 10, 8, 6, 5};
    QSaveFile out(path); if (!out.open(QIODevice::WriteOnly)) { r.error = "Cannot write " + path + ": " + out.errorString(); return r; }
    out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);       // 0600 from the start (the temporary file is renamed into place on commit)
    out.setDirectWriteFallback(false);
    for (size_t i = 0; i < 5; i++) {
        ctx.fontPx = fonts[i]; ctx.maxRows = rows[i];
        QTextDocument doc; doc.setHtml(QString::fromStdString(cc::reportHtml(snapshot, ctx)));
        QPdfWriter w(&out); w.setPageSize(QPageSize(QPageSize::A4)); w.setPageMargins(QMarginsF(14, 12, 14, 12), QPageLayout::Millimeter); w.setResolution(96); w.setTitle("Cyber Chowki Security Report"); w.setCreator("Cyber Chowki Console");
        const QSizeF page(w.width(), w.height()); doc.setPageSize(page); r.pages = doc.pageCount(); r.fontPx = ctx.fontPx;
        if (r.pages <= 1 || i == 4) { doc.print(&w); break; }
        out.seek(0); out.resize(0);
    }
    if (!out.commit()) { r.error = "Could not finish writing " + path; return r; }
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);    // and make sure of it after the rename, also when the file replaced an older one
    r.ok = true; return r;
}

#include <QPainter>
#include <QAbstractTextDocumentLayout>
static int paintPages(QPagedPaintDevice* dev, const QString& html, const QString& footer, int dpi) {
    const QRectF area = dev->pageLayout().paintRectPixels(dpi); const double footH = 26 * dpi / 96.0;
    QTextDocument doc; doc.setHtml(html); doc.setPageSize(QSizeF(area.width(), area.height() - footH)); const int n = qMax(1, doc.pageCount());
    QPainter p(dev); QFont f("Sora", 7); p.setFont(f);
    for (int i = 0; i < n; i++) {
        if (i) dev->newPage();
        p.save(); p.setClipRect(QRectF(0, 0, area.width(), area.height() - footH)); p.translate(0, -i * (area.height() - footH));
        doc.documentLayout()->draw(&p, [&] { QAbstractTextDocumentLayout::PaintContext c; c.clip = QRectF(0, i * (area.height() - footH), area.width(), area.height() - footH); return c; }()); p.restore();
        p.setPen(QColor("#555555")); p.drawText(QRectF(0, area.height() - footH, area.width() * 0.8, footH), Qt::AlignLeft | Qt::AlignVCenter, footer);
        p.drawText(QRectF(0, area.height() - footH, area.width(), footH), Qt::AlignRight | Qt::AlignVCenter, QString("Page %1 of %2").arg(i + 1).arg(n));
    }
    p.end(); return n;
}
PdfResult writeHtmlPdf(const QString& path, const QString& html, const QString& title, const QString& footer) {
    PdfResult r; if (path.isEmpty()) { r.error = "No file name given."; return r; }
    QSaveFile out(path); if (!out.open(QIODevice::WriteOnly)) { r.error = "Cannot write " + path + ": " + out.errorString(); return r; }
    out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner); out.setDirectWriteFallback(false);
    { QPdfWriter w(&out); w.setPageSize(QPageSize(QPageSize::A4)); w.setPageMargins(QMarginsF(14, 12, 14, 12), QPageLayout::Millimeter); w.setResolution(96); w.setTitle(title); w.setCreator("Cyber Chowki Console"); r.pages = paintPages(&w, html, footer, 96); }
    if (!out.commit()) { r.error = "Could not finish writing " + path; return r; }
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner); r.ok = true; return r;
}
PdfResult printHtml(QPagedPaintDevice* dev, const QString& html, const QString& footer) {
    PdfResult r; if (!dev) { r.error = "No printer"; return r; } r.pages = paintPages(dev, html, footer, dev->logicalDpiY()); r.ok = true; return r;
}
