#pragma once
// Renders a report snapshot to a one-page A4 PDF with QPdfWriter + QTextDocument. Layout/content comes from cc::reportHtml (tested, no GUI).
#include "report_doc.h"
#include <QString>
struct PdfResult { bool ok = false; int pages = 0; int fontPx = 0; QString error; };
// Printing: same one-page fitting as the PDF; the caller owns the printer/dialog.
class QPagedPaintDevice;
PdfResult printReport(QPagedPaintDevice* device, const std::string& snapshotJson, cc::ReportContext ctx);
PdfResult writeReportPdf(const QString& path, const std::string& snapshotJson, cc::ReportContext ctx);
// NEXT_TASK_26 C: a session report is several pages long: A4, page numbers "Page n of m" and the footer line at the bottom of every page.
PdfResult writeHtmlPdf(const QString& path, const QString& html, const QString& title, const QString& footer);
PdfResult printHtml(QPagedPaintDevice* device, const QString& html, const QString& footer);
