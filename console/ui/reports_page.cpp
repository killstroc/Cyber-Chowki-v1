#include "reports_page.h"
#include "report_doc.h"
#include "report_pdf.h"
#include "audit.h"
#include "timeutil.h"
#include "audit_view.h"
#include <QCheckBox>
#include <QAbstractItemView>
#include <QDateTime>
#include <QStandardItemModel>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QUrl>
#include "reports_dir.h"
#include <QPrintDialog>
#include <QPrinter>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QComboBox>
#include <QRegularExpression>
#include <QTextDocument>
#include <QTextBrowser>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <nlohmann/json.hpp>
static QString S(const std::string& s) { return QString::fromStdString(s); }
ReportsPage::ReportsPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* l = new QVBoxLayout(this); l->setContentsMargins(20, 60, 20, 20); l->setSpacing(10);
    auto* t = new QLabel("Reports"); t->setObjectName("pageTitle"); l->addWidget(t);
    auto* top = new QHBoxLayout; top->setSpacing(8); picker_ = new QComboBox; picker_->setMinimumWidth(240);  picker_->setToolTip("One report for every sign-in (from sign-in to sign-out), newest first."); picker_->setMinimumContentsLength(60); picker_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon); picker_->view()->setTextElideMode(Qt::ElideNone); picker_->setMaxVisibleItems(14); older_ = new QCheckBox("Show older per-action reports"); older_->setObjectName("showOlder");
    export_ = new QPushButton("Export PDF"); export_->setProperty("primary", true); export_->setEnabled(false); print_ = new QPushButton("Print"); print_->setEnabled(false);
    auto* pickRow = new QHBoxLayout; pickRow->addWidget(picker_, 1); l->addLayout(pickRow); top->addWidget(older_); top->addWidget(print_); top->addWidget(export_); status_ = new QLabel; status_->setProperty("muted", true); top->addSpacing(10); top->addWidget(status_); top->addStretch(); l->addLayout(top);
    // the paper: a white sheet with rounded corners (radius 14), 28 px inside, as the preview; the text is the real report (also what Export PDF writes)
    detail_ = new QTextBrowser; detail_->setOpenLinks(false); detail_->setFrameShape(QFrame::NoFrame); detail_->document()->setDocumentMargin(28); detail_->setStyleSheet("QTextBrowser{background:#ffffff;border:none;border-radius:14px;color:#1a1f2b} QScrollBar:vertical{background:transparent;width:8px;margin:14px 2px} QScrollBar::handle:vertical{background:#c5cad3;border-radius:4px;min-height:30px} QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0} QScrollBar::add-page:vertical,QScrollBar::sub-page:vertical{background:transparent}"); detail_->setMaximumWidth(860); detail_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); { auto* pr = new QHBoxLayout; pr->setContentsMargins(0, 0, 0, 0); pr->addWidget(detail_, 1); pr->addStretch(0); l->addLayout(pr, 1); }
    connect(picker_, &QComboBox::currentIndexChanged, this, [this](int r) { showReport(r); });
    connect(older_, &QCheckBox::toggled, this, [this] { refresh(); }); connect(export_, &QPushButton::clicked, this, &ReportsPage::exportPdf); connect(print_, &QPushButton::clicked, this, &ReportsPage::printIt);
    connect(ctx.bus, &DataBus::changed, this, &ReportsPage::refresh); refresh();
}
cc::ReportContext ReportsPage::context() const {
    cc::ReportContext c; c.consoleName = ctx_.company.toStdString(); auto v = cc::verifyChain(*ctx_.audit);            // "Verify before export": the chain is checked right now
    c.auditOk = v.ok(); c.auditStatus = v.ok() ? "Audit chain verified at export time: OK (" + std::to_string(v.core.total) + " entries)." : "WARNING: the audit chain did NOT verify at export time. " + cc::describeChain(v).detail;
    return c;
}
void ReportsPage::showEvent(QShowEvent* e) { QWidget::showEvent(e); if (ctx_.sessions) ctx_.sessions->sync(true); refresh(); }
void ReportsPage::refresh() {
    long long keepId = -1; int keepOld = -1; { const int c = picker_->currentIndex(); if (c >= 0 && c < (int)entries_.size()) { if (entries_[c].session) keepId = entries_[c].id; else keepOld = (int)entries_[c].oldIndex; } }
    picker_->blockSignals(true); rows_ = ctx_.org->reports(); sess_ = ctx_.sessions ? ctx_.sessions->list() : std::vector<cc::SessionListItem>(); picker_->clear(); entries_.clear(); int sel = -1;
    auto ui = [&](const std::string& iso) { return QDateTime::fromString(S(iso), Qt::ISODate); };
    for (auto& it : sess_) {          // the current session first (list() is newest first, and the open session is always the newest)
        const auto& r = it.rec; const QDateTime a = ui(r.startTs), b = ui(r.endTs); QString when = a.toString("d MMM yyyy, HH:mm");
        QString txt = r.open() ? QString("Current session (in progress) - %1 - %2 from %3 - %4 - %5 action%6").arg(S(r.number), a.toString("d MMM yyyy"), a.toString("HH:mm"), S(r.admin)).arg(it.actions).arg(it.actions == 1 ? "" : "s")
                               : QString("%1 - %2 to %3 - %4 - %5 action%6").arg(S(r.number), when, a.date() == b.date() ? b.toString("HH:mm") : b.toString("d MMM yyyy, HH:mm"), S(r.admin)).arg(it.actions).arg(it.actions == 1 ? "" : "s");
        if (r.id == keepId) sel = picker_->count(); picker_->addItem(txt); entries_.push_back({true, r.id, 0}); picker_->setItemData(picker_->count() - 1, txt, Qt::ToolTipRole);
    }
    if (older_->isChecked() && !rows_.empty()) {
        picker_->addItem(QString("\u2500\u2500 Older per-action reports (%1) \u2500\u2500").arg(rows_.size())); entries_.push_back({false, 0, (size_t)-1});
        if (auto* m = qobject_cast<QStandardItemModel*>(picker_->model())) m->item(picker_->count() - 1)->setFlags(Qt::NoItemFlags);
        for (size_t i = 0; i < rows_.size(); i++) { auto& r = rows_[i]; auto info = cc::reportListInfo(r.json); if ((int)i == keepOld) sel = picker_->count();
            picker_->addItem(QString("%1 \u2014 %2%3").arg(S(r.number), S(info.title.empty() ? r.trigger : info.title), info.subject.empty() || info.subject == "-" ? QString() : " \u2014 " + S(info.subject))); entries_.push_back({false, 0, i}); }
    }
    older_->setText(QString("Show older per-action reports (%1)").arg(rows_.size())); older_->setVisible(!rows_.empty());
    picker_->blockSignals(false); { int w = 0; for (int i = 0; i < picker_->count(); i++) w = qMax(w, picker_->fontMetrics().horizontalAdvance(picker_->itemText(i))); picker_->view()->setMinimumWidth(w + 48); picker_->setMinimumWidth(qMin(w + 48, 900)); }          // the whole text of every entry is readable
    status_->setText(QString("%1 session report(s)").arg(sess_.size()));
    if (entries_.empty()) { detail_->setHtml("<p style='color:#444'>No session report yet. A report is made for every sign-in.</p>"); export_->setEnabled(false); print_->setEnabled(false); return; }
    picker_->setCurrentIndex(sel < 0 ? 0 : sel); showReport(picker_->currentIndex());
}
static QString screenStyle(const QString& raw) {
    QString h = raw;          // on-screen look only (the PDF keeps its own): Sora, light row lines instead of boxed cells, muted table heads, black title
    h.replace("'DejaVu Sans',Arial,sans-serif", "'Sora',sans-serif").replace("background-color:#e8edf5;border:1px solid #b8c2d4", "color:#6b7078;border-bottom:1px solid #e3e6ea;text-align:left").replace("border:1px solid #cfd6e2", "border-bottom:1px solid #e3e6ea")
     .replace("color:#12305c", "color:#1a1f2b").replace("color:#b3261e;font-weight:bold\">Confidential", "color:#1a1f2b\">Confidential");
    h.replace("padding:3px", "padding:9px 8px");                       // roomy rows like the preview's tables (about 38 px high)
    h.replace("<p><b>", "<p style=\"margin-top:16px;margin-bottom:6px\"><b style=\"font-size:15px\">");
    static const QRegularExpression lv("(padding:9px 8px;color:(#[0-9a-f]{6}))\">(High|Medium|Low)<");        // level words become small coloured badges
    QString out; int last = 0; auto it = lv.globalMatch(h);
    while (it.hasNext()) { auto m = it.next(); out += h.mid(last, m.capturedStart() - last); const QString c = m.captured(2), w = m.captured(3); const QString bg = w == "High" ? "#fde7e9" : w == "Medium" ? "#fdf0d9" : "#e4f5ea"; out += m.captured(1) + "\"><span style=\"background-color:" + bg + ";color:" + c + ";font-size:11px;font-weight:bold\">&nbsp;" + w + "&nbsp;</span><"; last = m.capturedEnd(); }
    h = out + h.mid(last);
    return h;
}
void ReportsPage::showReport(int r) {
    if (r < 0 || r >= (int)entries_.size() || !entries_[r].session && entries_[r].oldIndex >= rows_.size()) { export_->setEnabled(false); print_->setEnabled(false); return; }
    detail_->setHtml(screenStyle(currentHtml())); export_->setEnabled(true); print_->setEnabled(true);
}
QString ReportsPage::currentHtml() const {
    const int r = picker_->currentIndex(); if (r < 0 || r >= (int)entries_.size()) return QString(); const Entry& e = entries_[r];
    if (e.session) { if (ctx_.sessions) ctx_.sessions->sync(true); return S(ctx_.sessions->html(e.id, context())); }          // the current session is rebuilt every time: everything up to now
    return S(cc::reportHtml(rows_[e.oldIndex].json, context()));
}
QString ReportsPage::footerText() const { return "Cyber Chowki v1.0, Air University CY104 - Confidential, internal use only"; }
QString ReportsPage::exportFileName() const {
    const int r = picker_->currentIndex(); if (r < 0 || r >= (int)entries_.size() || !entries_[r].session) return QString();
    for (auto& it : sess_) if (it.rec.id == entries_[r].id) return S(cc::SessionReports::fileName(it.rec.number, it.rec.open() ? cc::isoTime((long long)time(nullptr)) : it.rec.endTs));
    return QString();
}
void ReportsPage::exportPdf() {
    int r = picker_->currentIndex(); if (r < 0 || r >= (int)entries_.size()) return; const Entry e = entries_[r];
    const QString dir = ctx_.reportsDir.isEmpty() ? QDir::homePath() : ctx_.reportsDir;
    QString number; if (e.session) { for (auto& it : sess_) if (it.rec.id == e.id) number = S(it.rec.number); } else number = S(rows_[e.oldIndex].number);
    const QString def = QDir(dir).filePath(e.session ? exportFileName() : S(cc::reportFileName(rows_[e.oldIndex].number)));
    QString path = QFileDialog::getSaveFileName(this, "Export report as PDF", def, "PDF files (*.pdf)"); if (path.isEmpty()) return;
    if (!path.endsWith(".pdf", Qt::CaseInsensitive)) path += ".pdf";
    PdfResult res = e.session ? writeHtmlPdf(path, currentHtml(), "Cyber Chowki Session Report " + number, footerText()) : writeReportPdf(path, rows_[e.oldIndex].json, context());
    if (!res.ok) { QMessageBox::warning(this, "Export failed", res.error); return; }
    ctx_.org->auditOnly("report_exported", "exported " + number.toStdString() + " to PDF (" + std::to_string(res.pages) + (res.pages == 1 ? " page)" : " pages)")); emit ctx_.bus->changed();
    const QString full = QFileInfo(path).absoluteFilePath(); lastExport_ = full;
    QMessageBox box(QMessageBox::Information, "Report exported", "Saved to:\n" + full + (!e.session && res.pages > 1 ? "\n\nNote: it needed more than one page." : ""), QMessageBox::Ok, this);
    box.setTextInteractionFlags(Qt::TextSelectableByMouse); auto* open = box.addButton("Open folder", QMessageBox::ActionRole); box.exec();
    if (box.clickedButton() == open) QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(full).absolutePath()));
}
void ReportsPage::printIt() {
    int r = picker_->currentIndex(); if (r < 0 || r >= (int)entries_.size()) return; const Entry e = entries_[r];
    QString number; if (e.session) { for (auto& it : sess_) if (it.rec.id == e.id) number = S(it.rec.number); } else number = S(rows_[e.oldIndex].number);
    QPrinter printer(QPrinter::HighResolution); printer.setPageSize(QPageSize(QPageSize::A4)); printer.setDocName(number); QPrintDialog dlg(&printer, this); dlg.setWindowTitle("Print " + number); if (dlg.exec() != QDialog::Accepted) return;
    PdfResult res = e.session ? printHtml(&printer, currentHtml(), footerText()) : printReport(&printer, rows_[e.oldIndex].json, context()); if (!res.ok) { QMessageBox::warning(this, "Print failed", res.error); return; }
    ctx_.org->auditOnly("report_printed", "printed " + number.toStdString()); emit ctx_.bus->changed();
}
