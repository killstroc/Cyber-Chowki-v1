#pragma once
// Reports page (NEXT_TASK_26 Part C): ONE report per login session; the older per-action reports stay readable behind a switch. Content comes from cc::SessionReports::html / cc::reportHtml.
#include "app_context.h"
#include "report_doc.h"
#include "session_report.h"
#include <QWidget>
class QComboBox; class QTextBrowser; class QPushButton; class QLabel; class QCheckBox;
class ReportsPage : public QWidget {
    Q_OBJECT
public:
    explicit ReportsPage(AppContext& ctx, QWidget* parent = nullptr);
    QString lastExport() const { return lastExport_; }
    QString exportFileName() const;                 // CyberChowki_Session_<number>_<date>.pdf of the selected session report ("" when an old report is selected)
public slots:
    void refresh();
protected:
    void showEvent(QShowEvent*) override;
private:
    struct Entry { bool session = false; long long id = 0; size_t oldIndex = 0; };
    cc::ReportContext context() const; void showReport(int row); void exportPdf(); void printIt(); QString currentHtml() const; QString footerText() const;
    AppContext& ctx_; QComboBox* picker_; QCheckBox* older_; QTextBrowser* detail_; QPushButton *export_, *print_; QLabel* status_; std::vector<cc::ReportRow> rows_; std::vector<cc::SessionListItem> sess_; std::vector<Entry> entries_; QString lastExport_;
};
