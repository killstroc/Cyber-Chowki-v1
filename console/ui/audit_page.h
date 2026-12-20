#pragma once
// Audit Log page (SPEC 9): read-only table, search and filters, "Verify chain". There is no edit and no delete anywhere.
#include "app_context.h"
#include <QWidget>
class QComboBox; class QLabel; class QLineEdit; class QTableWidget; class QPushButton;
class AuditPage : public QWidget {
    Q_OBJECT
public:
    explicit AuditPage(AppContext& ctx, QWidget* parent = nullptr);
public slots:
    void refresh();
    void runVerify() { verify(); }     // same as pressing "Verify chain"
signals:
    void restoreFromBackupRequested();   // the "Restore from encrypted backup..." link (the Settings page owns that dialog)
protected: void resizeEvent(QResizeEvent*) override;
private:
    void fitColumns(); void verify(); void fill(); void simulateTamper(); void restoreLog(); void updateDemoButtons();
    AppContext& ctx_; QLineEdit *search_, *from_, *to_; QComboBox* action_; QTableWidget* table_; QLabel *banner_, *count_; QPushButton *simulate_, *restoreLog_; std::vector<long long> bad_, broken_;
};
