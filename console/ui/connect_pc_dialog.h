#pragma once
// "Connect PC": step 2 of the one-command Add PC wizard (NEXT_TASK_7 step 6). UI only: it shows what cc::EnrollService reports and
// cancels the code when the admin closes it early. Every rule (code, expiry, IP binding, files) lives in EnrollService.
#include "app_context.h"
#include "enroll_service.h"
#include <QDialog>
class QLabel; class QLineEdit; class QPushButton; class QTimer;
class ConnectPcDialog : public QDialog {
    Q_OBJECT
public:
    ConnectPcDialog(AppContext& ctx, const cc::EnrollStart& start, const QString& pcName, QWidget* parent = nullptr);
    bool manualRequested() const { return manual_; }                  // the admin chose "Advanced: manual setup"
    long long userId() const { return start_.userId; }
    static QString checklistText(const cc::EnrollProgress& p, int row);   // plain text of one checklist row, for the dialog and the tests
public slots:
    void reject() override;                                           // closing early invalidates the code and removes the Pending PC again
private:
    void tick();
    AppContext& ctx_; cc::EnrollStart start_; bool manual_ = false, finished_ = false;
    QLabel *left_, *rows_[4], *msg_; QLineEdit *cmd_, *pinned_; QPushButton *close_; QTimer* timer_;
};
