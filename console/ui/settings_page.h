#pragma once
// Settings page: only options that really work (change password, admin name, email, sender status, session timeout, reset organization).
#include "app_context.h"
#include <QWidget>
class QPlainTextEdit; class QLabel; class QLineEdit; class QSpinBox; class QComboBox; class PasswordLineEdit; class QPushButton;
class SettingsPage : public QWidget {
    Q_OBJECT
public:
    explicit SettingsPage(AppContext& ctx, QWidget* parent = nullptr);
public slots:
    void refresh();
    void restoreBackup();             // opens the encrypted-backup restore dialog (also reachable from the Audit Log page)
signals:
    void resetRequested();
    void adminRenamed(const QString& name);       // the sidebar shows the new name
    void signOutRequested();          // after a restore: the restored data needs a fresh login
private:
    void openChange(int kind); void saveTimeout(); void createBackup(); void testEmail(); void saveRoots();
    AppContext& ctx_;  QLabel *recMsg_ = nullptr, *gmailState_, *gmailMsg_, *nameMsg_, *pwMsg_, *emailMsg_, *timeoutMsg_, *email_; QPushButton* testBtn_ = nullptr; QSpinBox* timeout_; QPlainTextEdit* rootsEdit_ = nullptr; QLabel* rootsMsg_ = nullptr;
};
