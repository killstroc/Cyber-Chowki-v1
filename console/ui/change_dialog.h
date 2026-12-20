#pragma once
// Two-step dialog for "Change password" and "Change admin name" (NEXT_TASK_11). UI only: every rule, the lockout, the code and the re-key live in cc::AuthService.
// Step 1: the details (current password first). Step 2: the e-mailed code. Nothing changes until the code is accepted.
#include <QDialog>
namespace cc { class AuthService; struct MailResult; }
class QLineEdit; class QLabel; class QPushButton; class QStackedWidget; class QTimer; class QVBoxLayout;
class ChangeDialog : public QDialog {
    Q_OBJECT
public:
    enum Kind { Password = 1, AdminName = 2, Email = 3, Regenerate = 4 };
    ChangeDialog(cc::AuthService& auth, Kind kind, QWidget* parent = nullptr);
    bool done() const { return done_; }
    QStringList newBackupCodes() const { return codes_; }
    void setNetStatus(class NetStatus* n);            // offline: the code cannot be sent, so Send / Continue stay off and no try or timer is used
private:
    void netChanged(); bool offline() const; void step1(); void sendCode(); void sendFinished(bool ok); void submitCode(); void tick(); void refreshRules();
    cc::AuthService& auth_; Kind kind_; bool done_ = false, sending_ = false; QStringList codes_;
    QStackedWidget* stack_; QLineEdit *cur_, *new_, *confirm_, *code_; QLabel *rules_, *msg1_, *msg2_, *prompt_; QPushButton *next_, *go_, *resend_; QTimer* timer_; class NetStatus* net_ = nullptr; class StrengthBar* bar_ = nullptr; QLabel* offline1_ = nullptr; QLabel* offline2_ = nullptr;
};
