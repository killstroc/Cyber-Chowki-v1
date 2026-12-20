#pragma once
// First-run wizard (SPEC 5.1). UI only: all rules live in password_policy / AuthService.
#include "signin_shell.h"
#include <QList>
namespace cc { class AuthService; class RegistrationService; }
#include <memory>
class QLineEdit; class QSpinBox; class QLabel; class QPushButton; class QStackedWidget; class QCheckBox;
class SetupWizard : public SignInShell {
    Q_OBJECT
public:
    explicit SetupWizard(cc::AuthService& auth, QWidget* parent = nullptr);                                  // dev mode (code printed in the terminal): labs and tests
    SetupWizard(cc::AuthService& auth, cc::RegistrationService& reg, QWidget* parent = nullptr);            // the Console: the code is e-mailed from the project sender unless started in dev mode
    ~SetupWizard() override;
    void setNetStatus(class NetStatus* n) { net_ = n; }          // offline: the code is not requested (no try, no timer) and the message says so
    void reject() override;
private:
    void init(); void refresh(); void submit(); void sendCode(); void sendDone(bool ok, const QString& err); void submitCode(); void tickCode();
    cc::AuthService& auth_; cc::RegistrationService* reg_ = nullptr; std::unique_ptr<cc::RegistrationService> own_; bool sending_ = false; class NetStatus* net_ = nullptr; QStackedWidget* stack_;
    QLineEdit* code_ = nullptr; QLabel *codePrompt_ = nullptr, *codeMsg_ = nullptr; QPushButton *codeGo_ = nullptr, *codeResend_ = nullptr; QCheckBox* terms_ = nullptr; class StrengthBar* bar_ = nullptr; class QTimer* codeTimer_ = nullptr;
    QLineEdit *company_, *user_, *email_, *pw_, *pw2_; QSpinBox* maxUsers_;
    QList<QLabel*> ruleLabels_; QLabel *matchLabel_, *error_, *codes_; QPushButton *next_, *finish_; QCheckBox* saved_; bool onCodes_ = false;
};
