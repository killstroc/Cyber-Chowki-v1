#pragma once
// Login: password -> email OTP (or backup code). UI only; AuthService does the work.
#include "signin_shell.h"
namespace cc { class AuthService; }
class NetStatus;
class QKeyEvent; class QLineEdit; class QLabel; class QPushButton; class QStackedWidget; class QTimer;
class ForgotCards;
class LoginDialog : public SignInShell {
    Q_OBJECT
public:
    explicit LoginDialog(cc::AuthService& auth, QWidget* parent = nullptr);
    bool sending() const { return sending_; }
    void showLogin() { swapTo(0); }
    void setNetStatus(NetStatus* n);                 // the offline line under the card; the send buttons stay off while offline
protected:
    void keyPressEvent(QKeyEvent*) override;
private:
    void forgot(); void tryPassword(); void tryCode(); void showUnlock(bool mailNow); void sendUnlock(); void unlockSendDone(bool ok); void tryUnlock(); void tickUnlock(); void netChanged();
    bool offlineBlocksMail() const; void tick(); void toggleBackup(); void sendCode(); void sendDone(bool sent);
    cc::AuthService& auth_; bool useBackup_ = false, sending_ = false; QStackedWidget* stack_; ForgotCards* forgotCards_ = nullptr;
    QLineEdit *pw_, *code_; QLabel *msg_, *msg2_, *prompt_; QPushButton *go_, *go2_, *toggleBtn_, *resend_; QTimer* timer_; QLabel* banner_; QLabel* hint_ = nullptr;
    QLineEdit *user_ = nullptr, *unlockCode_ = nullptr; QLabel *unlockPrompt_ = nullptr, *unlockMsg_ = nullptr, *offline_ = nullptr; QPushButton *unlockGo_ = nullptr, *unlockResend_ = nullptr; QTimer* unlockTimer_ = nullptr; NetStatus* net_ = nullptr; bool unlockSending_ = false;
};
