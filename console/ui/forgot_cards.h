#pragma once
// Forgot password as CARDS inside the sign-in window (NEXT_TASK_17; the logic and messages are those of NEXT_TASK_16). UI only: every rule, code, lock and the re-key live in cc::AuthService.
// Step 1 name or e-mail (always goes on), step 2 e-mailed code, step 3 ONE recovery code, step 4 the new password, then the recovery-codes card. Nobody is signed in afterwards.
#include <QObject>
namespace cc { class AuthService; }
class QLineEdit; class QLabel; class QPushButton; class StrengthBar; class NetStatus; class CodeBoxes; class SignInShell; class QTimer;
class ForgotCards : public QObject {
    Q_OBJECT
public:
    ForgotCards(cc::AuthService& auth, SignInShell* shell);
    void start();                                       // empties the fields and shows card 1
    void setNetStatus(NetStatus* n);
    bool done() const { return done_; }                 // the password was changed
    bool wantsReset() const { return wantsReset_; }     // "No recovery codes": the admin chose "Reset organisation"
    int firstIndex() const { return base_; } int cardCount() const { return 5; }
signals:
    void cancelled();                                   // back to the login card
    void finished();                                    // the codes were saved: back to the login card with the success line (or, with wantsReset(), the data was to be erased)
private:
    void show(int i); void step1(); void sendCode(); void sendDone(bool ok); void step2(); void step3(); void step4(); void tick(); void refreshRules(); void netChanged(); bool offline() const; void ended();
    cc::AuthService& auth_; SignInShell* shell_; int base_ = 0; NetStatus* net_ = nullptr; bool done_ = false, wantsReset_ = false, sending_ = false;
    QLineEdit *who_, *rec_, *pw_, *pw2_; CodeBoxes* code_; QLabel *msg1_, *prompt2_, *msg2_, *msg3_, *rules_, *msg4_, *off2_; QPushButton *go1_, *go2_, *resend_, *go3_, *go4_, *resetLink_; StrengthBar* bar_; QTimer* timer_;
};
