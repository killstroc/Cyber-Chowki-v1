#include "login_dialog.h"
#include "widgets.h"
#include "auth_service.h"
#include <QLineEdit>
#include "password_edit.h"
#include <QLabel>
#include <QStyle>
#include <QPushButton>
#include <QStackedWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QTimer>
#include <QPainterPath>
#include <QPainter>
#include <QGuiApplication>
#include <QFutureWatcher>
#include <QtConcurrent/QtConcurrent>
#include "mailer.h"
#include "credits.h"
#include "net_status.h"
#include "connectivity.h"
#include "code_hint.h"
#include "code_boxes.h"
#include "forgot_cards.h"
#include <QKeyEvent>
#include <QMessageBox>

static QString maskMail(const QString& e) { const int at = e.indexOf('@'); if (at < 2) return e; return e.left(1) + "***" + e.mid(at - 1); }          // a***d@gmail.com
static void badMsg(QLabel* l, const QString& t) { l->setProperty("muted", false); l->setProperty("bad", true); l->style()->unpolish(l); l->style()->polish(l); l->setText(t); }
static void neutral(QLabel* l, const QString& t) { l->setProperty("bad", false); l->setProperty("muted", true); l->style()->unpolish(l); l->style()->polish(l); l->setText(t); }          // waiting text: the muted hint colour, never the error red
namespace {
class LockBadge : public QWidget {          // the round red badge with a padlock above "Account locked" (App_Login.html .lock)
public: LockBadge() { setFixedSize(54, 54); }
protected: void paintEvent(QPaintEvent*) override {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); p.setBrush(QColor(229, 103, 95, 31)); p.setPen(QPen(QColor(229, 103, 95, 128), 1)); p.drawEllipse(QRectF(0.5, 0.5, 53, 53));
    p.setBrush(Qt::NoBrush); QPen pen(QColor("#ff8a80"), 1.8); pen.setCapStyle(Qt::RoundCap); pen.setJoinStyle(Qt::RoundJoin); p.setPen(pen); const double k = 54 / 24.0; p.scale(k * 0.62, k * 0.62); p.translate(7.2, 7.2);
    p.drawRoundedRect(QRectF(5, 11, 14, 9), 2, 2); QPainterPath a; a.moveTo(8, 11); a.lineTo(8, 8); a.arcTo(QRectF(8, 4, 8, 8), 180, -180); a.lineTo(16, 11); p.drawPath(a); }
};
}
LoginDialog::LoginDialog(cc::AuthService& auth, QWidget* parent) : SignInShell(true, parent), auth_(auth) {
    stack_ = cards();
    // The one-time-code mode is stored inside the encrypted database, so it is unknown until the password is accepted. The banner is therefore hidden here and shown only in dev mode.
    banner_ = new QLabel("DEV MODE: the one-time code is printed to the terminal, not emailed"); banner_->setObjectName("banner"); banner_->setWordWrap(true); banner_->hide();

    auto* p1 = new QWidget; auto* l1 = new QVBoxLayout(p1); l1->setContentsMargins(0, 0, 0, 0); auto* h1 = new QLabel("Sign in"); h1->setProperty("h1", true); l1->addWidget(h1); auto* s1 = new QLabel("Welcome back. Sign in with your admin name and password."); s1->setProperty("muted", true); s1->setWordWrap(true); l1->addWidget(s1);
    l1->addWidget(new QLabel("Admin name"));
    user_ = new QLineEdit; user_->setObjectName("userEdit"); user_->setMaxLength(20); user_->setPlaceholderText("Admin name"); l1->addWidget(user_);
    l1->addWidget(new QLabel("Password"));
    pw_ = new PasswordLineEdit; pw_->setObjectName("loginPw"); pw_->setMaxLength(256); l1->addWidget(pw_);
    msg_ = new QLabel; msg_->setWordWrap(true); msg_->setProperty("bad", true); l1->addWidget(msg_);
    go_ = new QPushButton("Continue"); go_->setProperty("primary", true); go_->setDefault(true); l1->addWidget(go_);
    auto* fg = new QPushButton("Forgot password?"); fg->setObjectName("forgotLink"); fg->setProperty("link", true); l1->addWidget(fg, 0, Qt::AlignLeft); connect(fg, &QPushButton::clicked, this, &LoginDialog::forgot);
    stack_->addWidget(p1);

    auto* p2 = new QWidget; auto* l2 = new QVBoxLayout(p2); l2->setContentsMargins(0, 0, 0, 0); l2->addWidget(banner_); auto* h2 = new QLabel("Check your e-mail"); h2->setProperty("h1", true); l2->addWidget(h2);
    prompt_ = new QLabel; prompt_->setWordWrap(true); l2->addWidget(prompt_);
    code_ = new CodeBoxes(6); code_->setObjectName("loginCode"); l2->addWidget(code_);
    msg2_ = new QLabel; msg2_->setWordWrap(true); msg2_->setProperty("bad", true); l2->addWidget(msg2_);
    go2_ = new QPushButton("Verify"); go2_->setProperty("primary", true); go2_->setDefault(true); l2->addWidget(go2_);
    auto* row = new QHBoxLayout; toggleBtn_ = new QPushButton("Use a backup code instead"); toggleBtn_->setProperty("link", true);
    resend_ = new QPushButton("Send a new code"); resend_->setProperty("link", true); row->addWidget(toggleBtn_); row->addStretch(); row->addWidget(resend_); l2->addLayout(row);
    hint_ = makeCodeHint(auth_.otpMode() == "dev"); l2->addWidget(hint_);
    stack_->addWidget(p2);

    // page 3: "Account locked" (3 wrong passwords): the 8-digit unlock code from the security e-mail
    auto* p3 = new QWidget; auto* l3 = new QVBoxLayout(p3); l3->setContentsMargins(0, 0, 0, 0); auto* lk = new LockBadge; l3->addWidget(lk, 0, Qt::AlignLeft); l3->addSpacing(12); auto* h3 = new QLabel("Account locked"); h3->setProperty("h1", true); l3->addWidget(h3);
    unlockPrompt_ = new QLabel; unlockPrompt_->setObjectName("unlockPrompt"); unlockPrompt_->setWordWrap(true); l3->addWidget(unlockPrompt_);
    unlockCode_ = new CodeBoxes(8); unlockCode_->setObjectName("unlockCode"); l3->addWidget(unlockCode_);
    unlockMsg_ = new QLabel; unlockMsg_->setObjectName("unlockMsg"); unlockMsg_->setWordWrap(true); unlockMsg_->setProperty("bad", true); l3->addWidget(unlockMsg_);
    unlockGo_ = new QPushButton("Unlock"); unlockGo_->setProperty("primary", true); unlockGo_->setProperty("red", true); unlockGo_->setText("Unlock account"); unlockGo_->setObjectName("unlockGo"); l3->addWidget(unlockGo_);
    unlockResend_ = new QPushButton("Send a new unlock code"); unlockResend_->setProperty("link", true); unlockResend_->setObjectName("unlockResend"); l3->addWidget(unlockResend_, 0, Qt::AlignLeft);
    l3->addWidget(makeCodeHint(auth_.otpMode() == "dev")); stack_->addWidget(p3);
    unlockTimer_ = new QTimer(this); unlockTimer_->setInterval(1000); connect(unlockTimer_, &QTimer::timeout, this, &LoginDialog::tickUnlock);
    connect(unlockGo_, &QPushButton::clicked, this, &LoginDialog::tryUnlock); connect(unlockCode_, &QLineEdit::returnPressed, this, &LoginDialog::tryUnlock); connect(unlockResend_, &QPushButton::clicked, this, &LoginDialog::sendUnlock);
    offline_ = offlineLabel();
    timer_ = new QTimer(this); timer_->setInterval(1000);
    connect(timer_, &QTimer::timeout, this, &LoginDialog::tick);
    connect(go_, &QPushButton::clicked, this, &LoginDialog::tryPassword); connect(pw_, &QLineEdit::returnPressed, this, &LoginDialog::tryPassword);
    connect(go2_, &QPushButton::clicked, this, &LoginDialog::tryCode); connect(code_, &QLineEdit::returnPressed, this, &LoginDialog::tryCode);
    connect(toggleBtn_, &QPushButton::clicked, this, &LoginDialog::toggleBackup);
    connect(resend_, &QPushButton::clicked, this, [this] { sendCode(); });
    forgotCards_ = new ForgotCards(auth_, this); connect(forgotCards_, &ForgotCards::cancelled, this, [this] { swapTo(0); user_->setFocus(); });
    connect(forgotCards_, &ForgotCards::finished, this, [this] { swapTo(0); if (forgotCards_->wantsReset()) {
        std::string err; if (!auth_.destroyOrganisation(&err)) { msg_->setStyleSheet("color:#f0968f"); msg_->setText(QString::fromStdString(err)); return; }
        QMessageBox::information(this, "Organisation erased", "The data of this Console was erased. The setup starts next."); reject(); return; }
        if (forgotCards_->done()) { msg_->setStyleSheet("color:#7ddf9f"); msg_->setText("Password changed. Sign in with the new password."); user_->clear(); pw_->clear(); tick(); } });
    tick(); if (auth_.accountLocked()) showUnlock(false); else user_->setFocus();         // still locked from an earlier start: the code was sent then
}
void LoginDialog::tick() {      // shows the remaining lock time, re-enables the form when it ends
    long long s = auth_.lockRemaining();
    if (s > 0) { msg_->setText(QString("Too many wrong passwords. Locked for %1:%2 more.").arg(s / 60).arg(s % 60, 2, 10, QChar('0'))); go_->setEnabled(false); pw_->setEnabled(false); if (!timer_->isActive()) timer_->start(); }
    else { if (!pw_->isEnabled()) { msg_->clear(); } go_->setEnabled(true); pw_->setEnabled(true); timer_->stop(); }
}
void LoginDialog::tryPassword() {
    if (pw_->text().isEmpty()) return;
    go_->setEnabled(false); setCursor(Qt::WaitCursor); QGuiApplication::processEvents();     // Argon2id takes a moment
    auto r = auth_.loginUser(user_->text().trimmed().toStdString(), pw_->text().toStdString()); unsetCursor(); pw_->clear();
    using S = cc::LoginStatus;
    if (r.status == S::PasswordOk) {
        swapTo(1); useBackup_ = true; toggleBackup(); sendCode(); code_->setFocus(); return;
    }
    go_->setEnabled(true);
    if (r.status == S::Locked && r.unlockRequired) { showUnlock(true); return; }
    if (r.status == S::Locked) tick();
    else if (r.status == S::BadPassword) msg_->setText(QString("Wrong admin name or password. %1 attempt(s) left before the account is locked.").arg(r.failuresLeft));       // the same text whichever of the two was wrong
    else msg_->setText("Sign-in failed.");
}
void LoginDialog::toggleBackup() {
    useBackup_ = !useBackup_; code_->clear();
    static_cast<CodeBoxes*>(code_)->setLongMode(useBackup_, 32); code_->setPlaceholderText(useBackup_ ? "XXXX-XXXX-XXXX-XXXX-XXXX" : "");
    toggleBtn_->setText(useBackup_ ? "Use the email code instead" : "Use a backup code instead"); resend_->setVisible(true); if (hint_) hint_->setVisible(!useBackup_);       // the hint belongs to the e-mailed code, not to backup codes
}
void LoginDialog::sendCode() {
    if (offlineBlocksMail()) { badMsg(msg2_, cc::offlineCodeText()); resend_->setEnabled(false); return; }       // no try is used and no timer is started
    msg2_->clear(); cc::AuthService::MailJob job = auth_.beginOtp();
    if (!job.needsSend) { sendDone(job.ok); return; }                        // dev mode (code printed) or a configuration problem: decided at once, nothing to wait for
    sending_ = true; resend_->setEnabled(false); prompt_->setText("Sending the sign-in code to your e-mail…"); neutral(msg2_, "You can wait, or use a backup code now.");
    auto* w = new QFutureWatcher<cc::MailResult>(this);
    connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w, job] { cc::MailResult r = w->result(); w->deleteLater(); sending_ = false; resend_->setEnabled(true); msg2_->clear(); auth_.finishOtp(job, r); sendDone(r.ok); });
    w->setFuture(QtConcurrent::run([job] { return job.send(); }));         // only the copies inside the job are used on the other thread; the database is touched on this thread
}
void LoginDialog::sendDone(bool sent) {
    const bool dev = auth_.otpMode() == "dev"; banner_->setVisible(dev);
    if (sent) { if (useBackup_) toggleBackup(); prompt_->setText(dev ? QString("Enter the 6-digit code. In dev mode it was printed in the terminal that started the Console.") : QString("A 6-digit code was sent to <b>%1</b>. It expires in 5:00.").arg(maskMail(QString::fromStdString(auth_.email())).toHtmlEscaped())); msg2_->clear(); code_->setFocus(); return; }
    if (!useBackup_) toggleBackup();                                         // failed: go straight to the backup-code field; "Send a new code" stays available
    prompt_->setText("Enter one of your backup codes, or press \"Send a new code\" to try again."); badMsg(msg2_, QString::fromStdString(auth_.lastOtpError().empty() ? std::string("The code could not be sent.") : auth_.lastOtpError())); code_->setFocus();
}
void LoginDialog::tryCode() {
    QString c = code_->text().trimmed(); if (c.isEmpty()) return;
    if (sending_ && !useBackup_) { neutral(msg2_, "The code is still being sent. Please wait a moment, or use a backup code."); return; }
    if (useBackup_) { if (auth_.verifyBackupCode(c.toStdString())) { accept(); return; } badMsg(msg2_, "That backup code is not valid or was already used."); }
    else {
        switch (auth_.verifyOtp(c.toStdString())) {
            case cc::MfaStatus::Ok: accept(); return;
            case cc::MfaStatus::Expired: badMsg(msg2_, "The code expired. Press \"Send a new code\"."); break;
            case cc::MfaStatus::TooMany: badMsg(msg2_, "Too many tries. Press \"Send a new code\"."); break;
            case cc::MfaStatus::NoneIssued: badMsg(msg2_, "No active code. Press \"Send a new code\"."); break;
            default: badMsg(msg2_, "Wrong code."); }
    }
    code_->clear();
}

bool LoginDialog::offlineBlocksMail() const { return net_ && !net_->online() && auth_.otpMode() != "dev"; }
void LoginDialog::setNetStatus(NetStatus* n) { net_ = n; if (n) connect(n, &NetStatus::changed, this, [this] { netChanged(); }); netChanged(); }
void LoginDialog::netChanged() {
    const bool off = net_ && !net_->online(); offline_->setVisible(off);
    if (resend_ && !sending_) resend_->setEnabled(!off || auth_.otpMode() == "dev");
    if (unlockResend_) { const bool wait = auth_.unlockResendIn() > 0; unlockResend_->setEnabled(!unlockSending_ && !wait && !(off && auth_.otpMode() != "dev")); }
}
void LoginDialog::showUnlock(bool mailNow) {
    swapTo(2); unlockCode_->clear(); unlockMsg_->clear();
    unlockPrompt_->setText("Too many wrong passwords. For your safety the account stays locked until you type the 8-digit unlock code that was sent to your admin e-mail address (valid 15 minutes, works once)." + QString(auth_.mustChangePassword() ? " This is the second lock within 24 hours: you must choose a new password right after the unlock." : ""));
    if (mailNow) sendUnlock(); tickUnlock();
}
void LoginDialog::sendUnlock() {
    if (offlineBlocksMail()) { unlockMsg_->setText(cc::offlineCodeText()); netChanged(); return; }
    unlockMsg_->clear(); auto job = auth_.beginUnlockMail();
    if (!job.needsSend) { if (!job.ok) unlockMsg_->setText(QString::fromStdString(job.error)); tickUnlock(); return; }
    unlockSending_ = true; unlockResend_->setEnabled(false);
    auto* w = new QFutureWatcher<cc::MailResult>(this);
    connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w, job] { cc::MailResult r = w->result(); w->deleteLater(); unlockSending_ = false; const bool ok = auth_.finishUnlockMail(job, r); unlockSendDone(ok); });
    w->setFuture(QtConcurrent::run([job] { return job.send(); }));
}
void LoginDialog::unlockSendDone(bool ok) { if (!ok) unlockMsg_->setText(QString::fromStdString(auth_.lastOtpError().empty() ? std::string("The code could not be sent.") : auth_.lastOtpError())); tickUnlock(); }
void LoginDialog::tickUnlock() {
    const long long w = auth_.unlockResendIn(); unlockResend_->setText(w > 0 ? QString("Send a new unlock code (in %1 s)").arg(w) : QString("Send a new unlock code")); if (w > 0 && !unlockTimer_->isActive()) unlockTimer_->start(); if (w == 0) unlockTimer_->stop(); netChanged();
}
void LoginDialog::tryUnlock() {
    const QString c = unlockCode_->text().trimmed(); if (c.size() != 8) { unlockMsg_->setText("Type all 8 digits."); return; }
    switch (auth_.verifyUnlockCode(c.toStdString())) {
        case cc::MfaStatus::Ok: swapTo(0); msg_->setStyleSheet("color:#7ddf9f"); msg_->setText("Account unlocked. Sign in again."); pw_->setEnabled(true); go_->setEnabled(true); break;
        case cc::MfaStatus::Expired: unlockMsg_->setText("The code expired. Press \"Send a new unlock code\"."); break;
        case cc::MfaStatus::TooMany: unlockMsg_->setText("3 wrong codes: this code is cancelled. Press \"Send a new unlock code\"."); break;
        case cc::MfaStatus::NoneIssued: unlockMsg_->setText("No active code. Press \"Send a new unlock code\"."); break;
        default: unlockMsg_->setText(QString("Wrong code. %1 try(ies) left.").arg(auth_.unlockTriesLeft())); }
    unlockCode_->clear(); tickUnlock();
}
void LoginDialog::forgot() { forgotCards_->setNetStatus(net_); forgotCards_->start(); }
void LoginDialog::keyPressEvent(QKeyEvent* e) {
    if (e->key() == Qt::Key_F11 || (e->key() == Qt::Key_Escape && isFullScreen())) { SignInShell::keyPressEvent(e); return; }     // full screen first
    if (e->key() == Qt::Key_Escape && stack_->currentIndex() >= forgotCards_->firstIndex() && stack_->currentIndex() < forgotCards_->firstIndex() + forgotCards_->cardCount() - 1) { swapTo(0); user_->setFocus(); return; }     // Esc goes back to the login card from the Forgot password steps
    SignInShell::keyPressEvent(e);
}
