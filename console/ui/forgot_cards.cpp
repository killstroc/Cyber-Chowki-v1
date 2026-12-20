#include "forgot_cards.h"
#include "signin_shell.h"
#include <QStackedWidget>
#include "auth_service.h"
#include "code_boxes.h"
#include "code_hint.h"
#include "connectivity.h"
#include "extras.h"
#include "net_status.h"
#include "password_edit.h"
#include "password_policy.h"
#include "widgets.h"
#include <QFutureWatcher>
#include <QGuiApplication>
#include <QApplication>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QStackedWidget>
#include <QFrame>
#include <QTimer>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrent>
static QString S(const std::string& s) { return QString::fromStdString(s); }
static const char* kGeneric = "That code is not valid. Check it and try again.";       // one message for a wrong code, a used code and an unknown account
ForgotCards::ForgotCards(cc::AuthService& auth, SignInShell* shell) : QObject(shell), auth_(auth), shell_(shell) {
    base_ = shell_->cards()->count();
    auto page = [&](const QString& title, const QString& help) { auto* w = new QWidget; w->setObjectName("forgotCard"); auto* l = new QVBoxLayout(w); l->setContentsMargins(0, 0, 0, 0); auto* h = new QLabel(title); h->setProperty("h1", true); l->addWidget(h);
        auto* d = new QLabel(help); d->setWordWrap(true); d->setProperty("muted", true); l->addWidget(d); shell_->cards()->addWidget(w); return l; };
    { auto* l = page("Forgot password", "Step 1 of 4: type your admin name or your admin e-mail address. A code is e-mailed to the address stored for the admin. You will also need one of your 8 recovery codes."); who_ = new QLineEdit; who_->setObjectName("forgotWho"); who_->setMaxLength(120); who_->setPlaceholderText("Admin name or e-mail"); l->addWidget(who_);
      msg1_ = new QLabel; msg1_->setObjectName("forgotMsg1"); msg1_->setWordWrap(true); msg1_->setStyleSheet("color:#f0968f"); l->addWidget(msg1_); go1_ = new QPushButton("Send me the code"); go1_->setObjectName("forgotGo1"); go1_->setProperty("primary", true); l->addWidget(go1_);
      auto* c = new QPushButton("Cancel"); l->addWidget(c); connect(c, &QPushButton::clicked, this, &ForgotCards::cancelled); }
    { auto* l = page("Check your e-mail", ""); prompt2_ = new QLabel; prompt2_->setWordWrap(true); l->addWidget(prompt2_); code_ = new CodeBoxes(6); code_->setObjectName("forgotCode"); l->addWidget(code_);
      off2_ = new QLabel(cc::offlineCodeText()); off2_->setObjectName("forgotOffline"); off2_->setWordWrap(true); off2_->setStyleSheet("color:#e8b84f"); off2_->hide(); l->addWidget(off2_);
      msg2_ = new QLabel; msg2_->setObjectName("forgotMsg2"); msg2_->setWordWrap(true); msg2_->setStyleSheet("color:#f0968f"); l->addWidget(msg2_); go2_ = new QPushButton("Continue"); go2_->setObjectName("forgotGo2"); go2_->setProperty("primary", true); l->addWidget(go2_);
      resend_ = new QPushButton("Send a new code"); resend_->setObjectName("forgotResend"); resend_->setProperty("link", true); l->addWidget(resend_, 0, Qt::AlignLeft); l->addWidget(makeCodeHint(auth_.otpMode() == "dev")); auto* c = new QPushButton("Cancel"); l->addWidget(c); connect(c, &QPushButton::clicked, this, &ForgotCards::cancelled); }
    { auto* l = page("Enter a recovery code", "Step 3 of 4: type ONE of your 8 recovery codes (20 characters, shown once when you set up or last regenerated them). It is used up when the password is reset."); rec_ = new QLineEdit; rec_->setObjectName("forgotRecovery"); rec_->setMaxLength(32); rec_->setAlignment(Qt::AlignCenter); rec_->setPlaceholderText("XXXX-XXXX-XXXX-XXXX-XXXX"); l->addWidget(rec_);
      msg3_ = new QLabel; msg3_->setObjectName("forgotMsg3"); msg3_->setWordWrap(true); msg3_->setStyleSheet("color:#f0968f"); l->addWidget(msg3_); go3_ = new QPushButton("Continue"); go3_->setObjectName("forgotGo3"); go3_->setProperty("primary", true); l->addWidget(go3_);
      resetLink_ = new QPushButton("Reset organisation (erases all data)…"); resetLink_->setObjectName("forgotResetLink"); resetLink_->setProperty("link", true); resetLink_->hide(); l->addWidget(resetLink_, 0, Qt::AlignLeft); auto* c = new QPushButton("Cancel"); l->addWidget(c); connect(c, &QPushButton::clicked, this, &ForgotCards::cancelled); }
    { auto* l = page("Choose a new password", "Step 4 of 4: the new password must meet every rule below."); pw_ = new PasswordLineEdit; pw_->setObjectName("forgotPw"); pw_->setPlaceholderText("New password"); pw_->setMaxLength(256); pw2_ = new PasswordLineEdit; pw2_->setObjectName("forgotPw2"); pw2_->setPlaceholderText("Repeat the new password"); pw2_->setMaxLength(256); l->addWidget(pw_); l->addWidget(pw2_);
      rules_ = new QLabel; rules_->setObjectName("rulesLabel"); rules_->setProperty("rule", true); rules_->setTextFormat(Qt::RichText); l->addWidget(rules_); bar_ = new StrengthBar; bar_->setFixedSize(65, 3); l->addWidget(bar_, 0, Qt::AlignRight);
      msg4_ = new QLabel; msg4_->setObjectName("forgotMsg4"); msg4_->setWordWrap(true); msg4_->setStyleSheet("color:#f0968f"); l->addWidget(msg4_); go4_ = new QPushButton("Set new password"); go4_->setObjectName("forgotGo4"); go4_->setProperty("primary", true); go4_->setEnabled(false); l->addWidget(go4_);
      auto* c = new QPushButton("Cancel"); l->addWidget(c); connect(c, &QPushButton::clicked, this, &ForgotCards::cancelled); }
    timer_ = new QTimer(this); timer_->setInterval(1000); connect(timer_, &QTimer::timeout, this, &ForgotCards::tick);
    connect(go1_, &QPushButton::clicked, this, &ForgotCards::step1); connect(who_, &QLineEdit::returnPressed, this, &ForgotCards::step1);
    connect(go2_, &QPushButton::clicked, this, &ForgotCards::step2); connect(code_, &QLineEdit::returnPressed, this, &ForgotCards::step2); connect(resend_, &QPushButton::clicked, this, &ForgotCards::sendCode);
    connect(go3_, &QPushButton::clicked, this, &ForgotCards::step3); connect(rec_, &QLineEdit::returnPressed, this, &ForgotCards::step3);
    connect(go4_, &QPushButton::clicked, this, &ForgotCards::step4); connect(pw_, &QLineEdit::textChanged, this, &ForgotCards::refreshRules); connect(pw2_, &QLineEdit::textChanged, this, &ForgotCards::refreshRules);
    connect(resetLink_, &QPushButton::clicked, this, [this] { if (QMessageBox::warning(shell_, "Reset organisation", "This ERASES the database, the admin account and the recovery file of this Console. The audit log goes with it. Agents must be enrolled again.\n\nContinue?", QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) == QMessageBox::Yes) { wantsReset_ = true; emit finished(); } });
    refreshRules();
}
bool ForgotCards::offline() const { return net_ && !net_->online() && auth_.otpMode() != "dev"; }
void ForgotCards::setNetStatus(NetStatus* n) { if (n == net_) { netChanged(); return; } net_ = n; if (n) connect(n, &NetStatus::changed, this, [this] { netChanged(); }); netChanged(); }
void ForgotCards::netChanged() { const bool off = offline(); off2_->setVisible(off); go1_->setEnabled(!off); if (!sending_) resend_->setEnabled(!off && auth_.forgotResendIn() == 0); if (off && shell_->cards()->currentIndex() == base_) msg1_->setText(cc::offlineCodeText()); else if (!off && msg1_->text() == cc::offlineCodeText()) msg1_->clear(); }
void ForgotCards::step1() {
    if (offline()) { netChanged(); return; }                       // no code can be sent: nothing starts, no try, no timer
    const auto st = auth_.startForgot(who_->text().trimmed().toStdString()); if (!st.ok) { msg1_->setText(S(st.error)); return; }
    msg1_->clear(); show(1); sendCode();
}
void ForgotCards::sendCode() {
    if (offline()) { netChanged(); return; }
    msg2_->clear(); auto job = auth_.beginForgotCode();
    if (!job.needsSend) { if (job.ok || job.error.empty()) sendDone(true); else { msg2_->setText(S(job.error)); tick(); } return; }
    sending_ = true; resend_->setEnabled(false); prompt2_->setText("Sending the code…");
    auto* w = new QFutureWatcher<cc::MailResult>(this);
    connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w, job] { cc::MailResult r = w->result(); w->deleteLater(); sending_ = false; const bool ok = auth_.finishForgotCode(job, r); sendDone(ok); });
    w->setFuture(QtConcurrent::run([job] { return job.send(); }));
}
void ForgotCards::sendDone(bool ok) {
    if (ok) { prompt2_->setText(auth_.otpMode() == "dev" ? "Step 2 of 4: enter the 6-digit code. In dev mode it was printed in the terminal that started the Console." : "Step 2 of 4: if an account matches, a 6-digit code was sent to its admin e-mail address. It is valid for 5 minutes and you have 3 tries together with the recovery code."); code_->setFocus(); }
    else { prompt2_->setText("The code could not be sent."); msg2_->setText(S(auth_.lastOtpError())); }
    tick();
}
void ForgotCards::tick() { const long long w = auth_.forgotResendIn(); resend_->setEnabled(!sending_ && w == 0 && !offline()); resend_->setText(w > 0 ? QString("Send a new code (in %1 s)").arg(w) : QString("Send a new code")); if (w > 0 && !timer_->isActive()) timer_->start(); if (w == 0) timer_->stop(); }
void ForgotCards::ended() { const long long b = auth_.forgotBlockedSeconds(); show(0); msg1_->setText("Too many wrong tries. Forgot password is blocked for " + QString::number((b + 59) / 60) + " minutes. Nothing was changed."); who_->clear(); code_->clear(); rec_->clear(); }
void ForgotCards::step2() {
    const QString c = code_->text().trimmed(); if (c.isEmpty() || sending_) return; using M = cc::MfaStatus; const auto st = auth_.verifyForgotCode(c.toStdString()); code_->clear();
    switch (st) {
        case M::Ok: msg2_->clear(); show(2); rec_->setFocus(); return;
        case M::TooMany: ended(); return;
        case M::Expired: msg2_->setText("The code expired. Press \"Send a new code\"."); break;
        case M::NoneIssued: msg2_->setText("No active code. Press \"Send a new code\"."); break;
        default: msg2_->setText(QString(kGeneric) + QString(" %1 try(ies) left.").arg(auth_.forgotTriesLeft())); }
    tick();
}
void ForgotCards::step3() {
    const QString c = rec_->text().trimmed(); if (c.isEmpty()) return; go3_->setEnabled(false); QApplication::setOverrideCursor(Qt::WaitCursor); QGuiApplication::processEvents();        // 8 key derivations
    const auto st = auth_.verifyForgotRecovery(c.toStdString()); QApplication::restoreOverrideCursor(); go3_->setEnabled(true); rec_->clear(); using R = cc::AuthService::RecoveryStatus;
    switch (st) {
        case R::Ok: msg3_->clear(); show(3); pw_->setFocus(); return;
        case R::NoWraps: msg3_->setText("No recovery codes are available for this data. The only way back in is Reset organisation."); resetLink_->show(); return;
        case R::Ended: ended(); return;
        default: msg3_->setText(QString(kGeneric) + QString(" %1 try(ies) left.").arg(auth_.forgotTriesLeft())); }
}
void ForgotCards::refreshRules() {
    const auto rep = cc::checkPassword(pw_->text().toStdString(), ""); QString h; bar_->setPassword(pw_->text());
    for (auto& r : rep.rules) h += QString("<span style='color:%1'>%2 %3</span><br>").arg(r.ok ? "#9be7b0" : "#8794a6", r.ok ? "✓" : "○", S(r.label).toHtmlEscaped());
    const bool match = !pw_->text().isEmpty() && pw_->text() == pw2_->text(); h += match ? "<span style='color:#9be7b0'>✓ Both entries match</span>" : "<span style='color:#8794a6'>○ Both entries match</span>";
    rules_->setText(h); go4_->setEnabled(rep.ok() && match);
}
void ForgotCards::step4() {
    go4_->setEnabled(false); QApplication::setOverrideCursor(Qt::WaitCursor); QGuiApplication::processEvents();                      // the re-key derives a key and writes the database
    const auto r = auth_.finishForgot(pw_->text().toStdString(), pw2_->text().toStdString()); QApplication::restoreOverrideCursor(); pw_->clear(); pw2_->clear();
    if (!r.ok) { msg4_->setText(S(r.error)); refreshRules(); return; }
    // the notice e-mail goes out on a worker thread; a failure is audited and never undoes the reset
    { auto job = auth_.beginForgotNotice(); if (job.needsSend) { auto* w = new QFutureWatcher<cc::MailResult>(qApp); connect(w, &QFutureWatcher<cc::MailResult>::finished, w, [&a = auth_, w, job] { a.finishNotice(job, w->result()); w->deleteLater(); }); w->setFuture(QtConcurrent::run([job] { return job.send(); })); } else auth_.finishNotice(job, cc::MailResult{true, cc::MailFailure::None, ""}); }
    QStringList codes; for (auto& x : r.newCodes) codes << S(x); done_ = true; auto* card = new RecoveryCodesCard(codes, "Your password was reset. These 8 NEW recovery codes replace the old ones."); shell_->cards()->addWidget(card); connect(card, &RecoveryCodesCard::done, this, &ForgotCards::finished); show(4);
}
void ForgotCards::show(int i) { shell_->swapTo(base_ + i); QWidget* f = i == 0 ? static_cast<QWidget*>(who_) : i == 1 ? static_cast<QWidget*>(code_) : i == 2 ? static_cast<QWidget*>(rec_) : i == 3 ? static_cast<QWidget*>(pw_) : nullptr; if (f) f->setFocus(); }
void ForgotCards::start() {
    auth_.cancelForgot(); who_->clear(); code_->clear(); rec_->clear(); pw_->clear(); pw2_->clear(); msg1_->clear(); msg2_->clear(); msg3_->clear(); msg4_->clear(); resetLink_->hide(); done_ = false; wantsReset_ = false; refreshRules(); show(0); netChanged(); who_->setFocus();
}
