#include "change_dialog.h"
#include "auth_service.h"
#include "password_policy.h"
#include "password_edit.h"
#include "widgets.h"
#include "code_boxes.h"
#include "extras.h"
#include "net_status.h"
#include "connectivity.h"
#include <QFutureWatcher>
#include <QGuiApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QStackedWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrent>
static QString S(const std::string& s) { return QString::fromStdString(s); }

ChangeDialog::ChangeDialog(cc::AuthService& auth, Kind kind, QWidget* parent) : QDialog(parent), auth_(auth), kind_(kind) {
    const bool pw = kind == Password; const QString title = pw ? "Change password" : kind == Email ? "Change email address" : kind == Regenerate ? "Regenerate recovery codes" : "Change admin name"; setWindowTitle(title); setObjectName("changeDialog"); setMinimumWidth(460);
    auto* outer = new QVBoxLayout(this); stack_ = new QStackedWidget; outer->addWidget(stack_);
    auto* p1 = new QWidget; auto* l1 = new QVBoxLayout(p1); l1->setContentsMargins(0, 0, 0, 0);
    auto* h = new QLabel(title); h->setProperty("h1", true); l1->addWidget(h);
    auto* d = new QLabel(pw ? "Step 1 of 2: enter your current password and the new one. A code is then e-mailed to your admin address. The database is re-encrypted and your 8 backup codes are replaced."
                            : kind == Regenerate ? "Step 1 of 2: enter your current password. A code is then e-mailed to your admin address. Your 8 recovery codes are replaced: the old ones stop working."
                            : kind == Email ? "Step 1 of 2: enter your current password and the new e-mail address. A code is then sent to your CURRENT address; the address changes only after you type it."
                            : "Step 1 of 2: enter your current password and the new admin name. A code is then e-mailed to your admin address."); d->setWordWrap(true); d->setProperty("muted", true); l1->addWidget(d);
    cur_ = new PasswordLineEdit; cur_->setPlaceholderText("Current password"); cur_->setMaxLength(256); l1->addWidget(cur_); new_ = nullptr; confirm_ = nullptr; rules_ = nullptr;
    if (pw) { new_ = new PasswordLineEdit; new_->setPlaceholderText("New password"); confirm_ = new PasswordLineEdit; confirm_->setPlaceholderText("Repeat the new password"); new_->setMaxLength(256); confirm_->setMaxLength(256); l1->addWidget(new_); l1->addWidget(confirm_);
        rules_ = new QLabel; rules_->setObjectName("rulesLabel"); rules_->setTextFormat(Qt::RichText); l1->addWidget(rules_); bar_ = new StrengthBar; l1->addWidget(bar_); connect(new_, &QLineEdit::textChanged, this, &ChangeDialog::refreshRules); connect(confirm_, &QLineEdit::textChanged, this, &ChangeDialog::refreshRules); refreshRules(); }
    else if (kind == Regenerate) { new_ = nullptr; }
    else if (kind == Email) { new_ = new QLineEdit; new_->setPlaceholderText("New e-mail address"); new_->setMaxLength(120); l1->addWidget(new_); }
    else { new_ = new QLineEdit; new_->setPlaceholderText("New admin name (3 to 32: letters, digits, . - _)"); new_->setMaxLength(32); l1->addWidget(new_); }
    offline1_ = new QLabel(cc::offlineCodeText()); offline1_->setObjectName("offlineLine1"); offline1_->setWordWrap(true); offline1_->setStyleSheet("color:#e8b84f"); offline1_->hide(); l1->addWidget(offline1_);
    msg1_ = new QLabel; msg1_->setObjectName("msg1"); msg1_->setWordWrap(true); msg1_->setStyleSheet("color:#ff8a80"); l1->addWidget(msg1_);
    next_ = new QPushButton("Send me the code"); next_->setProperty("primary", true); next_->setObjectName("nextBtn"); l1->addWidget(next_); auto* c1 = new QPushButton("Cancel"); l1->addWidget(c1); stack_->addWidget(p1);
    auto* p2 = new QWidget; auto* l2 = new QVBoxLayout(p2); l2->setContentsMargins(0, 0, 0, 0);
    prompt_ = new QLabel; prompt_->setWordWrap(true); l2->addWidget(prompt_); code_ = new CodeBoxes(6); code_->setObjectName("codeEdit"); l2->addWidget(code_);
    offline2_ = new QLabel(cc::offlineCodeText()); offline2_->setObjectName("offlineLine2"); offline2_->setWordWrap(true); offline2_->setStyleSheet("color:#e8b84f"); offline2_->hide(); l2->addWidget(offline2_);
    msg2_ = new QLabel; msg2_->setObjectName("msg2"); msg2_->setWordWrap(true); msg2_->setStyleSheet("color:#ff8a80"); l2->addWidget(msg2_);
    go_ = new QPushButton(title); go_->setProperty("primary", true); go_->setObjectName("goBtn"); l2->addWidget(go_);
    resend_ = new QPushButton("Send a new code"); resend_->setProperty("link", true); resend_->setObjectName("resendBtn"); l2->addWidget(resend_, 0, Qt::AlignLeft); l2->addWidget(makeCodeHint(auth_.otpMode() == "dev")); auto* c2 = new QPushButton("Cancel"); l2->addWidget(c2); stack_->addWidget(p2);
    timer_ = new QTimer(this); timer_->setInterval(1000); connect(timer_, &QTimer::timeout, this, &ChangeDialog::tick);
    connect(next_, &QPushButton::clicked, this, &ChangeDialog::step1); connect(go_, &QPushButton::clicked, this, &ChangeDialog::submitCode); connect(code_, &QLineEdit::returnPressed, this, &ChangeDialog::submitCode);
    connect(resend_, &QPushButton::clicked, this, &ChangeDialog::sendCode); connect(c1, &QPushButton::clicked, this, &QDialog::reject); connect(c2, &QPushButton::clicked, this, &QDialog::reject);
}
void ChangeDialog::refreshRules() {
    auto rep = cc::checkPassword(new_->text().toStdString(), auth_.username()); QString h; if (bar_) bar_->setPassword(new_->text());
    for (auto& r : rep.rules) h += QString("<span style='color:%1'>%2 %3</span><br>").arg(r.ok ? "#9be7b0" : "#8794a6", r.ok ? "✓" : "○", S(r.label).toHtmlEscaped());
    if (!confirm_->text().isEmpty()) h += confirm_->text() == new_->text() ? "<span style='color:#9be7b0'>✓ Both entries match</span>" : "<span style='color:#ff8a80'>✗ The two entries differ</span>";
    rules_->setText(h);
}
void ChangeDialog::step1() {
    if (offline()) { netChanged(); return; }          // nothing is checked and no try is used while the code cannot be sent
    msg1_->clear(); next_->setEnabled(false); setCursor(Qt::WaitCursor); QGuiApplication::processEvents();
    auto r = kind_ == Password ? auth_.startPasswordChange(cur_->text().toStdString(), new_->text().toStdString(), confirm_->text().toStdString())
           : kind_ == Regenerate ? auth_.startRegenerate(cur_->text().toStdString()) : kind_ == Email ? auth_.startEmailChange(cur_->text().toStdString(), new_->text().trimmed().toStdString()) : auth_.startAdminRename(cur_->text().toStdString(), new_->text().trimmed().toStdString());
    unsetCursor(); next_->setEnabled(true); cur_->clear();
    if (!r.ok) { msg1_->setText(S(r.error)); return; }                    // wrong password, weak password, mismatch, same as current, locked: no code was sent
    stack_->setCurrentIndex(1); sendCode();
}
void ChangeDialog::sendCode() {
    if (offline()) { netChanged(); return; }          // no code is issued: no try, no resend timer
    msg2_->clear(); auto job = auth_.beginChangeCode();
    if (!job.needsSend) { if (job.ok) sendFinished(true); else { msg2_->setText(S(job.error.empty() ? auth_.lastOtpError() : job.error)); tick(); } return; }
    sending_ = true; resend_->setEnabled(false); prompt_->setText("Sending the code to your admin e-mail…");
    auto* w = new QFutureWatcher<cc::MailResult>(this);
    connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w, job] { cc::MailResult r = w->result(); w->deleteLater(); sending_ = false; const bool ok = auth_.finishChangeCode(job, r); sendFinished(ok); });
    w->setFuture(QtConcurrent::run([job] { return job.send(); }));
}
void ChangeDialog::sendFinished(bool ok) {
    if (ok) { prompt_->setText(auth_.otpMode() == "dev" ? "Enter the 6-digit code. In dev mode it was printed in the terminal that started the Console." : "Enter the 6-digit code sent to <b>" + S(auth_.email()).toHtmlEscaped() + "</b>. It is valid for 5 minutes, you have 3 tries."); code_->setFocus(); }
    else { prompt_->setText("The code could not be sent."); msg2_->setText(S(auth_.lastOtpError())); }
    tick();
}
void ChangeDialog::tick() {
    const long long w = auth_.changeResendIn(); resend_->setEnabled(!sending_ && w == 0 && !offline()); resend_->setText(w > 0 ? QString("Send a new code (in %1 s)").arg(w) : QString("Send a new code")); if (w > 0 && !timer_->isActive()) timer_->start(); if (w == 0) timer_->stop();
}
void ChangeDialog::submitCode() {
    const QString c = code_->text().trimmed(); if (c.isEmpty() || sending_) return;
    go_->setEnabled(false); setCursor(Qt::WaitCursor); QGuiApplication::processEvents();                 // the re-key derives a key (Argon2id) and writes the database
    cc::AuthService::ChangeResult res; auto st = auth_.verifyChangeCode(c.toStdString(), &res); unsetCursor(); go_->setEnabled(true); code_->clear();
    using M = cc::MfaStatus;
    switch (st) {
        case M::Ok:
            if (!res.ok) { msg2_->setText(S(res.error)); return; }
            for (auto& x : res.newCodes) codes_ << S(x); done_ = true; accept(); return;
        case M::Expired: msg2_->setText("The code expired. Nothing was changed. Press \"Send a new code\"."); break;
        case M::TooMany: msg2_->setText("3 wrong codes. Nothing was changed. Press \"Send a new code\"."); break;
        case M::NoneIssued: msg2_->setText("No active code. Press \"Send a new code\"."); break;
        default: msg2_->setText(QString("Wrong code. %1 try(ies) left.").arg(auth_.changeTriesLeft())); }
    tick();
}
bool ChangeDialog::offline() const { return net_ && !net_->online() && auth_.otpMode() != "dev"; }
void ChangeDialog::setNetStatus(NetStatus* n) { net_ = n; if (n) connect(n, &NetStatus::changed, this, [this] { netChanged(); }); netChanged(); }
void ChangeDialog::netChanged() {
    const bool off = offline(); offline1_->setVisible(off); offline2_->setVisible(off); next_->setEnabled(!off); if (!sending_) resend_->setEnabled(!off && auth_.changeResendIn() == 0);
}
