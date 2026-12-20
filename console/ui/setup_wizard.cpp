#include "setup_wizard.h"
#include "widgets.h"
#include "code_boxes.h"
#include "extras.h"
#include "net_status.h"
#include "connectivity.h"
#include "auth_service.h"
#include "registration.h"
#include <QFutureWatcher>
#include <QTimer>
#include <QtConcurrent/QtConcurrent>
#include "password_policy.h"
#include <QLineEdit>
#include "password_edit.h"
#include <QSpinBox>
#include <QLabel>
#include <QPushButton>
#include <QCheckBox>
#include <QStackedWidget>
#include <QFormLayout>
#include <QGridLayout>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGuiApplication>
#include <QClipboard>
#include <QStyle>
#include <ctime>

static void setProp(QWidget* w, const char* name, bool v) { w->setProperty(name, v); w->style()->unpolish(w); w->style()->polish(w); }

SetupWizard::~SetupWizard() = default;
SetupWizard::SetupWizard(cc::AuthService& auth, QWidget* parent) : SignInShell(true, parent), auth_(auth) {
    own_.reset(new cc::RegistrationService(auth, [] { return (long long)time(nullptr); }, true, [](const std::string& to, const std::string& code) { fprintf(stderr, "[DEV MODE] registration code for %s: %s (valid 5 minutes)\n", to.c_str(), code.c_str()); fflush(stderr); })); reg_ = own_.get(); init();
}
SetupWizard::SetupWizard(cc::AuthService& auth, cc::RegistrationService& reg, QWidget* parent) : SignInShell(true, parent), auth_(auth), reg_(&reg) { init(); }
void SetupWizard::init() {
    setWindowTitle("Cyber Chowki: first-time setup");
    stack_ = cards();

    // page 1: details
    auto* p1 = new QWidget; auto* l1 = new QVBoxLayout(p1); l1->setContentsMargins(0, 0, 0, 0);
    auto* h = new QLabel("Welcome to Cyber Chowki"); h->setProperty("h1", true); l1->addWidget(h);
    auto* sub = new QLabel("Create the organization and the administrator account. Everything is stored in an encrypted database on this machine."); sub->setWordWrap(true); sub->setProperty("muted", true); l1->addWidget(sub);
    auto* form = new QFormLayout; form->setVerticalSpacing(8); form->setContentsMargins(0, 8, 0, 4); form->setRowWrapPolicy(QFormLayout::WrapAllRows); form->setLabelAlignment(Qt::AlignLeft);          // labels above the fields, as in App_Login.html
    company_ = new QLineEdit; user_ = new QLineEdit; email_ = new QLineEdit; pw_ = new PasswordLineEdit; pw2_ = new PasswordLineEdit; company_->setMaxLength(100); user_->setMaxLength(40); email_->setMaxLength(120); pw_->setMaxLength(256); pw2_->setMaxLength(256);
    maxUsers_ = new QSpinBox; maxUsers_->setRange(1, 10); maxUsers_->setValue(10);
    company_->setMaxLength(100); user_->setMaxLength(40);
    form->addRow("Company name", company_); form->addRow("Maximum users (1 to 10)", maxUsers_); form->addRow("Admin username", user_);
    form->addRow("Admin email", email_); form->addRow("Password", pw_); form->addRow("Confirm password", pw2_);
    for (QWidget* fld : {static_cast<QWidget*>(company_), static_cast<QWidget*>(maxUsers_), static_cast<QWidget*>(user_), static_cast<QWidget*>(email_), static_cast<QWidget*>(pw_), static_cast<QWidget*>(pw2_)}) if (QWidget* lb = form->labelForField(fld)) lb->setProperty("cap", true);
    l1->addLayout(form);
    // live checklist, rules come from cc::checkPassword
    auto* grid = new QGridLayout; grid->setVerticalSpacing(3); grid->setHorizontalSpacing(10);          // .rules: two columns, 11.5 px
    int gi = 0; for (size_t i = 0; i < cc::checkPassword("", "").rules.size(); i++) { auto* r = new QLabel; r->setProperty("rule", true); r->setWordWrap(true); r->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); ruleLabels_ << r; grid->addWidget(r, gi / 2, gi % 2); gi++; }
    matchLabel_ = new QLabel; matchLabel_->setProperty("rule", true); matchLabel_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); grid->addWidget(matchLabel_, gi / 2, gi % 2); l1->addLayout(grid);
    bar_ = new StrengthBar; bar_->setFixedSize(65, 3); { auto* pl = form->labelForField(pw_); if (pl) { auto* lw = new QWidget; auto* lh = new QHBoxLayout(lw); lh->setContentsMargins(0, 0, 0, 0); lh->addWidget(pl); lh->addStretch(1); lh->addWidget(bar_); form->setWidget(form->rowCount() - 2, QFormLayout::LabelRole, lw); } }          // the 4-segment meter sits at the right of the Password caption
    error_ = new QLabel; error_->setProperty("bad", true); error_->setWordWrap(true); l1->addWidget(error_);
    auto* tr = new QHBoxLayout; terms_ = new QCheckBox("I accept the"); terms_->setObjectName("termsBox"); terms_->setStyleSheet("QCheckBox{font-size:12px}"); tr->addWidget(terms_);
    auto* tl = new QPushButton("Terms of use"); tl->setObjectName("termsLink"); tl->setProperty("link", true); auto* an = new QLabel("and"); auto* pl = new QPushButton("Privacy policy"); pl->setObjectName("privacyLink"); pl->setProperty("link", true); tr->addWidget(tl); tr->addWidget(an); tr->addWidget(pl); tr->addStretch(); l1->addLayout(tr);
    connect(tl, &QPushButton::clicked, this, [this] { TermsDialog d(this, false); d.exec(); }); connect(pl, &QPushButton::clicked, this, [this] { TermsDialog d(this, true); d.exec(); });
    auto* bl = new QHBoxLayout; bl->addStretch(); next_ = new QPushButton("Send me the code"); next_->setProperty("primary", true); next_->setEnabled(false); bl->addWidget(next_); l1->addLayout(bl);
    stack_->addWidget(p1);

    // page 2: the e-mailed code. Nothing is created until it is accepted.
    auto* pc = new QWidget; auto* lc = new QVBoxLayout(pc); lc->setContentsMargins(0, 0, 0, 0); auto* hc = new QLabel("Confirm your e-mail"); hc->setProperty("h1", true); lc->addWidget(hc);
    codePrompt_ = new QLabel; codePrompt_->setWordWrap(true); lc->addWidget(codePrompt_); code_ = new CodeBoxes(6); code_->setObjectName("regCode"); lc->addWidget(code_);
    codeMsg_ = new QLabel; codeMsg_->setObjectName("regCodeMsg"); codeMsg_->setWordWrap(true); codeMsg_->setStyleSheet("color:#f0968f"); lc->addWidget(codeMsg_);
    codeGo_ = new QPushButton("Create account"); codeGo_->setProperty("primary", true); codeGo_->setObjectName("regCodeGo"); lc->addWidget(codeGo_); codeResend_ = new QPushButton("Send a new code"); codeResend_->setProperty("link", true); codeResend_->setObjectName("regResend"); lc->addWidget(codeResend_, 0, Qt::AlignLeft);
    lc->addWidget(makeCodeHint(reg_->dev()));
    stack_->addWidget(pc); codeTimer_ = new QTimer(this); codeTimer_->setInterval(1000); connect(codeTimer_, &QTimer::timeout, this, &SetupWizard::tickCode);
    connect(codeGo_, &QPushButton::clicked, this, &SetupWizard::submitCode); connect(code_, &QLineEdit::returnPressed, this, &SetupWizard::submitCode); connect(codeResend_, &QPushButton::clicked, this, &SetupWizard::sendCode);
    // page 3: backup codes, shown once
    auto* p2 = new QWidget; auto* l2 = new QVBoxLayout(p2); l2->setContentsMargins(0, 0, 0, 0);
    auto* h2 = new QLabel("Save your recovery codes"); h2->setProperty("h1", true); l2->addWidget(h2);
    auto* s2 = new QLabel("Each code works once. They replace the e-mailed code if e-mail or internet is down, and they are the only way to reset a forgotten password. They are shown <b>only now</b> and stored only as hashes. Keep them offline (paper or a password manager)."); s2->setWordWrap(true); s2->setProperty("muted", true); l2->addWidget(s2);
    codes_ = new QLabel; codes_->setObjectName("codes"); codes_->setTextInteractionFlags(Qt::TextSelectableByMouse); l2->addWidget(codes_);
    auto* copy = new QPushButton("Copy codes"); copy->setProperty("link", true); l2->addWidget(copy, 0, Qt::AlignLeft);
    saved_ = new QCheckBox("I have saved these codes somewhere safe"); l2->addWidget(saved_);
    auto* b2 = new QHBoxLayout; b2->addStretch(); finish_ = new QPushButton("Finish"); finish_->setProperty("primary", true); finish_->setEnabled(false); b2->addWidget(finish_); l2->addLayout(b2);
    stack_->addWidget(p2);

    for (auto* e : {company_, user_, email_, pw_, pw2_}) connect(e, &QLineEdit::textChanged, this, &SetupWizard::refresh); connect(terms_, &QCheckBox::toggled, this, &SetupWizard::refresh);
    connect(next_, &QPushButton::clicked, this, &SetupWizard::submit);
    connect(saved_, &QCheckBox::toggled, finish_, &QPushButton::setEnabled);
    connect(finish_, &QPushButton::clicked, this, &QDialog::accept);
    connect(copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(codes_->text()); });
    refresh();
}
void SetupWizard::refresh() {
    auto rep = cc::checkPassword(pw_->text().toStdString(), user_->text().trimmed().toStdString());
    bar_->setPassword(pw_->text());
    for (size_t i = 0; i < rep.rules.size(); i++) {
        ruleLabels_[(int)i]->setText(QString(rep.rules[i].ok ? "✔  " : "○  ") + QString::fromStdString(rep.rules[i].label));
        setProp(ruleLabels_[(int)i], "ok", rep.rules[i].ok); setProp(ruleLabels_[(int)i], "muted", !rep.rules[i].ok);
    }
    bool match = !pw_->text().isEmpty() && pw_->text() == pw2_->text();
    matchLabel_->setText(QString(match ? "✔  " : "○  ") + "Passwords match"); setProp(matchLabel_, "ok", match); setProp(matchLabel_, "muted", !match);
    next_->setEnabled(terms_->isChecked() && rep.ok() && match && !company_->text().trimmed().isEmpty() && !user_->text().trimmed().isEmpty() && cc::isPlausibleEmail(email_->text().trimmed().toStdString()));
}
void SetupWizard::submit() {         // step 1: validate and send the code. Nothing is created yet.
    cc::SetupInput in; in.company = company_->text().trimmed().toStdString(); in.username = user_->text().trimmed().toStdString();
    in.email = email_->text().trimmed().toStdString(); in.password = pw_->text().toStdString(); in.confirm = pw2_->text().toStdString(); in.maxUsers = maxUsers_->value();
    if (net_ && !net_->online() && !reg_->dev()) { error_->setText(cc::offlineCodeText()); return; }
    auto b = reg_->begin(in); if (!b.ok) { error_->setText(QString::fromStdString(b.error)); refresh(); return; }
    error_->clear(); swapTo(1); codeMsg_->clear();
    if (!b.job.needsSend) { sendDone(true, ""); return; }
    sending_ = true; codeResend_->setEnabled(false); codeGo_->setEnabled(false); codePrompt_->setText("Sending the code…");
    auto* w = new QFutureWatcher<cc::MailResult>(this); auto job = b.job;
    connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w, job]() mutable { cc::MailResult r = w->result(); w->deleteLater(); sending_ = false; std::string e; const bool ok = reg_->finishSend(job, r, &e); sendDone(ok, QString::fromStdString(e)); });
    w->setFuture(QtConcurrent::run([job] { return job.send(); }));
}
void SetupWizard::sendCode() {
    if (net_ && !net_->online() && !reg_->dev()) { codeMsg_->setText(cc::offlineCodeText()); return; }
    codeMsg_->clear(); auto b = reg_->resend(); if (!b.ok) { codeMsg_->setText(QString::fromStdString(b.error)); tickCode(); return; }
    if (!b.job.needsSend) { sendDone(true, ""); return; }
    sending_ = true; codeResend_->setEnabled(false); codeGo_->setEnabled(false); codePrompt_->setText("Sending the code…");
    auto* w = new QFutureWatcher<cc::MailResult>(this); auto job = b.job;
    connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w, job]() mutable { cc::MailResult r = w->result(); w->deleteLater(); sending_ = false; std::string e; const bool ok = reg_->finishSend(job, r, &e); sendDone(ok, QString::fromStdString(e)); });
    w->setFuture(QtConcurrent::run([job] { return job.send(); }));
}
void SetupWizard::sendDone(bool ok, const QString& err) {
    codeGo_->setEnabled(true);
    if (ok) { codePrompt_->setText(QString("Enter the 6-digit code sent to <b>%1</b>. It is valid for 5 minutes and you have 3 tries. Nothing is created until it is accepted.").arg(email_->text().toHtmlEscaped())); code_->setFocus(); }
    else { codePrompt_->setText("The code could not be sent."); codeMsg_->setText(err); }
    tickCode();
}
void SetupWizard::tickCode() { const long long w = reg_->resendIn(); codeResend_->setEnabled(!sending_ && w == 0); codeResend_->setText(w > 0 ? QString("Send a new code (in %1 s)").arg(w) : QString("Send a new code")); if (w > 0 && !codeTimer_->isActive()) codeTimer_->start(); if (w == 0) codeTimer_->stop(); }
void SetupWizard::submitCode() {
    const QString c = code_->text().trimmed(); if (c.isEmpty() || sending_) return; using M = cc::MfaStatus; const auto st = reg_->verify(c.toStdString()); code_->clear();
    switch (st) {
        case M::Ok: { codeGo_->setEnabled(false); setCursor(Qt::WaitCursor); QGuiApplication::processEvents(); auto r = reg_->complete(); unsetCursor();       // Argon2id takes a moment
            if (!r.ok) { codeMsg_->setText(QString::fromStdString(r.error)); swapTo(0); error_->setText(QString::fromStdString(r.error)); refresh(); return; }
            QStringList lines; for (size_t i = 0; i < r.backupCodes.size(); i++) lines << QString("%1.  %2").arg(i + 1).arg(QString::fromStdString(r.backupCodes[i]));
            codes_->setText(lines.join("\n")); pw_->clear(); pw2_->clear(); onCodes_ = true; swapTo(2); return; }
        case M::Expired: codeMsg_->setText("The code expired. Nothing was created. Go back and start again."); swapTo(0); error_->setText("The code expired. Nothing was created."); break;
        case M::TooMany: codeMsg_->setText("3 wrong codes. Nothing was created."); swapTo(0); error_->setText("3 wrong codes. Nothing was created. Start again."); break;
        case M::NoneIssued: codeMsg_->setText("No active code. Press \"Send a new code\"."); break;
        default: codeMsg_->setText(QString("Wrong code. %1 try(ies) left.").arg(reg_->triesLeft())); }
    refresh();
}
void SetupWizard::reject() { if (!onCodes_) QDialog::reject(); }    // once codes are shown the user must confirm them
