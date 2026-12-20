#include "reset_dialog.h"
#include "auth_service.h"
#include <QLineEdit>
#include "password_edit.h"
#include "widgets.h"
#include "code_boxes.h"
#include "net_status.h"
#include "connectivity.h"
#include <QPushButton>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
#include <QMessageBox>
ResetDialog::ResetDialog(cc::AuthService& auth, QWidget* parent) : QDialog(parent), auth_(auth) {
    setWindowTitle("Reset organization"); setFixedWidth(440);
    auto* l = new QVBoxLayout(this); l->setContentsMargins(24, 20, 24, 18);
    auto* h = new QLabel("Reset organization"); h->setProperty("h1", true); l->addWidget(h);
    auto* d = new QLabel("This wipes users, scans, alerts and reports. The audit log is <b>kept</b> and a \"reset\" entry is added. This cannot be undone."); d->setWordWrap(true); d->setProperty("muted", true); l->addWidget(d);
    l->addWidget(new QLabel("Admin password")); pw_ = new PasswordLineEdit; pw_->setMaxLength(256); l->addWidget(pw_);
    l->addWidget(new QLabel("Retype the company name")); company_ = new QLineEdit; company_->setMaxLength(100); l->addWidget(company_);
    l->addWidget(new QLabel("Fresh email code, or a recovery code")); code_ = new CodeBoxes(6); code_->setObjectName("resetCode"); l->addWidget(code_);
    auto* send = new QPushButton("Send me a fresh code"); send->setProperty("link", true); l->addWidget(send, 0, Qt::AlignLeft); send_ = send;
    auto* tog = new QPushButton("Use a recovery code instead"); tog->setProperty("link", true); l->addWidget(tog, 0, Qt::AlignLeft);
    connect(tog, &QPushButton::clicked, this, [this, tog] { const bool lng = !code_->longMode(); code_->setLongMode(lng, 32); tog->setText(lng ? "Use the e-mailed code instead" : "Use a recovery code instead"); });
    offline_ = new QLabel(cc::offlineCodeText()); offline_->setObjectName("offlineLine"); offline_->setWordWrap(true); offline_->setStyleSheet("color:#e8b84f"); offline_->hide(); l->addWidget(offline_);
    l->addWidget(makeCodeHint(auth_.otpMode() == "dev"));
    msg_ = new QLabel; msg_->setWordWrap(true); msg_->setProperty("bad", true); l->addWidget(msg_);
    auto* go = new QPushButton("Reset organization"); go->setProperty("danger", true); l->addWidget(go);
    auto* cancel = new QPushButton("Cancel"); l->addWidget(cancel);
    connect(code_, &QLineEdit::returnPressed, this, &ResetDialog::submit);
    connect(send, &QPushButton::clicked, this, [this] { if (offline()) { netChanged(); return; } auth_.issueOtp(); msg_->setProperty("bad", false); msg_->setText(auth_.otpMode() == "dev" ? "A fresh code was issued. It was printed in the terminal that started the Console." : "A fresh code was sent to your admin e-mail address."); });
    connect(go, &QPushButton::clicked, this, &ResetDialog::submit); connect(cancel, &QPushButton::clicked, this, &QDialog::reject);
}
void ResetDialog::submit() {
    if (QMessageBox::warning(this, "Confirm reset", "Really wipe this organization's data?", QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
    std::string err;
    if (auth_.resetOrganization(pw_->text().toStdString(), company_->text().toStdString(), code_->text().trimmed().toStdString(), &err)) { accept(); return; }
    msg_->setProperty("bad", true); msg_->setText(QString::fromStdString(err)); pw_->clear(); code_->clear();
}
bool ResetDialog::offline() const { return net_ && !net_->online() && auth_.otpMode() != "dev"; }
void ResetDialog::setNetStatus(NetStatus* n) { net_ = n; if (n) connect(n, &NetStatus::changed, this, [this] { netChanged(); }); netChanged(); }
void ResetDialog::netChanged() { const bool off = offline(); offline_->setVisible(off); send_->setEnabled(!off); }
