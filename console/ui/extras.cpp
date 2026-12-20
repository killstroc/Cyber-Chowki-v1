#include "extras.h"
#include "password_policy.h"
#include "signin_shell.h"
#include "auth_service.h"
#include <QGridLayout>
#include <QCheckBox>
#include <QApplication>
#include <QClipboard>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QTextBrowser>
#include <QVBoxLayout>
StrengthBar::StrengthBar(QWidget* parent) : QWidget(parent) { setFixedHeight(8); setObjectName("strengthBar"); }
void StrengthBar::setPassword(const QString& pw) { level_ = cc::passwordStrength(pw.toStdString()); update(); }
void StrengthBar::paintEvent(QPaintEvent*) {
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const int gap = height() <= 4 ? 3 : 4, w = (width() - 3 * gap) / 4; const char* col[] = {"#ff8a80", "#e8b84f", "#8bd17c", "#4cc38a"};
    for (int i = 0; i < 4; i++) { p.setPen(Qt::NoPen); p.setBrush(QColor(i < level_ ? col[level_ - 1] : "#22324a")); p.drawRoundedRect(QRect(i * (w + gap), 0, w, height()), 3, 3); }
}
TermsDialog::TermsDialog(QWidget* parent, bool privacyFirst) : QDialog(parent) {
    setWindowTitle("Terms of use and Privacy policy"); setObjectName("termsDialog"); resize(560, 460); auto* l = new QVBoxLayout(this); auto* tabs = new QTabWidget; l->addWidget(tabs);
    auto* t = new QTextBrowser; t->setObjectName("termsText"); t->setHtml("<small>Cyber Chowki · student project draft</small><ol>"
        "<li><b>Student project.</b> Cyber Chowki is a semester project for CY104 Introduction to Cyber Security at Air University. It is provided for learning and demonstration, with no warranty.</li>"
        "<li><b>Monitor only what you may.</b> Add only computers that you own or have the owner's written permission to monitor. Scanning or monitoring other people's computers without permission can be illegal, including under Pakistan's Prevention of Electronic Crimes Act (PECA) 2016.</li>"
        "<li><b>You are responsible for your account.</b> Keep your password and Gmail secure and do not share codes. Cyber Chowki will never ask for your password by email.</li>"
        "<li><b>Actions are logged.</b> Every action in the Console (logins, scans, isolating a PC, deleting a file) is recorded in the audit log with who did it and when.</li>"
        "<li><b>Use it safely.</b> Do not use Cyber Chowki to attack, scan or disrupt systems you do not control. The demo uses only harmless test files (EICAR and a demo file), never real malware.</li>"
        "<li><b>Changes.</b> The software and these terms may change as the project develops.</li></ol>");
    auto* pr = new QTextBrowser; pr->setObjectName("privacyText"); pr->setHtml("<small>Cyber Chowki · student project draft</small><ul>"
        "<li><b>What we store.</b> Your username, your Gmail, a salted hash of your password (never the password itself) and the audit log of your actions.</li>"
        "<li><b>What the Agent sends.</b> Only file metadata (path, hash, reason) and port information, never the contents of your files.</li>"
        "<li><b>Where it stays.</b> All data stays on the Console PC in an encrypted database. It is not sold or shared.</li>"
        "<li><b>Emails.</b> Your Gmail is used only for login codes, password resets and security alerts.</li></ul>");
    tabs->addTab(t, "TERMS OF USE"); tabs->addTab(pr, "PRIVACY POLICY"); if (privacyFirst) tabs->setCurrentIndex(1);
    auto* ok = new QPushButton("I understand"); ok->setProperty("primary", true); l->addWidget(ok); connect(ok, &QPushButton::clicked, this, &QDialog::accept);
}
RecoveryCodesCard::RecoveryCodesCard(const QStringList& codes, const QString& intro, QWidget* parent) : QWidget(parent) {
    setObjectName("recoveryCodesCard"); auto* l = new QVBoxLayout(this); l->setContentsMargins(0, 0, 0, 0);
    auto* h = new QLabel("Save your recovery codes"); h->setProperty("h1", true); l->addWidget(h);
    auto* t = new QLabel(intro + "<br>Each code works <b>once</b>, also to sign in when e-mail is down. They are shown <b>only now</b>. Keep them offline (paper or a password manager): with the admin mailbox and ONE unused code, anyone can reset the password."); t->setWordWrap(true); t->setTextFormat(Qt::RichText); t->setProperty("muted", true); l->addWidget(t);
    auto* box = new QWidget; box->setObjectName("recoveryCodesText"); box->setStyleSheet("QWidget#recoveryCodesText{background:rgba(4,9,18,0.8);border:1px solid rgba(109,143,202,0.28);border-radius:10px}"); auto* g = new QGridLayout(box); g->setContentsMargins(12, 10, 12, 10); g->setHorizontalSpacing(14);
    for (int i = 0; i < codes.size(); i++) { auto* c = new QLabel(QString("%1.  %2").arg(i + 1).arg(codes[i])); c->setObjectName("recoveryCode"); c->setStyleSheet("font-family:'DejaVu Sans Mono',monospace;font-size:11px;color:#eaf0fa"); c->setTextInteractionFlags(Qt::TextSelectableByMouse); g->addWidget(c, i % 4, i / 4); }      // two columns of four
    l->addWidget(box);
    const QString plain = codes.join("\n"); auto* cp = new QPushButton("Copy codes"); cp->setProperty("link", true); l->addWidget(cp, 0, Qt::AlignLeft); connect(cp, &QPushButton::clicked, this, [plain] { QGuiApplication::clipboard()->setText(plain); });
    tick_ = new QCheckBox("I saved them"); tick_->setObjectName("savedBox"); l->addWidget(tick_); ok_ = new QPushButton("Continue"); ok_->setObjectName("savedOk"); ok_->setProperty("primary", true); ok_->setEnabled(false); l->addWidget(ok_);
    connect(tick_, &QCheckBox::toggled, ok_, &QPushButton::setEnabled); connect(ok_, &QPushButton::clicked, this, [this] { if (tick_->isChecked()) emit done(); });
}
bool RecoveryCodesCard::confirmed() const { return tick_->isChecked(); }
void showRecoveryCodes(QWidget* parent, const QStringList& codes, const QString& intro) {
    SignInShell d(false, parent); d.setObjectName("recoveryCodesDialog"); d.setWindowTitle("Save your recovery codes"); auto* card = new RecoveryCodesCard(codes, intro); d.cards()->addWidget(card); QObject::connect(card, &RecoveryCodesCard::done, &d, &QDialog::accept);
    d.exec(); while (!card->confirmed()) d.exec();      // Escape or the close button do nothing harmful: the window is shown again until the tick is set
}
bool runCreateRecoveryCodes(QWidget* parent, cc::AuthService& auth) {
    SignInShell d(false, parent); d.setObjectName("createRecoveryDialog"); d.setWindowTitle("Create recovery codes"); auto* p = new QWidget; auto* l = new QVBoxLayout(p); l->setContentsMargins(0, 0, 0, 0);
    auto* h = new QLabel("Create recovery codes"); h->setProperty("h1", true); l->addWidget(h);
    auto* t = new QLabel("Your recovery codes protect a second copy of the database key, so a forgotten password can be reset. Create them now and save them offline. Your old backup codes stop working."); t->setWordWrap(true); t->setProperty("muted", true); l->addWidget(t);
    auto* msg = new QLabel; msg->setObjectName("createMsg"); msg->setWordWrap(true); msg->setProperty("bad", true); l->addWidget(msg); auto* go = new QPushButton("Create recovery codes"); go->setObjectName("createGo"); go->setProperty("primary", true); l->addWidget(go);
    d.cards()->addWidget(p); bool made = false; QStringList shown;
    QObject::connect(go, &QPushButton::clicked, &d, [&] { cc::AuthService::ChangeResult rc; QApplication::setOverrideCursor(Qt::WaitCursor); const bool ok = auth.createRecoveryCodes(&rc); QApplication::restoreOverrideCursor();
        if (!ok) { msg->setText(QString::fromStdString("The recovery codes could not be created: " + rc.error)); return; }
        made = true; for (auto& x : rc.newCodes) shown << QString::fromStdString(x); auto* card = new RecoveryCodesCard(shown, "Your 8 recovery codes are ready."); d.cards()->addWidget(card); QObject::connect(card, &RecoveryCodesCard::done, &d, &QDialog::accept); d.swapTo(1); });
    for (;;) { d.exec(); if (!made) return false; if (static_cast<RecoveryCodesCard*>(d.cards()->widget(1))->confirmed()) return true; }       // the codes are shown again until the tick is set
}
