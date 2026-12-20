#include "settings_page.h"
#include "auth_service.h"
#include "password_edit.h"
#include "password_policy.h"
#include "backup.h"
#include "acl_model.h"
#include "hashlist_card.h"
#include "change_dialog.h"
#include "code_hint.h"
#include <QFutureWatcher>
#include <QtConcurrent/QtConcurrent>
#include <QComboBox>
#include <QDialog>
#include <QFileDialog>
#include <QFrame>
#include <QFutureWatcher>
#include <QtConcurrent/QtConcurrent>
#include "mailer.h"
#include <QApplication>
#include <QDateTime>
#include <QGuiApplication>
#include <QClipboard>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QVBoxLayout>
#include "extras.h"
#include "flow_layout.h"
#include "net_status.h"
static QString S(const std::string& s) { return QString::fromStdString(s); }
static QFrame* card(QVBoxLayout* into, const QString& title, const QString& help) {
    auto* c = new QFrame; c->setObjectName("card"); auto* l = new QVBoxLayout(c); l->setContentsMargins(16, 16, 16, 16); l->setSpacing(10); auto* h = new QLabel(title); h->setStyleSheet("font-family:'Sora';font-weight:bold;font-size:15px"); l->addWidget(h);          // .card: padding 16; h3: 15px
    auto* d = new QLabel(help); d->setWordWrap(true); d->setProperty("muted", true); d->setStyleSheet("font-size:14px"); l->addWidget(d); into->addWidget(c); return c;
}
static void group(QVBoxLayout* into, const QString& title) { auto* g = new QLabel(title.toUpper()); g->setObjectName("settingsGroup"); QFont gf = g->font(); gf.setLetterSpacing(QFont::AbsoluteSpacing, 1.54); g->setFont(gf); into->addWidget(g); }          // small uppercase group label as in the preview
static void say(QLabel* l, const QString& t, bool bad) { l->setProperty("bad", bad); l->style()->unpolish(l); l->style()->polish(l); l->setStyleSheet(bad ? "color:#f0968f" : "color:#7ddf9f"); l->setText(t); }
SettingsPage::SettingsPage(AppContext& ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* outer = new QVBoxLayout(this); outer->setContentsMargins(28, 24, 28, 24); auto* t = new QLabel("Settings"); t->setObjectName("pageTitle"); outer->addWidget(t);
    auto* sc = new QScrollArea; sc->setWidgetResizable(true); sc->setFrameShape(QFrame::NoFrame); auto* body = new QWidget; auto* l = new QVBoxLayout(body); l->setContentsMargins(0, 0, 8, 8); l->setSpacing(14); sc->setWidget(body); outer->addWidget(sc);
    group(l, "Account");
    // --- password and admin name: each opens a two-step dialog (details, then the e-mailed code)
    auto* c1 = card(l, "Change password", "Needs your current password and a code e-mailed to your admin address. The database is re-encrypted and your 8 backup codes are replaced (the old ones stop working)."); auto* l1 = qobject_cast<QVBoxLayout*>(c1->layout());
    auto* pb = new QPushButton("Change password…"); pb->setObjectName("changePasswordBtn"); pb->setProperty("primary", true); l1->addWidget(pb, 0, Qt::AlignLeft); pwMsg_ = new QLabel; pwMsg_->setWordWrap(true); l1->addWidget(pwMsg_);
    connect(pb, &QPushButton::clicked, this, [this] { openChange(1); });
    auto* cn = card(l, "Change admin name", "The admin name is shown in the audit log and in reports. Needs your current password and a code e-mailed to your admin address. Old audit entries keep the old name (the log is tamper-evident and is not rewritten)."); auto* ln = qobject_cast<QVBoxLayout*>(cn->layout());
    auto* nb = new QPushButton("Change admin name…"); nb->setObjectName("changeNameBtn"); nb->setProperty("primary", true); ln->addWidget(nb, 0, Qt::AlignLeft); nameMsg_ = new QLabel; nameMsg_->setWordWrap(true); ln->addWidget(nameMsg_);
    connect(nb, &QPushButton::clicked, this, [this] { openChange(2); });
    auto* cr = card(l, "Recovery codes", "Your 8 recovery codes let you reset a forgotten password (together with an e-mailed code) and also work once each as a sign-in code. Regenerating needs your password and an e-mailed code; the old codes stop working."); auto* lr = qobject_cast<QVBoxLayout*>(cr->layout());
    auto* rgb = new QPushButton("Recovery codes - Regenerate…"); rgb->setObjectName("regenBtn"); rgb->setProperty("primary", true); lr->addWidget(rgb, 0, Qt::AlignLeft); recMsg_ = new QLabel; recMsg_->setWordWrap(true); lr->addWidget(recMsg_);
    connect(rgb, &QPushButton::clicked, this, [this] { openChange(4); });
    group(l, "E-mail and one-time codes");
    // --- email address (changing it needs the current password and a code sent to the OLD address)
    auto* c2 = card(l, "Email address", "One-time sign-in and confirmation codes are sent here. Changing it needs your current password and a code sent to the CURRENT address."); auto* l2 = qobject_cast<QVBoxLayout*>(c2->layout());
    auto* r2 = new QHBoxLayout; email_ = new QLabel; email_->setObjectName("emailValue"); email_->setTextInteractionFlags(Qt::TextSelectableByMouse); r2->addWidget(email_); auto* eb = new QPushButton("Change email address…"); eb->setObjectName("changeEmailBtn"); eb->setProperty("primary", true); r2->addWidget(eb); r2->addStretch(); l2->addLayout(r2); emailMsg_ = new QLabel; emailMsg_->setWordWrap(true); l2->addWidget(emailMsg_);
    connect(eb, &QPushButton::clicked, this, [this] { openChange(3); });
    // --- e-mail sender: status only. The sender is set once on this machine with the script; nothing about it is typed in the app.
    auto* cg = card(l, "E-mail sender (for one-time codes)", "Codes are sent over SMTP with TLS through Gmail. The <b>project sender</b> is set once on this machine with <b>cyberchowki-set-sender</b> in a terminal (it is not part of the organisation data). The app password is never shown, logged or written to any report."); auto* lg = qobject_cast<QVBoxLayout*>(cg->layout());
    static_cast<QLabel*>(lg->itemAt(1)->widget())->setTextFormat(Qt::RichText);
    gmailState_ = new QLabel; gmailState_->setObjectName("senderStatus"); gmailState_->setWordWrap(true); gmailState_->setTextFormat(Qt::PlainText); gmailState_->setTextInteractionFlags(Qt::TextSelectableByMouse); lg->addWidget(gmailState_);
    auto* gr = new FlowLayout; auto* gt = new QPushButton("Send test email"); gt->setObjectName("sendTestBtn"); testBtn_ = gt; gr->addWidget(gt); lg->addLayout(gr);
    gmailMsg_ = new QLabel; gmailMsg_->setObjectName("testMsg"); gmailMsg_->setWordWrap(true); gmailMsg_->setTextInteractionFlags(Qt::TextSelectableByMouse); lg->addWidget(gmailMsg_);
    connect(gt, &QPushButton::clicked, this, &SettingsPage::testEmail);
    group(l, "Malware detection");
    if (ctx.hashes) l->addWidget(new HashListCard(ctx));       // Known-bad file list (admin-filled)
    group(l, "Folder access");
    // --- managed folders for "Folder and file access"
    auto* cm = card(l, "Managed folders for folder access", "Group access to folders and files is only managed inside these folders on a PC. The default folder <b>/srv/cyberchowki-share</b> is always included and is created by setup-user-pc.sh. Add more below (one absolute path per line). A PC's helper only accepts an extra folder that was also added <i>on that PC</i> with <tt>setup-user-pc.sh --acl-root FOLDER</tt>; system folders and other users' home folders are always refused."); auto* lm = qobject_cast<QVBoxLayout*>(cm->layout());
    static_cast<QLabel*>(lm->itemAt(1)->widget())->setTextFormat(Qt::RichText);
    rootsEdit_ = new QPlainTextEdit; rootsEdit_->setPlaceholderText("/srv/data\n/data/shares"); rootsEdit_->setMaximumHeight(90); lm->addWidget(rootsEdit_);
    auto* rb2 = new QPushButton("Save folders"); lm->addWidget(rb2, 0, Qt::AlignLeft); rootsMsg_ = new QLabel; rootsMsg_->setWordWrap(true); lm->addWidget(rootsMsg_); connect(rb2, &QPushButton::clicked, this, &SettingsPage::saveRoots);
    group(l, "Session and backup");
    // --- timeout
    auto* c4 = card(l, "Session timeout", "You are signed out after this many minutes without using the mouse or keyboard."); auto* l4 = qobject_cast<QVBoxLayout*>(c4->layout());
    auto* r4 = new QHBoxLayout; timeout_ = new QSpinBox; timeout_->setRange(1, 480); timeout_->setSuffix(" minutes"); r4->addWidget(timeout_); auto* tb = new QPushButton("Save"); r4->addWidget(tb); r4->addStretch(); l4->addLayout(r4); timeoutMsg_ = new QLabel; l4->addWidget(timeoutMsg_);
    connect(tb, &QPushButton::clicked, this, &SettingsPage::saveTimeout);
    // --- backup
    auto* c6 = card(l, "Encrypted backup and restore", "Backup writes one file with the encrypted database, the audit log and the Console certificate, protected by a passphrase you choose (Argon2id + XChaCha20-Poly1305). The passphrase is not stored anywhere: without it the backup cannot be opened."); auto* l6 = qobject_cast<QVBoxLayout*>(c6->layout());
    auto* r6 = new FlowLayout; auto* bb = new QPushButton("Create backup…"); auto* rr = new QPushButton("Restore from backup…"); rr->setProperty("danger", true); r6->addWidget(bb); r6->addWidget(rr); l6->addLayout(r6);          // wraps in a narrow window
    connect(bb, &QPushButton::clicked, this, &SettingsPage::createBackup); connect(rr, &QPushButton::clicked, this, &SettingsPage::restoreBackup);
    // --- reset (Delete organisation card: the existing Reset organization behaviour, kept; the full per-PC unenroll sequence is not built)
    group(l, "Danger zone");
    auto* c5 = card(l, "Delete organisation", "Wipes users, scans, alerts and reports. The audit log is kept and a \"reset\" entry is added. Needs your password, a fresh code, the company name and a final confirmation."); auto* l5 = qobject_cast<QVBoxLayout*>(c5->layout());
    c5->setProperty("danger", true); auto* rb = new QPushButton("Reset organization…"); rb->setObjectName("resetOrgBtn"); rb->setProperty("danger", true); l5->addWidget(rb, 0, Qt::AlignLeft); connect(rb, &QPushButton::clicked, this, &SettingsPage::resetRequested);
    l->addStretch(); refresh();
}
void SettingsPage::refresh() {
    { std::string t; for (auto& r : ctx_.auth->extraAclRoots()) t += r + "\n"; if (rootsEdit_ && !rootsEdit_->hasFocus()) rootsEdit_->setPlainText(S(t)); }
    { const std::string src = ctx_.auth->senderSource(), addr = ctx_.auth->senderAddress(), bad = ctx_.auth->lastSendError();
      const QString hint = "Run cyberchowki-set-sender in a terminal, then press Send test email.";
      if (src == "none") { gmailState_->setText("No sender is set on this machine. " + hint); gmailState_->setStyleSheet("color:#e8b84f"); }
      else if (!bad.empty()) { gmailState_->setText("Codes are sent from " + S(addr) + " (project sender). The last e-mail could not be sent: " + S(bad) + ". " + hint); gmailState_->setStyleSheet("color:#e8b84f"); }
      else { gmailState_->setText("Codes are sent from " + S(addr) + " (project sender)." + (ctx_.auth->otpMode() == "dev" ? " Dev mode is on: codes are printed in the terminal instead." : "")); gmailState_->setStyleSheet("color:#9be7b0"); } }
    email_->setText(S(ctx_.auth->email())); timeout_->setValue(ctx_.auth->sessionTimeoutMinutes());
}
void SettingsPage::openChange(int kind) {
    ChangeDialog d(*ctx_.auth, kind == 1 ? ChangeDialog::Password : kind == 3 ? ChangeDialog::Email : kind == 4 ? ChangeDialog::Regenerate : ChangeDialog::AdminName, this); d.setNetStatus(ctx_.net);
    if (d.exec() != QDialog::Accepted || !d.done()) return;
    if (kind == 4) { say(recMsg_, "Recovery codes regenerated. The old ones no longer work.", false); emit ctx_.bus->changed(); showRecoveryCodes(this, d.newBackupCodes(), "Your 8 new recovery codes."); return; }
    if (kind == 3) { say(emailMsg_, "Email address changed to " + S(ctx_.auth->email()) + ".", false); emit ctx_.bus->changed(); refresh(); return; }
    const bool pw = kind == 1;
    // the notice to the admin address goes out on a worker thread; a failure is audited and never undoes the change
    { auto job = ctx_.auth->beginNotice(pw ? "Cyber Chowki: your password was changed" : "Cyber Chowki: your admin name was changed", pw ? "Your Cyber Chowki admin password was changed. If this was not you, use a backup code to sign in and change it again.\n" : "Your Cyber Chowki admin name was changed. If this was not you, change your password now.\n");
      if (job.needsSend) { auto* w = new QFutureWatcher<cc::MailResult>(this); connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w, job] { ctx_.auth->finishNotice(job, w->result()); w->deleteLater(); }); w->setFuture(QtConcurrent::run([job] { return job.send(); })); } }
    if (!pw) { ctx_.org->setActor(ctx_.auth->username()); emit adminRenamed(S(ctx_.auth->username())); say(nameMsg_, "Admin name changed to " + S(ctx_.auth->username()) + ". Sign in again next time; the name is shown in reports from now on.", false); emit ctx_.bus->changed(); return; }
    say(pwMsg_, "Password changed. Save your new backup codes now: the old ones no longer work.", false); emit ctx_.bus->changed(); const QStringList codes = d.newBackupCodes();
    showRecoveryCodes(this, codes, "Your password was changed. These 8 recovery codes replace the old ones.");
}
void SettingsPage::saveTimeout() { std::string err; if (ctx_.auth->setSessionTimeoutMinutes(timeout_->value(), &err)) { say(timeoutMsg_, "Saved.", false); emit ctx_.bus->changed(); } else say(timeoutMsg_, S(err), true); }
void SettingsPage::createBackup() {
    QDialog d(this); d.setWindowTitle("Create encrypted backup"); d.setFixedWidth(440); auto* l = new QVBoxLayout(&d);
    l->addWidget(new QLabel("Choose a backup passphrase (at least 12 characters). Write it down somewhere safe: it cannot be recovered.")); static_cast<QLabel*>(l->itemAt(0)->widget())->setWordWrap(true);
    auto* p1 = new PasswordLineEdit; p1->setMaxLength(200); p1->setPlaceholderText("Backup passphrase"); auto* p2 = new PasswordLineEdit; p2->setPlaceholderText("Repeat the passphrase"); l->addWidget(p1); l->addWidget(p2);
    auto* msg = new QLabel; msg->setWordWrap(true); l->addWidget(msg); auto* go = new QPushButton("Choose file and create backup"); go->setProperty("primary", true); auto* cancel = new QPushButton("Cancel"); l->addWidget(go); l->addWidget(cancel);
    connect(cancel, &QPushButton::clicked, &d, &QDialog::reject);
    connect(go, &QPushButton::clicked, &d, [&] {
        std::string why; if (p1->text() != p2->text()) { say(msg, "The two passphrases differ", true); return; } if (!cc::validBackupPassphrase(p1->text().toStdString(), &why)) { say(msg, S(why), true); return; }
        const QString def = "cyberchowki-backup-" + QDateTime::currentDateTimeUtc().toString("yyyyMMdd-HHmm") + ".ccbk"; QString path = QFileDialog::getSaveFileName(&d, "Save backup", def, "Cyber Chowki backup (*.ccbk)"); if (path.isEmpty()) return;
        if (!path.endsWith(".ccbk", Qt::CaseInsensitive)) path += ".ccbk";
        QApplication::setOverrideCursor(Qt::WaitCursor); std::string err; const bool ok = ctx_.auth->createBackup(path.toStdString(), p1->text().toStdString(), &err); QApplication::restoreOverrideCursor();
        if (!ok) { say(msg, S(err), true); return; } emit ctx_.bus->changed(); d.accept(); QMessageBox::information(this, "Backup created", "Saved " + path + "\nKeep the passphrase safe: it is needed to restore.");
    });
    d.exec();
}
void SettingsPage::restoreBackup() {
    QDialog d(this); d.setWindowTitle("Restore from backup"); d.setFixedWidth(460); auto* l = new QVBoxLayout(&d);
    auto* w = new QLabel("<b>Restoring replaces ALL current data</b> (users, scans, alerts, reports, audit log and the Console certificate) with the backup. The current data is kept in a <i>pre-restore-…</i> folder, and you will be signed out."); w->setWordWrap(true); l->addWidget(w);
    auto* file = new QLineEdit; file->setPlaceholderText("Backup file (.ccbk)"); file->setReadOnly(true); auto* pick = new QPushButton("Choose file…"); auto* fr = new QHBoxLayout; fr->addWidget(file); fr->addWidget(pick); l->addLayout(fr);
    auto* pass = new PasswordLineEdit; pass->setMaxLength(200); pass->setPlaceholderText("Backup passphrase"); auto* cur = new PasswordLineEdit; cur->setPlaceholderText("Your current admin password"); auto* old = new PasswordLineEdit; old->setPlaceholderText("Admin password that was valid when the backup was made");
    l->addWidget(pass); l->addWidget(cur); l->addWidget(old); auto* msg = new QLabel; msg->setWordWrap(true); l->addWidget(msg); auto* go = new QPushButton("Restore"); go->setProperty("danger", true); auto* cancel = new QPushButton("Cancel"); l->addWidget(go); l->addWidget(cancel);
    connect(cancel, &QPushButton::clicked, &d, &QDialog::reject); connect(pick, &QPushButton::clicked, &d, [&] { QString f = QFileDialog::getOpenFileName(&d, "Choose backup", QString(), "Cyber Chowki backup (*.ccbk);;All files (*)"); if (!f.isEmpty()) file->setText(f); });
    bool done = false;
    connect(go, &QPushButton::clicked, &d, [&] {
        if (file->text().isEmpty()) { say(msg, "Choose the backup file first", true); return; }
        if (QMessageBox::warning(&d, "Confirm restore", "Replace ALL current data with this backup?", QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
        if (ctx_.pauseServices) ctx_.pauseServices(true); QApplication::setOverrideCursor(Qt::WaitCursor); std::string err; const bool ok = ctx_.auth->restoreBackup(file->text().toStdString(), pass->text().toStdString(), cur->text().toStdString(), old->text().toStdString(), &err); QApplication::restoreOverrideCursor();
        if (!ok) { if (ctx_.pauseServices && ctx_.auth->isAuthenticated()) ctx_.pauseServices(false); say(msg, S(err), true); cur->clear(); return; } done = true; d.accept();
    });
    d.exec(); if (done) { QMessageBox::information(this, "Backup restored", "The backup was restored and verified. Sign in again with the admin password that belongs to the backup."); emit signOutRequested(); }
}

void SettingsPage::testEmail() {
    std::string err; cc::AuthService::MailJob job = ctx_.auth->beginTestEmail(&err);
    if (!job.needsSend) { say(gmailMsg_, S(err), true); return; }
    say(gmailMsg_, "Sending the test e-mail…", false); testBtn_->setEnabled(false);
    auto* w = new QFutureWatcher<cc::MailResult>(this);
    connect(w, &QFutureWatcher<cc::MailResult>::finished, this, [this, w] {      // back on the interface thread: touch the database here
        cc::MailResult r = w->result(); w->deleteLater(); testBtn_->setEnabled(true); std::string e; const bool ok = ctx_.auth->finishTestEmail(r, &e);
        say(gmailMsg_, ok ? S(cc::testMailSentText(ctx_.auth->email(), ctx_.auth->otpMode() == "dev")) : "Sending failed: " + S(e) + " Run cyberchowki-set-sender in a terminal if the sender is wrong.", !ok); emit ctx_.bus->changed(); refresh(); });
    w->setFuture(QtConcurrent::run([job] { return job.send(); }));                // only the copies inside the job are used on the worker thread
}
void SettingsPage::saveRoots() {
    std::string err; std::vector<std::string> rej;
    if (ctx_.auth->setExtraAclRoots(rootsEdit_->toPlainText().toStdString(), &rej, &err)) { say(rootsMsg_, "Saved. Remember to add each extra folder on the PC too (setup-user-pc.sh --acl-root).", false); emit ctx_.bus->changed(); }
    else say(rootsMsg_, S(err), true);
}
