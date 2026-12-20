// GUI tests for NEXT_TASK_16 (Parts A UI, B, C): code boxes, offline in the dialogs, register checklist and Terms, the Forgot password dialog. Temp folders and fake mailers only.
#include "ui/app_font.h"
#include "ui/code_boxes.h"
#include "ui/extras.h"
#include "ui/signin_shell.h"
#include "ui/change_dialog.h"
#include "ui/reset_dialog.h"
#include "ui/setup_wizard.h"
#include "ui/login_dialog.h"
#include "ui/net_status.h"
#include "password_edit.h"
#include "password_policy.h"
#include "auth_service.h"
#include "connectivity.h"
#include "registration.h"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTemporaryDir>
#include <QTextBrowser>
#include <atomic>
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static void key(QWidget* w, int k, const QString& t = QString(), Qt::KeyboardModifiers m = Qt::NoModifier) { QKeyEvent e(QEvent::KeyPress, k, m, t); QApplication::sendEvent(w, &e); }
static void type(QWidget* w, const QString& s) { for (QChar c : s) key(w, c.unicode(), QString(c)); }
static QPushButton* btn(QWidget* w, const QString& t) { for (auto* b : w->findChildren<QPushButton*>()) if ((b->text() == t || b->objectName() == t) && b->isVisible()) return b; for (auto* b : w->findChildren<QPushButton*>()) if ((b->text() == t || b->objectName() == t) && !b->objectName().startsWith("forgot")) return b; return nullptr; }
static QLabel* lab(QWidget* w, const QString& name) { return w->findChild<QLabel*>(name); }
int main(int argc, char** argv) {
    QApplication app(argc, argv); appfont::load();     // NEXT_TASK_17B: no slide-in while the tests count timer ticks
    
    {   // code boxes: typing, backspace, paste, submit, 6 versus 8, long field
        CodeBoxes b6(6), b8(8); b6.show(); b8.show(); int submitted = 0; QObject::connect(&b6, &QLineEdit::returnPressed, [&] { submitted++; });
        type(&b6, "1234"); CHECK(b6.text() == "1234"); key(&b6, Qt::Key_Backspace); CHECK(b6.text() == "123"); type(&b6, "45678"); CHECK(b6.text() == "123456");          // typing moves on; a 7th digit is ignored
        type(&b6, "x-"); CHECK(b6.text() == "123456"); b6.clear(); type(&b6, "a1b2"); CHECK(b6.text() == "12");                                                           // only digits
        QGuiApplication::clipboard()->setText(" 98 76-54 321"); key(&b6, Qt::Key_V, "v", Qt::ControlModifier); CHECK(b6.text() == "987654");                              // a pasted code fills all boxes (spaces and dashes dropped)
        key(&b6, Qt::Key_Return); CHECK(submitted == 1); b6.setText("000111"); CHECK(b6.text() == "000111");                                                                // one logical value, setText works for callers and tests
        QGuiApplication::clipboard()->setText("12345678"); key(&b8, Qt::Key_V, "v", Qt::ControlModifier); CHECK(b8.text() == "12345678" && b8.boxes() == 8 && b6.boxes() == 6);
        b6.setLongMode(true, 32); QGuiApplication::clipboard()->setText("ABCD-EFGH-JKLM-NPQR-STUV"); key(&b6, Qt::Key_V, "v", Qt::ControlModifier); type(&b6, "Z"); CHECK(b6.longMode() && b6.text().startsWith("ABCD-EFGH") && b6.text().endsWith("Z")); b6.setLongMode(false); CHECK(b6.text().isEmpty() && b6.maxLength() == 6);  }
    {   // the login dialog uses boxes: 6 for the e-mailed code, 8 for the unlock code, one long field for a backup code
        QTemporaryDir td; std::string last; long long now = 1800000000; cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), [&] { return now; }, [&](const std::string&, const std::string& o) { last = o; }); auth.setSenderDir(td.path().toStdString() + "/s");
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; auto sr = auth.setup(in); CHECK(sr.ok);
        LoginDialog l(auth); l.show(); auto* uc = l.findChild<CodeBoxes*>("unlockCode"); CHECK(uc && uc->boxes() == 8); auto* lc = l.findChild<CodeBoxes*>("loginCode"); CHECK(lc && lc->boxes() == 6);
        l.findChild<QLineEdit*>("userEdit")->setText("boss"); l.findChild<PasswordLineEdit*>("loginPw")->setText("t7#Vq9!kLm2z"); btn(&l, "Continue")->click(); QApplication::processEvents(); CHECK(!lc->longMode());
        btn(&l, "Use a backup code instead")->click(); CHECK(lc->longMode()); lc->setText(QString::fromStdString(sr.backupCodes[0])); btn(&l, "Verify")->click(); CHECK(l.result() == QDialog::Accepted); auth.logout();
        CHECK(l.findChild<QPushButton*>("forgotLink") != nullptr); }
    {   // offline: every dialog that mails a code keeps Send / Continue off, shows the line and uses no try and no timer
        QTemporaryDir td; std::string last; std::atomic<int> mails{0}; long long now = 1800000000; cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), [&] { return now; }, [&](const std::string&, const std::string& o) { last = o; }); auth.setSenderDir(td.path().toStdString() + "/s"); auth.setBackupKdf(cc::fastTestKdf());
        auth.setMailer([&](const cc::SmtpConfig&, const std::string&, const std::string&, const std::string&) { cc::MailResult r; mails++; r.ok = true; return r; });
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; auto sr = auth.setup(in); CHECK(sr.ok);
        std::string e; CHECK(cc::writeSenderFile(td.path().toStdString() + "/s", {"me@gmail.com", "abcdefghijklmnop"}, &e)); CHECK(auth.setOtpMode("gmail", &e));
        NetStatus ns([] { return true; }, 3600000); ns.setOnlineForTests(false);
        CHECK(auth.loginUser("boss", "t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.beginOtp(); auth.logout();
        { CHECK(auth.loginUser("boss", "t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auto j = auth.beginOtp(); j.mailer = nullptr; mails = 0; auto r = j.send(); auth.finishOtp(j, r); std::string c; CHECK(auth.verifyBackupCode(sr.backupCodes[0])); (void)c; }
        const std::pair<ChangeDialog::Kind, const char*> kinds[] = {{ChangeDialog::Password, "password"}, {ChangeDialog::AdminName, "name"}, {ChangeDialog::Email, "email"}, {ChangeDialog::Regenerate, "regen"}};
        for (auto& k : kinds) { mails = 0; ChangeDialog d(auth, k.first); d.setNetStatus(&ns); d.show(); QApplication::processEvents();
            auto* nb = d.findChild<QPushButton*>("nextBtn"); CHECK(nb && !nb->isEnabled()); auto* off = d.findChild<QLabel*>("offlineLine1"); CHECK(off && off->isVisible() && off->text() == cc::offlineCodeText()); CHECK(!auth.changePending() && mails == 0 && auth.changeResendIn() == 0);
            ns.setOnlineForTests(true); QApplication::processEvents(); CHECK(nb->isEnabled() && !off->isVisible()); ns.setOnlineForTests(false); }
        { ResetDialog r(auth); r.setNetStatus(&ns); r.show(); QApplication::processEvents(); auto* off = r.findChild<QLabel*>("offlineLine"); CHECK(off && off->isVisible() && off->text() == cc::offlineCodeText()); bool offBtn = false; for (auto* b : r.findChildren<QPushButton*>()) if (b->text() == "Send me a fresh code") offBtn = !b->isEnabled(); CHECK(offBtn && mails == 0); CHECK(r.findChild<CodeBoxes*>("resetCode") != nullptr); }
        auth.logout();
        { LoginDialog f(auth); f.setNetStatus(&ns); f.show(); QApplication::processEvents(); f.findChild<QPushButton*>("forgotLink")->click(); QApplication::processEvents(); auto* go = f.findChild<QPushButton*>("forgotGo1"); CHECK(go && !go->isEnabled()); f.findChild<QLineEdit*>("forgotWho")->setText("boss"); go->click(); QApplication::processEvents();
          CHECK(!auth.forgotActive() && mails == 0 && auth.forgotResendIn() == 0 && f.findChild<QLabel*>("forgotMsg1")->text() == cc::offlineCodeText()); }                 // nothing started: no try, no timer, nothing sent
    }
    {   // the Forgot password CARDS inside the sign-in window, end to end (dev mode: the code is printed)
        QTemporaryDir td; std::string last; long long now = 1800000000; cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), [&] { return now; }, [&](const std::string&, const std::string& o) { last = o; }); auth.setSenderDir(td.path().toStdString() + "/s");
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; auto sr = auth.setup(in); CHECK(sr.ok);
        LoginDialog f(auth); f.show(); f.findChild<QPushButton*>("forgotLink")->click(); f.findChild<QLineEdit*>("forgotWho")->setText("nobody"); f.findChild<QPushButton*>("forgotGo1")->click(); QApplication::processEvents(); CHECK(auth.forgotActive() && last.empty());      // unknown: the same card, nothing sent
        CHECK(f.findChild<QLabel*>("forgotMsg1")->text().isEmpty()); f.findChild<CodeBoxes*>("forgotCode")->setText("000000"); f.findChild<QPushButton*>("forgotGo2")->click();
        const QString m1 = f.findChild<QLabel*>("forgotMsg2")->text(); CHECK(m1.startsWith("That code is not valid.")); auth.cancelForgot();
        LoginDialog g(auth); g.show(); g.findChild<QPushButton*>("forgotLink")->click(); g.findChild<QLineEdit*>("forgotWho")->setText("boss"); g.findChild<QPushButton*>("forgotGo1")->click(); QApplication::processEvents(); CHECK(last.size() == 6);
        g.findChild<CodeBoxes*>("forgotCode")->setText("000000"); g.findChild<QPushButton*>("forgotGo2")->click(); CHECK(g.findChild<QLabel*>("forgotMsg2")->text().startsWith("That code is not valid.") && g.findChild<QLabel*>("forgotMsg2")->text() == m1.left(m1.indexOf(" try")) + g.findChild<QLabel*>("forgotMsg2")->text().mid(m1.indexOf(" try")) );
        g.findChild<CodeBoxes*>("forgotCode")->setText(QString::fromStdString(last)); g.findChild<QPushButton*>("forgotGo2")->click(); CHECK(auth.forgotTriesLeft() == 2);
        g.findChild<QLineEdit*>("forgotRecovery")->setText(QString::fromStdString(sr.backupCodes[3])); g.findChild<QPushButton*>("forgotGo3")->click();
        auto* ok = g.findChild<QPushButton*>("forgotGo4"); CHECK(ok && !ok->isEnabled()); g.findChild<QLineEdit*>("forgotPw")->setText("Zq8$Rt5&Yu2!pw"); g.findChild<QLineEdit*>("forgotPw2")->setText("Zq8$Rt5&Yu2!px"); CHECK(!ok->isEnabled());
        g.findChild<QLineEdit*>("forgotPw2")->setText("Zq8$Rt5&Yu2!pw"); CHECK(ok->isEnabled()); g.findChild<QLineEdit*>("forgotPw")->setText("short1!A"); CHECK(!ok->isEnabled()); }
    {   // register card: live checklist, strength bar, Terms tick and popup
        QTemporaryDir td; cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), [] { return 1800000000LL; }, nullptr); SetupWizard w(auth); w.show();
        auto lineEdits = w.findChildren<QLineEdit*>(); auto* terms = w.findChild<QCheckBox*>("termsBox"); CHECK(terms && terms->text() == "I accept the" && btn(&w, "termsLink") && btn(&w, "privacyLink"));
        QPushButton* next = nullptr; for (auto* b : w.findChildren<QPushButton*>()) if (b->text() == "Send me the code") next = b; CHECK(next && !next->isEnabled());
        auto* bar = w.findChild<StrengthBar*>("strengthBar"); CHECK(bar != nullptr); int rules = (int)cc::checkPassword("", "").rules.size(); CHECK(rules == 8);
        QLineEdit *company = nullptr, *user = nullptr, *email = nullptr, *pw = nullptr, *pw2 = nullptr; auto pws = w.findChildren<PasswordLineEdit*>(); pw = pws[0]; pw2 = pws[1];
        for (auto* e : lineEdits) if (!qobject_cast<PasswordLineEdit*>(e) && !qobject_cast<CodeBoxes*>(e) && !e->isReadOnly() && e->parent() && !e->parent()->inherits("QAbstractSpinBox")) { if (!company) company = e; else if (!user) user = e; else if (!email) email = e; }
        company->setText("Acme"); user->setText("boss"); email->setText("boss@k.pk");
        auto check = [&](const QString& a, bool tick, bool expect, int minBar) { pw->setText(a); pw2->setText(a); terms->setChecked(tick); CHECK(next->isEnabled() == expect); CHECK(bar->level() >= minBar); };
        check("Ab1!abcdefg", true, false, 1);              // 11 characters
        check("Ab1!abc defgh", true, false, 1);            // a space
        check("ab1!abcdefghx", true, false, 1);            // no capital
        check("Xx9!BOSSxx9!zz", true, false, 1);           // contains the admin name
        check("Zq8$Rt5&Yu2!pw", false, false, 3);          // every rule met but the Terms are not ticked
        check("Zq8$Rt5&Yu2!pw", true, true, 3); pw2->setText("Zq8$Rt5&Yu2!px"); CHECK(!next->isEnabled());           // passwords differ
        TermsDialog t(nullptr, false); auto* tx = t.findChild<QTextBrowser*>("termsText"); auto* pv = t.findChild<QTextBrowser*>("privacyText");
        CHECK(tx && pv && tx->toPlainText().contains("Cyber Chowki is a semester project for CY104 Introduction to Cyber Security at Air University") && tx->toPlainText().contains("Prevention of Electronic Crimes Act (PECA) 2016") && pv->toPlainText().contains("It is not sold or shared.")); }
    {   // ChangeDialog shows the checklist and bar for a new password, from the same policy
        QTemporaryDir td; std::string last; cc::AuthService auth(td.path().toStdString() + "/d", cc::fastTestKdf(), [] { return 1800000000LL; }, [&](const std::string&, const std::string& o) { last = o; });
        cc::SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; auth.setup(in); CHECK(auth.loginUser("boss", "t7#Vq9!kLm2z").status == cc::LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == cc::MfaStatus::Ok);
        ChangeDialog d(auth, ChangeDialog::Password); d.show(); auto* rl = d.findChild<QLabel*>("rulesLabel"); auto* bar = d.findChild<StrengthBar*>("strengthBar"); CHECK(rl && bar && rl->text().contains("At least 12 characters") && rl->text().contains("No spaces"));
        auth.logout(); }
    printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0;
}
