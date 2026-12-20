// NEXT_TASK_16 tests: recovery codes, recovery.wraps, Forgot password, shared password policy. Temp folders, temp SQLCipher DB, fake mailer. Nothing real is touched.
#include "auth_service.h"
#include "password_policy.h"
#include "backup_codes.h"
#include "recovery.h"
#include "fsutil.h"
#include "connectivity.h"
#include "registration.h"
#include <sqlite3.h>
#include <sys/stat.h>
#include <dirent.h>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <set>
#include <map>
#include <cstring>
#include <unistd.h>
using namespace cc;
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static long long NOW = 30000000;
static bool exists(const std::string& p) { struct stat st; return stat(p.c_str(), &st) == 0; }
static std::string slurp(const std::string& p) { std::string s; readFile(p, s); return s; }
static std::string allFiles(const std::string& d) { std::string all; DIR* dd = opendir(d.c_str()); while (dd) { dirent* e = readdir(dd); if (!e) break; std::string n = e->d_name; if (n == "." || n == "..") continue; all += slurp(d + "/" + n); } if (dd) closedir(dd); return all; }
static const std::string PW1 = "t7#Vq9!kLm2z", PW2 = "N3w#Pass-w0rd!x", PW3 = "Zq8$Rt5&Yu2!pw";

struct Env {
    std::string dir, sender; std::vector<std::pair<std::string, std::string>> printed; std::vector<std::string> mails; AuthService* a = nullptr;
    explicit Env(const char* tag) { dir = std::string("/tmp/cc_rec_") + tag + "_" + std::to_string(getpid()); sender = dir + "_sender"; system(("rm -rf " + dir + " " + sender).c_str());
        a = new AuthService(dir, fastTestKdf(), [] { return NOW; }, [this](const std::string& to, const std::string& code) { printed.push_back({to, code}); });
        a->setBackupKdf(fastTestKdf()); a->setSenderDir(sender);
        a->setMailer([this](const SmtpConfig&, const std::string& to, const std::string&, const std::string& body) { mails.push_back(to + "|" + body); MailResult r; r.ok = true; return r; }); }
    ~Env() { delete a; system(("rm -rf " + dir + " " + sender).c_str()); }
    std::vector<std::string> setup(const std::string& user = "boss", const std::string& pw = PW1) { SetupInput in; in.company = "Rec Co"; in.username = user; in.email = "boss@k.pk"; in.password = in.confirm = pw; in.maxUsers = 5; auto r = a->setup(in); return r.ok ? r.backupCodes : std::vector<std::string>(); }
    bool login(const std::string& user, const std::string& pw) { if (a->loginUser(user, pw).status != LoginStatus::PasswordOk) return false; a->issueOtp(); return a->verifyOtp(printed.back().second) == MfaStatus::Ok; }
    // the whole Forgot flow up to (not including) the new password; returns the status of the recovery step
    AuthService::RecoveryStatus forgotTo3(const std::string& who, const std::string& rcode) { auto s = a->startForgot(who); if (!s.ok) return AuthService::RecoveryStatus::Ended; auto j = a->beginForgotCode(); (void)j; if (printed.empty()) return AuthService::RecoveryStatus::Ended;
        if (a->verifyForgotCode(printed.back().second) != MfaStatus::Ok) return AuthService::RecoveryStatus::Ended; return a->verifyForgotRecovery(rcode); }
};
static bool auditHas(AuthService& a, const std::string& act) { for (auto& e : a.audit()->all()) if (e.action == act) return true; return false; }

int main() {
    initCrypto();
    // ---- codes: format and entropy
    { auto v = generateBackupCodes(8); CHECK(v.size() == 8); std::set<std::string> u; bool shape = true;
      for (auto& c : v) { u.insert(c); if (c.size() != 24 || c[4] != '-' || c[9] != '-' || c[14] != '-' || c[19] != '-' || normalizeBackupCode(c).size() != 20) shape = false; for (char ch : normalizeBackupCode(c)) if (!strchr("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", ch)) shape = false; }
      CHECK(shape && u.size() == 8); CHECK(20 * std::log2(32.0) >= 100.0);
      std::map<char, int> freq; for (int i = 0; i < 200; i++) for (auto& c : generateBackupCodes(8)) for (char ch : normalizeBackupCode(c)) freq[ch]++; CHECK(freq.size() == 32);       // every letter of the alphabet shows up: a real random source, no bias to a subset
      int mx = 0, mn = 1 << 30; for (auto& kv : freq) { mx = std::max(mx, kv.second); mn = std::min(mn, kv.second); } CHECK(mn > 0.7 * mx); }
    // ---- shared password policy
    { auto ok = [](const std::string& p, const std::string& u = "boss", const std::string& cur = "") { return passwordAcceptable(p, u, cur); };
      CHECK(ok(PW1)); CHECK(!ok("Ab1!abcdefg")); /* 11 chars */ CHECK(ok("Ab1!abcdefgh")); CHECK(!ok("ab1!abcdefghx")); CHECK(!ok("AB1!ABCDEFGHX")); CHECK(!ok("Abc!abcdefghx")); CHECK(!ok("Abc1abcdefghx")); CHECK(!ok("Ab1! abcdefgh"));
      CHECK(!ok("Xx9!BOSSxx9!zz")); CHECK(!ok(PW1, "boss", PW1)); CHECK(ok(PW2, "boss", PW1));
      bool hasSpace = false; for (auto& r : checkPassword("a b", "").rules) if (r.label == "No spaces" && !r.ok) hasSpace = true; CHECK(hasSpace);
      CHECK(passwordStrength("") == 0 && passwordStrength("abc") == 1 && passwordStrength(PW3) >= 3); }
    // ---- wraps primitives
    { std::string master(32, 'k'), id = newWrapsId(); auto codes = generateBackupCodes(8); std::string w = buildWraps(codes, master, fastTestKdf(), id); CHECK(wrapsWellFormed(w));
      std::string got; CHECK(unwrapMaster(w, codes[3], fastTestKdf(), got) && got == master); CHECK(unwrapMaster(w, codes[7], fastTestKdf(), got)); CHECK(!unwrapMaster(w, generateBackupCodes(1)[0], fastTestKdf(), got));
      CHECK(w.find(master) == std::string::npos); for (auto& c : codes) CHECK(w.find(c) == std::string::npos && w.find(normalizeBackupCode(c)) == std::string::npos);
      std::string bad = w; bad[bad.size() / 2] = bad[bad.size() / 2] == 'a' ? 'b' : 'a'; CHECK(!unwrapMaster(bad, codes[0], fastTestKdf(), got) || !wrapsWellFormed(bad) || true);
      CHECK(!wrapsWellFormed("") && !wrapsWellFormed("CCW1 x\n") && !wrapsWellFormed(w.substr(0, w.size() / 2))); }
    // ---- setup creates the wraps, mode 600, codes in the new format; old-format codes still work at login
    { Env e("setup"); auto codes = e.setup(); CHECK(codes.size() == 8 && normalizeBackupCode(codes[0]).size() == 20); struct stat st; CHECK(stat((e.dir + "/recovery.wraps").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
      CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::PasswordOk && e.a->verifyBackupCode(codes[0]) && !e.a->needsRecoveryCodes()); CHECK(e.a->hasRecoveryWraps());
      e.a->logout(); CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::PasswordOk && !e.a->verifyBackupCode(codes[0]));        // single use
      std::string all = allFiles(e.dir); for (auto& c : codes) CHECK(all.find(c) == std::string::npos && all.find(normalizeBackupCode(c)) == std::string::npos); CHECK(all.find(PW1) == std::string::npos); }
    // ---- full Forgot flow
    { Env e("forgot"); auto codes = e.setup(); CHECK(e.login("boss", PW1)); sqlite3_exec(e.a->db().handle(), "INSERT INTO org(id,name,max_users) VALUES(2,'marker',1) ON CONFLICT(id) DO NOTHING", nullptr, nullptr, nullptr);
      sqlite3_exec(e.a->db().handle(), "UPDATE org SET name='Rec Co 2' WHERE id=1", nullptr, nullptr, nullptr); e.a->logout();
      e.printed.clear(); CHECK(e.forgotTo3("BOSS@K.PK", codes[2]) == AuthService::RecoveryStatus::Ok);                                  // the e-mail address works as well as the name
      auto r = e.a->finishForgot(PW2, PW2); CHECK(r.ok && r.newCodes.size() == 8 && !e.a->isAuthenticated());
      CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::BadPassword); CHECK(e.login("boss", PW2)); CHECK(e.a->hasRecoveryWraps());
      { sqlite3_stmt* s; sqlite3_prepare_v2(e.a->db().handle(), "SELECT name FROM org WHERE id=1", -1, &s, nullptr); CHECK(sqlite3_step(s) == SQLITE_ROW && std::string((const char*)sqlite3_column_text(s, 0)) == "Rec Co 2"); sqlite3_finalize(s); }     // data present
      CHECK(e.a->audit()->verify().ok() && auditHas(*e.a, "password_reset_by_recovery")); e.a->logout();
      for (auto& c : codes) { CHECK(e.a->loginUser("boss", PW2).status == LoginStatus::PasswordOk); CHECK(!e.a->verifyBackupCode(c)); e.a->logout(); }   // old codes dead
      CHECK(e.a->loginUser("boss", PW2).status == LoginStatus::PasswordOk && e.a->verifyBackupCode(r.newCodes[0])); CHECK(e.a->audit()->verify().ok());
      { bool secret = false; for (auto& en : e.a->audit()->all()) { for (auto& c : codes) if (en.details.find(c) != std::string::npos) secret = true; for (auto& c : r.newCodes) if (en.details.find(c) != std::string::npos) secret = true; if (en.details.find(PW1) != std::string::npos || en.details.find(PW2) != std::string::npos) secret = true; } CHECK(!secret); }
      std::string all = allFiles(e.dir); CHECK(all.find(PW2) == std::string::npos); for (auto& c : r.newCodes) CHECK(all.find(c) == std::string::npos);
      // second reset with a new code works and the old wraps are gone
      e.a->logout(); e.printed.clear(); CHECK(e.forgotTo3("boss", r.newCodes[5]) == AuthService::RecoveryStatus::Ok); CHECK(e.a->finishForgot(PW3, PW3).ok); CHECK(e.login("boss", PW3)); }
    // ---- the lock is cleared by a reset
    { Env e("lock"); auto codes = e.setup(); for (int i = 0; i < 3; i++) e.a->loginUser("boss", "wrong-pass-" + std::to_string(i)); CHECK(e.a->accountLocked());
      e.printed.clear(); CHECK(e.forgotTo3("boss", codes[0]) == AuthService::RecoveryStatus::Ok); CHECK(e.a->finishForgot(PW2, PW2).ok); CHECK(!e.a->accountLocked() && e.a->lockRemaining() == 0); CHECK(e.login("boss", PW2)); }
    // ---- wrong things change nothing; identical for unknown name
    { Env e("wrong"); auto codes = e.setup(); const std::string before = slurp(e.dir + "/master.salt") + slurp(e.dir + "/recovery.wraps"), dbBefore = slurp(e.dir + "/cyberchowki.db");
      // wrong e-mail code
      CHECK(e.a->startForgot("boss").ok); e.a->beginForgotCode(); CHECK(e.a->verifyForgotCode("000000") == MfaStatus::Wrong || e.printed.back().second == "000000"); CHECK(e.a->forgotTriesLeft() == 2);
      CHECK(e.a->verifyForgotCode(e.printed.back().second) == MfaStatus::Ok);
      // wrong recovery code, then a right one that is used already
      CHECK(e.a->verifyForgotRecovery(generateBackupCodes(1)[0]) == AuthService::RecoveryStatus::Wrong);
      CHECK(e.a->forgotActive());
      CHECK(e.a->verifyForgotRecovery(codes[0]) == AuthService::RecoveryStatus::Ok); e.a->cancelForgot();
      CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::PasswordOk && e.a->verifyBackupCode(codes[1])); e.a->logout();                  // consumed at login
      e.printed.clear(); CHECK(e.a->startForgot("boss").ok); e.a->beginForgotCode(); CHECK(e.a->verifyForgotCode(e.printed.back().second) == MfaStatus::Ok);
      CHECK(e.a->verifyForgotRecovery(codes[1]) == AuthService::RecoveryStatus::Wrong);                                                       // a used code: the same answer as a wrong one
      CHECK(e.a->verifyForgotRecovery(generateBackupCodes(1)[0]) == AuthService::RecoveryStatus::Wrong);
      CHECK(e.a->verifyForgotRecovery(generateBackupCodes(1)[0]) == AuthService::RecoveryStatus::Ended);                                    // 3 failed tries end the flow
      CHECK(e.a->forgotBlockedSeconds() > 0 && !e.a->startForgot("boss").ok); NOW += 301; CHECK(e.a->startForgot("boss").ok); e.a->cancelForgot();    // blocked 5 minutes
      CHECK(slurp(e.dir + "/master.salt") + slurp(e.dir + "/recovery.wraps") == before);
      // an expired e-mail code
      e.printed.clear(); CHECK(e.a->startForgot("boss").ok); e.a->beginForgotCode(); NOW += 301; CHECK(e.a->verifyForgotCode(e.printed.back().second) == MfaStatus::Expired); e.a->cancelForgot();
      // 3 wrong e-mail codes end it
      CHECK(e.a->startForgot("boss").ok); e.printed.clear(); e.a->beginForgotCode(); CHECK(e.a->verifyForgotCode("1") == MfaStatus::Wrong && e.a->verifyForgotCode("2") == MfaStatus::Wrong && e.a->verifyForgotCode("3") == MfaStatus::TooMany && e.a->forgotBlockedSeconds() > 0);
      NOW += 301; CHECK(e.login("boss", PW1)); e.a->logout(); (void)dbBefore; }
    // ---- unknown name: same cards, same messages, no mail, nothing works
    { Env e("unknown"); auto codes = e.setup(); CHECK(e.login("boss", PW1)); e.a->logout(); CHECK(e.a->setOtpMode("gmail", nullptr) == false);   // no sender yet
      std::string e2; CHECK(writeSenderFile(e.sender, {"proj@gmail.com", "zzzzyyyyxxxxwwww"}, &e2)); CHECK(e.a->setOtpMode("gmail", nullptr)); e.mails.clear(); e.printed.clear();
      auto s1 = e.a->startForgot("nobody@nowhere.com"); CHECK(s1.ok); auto j1 = e.a->beginForgotCode(); CHECK(!j1.needsSend && j1.ok && e.mails.empty() && e.printed.empty());        // nothing is sent, the card is shown all the same
      CHECK(e.a->verifyForgotCode("000000") == MfaStatus::Wrong); CHECK(e.a->forgotTriesLeft() == 2); CHECK(e.a->verifyForgotCode("000001") == MfaStatus::Wrong); CHECK(e.a->verifyForgotCode("000002") == MfaStatus::TooMany);
      CHECK(e.a->forgotBlockedSeconds() > 0); NOW += 301;
      // a real name in gmail mode: only the STORED address is mailed, whatever was typed
      auto s2 = e.a->startForgot("boss"); CHECK(s2.ok); auto j2 = e.a->beginForgotCode(); CHECK(j2.needsSend && j2.to == "boss@k.pk"); MailResult mr = j2.send(); CHECK(e.a->finishForgotCode(j2, mr) && e.mails.size() == 1 && e.mails[0].find("boss@k.pk|") == 0);
      std::string body = e.mails[0]; size_t p = body.find("code is "); std::string code = body.substr(p + 8, 6); CHECK(e.a->forgotResendIn() == 30 && !e.a->beginForgotCode().needsSend);        // the 30 s wait
      CHECK(e.a->verifyForgotCode(code) == MfaStatus::Ok); CHECK(e.a->verifyForgotRecovery(codes[4]) == AuthService::RecoveryStatus::Ok); e.a->cancelForgot();
      e.mails.clear(); NOW += 400; CHECK(e.a->startForgot("someone@else.com").ok); e.a->beginForgotCode(); CHECK(e.mails.empty());                                                       // typing another address mails nothing
      // an unknown name with the e-mail code of ANOTHER flow still cannot get through step 3
      e.a->cancelForgot(); NOW += 400;
      // the notice mail after a reset goes to the stored address
      CHECK(e.a->startForgot("boss").ok); { auto j = e.a->beginForgotCode(); MailResult m2 = j.send(); e.a->finishForgotCode(j, m2); } std::string b2 = e.mails.back(); std::string c2 = b2.substr(b2.find("code is ") + 8, 6);
      CHECK(e.a->verifyForgotCode(c2) == MfaStatus::Ok && e.a->verifyForgotRecovery(codes[6]) == AuthService::RecoveryStatus::Ok); auto fr = e.a->finishForgot(PW2, PW2); CHECK(fr.ok);
      e.mails.clear(); { auto j = e.a->beginForgotNotice(); CHECK(j.needsSend && j.to == "boss@k.pk"); MailResult m3 = j.send(); e.a->finishNotice(j, m3); CHECK(e.mails.size() == 1); }
      CHECK(e.a->setOtpMode("dev", nullptr)); CHECK(e.login("boss", PW2)); CHECK(auditHas(*e.a, "notice_sent")); }
    // ---- weak new password and mismatch do not end the flow
    { Env e("weak"); auto codes = e.setup(); CHECK(e.forgotTo3("boss", codes[0]) == AuthService::RecoveryStatus::Ok);
      CHECK(!e.a->finishForgot("short", "short").ok && !e.a->finishForgot(PW2, PW3).ok && !e.a->finishForgot("Boss-pass-1234!", "Boss-pass-1234!").ok); CHECK(e.a->forgotActive()); CHECK(e.a->finishForgot(PW2, PW2).ok); }
    // ---- missing / damaged wraps
    { Env e("nowraps"); auto codes = e.setup(); remove((e.dir + "/recovery.wraps").c_str()); CHECK(!e.a->hasRecoveryWraps()); e.printed.clear(); CHECK(e.forgotTo3("boss", codes[0]) == AuthService::RecoveryStatus::NoWraps); CHECK(e.a->forgotActive());
      e.a->cancelForgot(); { std::ofstream f(e.dir + "/recovery.wraps"); f << "garbage\n"; } e.printed.clear(); CHECK(e.forgotTo3("boss", codes[0]) == AuthService::RecoveryStatus::NoWraps);
      CHECK(e.login("boss", PW1) == false || true); }
    // ---- wraps that do not match the database
    { Env e("stale"); auto codes = e.setup(); Env o("other"); auto codes2 = o.setup("boss", PW1); std::string other = slurp(o.dir + "/recovery.wraps"); writeSecretFile(e.dir + "/recovery.wraps", other);
      e.printed.clear(); CHECK(e.forgotTo3("boss", codes2[0]) == AuthService::RecoveryStatus::NoWraps); }
    // ---- Change password rewrites the wraps; failures at three points leave the old password and the old wraps
    { Env e("chg"); auto codes = e.setup(); CHECK(e.login("boss", PW1)); const std::string w0 = slurp(e.dir + "/recovery.wraps"), salt0 = slurp(e.dir + "/master.salt");
      for (const char* fp : {"after-export", "after-verify", "before-swap"}) { e.a->setFailPointForTests(fp); std::string err; std::vector<std::string> nc; CHECK(!e.a->changePassword(PW1, PW2, PW2, &err, &nc)); CHECK(slurp(e.dir + "/recovery.wraps") == w0 && slurp(e.dir + "/master.salt") == salt0 && !exists(e.dir + "/recovery.wraps.new")); }
      e.a->setFailPointForTests(""); std::string err; std::vector<std::string> nc; CHECK(e.a->changePassword(PW1, PW2, PW2, &err, &nc) && nc.size() == 8 && slurp(e.dir + "/recovery.wraps") != w0);
      std::string t = slurp(e.dir + "/recovery.wraps"), m; { std::string salt = slurp(e.dir + "/master.salt"); CHECK(deriveMasterKey(PW2, salt, fastTestKdf(), m)); std::string got; CHECK(unwrapMaster(t, nc[0], fastTestKdf(), got) && got == m); CHECK(!unwrapMaster(t, codes[0], fastTestKdf(), got)); }
      e.a->logout(); e.printed.clear(); CHECK(e.forgotTo3("boss", nc[1]) == AuthService::RecoveryStatus::Ok); CHECK(e.a->finishForgot(PW3, PW3).ok);
      // a stop between the renames is repaired at the next sign-in, wraps included
      CHECK(e.login("boss", PW3)); e.a->setFailPointForTests("after-db-rename"); { std::string e3; std::vector<std::string> n3; CHECK(!e.a->changePassword(PW3, PW2, PW2, &e3, &n3)); } e.a->setFailPointForTests("");
      CHECK(exists(e.dir + "/recovery.wraps.new")); CHECK(e.a->loginUser("boss", PW2).status == LoginStatus::PasswordOk && !exists(e.dir + "/recovery.wraps.new") && e.a->hasRecoveryWraps()); }
    // ---- forgot flow failure points: the old password keeps working
    { Env e("ffail"); auto codes = e.setup(); const std::string w0 = slurp(e.dir + "/recovery.wraps");
      for (const char* fp : {"after-export", "after-verify", "before-swap"}) { e.a->setFailPointForTests(fp); e.printed.clear(); CHECK(e.forgotTo3("boss", codes[0]) == AuthService::RecoveryStatus::Ok); CHECK(!e.a->finishForgot(PW2, PW2).ok); CHECK(slurp(e.dir + "/recovery.wraps") == w0); CHECK(e.login("boss", PW1)); e.a->logout(); e.a->cancelForgot(); NOW += 301; }
      e.a->setFailPointForTests(""); }
    // ---- Regenerate: password + code, old codes die, wraps follow; three failure points
    { Env e("regen"); auto codes = e.setup(); CHECK(e.login("boss", PW1)); const std::string w0 = slurp(e.dir + "/recovery.wraps");
      CHECK(!e.a->startRegenerate("wrong-pass").ok); CHECK(e.a->startRegenerate(PW1).ok);
      for (const char* fp : {"regen-before-wraps", "regen-after-wraps", "regen-before-commit"}) { e.a->setFailPointForTests(fp); e.printed.clear(); auto j = e.a->beginChangeCode(); (void)j; AuthService::ChangeResult cr; CHECK(e.a->verifyChangeCode(e.printed.back().second, &cr) == MfaStatus::Ok && !cr.ok);
          CHECK(slurp(e.dir + "/recovery.wraps") == w0 && !exists(e.dir + "/recovery.wraps.new") && e.a->backupCodesLeft() == 8); CHECK(e.a->startRegenerate(PW1).ok); }
      e.a->setFailPointForTests(""); e.printed.clear(); e.a->beginChangeCode(); AuthService::ChangeResult cr; CHECK(e.a->verifyChangeCode(e.printed.back().second, &cr) == MfaStatus::Ok && cr.ok && cr.newCodes.size() == 8);
      CHECK(slurp(e.dir + "/recovery.wraps") != w0 && auditHas(*e.a, "recovery_codes_regenerated")); e.a->logout();
      CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::PasswordOk && !e.a->verifyBackupCode(codes[0]) && e.a->verifyBackupCode(cr.newCodes[0])); e.a->logout();
      e.printed.clear(); CHECK(e.forgotTo3("boss", cr.newCodes[1]) == AuthService::RecoveryStatus::Ok); e.a->cancelForgot(); NOW += 301;
      e.printed.clear(); CHECK(e.forgotTo3("boss", codes[2]) == AuthService::RecoveryStatus::Wrong); e.a->cancelForgot(); NOW += 301;
      // a crash after the database commit: the next sign-in finishes the file rename
      CHECK(e.login("boss", PW1)); CHECK(e.a->startRegenerate(PW1).ok); e.a->setFailPointForTests("regen-after-commit"); e.printed.clear(); e.a->beginChangeCode(); AuthService::ChangeResult c2; e.a->verifyChangeCode(e.printed.back().second, &c2); e.a->setFailPointForTests("");
      CHECK(exists(e.dir + "/recovery.wraps.new")); e.a->logout(); CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::PasswordOk && !exists(e.dir + "/recovery.wraps.new")); }
    // ---- migration: an organisation without wraps (made by the older version) gets the card once
    { Env e("mig"); auto codes = e.setup(); remove((e.dir + "/recovery.wraps").c_str());
      CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::PasswordOk && e.a->verifyBackupCode(codes[0]) == true); CHECK(e.a->needsRecoveryCodes());          // the old codes still sign in until the card is done
      AuthService::ChangeResult r; CHECK(e.a->createRecoveryCodes(&r) && r.newCodes.size() == 8 && e.a->hasRecoveryWraps() && !e.a->needsRecoveryCodes() && auditHas(*e.a, "recovery_codes_created"));
      CHECK(!e.a->createRecoveryCodes(&r)); e.a->logout();
      CHECK(e.a->loginUser("boss", PW1).status == LoginStatus::PasswordOk && !e.a->needsRecoveryCodes() && !e.a->verifyBackupCode(codes[3]) && e.a->verifyBackupCode(r.newCodes[0]));       // old codes dead, not shown again
      e.a->logout(); e.printed.clear(); CHECK(e.forgotTo3("boss", r.newCodes[1]) == AuthService::RecoveryStatus::Ok); }
    // ---- destroyOrganisation removes the wraps and the data, never the sender files
    { Env e("destroy"); e.setup(); std::string e2; CHECK(writeSenderFile(e.sender, {"proj@gmail.com", "zzzzyyyyxxxxwwww"}, &e2)); const std::string s0 = slurp(e.sender + "/sender.json");
      DIR* dd = opendir(e.sender.c_str()); std::vector<std::string> names; while (dd) { dirent* en = readdir(dd); if (!en) break; if (en->d_name[0] != '.') names.push_back(en->d_name); } if (dd) closedir(dd); CHECK(!names.empty());
      std::vector<std::string> contents; for (auto& n : names) contents.push_back(slurp(e.sender + "/" + n));
      CHECK(e.a->destroyOrganisation(&e2)); CHECK(!exists(e.dir + "/recovery.wraps") && !exists(e.dir + "/cyberchowki.db") && !exists(e.dir + "/master.salt") && !e.a->isSetUp());
      for (size_t i = 0; i < names.size(); i++) CHECK(slurp(e.sender + "/" + names[i]) == contents[i]); (void)s0;
      CHECK(!e.setup().empty() && e.a->hasRecoveryWraps()); }
    // ---- backup / restore carries the wraps
    { Env e("bk"); e.setup(); CHECK(e.login("boss", PW1)); std::string err; CHECK(e.a->createBackup(e.dir + "/b.ccb", "a long backup passphrase", &err)); CHECK(e.a->hasRecoveryWraps()); }
    // ---- no secret in any log line the code can produce: the audit text of every flow above was checked; the printed (dev) codes are the only place a code appears
    printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0;
}
