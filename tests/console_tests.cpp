// Unit tests for the Increment 1 non-GUI classes: password policy, Argon2id, lockout, OTP, backup codes, auth flow.
#include "password_policy.h"
#include "keys.h"
#include "lockout.h"
#include "otp.h"
#include "backup_codes.h"
#include "auth_service.h"
#include "fsutil.h"
#include "cert.h"
#include "ssh_actions.h"
#include "ssh_reply.h"
#include "ssh_client.h"
#include "pc_ssh_store.h"
#include "pc_admin.h"
#include "services_info.h"
#include "session_report.h"
#include "sqlhelp.h"
#include "agent_hub.h"
#include "audit_view.h"
#include "report_doc.h"
#include "report_text.h"
#include "backup.h"
#include "mailer.h"
#include "registration.h"
#include "sender_file.h"
#include "legacy_names.h"
#include "account_guard.h"
#include "connectivity.h"
#include <dirent.h>
#include "audit_demo.h"
#include "reports_dir.h"
#include "acl_model.h"
#include "hashlist.h"
#include "crosscheck.h"
#include "enroll_service.h"
#include "agent_service.h"
#include <mutex>
#include "abusech.h"
#include "builtin_hashlist.h"
#include "scanner.h"
#include "acl_reply.h"
#include "ssh_actions.h"
#include "ssh_reply.h"
#include <thread>
#include <chrono>
#include <atomic>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>
#include "agent_core.h"
#include <nlohmann/json.hpp>
#include "timeutil.h"
#include "crypto_util.h"
#include <fstream>
#include <dirent.h>
#include "user_repo.h"
#include "org_service.h"
#include "risk_service.h"
#include "tool_jobs.h"
#include "nmap_parser.h"
#include "port_info.h"
#include <QFile>
#include <QCoreApplication>
#include <sqlite3.h>
#include <sys/stat.h>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <regex>
#include <map>
#include <cmath>
#include <algorithm>
using namespace cc;
static bool json_has(const std::string& l, const char* type) { return l.find(std::string("\"type\":\"") + type + "\"") != std::string::npos; }
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static long long NOW = 1000000;
static long long clk() { return NOW; }
static bool rule(const PasswordReport& r, const char* label) { for (auto& x : r.rules) if (x.label == label) return x.ok; return false; }
static mode_t modeOf(const std::string& p) { struct stat st; return stat(p.c_str(), &st) == 0 ? (st.st_mode & 0777) : 0xFFFF; }

static std::string lowerCase(std::string x) { for (auto& c : x) c = (char)tolower((unsigned char)c); return x; }
static long long org_reports_count(Database& db) { Stmt c(db.handle(), "SELECT COUNT(*) FROM reports"); return c.row() ? c.i64(0) : -1; }
int main(int argc, char** argv) {
    QCoreApplication qapp(argc, argv);
    initCrypto();
    // ---- password policy
    CHECK(checkPassword("Str0ng!Passw", "bob").rules.size() == 8);
    CHECK(!rule(checkPassword("Ab1!xyz", ""), "At least 12 characters"));
    CHECK(rule(checkPassword("Ab1!abcdefgh", ""), "At least 12 characters") && !rule(checkPassword("Ab1!abcdefg", ""), "At least 12 characters") && !rule(checkPassword("Ab1!abc defgh", ""), "No spaces"));
    CHECK(!rule(checkPassword("ABCDEFGH1!", ""), "A lowercase letter"));
    CHECK(!rule(checkPassword("abcdefgh1!", ""), "An uppercase letter"));
    CHECK(!rule(checkPassword("Abcdefghi!", ""), "A number"));
    CHECK(!rule(checkPassword("Abcdefgh12", ""), "A symbol"));
    CHECK(!rule(checkPassword("Xx9!SARAxx9!", "sara"), "Does not contain the username"));
    CHECK(!rule(checkPassword("My-Password-9!", ""), "Does not contain a common word"));
    CHECK(checkPassword("t7#Vq9!kLm2z", "admin1").ok());
    CHECK(!checkPassword("short", "").ok());
    CHECK(isPlausibleEmail("a@b.pk") && !isPlausibleEmail("a@b") && !isPlausibleEmail("a b@c.com") && !isPlausibleEmail("@b.com"));

    // ---- Argon2id (S-1, S-2)
    KdfParams kp = fastTestKdf();
    std::string h = hashPassword("pw-One!234", kp);
    CHECK(h.rfind("$argon2id$", 0) == 0);
    CHECK(h.find("pw-One") == std::string::npos);
    CHECK(verifyPassword(h, "pw-One!234") && !verifyPassword(h, "pw-One!235"));
    CHECK(hashPassword("x", kp) != hashPassword("x", kp));                     // random salt
    std::string salt = newSalt(), m1, m2, m3;
    CHECK(deriveMasterKey("pw", salt, kp, m1) && m1.size() == 32);
    deriveMasterKey("pw", salt, kp, m2); deriveMasterKey("pW", salt, kp, m3);
    CHECK(m1 == m2 && m1 != m3);
    CHECK(subKey(m1, 1) != subKey(m1, 2) && subKey(m1, 1) == subKey(m2, 1) && subKey(m1, 1) != m1);

    // ---- lockout (S-5), with persistence across "restart"
    char tmpl[] = "/tmp/cc_test_XXXXXX"; std::string dir = mkdtemp(tmpl);
    {
        std::string st = dir + "/l.state"; NOW = 5000;
        Lockout a(st, "k", clk);
        CHECK(!a.isLocked());
        CHECK(!a.recordFailure() && !a.recordFailure() && !a.isLocked());
        CHECK(a.failures() == 2);
        CHECK(a.recordFailure());                                   // third failure locks
        CHECK(a.isLocked() && a.remainingSeconds() == 300);
        NOW += 100; CHECK(a.remainingSeconds() == 200);
        Lockout b(st, "k", clk);                                    // "restart": new object, same file
        CHECK(b.isLocked() && b.remainingSeconds() == 200);
        NOW += 199; CHECK(b.isLocked());
        NOW += 1;   CHECK(!b.isLocked() && b.failures() == 0);      // exactly 300 s after the lock
        CHECK(b.takePendingFailures() == 3 && b.takePendingFailures() == 0);
        b.recordFailure(); b.recordSuccess(); CHECK(b.failures() == 0);
        CHECK(modeOf(st) == 0600);
        // tampering: edit the file => fail closed
        FILE* f = fopen(st.c_str(), "w"); fputs("0|0|0|deadbeef\n", f); fclose(f);
        Lockout c(st, "k", clk); CHECK(c.isLocked() && c.wasTampered());
        // wrong HMAC key (different key) also fails closed
        NOW += 1000; Lockout d(st, "k", clk); d.recordSuccess();
        Lockout e(st, "other", clk); CHECK(e.isLocked());
    }

    // ---- OTP (S-4)
    {
        NOW = 9000; OtpManager o(clk);
        CHECK(o.verify("123456") == OtpManager::Result::NoneIssued);
        std::string c = o.issue();
        CHECK(c.size() == 6 && c.find_first_not_of("0123456789") == std::string::npos);
        CHECK(o.verify(c) == OtpManager::Result::Ok);
        CHECK(o.verify(c) == OtpManager::Result::NoneIssued);        // single use
        c = o.issue(); NOW += 299; CHECK(o.pending());
        NOW += 1; CHECK(o.verify(c) == OtpManager::Result::Expired); // 300 s expiry
        CHECK(!o.pending());
        c = o.issue(); std::string wrong = c == "000000" ? "000001" : "000000";
        CHECK(o.verify(wrong) == OtpManager::Result::Wrong);
        CHECK(o.verify(c) == OtpManager::Result::Ok);                // wrong try does not burn the code
        c = o.issue(); for (int i = 0; i < 5; i++) o.verify(wrong);
        CHECK(o.verify(c) == OtpManager::Result::TooManyAttempts);   // brute force limit
        std::set<std::string> seen; for (int i = 0; i < 50; i++) seen.insert(o.issue()); CHECK(seen.size() > 40);
    }

    // ---- backup codes (S-6)
    {
        auto v = generateBackupCodes(8); CHECK(v.size() == 8);
        std::set<std::string> u(v.begin(), v.end()); CHECK(u.size() == 8);
        CHECK(v[0].size() == 24 && v[0][4] == '-');
        CHECK(normalizeBackupCode(" abcd-efgh ijkl ") == "ABCDEFGHIJKL");
        CHECK(hashBackupCode("k", v[0]) == hashBackupCode("k", "  " + v[0] + " "));
        CHECK(hashBackupCode("k", v[0]) != hashBackupCode("k", v[1]) && hashBackupCode("k", v[0]) != hashBackupCode("z", v[0]));
        CHECK(hashBackupCode("k", v[0]).find(normalizeBackupCode(v[0])) == std::string::npos);
    }

    // ---- full flow: setup, encrypted DB, login, lockout, OTP, backup code, reset
    {
        std::string data = dir + "/data/nested"; NOW = 100000; std::string lastOtp;
        auto mk = [&]() { return std::unique_ptr<AuthService>(new AuthService(data, kp, clk, [&](const std::string&, const std::string& o) { lastOtp = o; })); };
        auto a = mk();
        CHECK(!a->isSetUp());
        SetupInput in; in.company = "Acme"; in.username = "boss"; in.email = "boss@acme.pk"; in.password = "t7#Vq9!kLm2z"; in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5;
        SetupInput weak = in; weak.password = weak.confirm = "weak";
        CHECK(!a->setup(weak).ok);
        SetupInput mism = in; mism.confirm = "nope"; CHECK(!a->setup(mism).ok);
        CHECK(!a->isSetUp());
        auto sr = a->setup(in);
        CHECK(sr.ok && sr.backupCodes.size() == 8 && a->isSetUp());
        CHECK(modeOf(data) == 0700);
        CHECK(modeOf(a->dbPath()) == 0600 && modeOf(data + "/master.salt") == 0600 && modeOf(data + "/lockout.key") == 0600 && modeOf(data + "/audit.checkpoint") == 0600);
        // the database file must NOT be readable as plain SQLite (SQLCipher builds only)
#ifdef CC_SQLCIPHER
        { sqlite3* raw; sqlite3_open(a->dbPath().c_str(), &raw); CHECK(sqlite3_exec(raw, "SELECT count(*) FROM sqlite_master", nullptr, nullptr, nullptr) != SQLITE_OK); sqlite3_close(raw); }
        { std::string c; readFile(a->dbPath(), c); CHECK(c.find("SQLite format 3") == std::string::npos); CHECK(c.find("Acme") == std::string::npos); }
#endif
        a.reset();
        // "restart": a new service object finds the existing encrypted DB
        a = mk(); CHECK(a->isSetUp());
        // wrong passwords -> lockout after 3, persisted
        auto r = a->loginPassword("bad1"); CHECK(r.status == LoginStatus::BadPassword && r.failuresLeft == 2);
        r = a->loginPassword("bad2"); CHECK(r.status == LoginStatus::BadPassword && r.failuresLeft == 1);
        CHECK(modeOf(data + "/lockout.state") == 0600);
        a.reset(); a = mk();                                          // restart does not reset the counter
        r = a->loginPassword("bad3"); CHECK(r.status == LoginStatus::Locked && r.lockSeconds == 300);
        r = a->loginPassword("t7#Vq9!kLm2z"); CHECK(r.status == LoginStatus::Locked);   // right password refused while locked
        a.reset(); a = mk(); CHECK(a->lockRemaining() == 300);
        NOW += 300; CHECK(a->lockRemaining() == 0);
        // correct password, then a wrong OTP, then the right one
        r = a->loginPassword("t7#Vq9!kLm2z"); CHECK(r.status == LoginStatus::PasswordOk);
        CHECK(!a->isAuthenticated());
        CHECK(a->verifyOtp("123456") == MfaStatus::NoneIssued);
        CHECK(a->issueOtp() && lastOtp.size() == 6);
        std::string wrong = lastOtp == "000000" ? "000001" : "000000";
        CHECK(a->verifyOtp(wrong) == MfaStatus::Wrong);
        CHECK(a->verifyOtp(lastOtp) == MfaStatus::Ok && a->isAuthenticated());
        CHECK(a->company() == "Acme");
        // audit log: has entries, verifies clean, never contains the password or OTP
        {
            auto es = a->audit()->all(); bool sawFail = false, leak = false;
            for (auto& e : es) { if (e.action == "login_failed") sawFail = true; if (e.details.find("t7#Vq9") != std::string::npos || e.details.find(lastOtp) != std::string::npos) leak = true; }
            CHECK(sawFail && !leak && a->audit()->verify().ok());
        }
        // reset organization needs password + company + fresh code
        a->db().exec("INSERT INTO users(name,ip,grp,created_at) VALUES('u','10.0.0.5','IT','now')");
        size_t before = a->audit()->all().size(); std::string err;
        CHECK(!a->resetOrganization("wrong", "Acme", "000000", &err));
        CHECK(!a->resetOrganization("t7#Vq9!kLm2z", "Wrong Co", "000000", &err));
        CHECK(!a->resetOrganization("t7#Vq9!kLm2z", "Acme", "000000", &err));
        a->issueOtp();
        CHECK(a->resetOrganization("t7#Vq9!kLm2z", "Acme", lastOtp, &err));
        { sqlite3_stmt* s; sqlite3_prepare_v2(a->db().handle(), "SELECT COUNT(*) FROM users", -1, &s, nullptr); sqlite3_step(s); CHECK(sqlite3_column_int(s, 0) == 0); sqlite3_finalize(s); }
        auto es = a->audit()->all(); CHECK(es.size() > before && es.back().action == "reset");   // audit kept, "reset" appended
        CHECK(a->audit()->verify().ok());
        // reset with a backup code, and a code can be used only once
        a->logout(); a = mk();
        CHECK(a->loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk);
        CHECK(!a->verifyBackupCode("AAAA-BBBB-CCCC"));
        CHECK(a->verifyBackupCode(sr.backupCodes[0]) && a->isAuthenticated() && a->backupCodesLeft() == 7);
        a->logout(); a = mk();
        CHECK(a->loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk);
        CHECK(!a->verifyBackupCode(sr.backupCodes[0]));                // already used
        CHECK(a->verifyBackupCode(sr.backupCodes[1]));
        CHECK(a->audit()->verify().ok());
        a.reset();
    }

    // ======================= Increment 2 =======================
    {   // fresh encrypted DB for the org tests
        std::string d2 = dir + "/org"; NOW = 2000000; std::string last;
        AuthService a(d2, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "Acme"; in.username = "boss"; in.email = "b@acme.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 3;
        CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); UserRepo& repo = org.users();

        // ---- user validation (S-10, limit, duplicates)
        CHECK(repo.validate("Sara", "192.168.100.20", "IT").empty());
        CHECK(!repo.validate("Sara", "8.8.8.8", "IT").empty());            // public
        CHECK(!repo.validate("Sara", "127.0.0.1", "IT").empty());          // loopback
        CHECK(!repo.validate("Sara", "169.254.1.1", "IT").empty());        // link-local
        CHECK(!repo.validate("Sara", "192.168.1.256", "IT").empty());      // malformed
        CHECK(!repo.validate("Sara", "192.168.1.5; ls", "IT").empty());    // injection text
        CHECK(!repo.validate("", "10.0.0.5", "IT").empty() && !repo.validate("Sara", "10.0.0.5", "").empty());
        CHECK(!repo.validate(std::string(61, 'x'), "10.0.0.5", "IT").empty());
        auto r1 = org.addUser("Sara", "192.168.100.20", "IT"); CHECK(r1.ok && r1.id > 0);
        CHECK(!org.addUser("Dup", "192.168.100.20", "HR").ok);             // duplicate IP
        CHECK(org.addUser("Omar", "10.0.0.7", "Finance").ok);
        auto r3 = org.addUser("Lina", "172.16.5.9", "Custom Team"); CHECK(r3.ok);
        auto over = org.addUser("Fourth", "10.0.0.99", "IT"); CHECK(!over.ok && over.error.find("limit") != std::string::npos);   // max 3 from setup
        CHECK(repo.count() == 3);
        UserRow ur; repo.find(r1.id, ur); CHECK(ur.status == "pending" && ur.displayStatus() == "Pending" && ur.site == "HQ");
        std::string e; CHECK(org.editUser(r1.id, "Sara K", "192.168.100.21", "HR", &e)); repo.find(r1.id, ur); CHECK(ur.name == "Sara K" && ur.ip == "192.168.100.21");
        CHECK(!org.editUser(r1.id, "Sara K", "10.0.0.7", "HR", &e));       // edit into a duplicate
        CHECK(org.editUser(r1.id, "Sara K", "192.168.100.21", "IT", &e));  // keeping own IP is fine
        auto g = repo.groups(); CHECK(g.size() == 4 && g[3] == "Custom Team");

        // ---- enrollment token: hashed, 15 min, single use, replaced by a newer one
        { NOW = 3000000; IssuedToken t = repo.issueToken(r1.id);
          CHECK(t.token.size() == 64 && t.token.find_first_not_of("0123456789abcdef") == std::string::npos);
          { sqlite3_stmt* s; sqlite3_prepare_v2(a.db().handle(), "SELECT token_hash FROM enrollment_tokens WHERE user_id=?", -1, &s, nullptr); sqlite3_bind_int64(s, 1, r1.id);
            CHECK(sqlite3_step(s) == SQLITE_ROW); std::string h = (const char*)sqlite3_column_text(s, 0); CHECK(h != t.token && h.size() == 64); sqlite3_finalize(s); }
          long long uid = 0; NOW += 899; CHECK(repo.consumeToken(t.token, &uid) && uid == r1.id);
          CHECK(!repo.consumeToken(t.token));                              // single use
          IssuedToken t2 = repo.issueToken(r1.id); NOW += 900; CHECK(!repo.consumeToken(t2.token));   // expired at 15:00
          IssuedToken t3 = repo.issueToken(r1.id), t4 = repo.issueToken(r1.id); CHECK(!repo.consumeToken(t3.token) && repo.consumeToken(t4.token));
          CHECK(!repo.consumeToken("00") && !repo.consumeToken("")); }

        // ---- risk integration: scan results -> score -> history; closing lowers the score
        { std::string ip = "192.168.100.21"; (void)ip;
          auto rk0 = org.risk(); CHECK(rk0.orgScore == 0);
          std::vector<ScanPort> sp1 = {{"tcp", 23, "open", "telnet", "", ""}, {"tcp", 22, "open", "ssh", "OpenSSH", "OpenSSH 9"}, {"tcp", 21, "closed", "ftp", "", ""}, {"udp", 161, "open|filtered", "snmp", "", ""}};
          org.scanStarted(r1.id); org.scanFinished(r1.id, sp1);
          auto rk1 = org.risk(); int sara = 0; for (auto& u : rk1.users) if (u.userId == r1.id) sara = u.risk.score;
          CHECK(sara == 25 + 10);                                            // telnet High 25 + ssh Medium 10; closed/filtered add nothing
          CHECK(rk1.orgScore > 11.6 && rk1.orgScore < 11.7);                 // 35 / 3 users
          CHECK(rk1.factors["TELNET 23"] == 25 && rk1.groupAvg["IT"] == 35.0 && rk1.groupAvg["Finance"] == 0.0);
          CHECK(rk1.breakdown["Open ports"] == 35);
          std::vector<ScanPort> sp2 = {{"tcp", 23, "closed", "telnet", "", ""}, {"tcp", 22, "open", "ssh", "", ""}};
          org.scanFinished(r1.id, sp2); auto rk2 = org.risk(); CHECK(rk2.orgScore < rk1.orgScore);   // fixed -> lower
          auto h = riskHistory(a.db()); CHECK(h.size() >= 2 && h.back().score == rk2.orgScore);
          // malware + permission findings feed the same engine
          a.db().exec("INSERT INTO alerts(user_id,path,sha256,created_at) VALUES(" + std::to_string(r3.id) + ",'/tmp/x','ab','now')");
          a.db().exec("INSERT INTO perm_findings(user_id,item,current,status) VALUES(" + std::to_string(r3.id) + ",'SSH root login','yes','bad')");
          auto rk3 = org.risk(); int lina = 0; for (auto& u : rk3.users) if (u.userId == r3.id) lina = u.risk.score; CHECK(lina == 15 + 8);
          CHECK(rk3.breakdown["Malware"] == 15 && rk3.breakdown["Permissions"] == 8);
          auto ports = repo.ports(r1.id); CHECK(ports.size() == 2 && ports[0].port == 22 && ports[0].severity == "Medium"); }

        // ---- reports + audit for every action; audit stays valid
        { CHECK(org.reports().empty());                  // NEXT_TASK_26 C: no report per action any more (one report per login session)
          bool tokLeak = false; for (auto& x : a.audit()->all()) if (x.details.find(r1.token.token) != std::string::npos) tokLeak = true; CHECK(!tokLeak);   // token never logged
          bool saw[5] = {false, false, false, false, false}; for (auto& x : a.audit()->all()) { saw[0] |= x.action == "user_added"; saw[1] |= x.action == "user_edited"; saw[2] |= x.action == "scan_started"; saw[3] |= x.action == "scan_finished"; saw[4] |= x.action == "token_created"; }
          CHECK(saw[0] && saw[1] && saw[2] && saw[3] && saw[4]);
          org.scanFailed(r1.id, "cancelled by admin", true);
          CHECK(a.audit()->verify().ok()); }

        // ---- cascade delete: no related rows remain (S: removing a user cascades)
        { long long id = r1.id; a.db().exec("INSERT INTO changes(user_id,change_id,kind,ts) VALUES(" + std::to_string(id) + ",'c1','close_port','now')");
          a.db().exec("INSERT INTO alerts(user_id,path,sha256,created_at) VALUES(" + std::to_string(id) + ",'/tmp/y','cd','now')");
          a.db().exec("INSERT INTO perm_findings(user_id,item,current,status) VALUES(" + std::to_string(id) + ",'x','y','warn')");
          std::string e2; CHECK(org.removeUser(id, &e2));
          for (const char* t : {"ports", "perm_findings", "alerts", "enrollment_tokens", "changes"}) {
              sqlite3_stmt* s; std::string q = std::string("SELECT COUNT(*) FROM ") + t + " WHERE user_id=" + std::to_string(id);
              sqlite3_prepare_v2(a.db().handle(), q.c_str(), -1, &s, nullptr); sqlite3_step(s); CHECK(sqlite3_column_int(s, 0) == 0); sqlite3_finalize(s); }
          CHECK(!org.removeUser(id, &e2)); CHECK(a.audit()->verify().ok()); }
        a.logout();
    }

    // ---- Nmap XML parser, saved fixture
    {
        QFile f(CC_FIXTURE_DIR "/nmap_sample.xml"); CHECK(f.open(QIODevice::ReadOnly));
        QString xml = QString::fromUtf8(f.readAll()); ScanResult r = parseNmapXml(xml);
        CHECK(r.ok && r.host == "192.168.100.20" && r.hostState == "up");
        CHECK(r.ports.size() == 8 && r.extraClosed == 95 && r.extraFiltered == 3);
        auto find = [&](const char* proto, int port) -> const ScanPort* { for (auto& p : r.ports) if (p.proto == proto && p.port == port) return &p; return nullptr; };
        CHECK(find("tcp", 22) && find("tcp", 22)->state == "open" && find("tcp", 22)->service == "ssh" && find("tcp", 22)->banner == "OpenSSH 9.6p1");
        CHECK(find("tcp", 23)->state == "open" && find("tcp", 21)->state == "closed" && find("tcp", 8080)->state == "filtered");
        CHECK(find("udp", 53)->state == "open" && find("udp", 161)->state == "closed" && find("udp", 68)->state == "open|filtered");
        CHECK(find("tcp", 80)->banner == "Apache httpd 2.4.58");
        CHECK(classifyPort(23, "tcp") == Sev::High && classifyPort(22, "tcp") == Sev::Medium && classifyPort(80, "tcp") == Sev::Low);
        CHECK(nmapProgressPercent(xml) == 90.0 && nmapProgressPercent("<nmaprun>") == -1);
        CHECK(!parseNmapXml("<html>nope</html>").ok && !parseNmapXml("<nmaprun><ports><port protocol=\"tcp\" portid=\"1\"").ok && !parseNmapXml("").ok);
        // malformed ports are ignored, not trusted
        ScanResult bad = parseNmapXml("<nmaprun><host><ports><port protocol=\"tcp\" portid=\"99999\"><state state=\"open\"/></port><port protocol=\"sctp\" portid=\"5\"><state state=\"open\"/></port></ports></host></nmaprun>");
        CHECK(bad.ok && bad.ports.empty());
        { ScanResult x; std::string why;
          CHECK(interpretNmapRun(0, false, false, false, xml, "", x, why) && x.ok);
          CHECK(!interpretNmapRun(1, false, false, false, "", "You requested a scan type which requires root privileges.", x, why) && why.find("setcap") != std::string::npos);
          CHECK(!interpretNmapRun(0, false, true, false, "", "", x, why) && why.find("cancelled") != std::string::npos);
          CHECK(!interpretNmapRun(0, false, false, true, "", "", x, why) && why.find("timed out") != std::string::npos);
          CHECK(!interpretNmapRun(0, false, false, false, "garbage", "", x, why) && !interpretNmapRun(0, true, false, false, "", "", x, why));
          CHECK(nmapProgressTask(xml) == "UDP Scan"); CHECK(summarizeScan(r) == "4 open port(s): tcp/22, tcp/23, tcp/80, udp/53."); }
        CHECK(!describePort(23, "tcp", "telnet").fix.empty() && !describePort(54321, "tcp", "").description.empty());
    }

    // ---- Nmap job: argument list, injection refused before any process exists (S-9, S-10)
    {
        ToolJob j; std::string er;
        CHECK(buildNmapJob("192.168.100.20", j, &er) && j.program == "nmap" && j.args.back() == "192.168.100.20");
        CHECK(std::find(j.args.begin(), j.args.end(), "-sS") != j.args.end() && std::find(j.args.begin(), j.args.end(), "-oX") != j.args.end());
        for (const char* bad : {"192.168.1.5; rm -rf /", "$(id)", "`id`", "8.8.8.8", "127.0.0.1", "192.168.1.256", "-oN /tmp/x", "192.168.1.5 -p-", ""}) CHECK(!buildNmapJob(bad, j, &er));
    }

    // ---- Console certificate (self-signed, key 0600)
    {
        ConsoleCert c1, c2; std::string er; std::string cd = dir + "/certs";
        CHECK(ensureConsoleCert(cd, c1, &er) && c1.fingerprint.size() == 95 && c1.fingerprint[2] == ':');
        CHECK(modeOf(c1.keyPath) == 0600 && modeOf(c1.certPath) == 0600 && modeOf(cd) == 0700);
        CHECK(ensureConsoleCert(cd, c2, &er) && c2.fingerprint == c1.fingerprint);     // second run loads the same certificate
        std::string pem; readFile(c1.keyPath, pem); CHECK(pem.find("PRIVATE KEY") != std::string::npos);
    }

    // ======================= Increment 3 =======================
    {   // ---- action catalog: shared cases file (the Python helper must agree on every line)
        std::ifstream f(CC_FIXTURE_DIR "/ssh_action_cases.txt"); CHECK(f.good()); std::string ln; int n = 0, bad = 0;
        while (std::getline(f, ln)) {
            if (ln.empty() || ln[0] == '#') continue;
            std::string act = ln.size() > 2 ? ln.substr(2) : ""; std::string dec;
            for (size_t i = 0; i < act.size(); i++) { if (act[i] == '\\' && i + 1 < act.size() && act[i + 1] == 'n') { dec += '\n'; i++; } else if (act[i] == '\\' && i + 1 < act.size() && act[i + 1] == 't') { dec += '\t'; i++; } else dec += act[i]; }
            bool ok = validateSshAction(dec); n++;
            if (ok != (ln[0] == 'V')) { bad++; printf("  case disagrees: [%c] %s\n", ln[0], ln.c_str()); }
        }
        CHECK(n > 100 && bad == 0);
        std::string a, e;
        CHECK(actListFindings(a) && a == "list_findings");
        CHECK(actClosePort(23, "tcp", a, &e) && a == "close_port 23 tcp" && actOpenPort(53, "udp", a, &e) && a == "open_port 53 udp");
        CHECK(!actClosePort(22, "tcp", a, &e) && !actClosePort(8443, "tcp", a, &e) && !actClosePort(0, "tcp", a, &e) && !actClosePort(70000, "tcp", a, &e) && !actClosePort(23, "icmp", a, &e) && !actClosePort(23, "tcp; id", a, &e));
        CHECK(actStopService("vsftpd", a, &e) && a == "stop_service vsftpd" && !actStopService("sshd", a, &e) && !actStartService("vsftpd extra", a, &e));
        CHECK(actSetSshdOption("PermitRootLogin", "no", a, &e) && a == "set_sshd_option PermitRootLogin no" && !actSetSshdOption("Port", "22", a, &e) && !actSetSshdOption("PermitRootLogin", "maybe", a, &e));
        CHECK(actSetPathPerm("/srv/shared", "root", "750", a, &e) && !actSetPathPerm("/etc", "root", "750", a, &e) && !actSetPathPerm("/srv/shared", "Root", "750", a, &e) && !actSetPathPerm("/srv/shared", "root", "777", a, &e));
        CHECK(actRollback("c-0007", a, &e) && a == "rollback c-0007" && !actRollback("c-7", a, &e) && !actRollback("c-0007;id", a, &e) && !actRollback("", a, &e));
        CHECK(isValidChangeId("c-0001") && !isValidChangeId("c-00") && !isValidChangeId("x-0001") && isValidGroupName("www-data") && !isValidGroupName("Bad") && !isValidGroupName(""));
        CHECK(!validateSshAction("close_port 99999999999999999999 tcp"));          // used to throw std::out_of_range
    }
    {   // ---- helper reply parsing: the reply is untrusted data
        auto r = parseHelperReply("{\"ok\":true,\"change_id\":\"c-0007\",\"previous\":\"open\",\"current\":\"closed\"}");
        CHECK(r.parsed && r.ok && r.changeId == "c-0007" && r.previous == "open" && r.current == "closed");
        CHECK(!parseHelperReply("").parsed && !parseHelperReply("not json").parsed && !parseHelperReply("[1,2]").parsed && !parseHelperReply("{\"ok\":\"yes\"}").parsed);
        CHECK(!parseHelperReply("{\"ok\":true,\"change_id\":\"../etc\"}").parsed);                   // malformed change id rejected
        auto bad = parseHelperReply("{\"ok\":false,\"error\":\"refused: port refused\"}"); CHECK(bad.parsed && !bad.ok && bad.error == "refused: port refused");
        auto fz = parseHelperReply("{\"ok\":true,\"findings\":[{\"category\":\"service\",\"item\":\"Service vsftpd\",\"current\":\"active\",\"status\":\"bad\",\"fix_label\":\"Stop service\",\"fix_action\":\"stop_service vsftpd\"},"
            "{\"category\":\"service\",\"item\":\"Evil\",\"current\":\"x\",\"status\":\"bad\",\"fix_label\":\"Go\",\"fix_action\":\"rm -rf /\"},"
            "{\"category\":\"sshd\",\"item\":\"NoStatus\",\"current\":\"x\"},{\"item\":\"BadStatus\",\"status\":\"critical\"},{\"item\":\"Ctl\\u0007\\nchars\",\"current\":\"a\\u0000b\",\"status\":\"warn\"},5,\"x\"],\"closed_ports\":[\"23/tcp\",7]}");
        CHECK(fz.ok && fz.findings.size() == 3 && fz.findings[0].fixAction == "stop_service vsftpd" && fz.findings[0].fixLabel == "Stop service");
        CHECK(fz.findings[1].item == "Evil" && fz.findings[1].fixAction.empty() && fz.findings[1].fixLabel.empty());   // an unvalidated suggested action is dropped
        bool ctl = false; for (auto& x : fz.findings) for (char c : x.item + x.current) if ((unsigned char)c < 32) ctl = true; CHECK(!ctl);
        CHECK(fz.closedPorts.size() == 1 && fz.closedPorts[0] == "23/tcp");
        CHECK(!parseHelperReply(std::string(300000, 'x')).parsed);
    }
    {   // ---- per-PC key store: inside the encrypted DB, one pair per PC, host key pin, cascade delete, never in a plain file
        std::string d3 = dir + "/keys"; NOW = 4000000; std::string last;
        AuthService a(d3, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); PcSshStore ks(a.db(), clk);
        auto u1 = org.addUser("A", "10.0.0.11", "IT"), u2 = org.addUser("B", "10.0.0.12", "IT"); CHECK(u1.ok && u2.ok);
        std::string p1, p2, p1b, e;
        CHECK(!ks.hasKey(u1.id) && ks.ensureKey(u1.id, p1, &e) && ks.hasKey(u1.id) && p1.rfind("ssh-ed25519 ", 0) == 0);
        CHECK(ks.ensureKey(u1.id, p1b, &e) && p1b == p1);                          // second call returns the same key
        CHECK(ks.ensureKey(u2.id, p2, &e) && p2 != p1);                            // one key pair per PC
        std::string priv = ks.privateKey(u1.id); CHECK(priv.rfind("-----BEGIN OPENSSH PRIVATE KEY-----", 0) == 0 && ks.privateKey(u2.id) != priv);
        CHECK(ks.hostKey(u1.id).empty()); CHECK(!ks.pinHostKey(u1.id, "garbage") && ks.pinHostKey(u1.id, "SHA256:abcDEF123+/") && ks.hostKey(u1.id) == "SHA256:abcDEF123+/"); ks.clearHostKey(u1.id); CHECK(ks.hostKey(u1.id).empty());
        CHECK(!ks.pinHostKey(99999, "SHA256:abc"));
        // never in the audit log, never in a plain file in the data directory
        bool leak = false; for (auto& x : a.audit()->all()) if (x.details.find("PRIVATE KEY") != std::string::npos || x.details.find(priv.substr(40, 20)) != std::string::npos) leak = true; CHECK(!leak);
        std::string needle = priv.substr(40, 24); bool inFile = false; DIR* dp = opendir(d3.c_str());
        while (dirent* de = readdir(dp)) { std::string fn = d3 + "/" + de->d_name; std::string c; if (de->d_type == DT_REG && readFile(fn, c) && c.find(needle) != std::string::npos) inFile = true; }
        closedir(dp); CHECK(!inFile);                                              // the encrypted database also hides it
        { sqlite3_stmt* s; sqlite3_prepare_v2(a.db().handle(), "SELECT COUNT(*) FROM pc_ssh", -1, &s, nullptr); sqlite3_step(s); CHECK(sqlite3_column_int(s, 0) == 2); sqlite3_finalize(s); }
        std::string er2; CHECK(org.removeUser(u1.id, &er2));
        { sqlite3_stmt* s; sqlite3_prepare_v2(a.db().handle(), "SELECT COUNT(*) FROM pc_ssh", -1, &s, nullptr); sqlite3_step(s); CHECK(sqlite3_column_int(s, 0) == 1); sqlite3_finalize(s); }   // cascade removes the key
        CHECK(ks.privateKey(u1.id).empty());
        a.logout();
        // an existing database from Increment 2 (no pc_ssh table) is upgraded at the next login
        { AuthService b(d3, kp, clk, [&](const std::string&, const std::string& o) { last = o; }); CHECK(b.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk);
          CHECK(b.db().exec("DROP TABLE pc_ssh")); b.logout();
          AuthService c(d3, kp, clk, [&](const std::string&, const std::string& o) { last = o; }); NOW += 400; CHECK(c.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk);
          PcSshStore k2(c.db(), clk); std::string pk; CHECK(k2.ensureKey(u2.id, pk, &e)); c.logout(); }
    }

    {   // ---- PcAdmin: findings, changes, undo, audit and report snapshots (SSH results are synthetic here; the fake-server tests cover the network)
        {   // fresh organisation for this test
        std::string d5 = dir + "/adm5"; NOW = 5000000; std::string last5;
        AuthService a(d5, kp, clk, [&](const std::string&, const std::string& o) { last5 = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last5) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss");
        // ---- NEXT_TASK_26 5b: UDP risk. Cause of the old behaviour: the risk query counted only ports Nmap confirmed as state "open"; a UDP port is "open|filtered" or "closed" in Nmap, so it never counted.
        { auto u5 = org.addUser("Udp PC", "192.168.100.45", "IT"); CHECK(u5.ok);
          std::vector<ScanPort> sp = {{"udp", 5353, "open|filtered", "zeroconf", "", ""}};
          auto score = [&] { for (auto& r : org.risk().users) if (r.userId == u5.id) return r.risk.score; return -1; };
          org.scanFinished(u5.id, sp); const int none = score();
          org.storeAgentReport(u5.id, R"([{"proto":"udp","port":5353,"program":"nc","loop":true}])"); CHECK(score() == none);                      // only on 127.0.0.1: nothing
          org.storeAgentReport(u5.id, R"([{"proto":"udp","port":123,"program":"chronyd"}])"); CHECK(score() == none);                              // the PC lists other ports: this one has nothing behind it
          org.storeAgentReport(u5.id, R"([{"proto":"udp","port":5353,"program":"nc"}])"); const int withL = score(); CHECK(withL > none);          // a program listens: counts like TCP
          { auto rk = org.risk(); CHECK(rk.breakdown["Open ports"] > 0); }
          std::vector<ScanPort> tcp = {{"tcp", 5353, "open", "x", "", ""}}; auto u6 = org.addUser("Tcp PC", "192.168.100.46", "IT"); org.scanFinished(u6.id, tcp); int tcpScore = 0; for (auto& r : org.risk().users) if (r.userId == u6.id) tcpScore = r.risk.score;
          CHECK(withL - none == tcpScore);                                                                                                          // the same points as TCP for the same port
          cc::UserRepo& rp = org.users(); rp.setBlocked(u5.id, "udp", 5353, true); CHECK(score() == none);                                           // closed from the Console: lower again
          rp.setBlocked(u5.id, "udp", 5353, false); CHECK(score() == withL);                                                                          // Undo: higher again
          rp.setBlocked(u5.id, "udp", 5353, true); }
        // ---- NEXT_TASK_26 B: the services inventory (real names from the live test), classification, risk points, fix and Undo
        {   PcSshStore ks5(a.db(), clk); PcAdmin adm5(org, ks5); auto sv = org.addUser("Svc PC", "192.168.100.47", "IT"); CHECK(sv.ok);
            const std::string units =
                "accounts-daemon.service  loaded active   running Accounts Service\n apache2.service  loaded active   running The Apache HTTP Server\n colord.service loaded active running Manage, Install and Generate Color Profiles\n"
                "cron.service loaded active running Regular background program processing daemon\n cyberchowki-agent.service loaded active running Cyber Chowki Agent\n dbus.service loaded active running D-Bus System Message Bus\n"
                "getty@tty1.service loaded active running Getty on tty1\n haveged.service loaded active running Entropy Daemon based on the HAVEGE algorithm\n inetd.service loaded active running Internet superserver\n"
                "lightdm.service loaded active running Light Display Manager\n ModemManager.service loaded active running Modem Manager\n NetworkManager.service loaded active running Network Manager\n polkit.service loaded active running Authorization Manager\n"
                "rtkit-daemon.service loaded active running RealtimeKit Scheduling Policy Service\n ssh.service loaded active running OpenBSD Secure Shell server\n systemd-journald.service loaded active running Journal Service\n"
                "systemd-logind.service loaded active running User Login Management\n systemd-timesyncd.service loaded active running Network Time Synchronization\n systemd-udevd.service loaded active running Rule-based Manager for Device Events and Files\n"
                "systemd-userdbd.service loaded active running User Database Manager\n user@1000.service loaded active running User Manager for UID 1000\n smbd.service loaded inactive dead Samba SMB Daemon\n"
                "foobar.service loaded active running A Strange Thing\n broken.service loaded failed failed Broken thing\n oneshot.service loaded active exited Runs once\n ghost.service not-found inactive dead ghost.service\n";
            const std::string files = "accounts-daemon.service enabled enabled\napache2.service enabled enabled\ncolord.service static -\ncron.service enabled enabled\ncyberchowki-agent.service enabled enabled\ninetd.service enabled enabled\nsmbd.service disabled enabled\ngetty@.service enabled enabled\nunused.service masked enabled\nuser@.service static -\n";
            auto rows = parseServices(units, files); auto find = [&](const std::string& n) { for (auto& r : rows) if (r.unit == n) return r; return ServiceRow(); };
            CHECK(find("apache2.service").needed == "Not needed, risky" && find("apache2.service").severity == "Medium" && find("apache2.service").stateText == "Running" && find("apache2.service").enabled == "enabled" && !find("apache2.service").isProtected);
            CHECK(find("inetd.service").severity == "High" && find("ssh.service").needed == "Required" && find("ssh.service").isProtected && find("cyberchowki-agent.service").isProtected && find("systemd-logind.service").isProtected);
            CHECK(find("getty@tty1.service").needed == "Required" && find("getty@tty1.service").isProtected && find("user@1000.service").isProtected);                                      // odd names with @
            CHECK(find("colord.service").enabled == "static" && find("cron.service").needed == "Needed for a desktop PC" && find("ModemManager.service").needed == "Optional");
            CHECK(find("foobar.service").needed == "Unknown, review" && find("foobar.service").what == "Unknown service: A Strange Thing" && find("foobar.service").severity == "Low");        // unknown: systemd's description
            CHECK(find("broken.service").stateText == "Failed" && find("oneshot.service").stateText == "Exited" && find("smbd.service").stateText == "Inactive" && find("smbd.service").enabled == "disabled");
            CHECK(find("ghost.service").unit.empty());                                                                                                                                   // not-found units are not services of this PC
            CHECK(find("unused.service").enabled == "masked" && find("unused.service").stateText == "Inactive");                                                                          // listed only in the unit files
            { auto def = visibleServices(rows, false), all = visibleServices(rows, true); bool hasSmbd = false, hasUnused = false; for (auto& r : def) { if (r.unit == "smbd.service") hasSmbd = true; if (r.unit == "unused.service") hasUnused = true; }
              bool aSmbd = false; for (auto& r : all) if (r.unit == "smbd.service") aSmbd = true; CHECK(!hasSmbd && !hasUnused && aSmbd && all.size() > def.size()); }
            { auto s = summarizeServices(rows); CHECK(s.running >= 20 && s.unknown >= 1 && s.needAttention >= 3); }
            // risk: High 5, Medium 3 (apache2 + inetd running = 8); inactive smbd adds nothing; the table replaces the old "Service ..." findings
            auto score = [&] { for (auto& r : org.risk().users) if (r.userId == sv.id) return r.risk.score; return -1; };
            const int before = score(); org.servicesChecked(sv.id, units, files); CHECK(score() == before + 8);
            { auto rk = org.risk(); bool inFactors = false; for (auto& u7 : rk.users) if (u7.userId == sv.id) inFactors = u7.risk.factors.count("apache2") && u7.risk.factors.at("apache2") == 3 && u7.risk.factors.at("inetd") == 5; CHECK(inFactors && rk.breakdown["Permissions"] >= 8); }
            auto okRes = [](const std::string& json) { SshResult r; r.status = SshStatus::Ok; r.out = json; r.exitStatus = 0; return r; };
            CHECK(adm5.plan(sv.id, "list_services").ok); CHECK(adm5.pinHostKey(sv.id, "SHA256:abcDEF123+/")); CHECK(!adm5.plan(sv.id, "stop_unit ssh.service").ok && !adm5.plan(sv.id, "stop_unit apache2.service;reboot").ok && adm5.plan(sv.id, "stop_unit apache2.service").ok);       // forged and protected names never leave the Console
            auto o1 = adm5.complete(sv.id, "stop_unit apache2.service", okRes(R"({"ok":true,"change_id":"c-0007","previous":"active, enabled","current":"inactive"})")); CHECK(o1.ok);
            CHECK(score() == before + 5);                                                                                                                                                 // stopping lowers the risk
            { bool inCh = false; for (auto& c : org.changes(sv.id)) if (c.changeId == "c-0007" && c.action == "stop_unit apache2.service" && !c.rolledBack) inCh = true; CHECK(inCh); }
            auto o2 = adm5.complete(sv.id, "rollback c-0007", okRes(R"({"ok":true,"current":"active"})")); CHECK(o2.ok && score() == before + 8);                                          // Undo raises it again, exactly as before
            { auto d = org.servicesOf(sv.id); bool enabledAgain = d.files.find("apache2.service enabled") != std::string::npos; CHECK(enabledAgain); }
        }
        } // fresh organisation
        std::string d4 = dir + "/adm"; NOW = 5000000; std::string last;
        AuthService a(d4, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); PcSshStore ks(a.db(), clk); PcAdmin adm(org, ks);
        auto u = org.addUser("Ali", "192.168.100.20", "IT"); CHECK(u.ok);
        std::vector<ScanPort> sp; sp.push_back({"tcp", 23, "open", "telnet", "", ""}); sp.push_back({"tcp", 80, "open", "http", "", ""}); sp.push_back({"tcp", 22, "open", "ssh", "", ""}); org.scanFinished(u.id, sp);
        double r0 = org.risk().orgScore; CHECK(r0 > 0);
        auto okRes = [](const std::string& json) { SshResult r; r.status = SshStatus::Ok; r.out = json; r.exitStatus = 0; return r; };
        // plan: refuses bad actions, asks for the host key first
        CHECK(!adm.plan(u.id, "close_port 22 tcp").ok && !adm.plan(u.id, "list_findings; id").ok && !adm.plan(99999, "list_findings").ok);
        auto pl = adm.plan(u.id, "list_findings"); CHECK(pl.ok && pl.needHostKey && pl.target.ip == "192.168.100.20" && pl.target.privateKey.find("OPENSSH PRIVATE KEY") != std::string::npos);
        CHECK(!adm.runNow(u.id, "list_findings").ok);                            // not pinned: refuses to connect
        CHECK(!adm.pinHostKey(u.id, "junk") && adm.pinHostKey(u.id, "SHA256:abcDEF123+/")); CHECK(!adm.plan(u.id, "list_findings").needHostKey);
        // findings feed the risk engine
        std::string F = "{\"ok\":true,\"findings\":[{\"category\":\"service\",\"item\":\"Service vsftpd\",\"current\":\"active\",\"status\":\"bad\",\"fix_label\":\"Stop service\",\"fix_action\":\"stop_service vsftpd\"},"
                        "{\"category\":\"sshd\",\"item\":\"sshd PermitRootLogin\",\"current\":\"yes\",\"status\":\"bad\",\"fix_label\":\"Set to no\",\"fix_action\":\"set_sshd_option PermitRootLogin no\"},"
                        "{\"category\":\"path\",\"item\":\"Folder /srv/shared\",\"current\":\"755 root\",\"status\":\"ok\"}],\"closed_ports\":[]}";
        auto o = adm.complete(u.id, "list_findings", okRes(F)); CHECK(o.ok);
        auto fz = org.findings(u.id); CHECK(fz.size() == 3 && fz[0].status == "bad" && fz[2].status == "ok" && !org.lastCheck(u.id).empty());
        double r1 = org.risk().orgScore; CHECK(r1 > r0);                          // two risky permissions raise the score
        // close port 23: risk falls, change recorded, report has before/after
        size_t reportsBefore = org.reports().size();
        o = adm.complete(u.id, "close_port 23 tcp", okRes("{\"ok\":true,\"change_id\":\"c-0001\",\"previous\":\"open\",\"current\":\"closed\"}")); CHECK(o.ok);
        double r2 = org.risk().orgScore; CHECK(r2 < r1);
        bool closed = false; for (auto& p : org.users().ports(u.id)) if (p.port == 23) closed = p.adminClosed; CHECK(closed);
        CHECK(org.reports().size() == reportsBefore);                   // an action no longer makes a report
        CHECK(org.changes(u.id).size() == 1 && org.changes(u.id)[0].changeId == "c-0001" && !org.changes(u.id)[0].rolledBack);
        // fix a finding from its stored action, then undo it
        o = adm.complete(u.id, "stop_service vsftpd", okRes("{\"ok\":true,\"change_id\":\"c-0002\",\"previous\":\"active, enabled\",\"current\":\"inactive\"}")); CHECK(o.ok);
        { bool found = false; for (auto& f : org.findings(u.id)) if (f.item == "Service vsftpd") { found = true; CHECK(f.status == "ok" && f.current == "inactive" && f.fixAction.empty()); } CHECK(found); }
        double r3 = org.risk().orgScore; CHECK(r3 < r2);
        o = adm.complete(u.id, "rollback c-0002", okRes("{\"ok\":true,\"rolled_back\":true}")); CHECK(o.ok);
        { for (auto& f : org.findings(u.id)) if (f.item == "Service vsftpd") CHECK(f.status == "bad" && f.current == "active" && f.fixAction == "stop_service vsftpd"); }
        CHECK(org.risk().orgScore == r2);                                         // undo restores the earlier score
        o = adm.complete(u.id, "rollback c-0001", okRes("{\"ok\":true,\"rolled_back\":true}")); CHECK(o.ok); CHECK(org.risk().orgScore == r1);
        { bool allRb = true; for (auto& c : org.changes(u.id)) allRb = allRb && c.rolledBack; CHECK(allRb); }
        // failures never touch the database
        double rb = org.risk().orgScore; size_t nrep = org.reports().size();
        SshResult f1; f1.status = SshStatus::Timeout; f1.message = "no answer"; CHECK(!adm.complete(u.id, "close_port 80 tcp", f1).ok);
        CHECK(!adm.complete(u.id, "close_port 80 tcp", okRes("not json")).ok);
        CHECK(!adm.complete(u.id, "close_port 80 tcp", okRes("{\"ok\":false,\"error\":\"refused: port refused\"}")).ok);
        CHECK(!adm.complete(u.id, "close_port 80 tcp", okRes("{\"ok\":true,\"dry_run\":true,\"change_id\":\"c-0009\"}")).ok);        // a dry-run helper must never be recorded as a real change
        { SshResult bad = okRes("{\"ok\":true,\"change_id\":\"c-0009\"}"); bad.exitStatus = 1; CHECK(!adm.complete(u.id, "close_port 80 tcp", bad).ok); }
        CHECK(org.risk().orgScore == rb && org.reports().size() == nrep && org.changes(u.id).size() == 2);
        { bool c80 = false; for (auto& p : org.users().ports(u.id)) if (p.port == 80) c80 = p.adminClosed; CHECK(!c80); }
        // host key mismatch: security audit entry, nothing else
        SshResult mm; mm.status = SshStatus::HostKeyMismatch; mm.seenFingerprint = "SHA256:evil"; auto mo = adm.complete(u.id, "list_findings", mm);
        CHECK(!mo.ok && mo.hostKeyMismatch && mo.message.find("SECURITY") != std::string::npos);
        // audit trail
        std::string all; for (auto& x : a.audit()->all()) all += x.action + " | " + x.details + "\n";
        for (const char* k : {"permissions_checked", "change_applied", "change_rolled_back", "ssh_failed", "host_key_pinned", "host_key_mismatch"}) CHECK(all.find(k) != std::string::npos);
        CHECK(all.find("PRIVATE KEY") == std::string::npos && all.find("previous value: open") != std::string::npos);
        CHECK(a.audit()->verify().ok());
        // editing the IP forgets the pinned host key; same IP keeps it
        std::string ee; CHECK(org.editUser(u.id, "Ali", "192.168.100.20", "IT", &ee) && !ks.hostKey(u.id).empty());
        CHECK(org.editUser(u.id, "Ali", "192.168.100.21", "IT", &ee) && ks.hostKey(u.id).empty());
        adm.forgetHostKey(u.id); a.logout();
    }

    {   // ======================= Increment 4: AgentService + HubSession, with a real ca::Agent on the other end (no sockets) =======================
        struct FakePlat : ca::IPlatform {
            std::vector<std::string> scripts; bool applyFirewall(const std::string& s, std::string&) override { scripts.push_back(s); return true; }
            std::string listeningSockets() override { return "[{\"proto\":\"tcp\",\"port\":22}]"; } std::string hostName() override { return "pc-ali"; } std::string osName() override { return "kali"; }
            std::string localIpFor(const std::string&) override { return "192.168.100.20"; } std::unique_ptr<ca::IWatcher> createWatcher() override { return nullptr; } };
        std::string d5 = dir + "/agt"; NOW = 6000000; std::string last;
        AuthService a(d5, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); AgentService svc(org, clk);
        auto u = org.addUser("Ali", "192.168.100.20", "IT"); CHECK(u.ok); auto u2 = org.addUser("Bina", "192.168.100.21", "HR"); CHECK(u2.ok);
        // ---- enrollment over the hub: wrong/short/foreign tokens refused, a good token works exactly once
        HubSession bad(svc, clk, "192.168.100.77"); bad.begin();
        auto rr = bad.onLine("{\"v\":1,\"type\":\"enroll\",\"token\":\"" + std::string(64, 'a') + "\"}"); CHECK(rr.close && !rr.enrolled && rr.out[0].find("refused") != std::string::npos && rr.out[0].find("token") == std::string::npos);
        { HubSession h(svc, clk, "192.168.100.77"); h.begin(); CHECK(h.onLine("{\"v\":1,\"type\":\"enroll\",\"token\":\"short\"}").close); }
        HubSession h1(svc, clk, "192.168.100.20"); std::string ch = h1.begin(); CHECK(json_has(ch, "challenge"));
        auto er = h1.onLine("{\"v\":1,\"type\":\"enroll\",\"token\":\"" + u.token.token + "\",\"host\":\"pc-ali\",\"os\":\"kali\"}"); CHECK(er.enrolled && er.close);
        std::string devId, devKey; { auto j = ca::json::parse(er.out[0]); devId = j["device"]; devKey = j["key"]; CHECK(j["type"] == "enrolled" && devKey.size() == 64 && devId.size() == 36 && devId[14] == '4'); }
        { HubSession h(svc, clk, "192.168.100.20"); h.begin(); CHECK(!h.onLine("{\"v\":1,\"type\":\"enroll\",\"token\":\"" + u.token.token + "\"}").enrolled); }       // token already burned
        { UserRow ur; org.users().find(u.id, ur); CHECK(ur.status == "online"); }
        { sqlite3_stmt* s; sqlite3_prepare_v2(a.db().handle(), "SELECT device_key FROM devices", -1, &s, nullptr); sqlite3_step(s); CHECK(std::string((const char*)sqlite3_column_text(s, 0)) == devKey); sqlite3_finalize(s); }
        { bool leak = false; for (auto& x : a.audit()->all()) if (x.details.find(devKey) != std::string::npos || x.details.find(u.token.token) != std::string::npos) leak = true; CHECK(!leak); }                   // keys and tokens never in the audit log
        { std::string exp = cc::isoTime(NOW - 1); auto t = org.newToken(u2.id); sqlite3_stmt* s; sqlite3_prepare_v2(a.db().handle(), "UPDATE enrollment_tokens SET expires_at=? WHERE used_at IS NULL", -1, &s, nullptr); sqlite3_bind_text(s, 1, exp.c_str(), -1, SQLITE_TRANSIENT); sqlite3_step(s); sqlite3_finalize(s);
          HubSession h(svc, clk, "192.168.100.21"); h.begin(); CHECK(!h.onLine("{\"v\":1,\"type\":\"enroll\",\"token\":\"" + t.token + "\"}").enrolled); }                                              // expired token
        // ---- the real Agent on the other end
        std::string sd = dir + "/agentstate"; std::string wdir = dir + "/Downloads"; system(("mkdir -p '" + wdir + "'").c_str()); std::string cw; { char b[4096]; if (realpath(wdir.c_str(), b)) cw = b; }
        FakePlat fp; ca::AgentConfig ac; ac.deviceId = devId; ac.deviceKey = devKey; ac.consoleIp = "192.168.100.10"; ac.stateDir = sd; ac.logFile = sd + "_log"; ac.watchedDirs = {};
        auto aclk = [&] { return NOW; }; ca::Agent agent(ac, fp, aclk); std::string ae; CHECK(agent.start(&ae));
        // bad hello variants
        auto tryHello = [&](const std::string& dev, const std::string& key, bool reuseNonceOfOther = false) {
            HubSession h(svc, clk, "192.168.100.20"); auto c = ca::json::parse(h.begin()); std::string nonce = c["nonce"]; ca::AgentConfig c2 = ac; c2.deviceId = dev; c2.deviceKey = key; FakePlat p2; ca::Agent ag(c2, p2, aclk);
            return h.onLine(ag.helloLine(reuseNonceOfOther ? "other-nonce" : nonce)); };
        CHECK(tryHello(devId, std::string(64, 'e')).close && tryHello("00000000-0000-4000-8000-000000000000", devKey).close && tryHello(devId, devKey, true).close);
        { HubSession h(svc, clk, "192.168.100.20"); h.begin(); CHECK(h.onLine("{\"v\":1,\"type\":\"heartbeat\",\"device\":\"" + devId + "\"}").close); CHECK(!h.authenticated()); }   // nothing before hello
        { HubSession h(svc, clk, "192.168.100.20"); CHECK(h.onLine("{\"v\":1}").close); }                                                          // no challenge yet
        HubSession s1(svc, clk, "192.168.100.20"); std::string nonce = ca::json::parse(s1.begin())["nonce"];
        auto hr = s1.onLine(agent.helloLine(nonce)); CHECK(!hr.close && hr.becameOnline && s1.authenticated() && s1.deviceId() == devId && s1.userId() == u.id);
        // ---- liveness
        NOW += 30; CHECK(s1.onLine(agent.heartbeatLine()).out.empty()); { UserRow ur; org.users().find(u.id, ur); CHECK(ur.status == "online" && ur.lastSeen == cc::isoTime(NOW)); }
        NOW += 89; CHECK(svc.sweepOffline().empty()); NOW += 2; { auto off = svc.sweepOffline(); CHECK(off.size() == 1 && off[0].find("Ali") == 0); }                  // 91 s without heartbeat
        { UserRow ur; org.users().find(u.id, ur); CHECK(ur.status == "offline" && ur.lastSeen == cc::isoTime(NOW - 91)); }                                 // offline keeps its last data
        CHECK(svc.sweepOffline().empty()); CHECK(!svc.prepare(u.id, "report", ca::json::object()).ok);                                               // commands refused while Offline
        CHECK(s1.onLine(agent.heartbeatLine()).out.empty()); { UserRow ur; org.users().find(u.id, ur); CHECK(ur.status == "online"); }
        // ---- S-11: a reconnect from a new address updates the PC's IP and clears the SSH pin
        { PcSshStore ks(a.db(), clk); std::string pk; ks.ensureKey(u.id, pk); ks.pinHostKey(u.id, "SHA256:abc"); HubSession s2(svc, clk, "192.168.100.55"); auto c = ca::json::parse(s2.begin()); CHECK(s2.onLine(agent.helloLine(c["nonce"])).becameOnline);
          UserRow ur; org.users().find(u.id, ur); CHECK(ur.ip == "192.168.100.55" && ks.hostKey(u.id).empty());
          HubSession s3(svc, clk, "192.168.100.21"); auto c3 = ca::json::parse(s3.begin()); s3.onLine(agent.helloLine(c3["nonce"])); org.users().find(u.id, ur); CHECK(ur.ip == "192.168.100.55");   // 192.168.100.21 belongs to another PC: not taken
          HubSession s4(svc, clk, "8.8.8.8"); auto c4 = ca::json::parse(s4.begin()); s4.onLine(agent.helloLine(c4["nonce"])); org.users().find(u.id, ur); CHECK(ur.ip == "192.168.100.55"); }       // public address never stored
        // ---- the admin's alert flow with real commands answered by the real Agent
        auto exec = [&](long long userId, const std::string& cmd, ca::json args, long long alertId = 0) {            // Console prepares, Agent answers, hub completes
            auto p = svc.prepare(userId, cmd, args, alertId); CommandDone d; if (!p.ok) { d.message = p.error; return d; }
            std::string reply = agent.handleLine(p.line); auto res = s1.onLine(reply); return res.done; };
        { std::string e; ca::json wd = ca::json::array({wdir}); CHECK(exec(u.id, "update_config", {{"watched_dirs", wd}}).ok); }
        { std::ofstream f(wdir + "/evil.bin"); f << "bad-payload"; } std::string hsh = cc::sha256Hex("bad-payload");
        { sqlite3_stmt* s; sqlite3_prepare_v2(a.db().handle(), "INSERT INTO known_bad_hashes(sha256,label) VALUES(?,'test')", -1, &s, nullptr); sqlite3_bind_text(s, 1, hsh.c_str(), -1, SQLITE_TRANSIENT); sqlite3_step(s); sqlite3_finalize(s); }
        { ca::json hl = ca::json::array(); for (auto& h : svc.knownBadHashes()) hl.push_back(h); CHECK(exec(u.id, "update_hashlist", {{"hashes", hl}}).ok); }
        double risk0 = org.risk().orgScore; size_t rep0 = org.reports().size();
        agent.onFileReady(wdir + "/evil.bin"); auto pend = agent.pendingAlerts(); CHECK(pend.size() == 1);
        auto ar = s1.onLine(pend[0].json); CHECK(ar.out.size() == 1);
        CHECK(agent.handleLine(ar.out[0]).empty() && agent.pendingAlerts().empty());                                                             // ack received: removed from the Agent's queue
        CHECK(svc.activeAlerts() == 1 && org.risk().orgScore > risk0); { auto al = svc.alerts(); CHECK(al.size() == 1 && al[0].status == "active" && al[0].sha256 == hsh && al[0].userName == "Ali" && al[0].path == cw + "/evil.bin"); }
        { int a15 = 0; for (auto& ur : org.risk().users) if (ur.userId == u.id) a15 = ur.risk.factors.count("Malware files") ? ur.risk.factors.at("Malware files") : 0; CHECK(a15 == 15); }   // +15 per unresolved alert
        CHECK(org.reports().size() == rep0);                                                                                                   // a malware alert is an event of the session report, not a report of its own
        CHECK(s1.onLine(pend[0].json).out.size() == 1 && svc.alerts().size() == 1);                                                              // resent alert: acknowledged again, stored once
        // malformed alerts are refused and not acknowledged
        { ca::json m = ca::json::parse(pend[0].json); m["alert_id"] = "a-new"; m["sha256"] = "xyz"; CHECK(s1.onLine(m.dump()).out.empty()); m["sha256"] = hsh; m["alert_id"] = "a;drop"; CHECK(s1.onLine(m.dump()).out.empty()); m.erase("path"); m["alert_id"] = "a-ok"; CHECK(s1.onLine(m.dump()).out.empty()); CHECK(svc.alerts().size() == 1); }
        long long alertId = svc.alerts()[0].id;
        // quarantine -> still counts? (handled) -> delete as a separate confirmed step
        double riskA = org.risk().orgScore; auto qd = exec(u.id, "quarantine_file", {{"path", wdir + "/evil.bin"}}, alertId); CHECK(qd.ok && qd.cmd == "quarantine_file");
        { auto al = svc.alerts(); CHECK(al[0].status == "quarantined" && al[0].quarantineId == "q-0001"); } CHECK(org.risk().orgScore < riskA && svc.activeAlerts() == 0);
        CHECK(exec(u.id, "delete_file", {{"quarantine_id", "q-0001"}}, alertId).ok); CHECK(svc.alerts()[0].status == "deleted");
        CHECK(!exec(u.id, "delete_file", {{"quarantine_id", "q-0001"}}, alertId).ok);                                                           // already gone: error reported, status unchanged
        // isolate / keep / release
        { auto d = exec(u.id, "isolate", {{"revert_after_s", 300}}); CHECK(d.ok); UserRow ur; org.users().find(u.id, ur); CHECK(ur.isolated && ur.displayStatus() == "Isolated" && svc.isolatedUsers().size() == 1 && svc.revertAfter(u.id) == 300); }
        CHECK(fp.scripts.back().find("ip daddr 192.168.100.10 tcp dport 8443 accept") != std::string::npos);
        CHECK(exec(u.id, "keep_isolated", ca::json::object()).ok); CHECK(exec(u.id, "unisolate", ca::json::object()).ok); { UserRow ur; org.users().find(u.id, ur); CHECK(!ur.isolated && svc.isolatedUsers().empty()); }
        // reconcile: the Agent lifted isolation by itself while the Console was away -> report fixes the flag
        CHECK(exec(u.id, "isolate", ca::json::object()).ok); NOW += 2000; agent.tick(); CHECK(!agent.isolated()); { UserRow ur; org.users().find(u.id, ur); CHECK(ur.isolated); }
        CHECK(exec(u.id, "report", ca::json::object()).ok); { UserRow ur; org.users().find(u.id, ur); CHECK(!ur.isolated); }
        { sqlite3_stmt* rs; sqlite3_prepare_v2(a.db().handle(), "SELECT listening FROM agent_reports WHERE user_id=?", -1, &rs, nullptr); sqlite3_bind_int64(rs, 1, u.id); CHECK(sqlite3_step(rs) == SQLITE_ROW && ca::json::parse((const char*)sqlite3_column_text(rs, 0)).size() == 1); sqlite3_finalize(rs); }       // the test platform listens on 22 only       // NEXT_TASK_7 step 2: the report's listening sockets are kept
        // whitelist enforced on the Console too, and replies from the wrong device are ignored
        CHECK(!svc.prepare(u.id, "shell", {{"cmd", "id"}}).ok && !svc.prepare(u.id, "isolate", {{"revert_after_s", 5}}).ok && !svc.prepare(u.id, "quarantine_file", {{"path", "relative"}}).ok && !svc.prepare(u2.id, "report", ca::json::object()).ok);
        { auto p = svc.prepare(u.id, "report", ca::json::object()); CHECK(p.ok); ca::json fake = {{"v", 1}, {"id", p.id}, {"ok", true}, {"isolated", true}};
          CHECK(!svc.complete("00000000-0000-4000-8000-000000000000", fake).known); CHECK(svc.complete(devId, fake).known); CHECK(!svc.complete(devId, fake).known); }   // replayed reply: ignored
        { auto p = svc.prepare(u.id, "report", ca::json::object()); svc.commandTimedOut(p.id); CHECK(!svc.complete(devId, {{"v", 1}, {"id", p.id}, {"ok", true}}).known); }
        { auto p1 = svc.prepare(u.id, "report", ca::json::object()), p2 = svc.prepare(u.id, "report", ca::json::object()); CHECK(p2.id > p1.id); }
        // every step is in the audit log and has a report
        { std::string all; for (auto& x : a.audit()->all()) all += x.action + "\n"; for (const char* k : {"agent_enrolled", "agent_online", "agent_offline", "malware_alert", "malware_quarantined", "malware_deleted", "user_isolated", "user_released", "agent_auth_failed", "ip_changed", "agent_command_failed"}) { if (all.find(k) == std::string::npos) printf("missing audit action: %s\n", k); CHECK(all.find(k) != std::string::npos); } CHECK(a.audit()->verify().ok()); }
        // deleting the PC removes its device key and alerts
        { std::string e2; CHECK(org.removeUser(u.id, &e2)); sqlite3_stmt* s; sqlite3_prepare_v2(a.db().handle(), "SELECT (SELECT COUNT(*) FROM devices),(SELECT COUNT(*) FROM alerts)", -1, &s, nullptr); sqlite3_step(s); CHECK(sqlite3_column_int(s, 0) == 0 && sqlite3_column_int(s, 1) == 0); sqlite3_finalize(s); }
        system(("rm -rf '" + sd + "' '" + sd + "_log' '" + wdir + "'").c_str()); a.logout();
    }

    {   // ======================= Increment 5, block 1: audit view and tamper detection on the real encrypted database =======================
        std::string d6 = dir + "/aud"; NOW = 7000000; std::string last;
        AuthService a(d6, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); for (int i = 0; i < 4; i++) { NOW += 86400; org.addUser("U" + std::to_string(i), "10.0.1." + std::to_string(10 + i), "IT"); }
        { auto v = a.audit()->verify(); auto b = describeVerify(v); CHECK(v.ok() && b.ok && b.headline == "Audit chain OK" && b.detail.find(std::to_string(v.total)) != std::string::npos); }
        auto all = a.audit()->all(); CHECK(all.size() > 8); long long target = all[all.size() / 2].id;
        // filters
        { AuditFilter f; auto r = filterAudit(all, f); CHECK(r.size() == all.size() && r.front().id == all.back().id);                       // newest first
          f.action = "user_added"; r = filterAudit(all, f); CHECK(r.size() == 4); for (auto& e : r) CHECK(e.action == "user_added");
          f.text = "u2"; r = filterAudit(all, f); CHECK(r.size() == 1 && r[0].details.find("U2") != std::string::npos);                          // case-insensitive search
          f = AuditFilter(); f.dateFrom = f.dateTo = isoTime(NOW).substr(0, 10); r = filterAudit(all, f); CHECK(!r.empty() && r.size() < all.size()); for (auto& e : r) CHECK(e.ts.substr(0, 10) == f.dateFrom);
          f = AuditFilter(); f.text = "no-such-text"; CHECK(filterAudit(all, f).empty()); f = AuditFilter(); f.text = all[3].hash.substr(0, 10); CHECK(!filterAudit(all, f).empty());
          CHECK(validDateText("") && validDateText("2026-12-09") && !validDateText("2026-13-01") && !validDateText("2026-02-3") && !validDateText("26-12-09") && !validDateText("2026/12/09") && !validDateText("2026-12-0x") && !validDateText("' OR 1=1"));
          auto acts = auditActions(all); CHECK(std::is_sorted(acts.begin(), acts.end()) && std::count(acts.begin(), acts.end(), "user_added") == 1); }
        // edit exactly one row directly in the database: Verify flags exactly that row
        { char* e = nullptr; std::string sql = "UPDATE audit_log SET details='tampered by hand' WHERE id=" + std::to_string(target); CHECK(sqlite3_exec(a.db().handle(), sql.c_str(), nullptr, nullptr, &e) == SQLITE_OK);
          auto v = a.audit()->verify(); CHECK(!v.ok() && v.badHash.size() == 1 && v.badHash[0] == target && v.brokenLinks.empty() && !v.truncated);
          auto b = describeVerify(v); CHECK(!b.ok && b.headline == "AUDIT CHAIN BROKEN" && b.detail.find("#" + std::to_string(target)) != std::string::npos && b.detail.find("Edited entry") == 0); }
        // a deleted row: broken link at the entry after it, truncation against the checkpoint
        { std::string sql = "DELETE FROM audit_log WHERE id=" + std::to_string(all[2].id); CHECK(sqlite3_exec(a.db().handle(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
          auto v = a.audit()->verify(); auto b = describeVerify(v); CHECK(!v.ok() && v.truncated && !v.brokenLinks.empty() && v.brokenLinks[0] == all[3].id && b.detail.find("Broken link at #" + std::to_string(all[3].id)) != std::string::npos && b.detail.find("truncated") != std::string::npos); }
        // the Audit page itself never edits: the log only grows (verification is recorded as its own entry)
        { size_t n = a.audit()->all().size(); org.auditOnly("audit_verified", "Verify chain: test"); CHECK(a.audit()->all().size() == n + 1); }
        a.logout();
    }

    {   // ======================= Increment 5, block 2: report document =======================
        std::string d7 = dir + "/rep"; NOW = 8000000; std::string last;
        AuthService a(d7, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); auto r1 = org.addUser("Sara <b>Khan</b>", "10.0.1.20", "IT"); CHECK(r1.ok);
        { nlohmann::json lj; lj["number"] = "CC-1970-0001"; lj["time"] = "1970-01-01T00:00:00Z"; lj["prepared_by"] = "boss"; lj["trigger"] = "user_added"; lj["details"] = "name=Sara <b>Khan</b> ip=10.0.1.20 group=IT status=pending"; lj["audit_ref"] = "AUD-0000000001-0123456789abcdef0123";
          lj["risk_before"] = 0.0; lj["risk_after"] = 0.0; lj["groups"] = nlohmann::json::array({{{"name", "IT"}, {"avg_risk", 0.0}}}); lj["users"] = nlohmann::json::array({{{"name", "Sara <b>Khan</b>"}, {"ip", "10.0.1.20"}, {"group", "IT"}, {"risk", 0}, {"level", "Low"}, {"open_ports", 0}, {"alerts", 0}}});
          lj["open_ports"] = nlohmann::json::array(); lj["port_table"] = nlohmann::json::array(); lj["hidden_ports"] = nlohmann::json::array(); lj["crosscheck"] = nlohmann::json::array(); lj["factors"] = nlohmann::json::object(); lj["alerts"] = nlohmann::json::array(); lj["findings"] = nlohmann::json::array();
          Stmt ins(a.db().handle(), "INSERT INTO reports(number,ts,trigger_action,audit_ref,json_snapshot) VALUES(?,?,?,?,?)"); ins.text(1, "CC-1970-0001").text(2, "1970-01-01T00:00:00Z").text(3, "user_added").text(4, lj["audit_ref"]).text(5, lj.dump()); CHECK(ins.done()); }
        auto reps = org.reports(); CHECK(!reps.empty());          // an OLD per-action report (written by an earlier version) is still readable
        auto j = nlohmann::json::parse(reps[0].json); CHECK(j.contains("alerts") && j.contains("findings") && j["alerts"].is_array());
        ReportContext rc; rc.consoleName = "Acme & Sons"; rc.auditStatus = "Audit chain verified at export time: OK (5 entries)."; std::string h = reportHtml(reps[0].json, rc);
        CHECK(h.find("Cyber Chowki Security Report") != std::string::npos && h.find("Confidential - Internal use only") != std::string::npos && h.find(reps[0].number) != std::string::npos);
        CHECK(h.find("Verify before export") != std::string::npos && h.find("verified at export time: OK") != std::string::npos && h.find("Acme &amp; Sons") != std::string::npos);
        CHECK(h.find("Sara &lt;b&gt;Khan&lt;/b&gt;") != std::string::npos && h.find("Sara <b>Khan</b>") == std::string::npos);                   // user-controlled text is escaped
        CHECK(h.find("Audit log reference") != std::string::npos && h.find(reps[0].auditRef.substr(0, 20)) != std::string::npos && h.find(std::string("Cho") + "ki") == std::string::npos);        // the old misspelling must not appear (written in two parts so the names test stays clean)
        CHECK(h.find("Executive summary") != std::string::npos && h.find("Group risk") != std::string::npos && h.find("Ports the firewall lets in") != std::string::npos && h.find("Malware detections") != std::string::npos && h.find("Permission findings") != std::string::npos && h.find("Recommendations") != std::string::npos);
        auto info = reportListInfo(reps[0].json); CHECK(info.valid && info.title == "User added" && info.subject == "Sara <b>Khan</b>");
        CHECK(actionTitle("scan_finished") == "Network scan" && actionTitle("some_new_thing") == "Some new thing" && !actionWhy("user_isolated").empty());
        CHECK(reportListInfo("not json").valid == false && reportHtml("garbage", rc).find("could not be read") != std::string::npos);
        // content sections with real data
        nlohmann::json big = j; big["alerts"] = nlohmann::json::array({{{"user", "Sara"}, {"path", "/home/sara/Downloads/x.exe"}, {"sha256", "ab"}, {"reason", "type mismatch"}, {"status", "active"}, {"time", "t"}}});
        big["findings"] = nlohmann::json::array({{{"user", "Sara"}, {"item", "ssh PermitRootLogin"}, {"current", "yes"}, {"status", "bad"}, {"fix", "set to no"}}});
        big["open_ports"] = nlohmann::json::array({{{"user", "Sara"}, {"port", 23}, {"proto", "tcp"}, {"service", "telnet"}, {"severity", "High"}}});
        auto rec = reportRecommendations(big.dump()); CHECK(rec.size() >= 3 && rec[0].find("malware alert") != std::string::npos); bool hasTel = false, hasSsh = false; for (auto& x : rec) { if (x.find("port 23") != std::string::npos) hasTel = true; if (x.find("PermitRootLogin") != std::string::npos && x.find("set to no") != std::string::npos) hasSsh = true; } CHECK(hasTel && hasSsh);
        std::string hb = reportHtml(big.dump(), rc); CHECK(hb.find("/home/sara/Downloads/x.exe") != std::string::npos && hb.find("Risky") != std::string::npos && hb.find("telnet") != std::string::npos);
        CHECK(reportRecommendations(j.dump()).size() >= 1);
        nlohmann::json empty = j; empty["alerts"] = nlohmann::json::array(); empty["findings"] = nlohmann::json::array(); empty["open_ports"] = nlohmann::json::array(); CHECK(reportRecommendations(empty.dump())[0].find("No action is needed") != std::string::npos);
        // many rows are limited, not dropped silently
        nlohmann::json many = j; many["open_ports"] = nlohmann::json::array(); for (int i = 0; i < 40; i++) many["open_ports"].push_back({{"user", "U"}, {"port", 1000 + i}, {"proto", "tcp"}, {"service", "x"}, {"severity", "Low"}}); many["port_table"] = nlohmann::json::array(); for (int i = 0; i < 40; i++) many["port_table"].push_back({{"user", "U"}, {"port", 1000 + i}, {"proto", "tcp"}, {"service", "x"}, {"firewall", "Allowed"}, {"state", "Open, program listening"}, {"behind", "x"}, {"severity", "Low"}}); CHECK(reportHtml(many.dump(), rc).find("+ 28 more") != std::string::npos);
        { auto oldFmt = many; oldFmt.erase("port_table"); CHECK(reportHtml(oldFmt.dump(), rc).find("+ 28 more") != std::string::npos); }      // a report made before the table existed is limited the same way
        // a failed chain is shown in the report
        rc.auditOk = false; rc.auditStatus = "WARNING: the audit chain did NOT verify"; CHECK(reportHtml(reps[0].json, rc).find("did NOT verify") != std::string::npos);
        a.logout();
    }

    {   // ======================= Increment 5, block 3: settings (password change, email, OTP mode, timeout) =======================
        std::string d8 = dir + "/set"; NOW = 9000000; std::string last; const std::string PW1 = "t7#Vq9!kLm2z", PW2 = "N3w#Pass-w0rd!x";
        AuthService a(d8, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = PW1; in.maxUsers = 5; auto sr = a.setup(in); CHECK(sr.ok);
        auto login = [&](const std::string& pw) { auto r = a.loginPassword(pw); if (r.status != LoginStatus::PasswordOk) return false; a.issueOtp(); return a.verifyOtp(last) == MfaStatus::Ok; };
        CHECK(login(PW1)); std::string err; std::vector<std::string> codes;
        CHECK(a.otpMode() == "dev" && a.sessionTimeoutMinutes() == 30);
        // refusals change nothing
        CHECK(!a.changePassword("wrong-password", PW2, PW2, &err, &codes) && err.find("current password is wrong") != std::string::npos);
        CHECK(!a.changePassword(PW1, PW2, PW2 + "x", &err, &codes) && err.find("do not match") != std::string::npos);
        CHECK(!a.changePassword(PW1, "weak", "weak", &err, &codes) && err.find("rules") != std::string::npos);
        CHECK(!a.changePassword(PW1, PW1, PW1, &err, &codes) && err.find("different") != std::string::npos);
        CHECK(!a.changePassword(PW1, "boss-Password-1234!", "boss-Password-1234!", &err, &codes));            // contains the username
        { auto v = a.audit()->verify(); CHECK(v.ok()); size_t refused = 0; for (auto& e : a.audit()->all()) if (e.action == "password_change_refused") refused++; CHECK(refused == 1); }   // only the wrong-current-password case is a security event
        // success
        CHECK(a.changePassword(PW1, PW2, PW2, &err, &codes)); CHECK(codes.size() == 8 && a.backupCodesLeft() == 8);
        { auto v = a.audit()->verify(); CHECK(v.ok() && v.total > 5); auto all = a.audit()->all(); CHECK(all.back().action == "password_changed" && all.back().details.find(PW2) == std::string::npos); }
        CHECK(a.isAuthenticated());
        a.logout();
        CHECK(!login(PW1));                                         // old password no longer opens the database
        CHECK(login(PW2));                                          // new password does, and the audit chain still verifies after the re-key
        { auto v = a.audit()->verify(); CHECK(v.ok()); }
        a.logout(); { auto r = a.loginPassword(PW2); CHECK(r.status == LoginStatus::PasswordOk); CHECK(!a.verifyBackupCode(sr.backupCodes[0])); CHECK(a.verifyBackupCode(codes[0])); CHECK(a.backupCodesLeft() == 7); }   // old codes dead, new codes work
        // email
        {   // NEXT_TASK_15: the e-mail address changes only with the current password AND a code sent to the OLD address
            a.setSenderDir(dir + "/none_sender"); AuthService::ChangeResult cr;
            CHECK(!a.startEmailChange(PW2, "not-an-email").ok && !a.startEmailChange(PW2, "a b@c.pk").ok && !a.startEmailChange(PW2, a.email()).ok && !a.changePending());
            auto bad = a.startEmailChange("wrong-pass", "new@k.pk"); CHECK(!bad.ok && a.email() != "new@k.pk" && !a.changePending());
            CHECK(a.startEmailChange(PW2, "  new@k.pk ").ok && a.email() != "new@k.pk");                                       // nothing changed yet
            a.beginChangeCode(); const std::string good = last; CHECK(good.size() == 6); CHECK(a.verifyChangeCode(good == "000000" ? "111111" : "000000", &cr) == MfaStatus::Wrong && a.email() != "new@k.pk");     // a wrong code changes nothing
            a.cancelChange(); CHECK(!a.changePending() && a.email() != "new@k.pk");
            CHECK(a.startEmailChange(PW2, "new@k.pk").ok); a.beginChangeCode(); CHECK(a.verifyChangeCode(last, &cr) == MfaStatus::Ok && cr.ok && a.email() == "new@k.pk" && !a.changePending());
            { bool f = false, secret = false; for (auto& e : a.audit()->all()) { if (e.action == "email_changed" && e.details.find("b@k.pk") != std::string::npos && e.details.find("new@k.pk") != std::string::npos) f = true; if (e.details.find(PW2) != std::string::npos) secret = true; } CHECK(f && !secret && a.audit()->verify().ok()); }
        }
        // otp mode + timeout
        CHECK(!a.setOtpMode("sms", &err) && a.otpMode() == "dev"); CHECK(!a.setOtpMode("gmail", &err) && err.find("No sender is set on this machine") != std::string::npos && a.otpMode() == "dev");
        CHECK(!a.setSessionTimeoutMinutes(0, &err) && !a.setSessionTimeoutMinutes(481, &err) && a.sessionTimeoutMinutes() == 30); CHECK(a.setSessionTimeoutMinutes(5, &err) && a.sessionTimeoutMinutes() == 5);
        { auto v = a.audit()->verify(); CHECK(v.ok()); std::string all; for (auto& e : a.audit()->all()) all += e.action + " " + e.details + "\n"; CHECK(all.find("settings_changed") != std::string::npos && all.find(PW1) == std::string::npos && all.find(PW2) == std::string::npos); }
        a.logout(); CHECK(!a.startEmailChange(PW2, "x@y.pk").ok && !a.changePassword(PW2, PW1, PW1, &err, &codes) && !a.setSessionTimeoutMinutes(10, &err));      // nothing works when not logged in
        // a tampered audit log blocks the password change (it could otherwise hide the tampering by re-sealing the checkpoint)
        CHECK(login(PW2)); { char* e = nullptr; CHECK(sqlite3_exec(a.db().handle(), "UPDATE audit_log SET details='x' WHERE id=2", nullptr, nullptr, &e) == SQLITE_OK); }
        CHECK(!a.changePassword(PW2, PW1, PW1, &err, &codes) && err.find("audit log does not verify") != std::string::npos); { auto v = a.audit()->verify(); CHECK(!v.ok() && v.badHash.size() == 1 && v.badHash[0] == 2); }
        a.logout();
    }

    {   // ======================= Increment 5, block 4: encrypted backup and restore =======================
        std::string d9 = dir + "/bak"; NOW = 10000000; std::string last; const std::string PW1 = "t7#Vq9!kLm2z", PW2 = "N3w#Pass-w0rd!x", BP = "correct horse battery staple";
        AuthService a(d9, kp, clk, [&](const std::string&, const std::string& o) { last = o; }); a.setBackupKdf(fastTestKdf());
        SetupInput in; in.company = "Acme Backup Co"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = PW1; in.maxUsers = 5; CHECK(a.setup(in).ok);
        auto login = [&](const std::string& pw) { auto r = a.loginPassword(pw); if (r.status != LoginStatus::PasswordOk) return false; a.issueOtp(); return a.verifyOtp(last) == MfaStatus::Ok; };
        auto fileOf = [&](const std::string& p) { std::string d; readFile(p, d); return d; };
        CHECK(login(PW1)); std::string err; std::string bk = d9 + "/test.ccbk";
        { OrgService org(a.db(), *a.audit(), clk, "boss"); CHECK(org.addUser("Sara Secret", "10.0.1.20", "IT").ok); CHECK(org.addUser("Omar Hidden", "10.0.1.21", "HR").ok); }
        CHECK(!a.createBackup(bk, "short", &err) && err.find("12 characters") != std::string::npos); CHECK(a.createBackup(bk, BP, &err)); { struct stat st; CHECK(stat(bk.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600); }
        std::string blob = fileOf(bk); CHECK(blob.size() > 1000 && blob.compare(0, 4, "CCBK") == 0 && blob.find("Sara Secret") == std::string::npos && blob.find("Acme Backup Co") == std::string::npos && blob.find("boss") == std::string::npos);   // nothing readable inside
        { OrgService org(a.db(), *a.audit(), clk, "boss"); CHECK(org.addUser("Late Addition", "10.0.1.22", "IT").ok); CHECK(org.users().all().size() == 3); }
        // container level: wrong passphrase and every kind of damage is refused
        { BackupFiles f; std::string e; CHECK(!unpackBackup(blob, "wrong passphrase here", f, &e) && e.find("Wrong passphrase") != std::string::npos);
          for (size_t pos : {(size_t)2, (size_t)6, (size_t)12, (size_t)20, (size_t)40, blob.size() / 2, blob.size() - 1}) { std::string t = blob; t[pos] ^= 0x01; BackupFiles g; CHECK(!unpackBackup(t, BP, g, &e)); }       // header, salt, nonce, body, tag
          CHECK(!unpackBackup(blob.substr(0, blob.size() - 5), BP, f, &e)); CHECK(!unpackBackup("", BP, f, &e)); CHECK(!unpackBackup("CCBK\x01 garbage", BP, f, &e));
          std::string hostile = blob; hostile[8] = (char)0xff; hostile[9] = (char)0xff; CHECK(!unpackBackup(hostile, BP, f, &e) && e.find("header") != std::string::npos);           // absurd Argon2 cost: refused, not allocated
          CHECK(unpackBackup(blob, BP, f, &e) && f.count("cyberchowki.db") && f.count("master.salt") && f.count("audit.checkpoint") && f["cyberchowki.db"].find("SQLite format") == std::string::npos);   // still SQLCipher-encrypted inside
          BackupFiles bad; bad["../evil"] = "x"; CHECK(packBackup(bad, BP, fastTestKdf(), &e).empty()); }
        // restore refusals leave everything untouched
        CHECK(!a.restoreBackup(bk, BP, "wrong-password", PW1, &err) && err.find("current admin password") != std::string::npos);
        CHECK(!a.restoreBackup(bk, "not the passphrase", PW1, PW1, &err) && err.find("Wrong passphrase") != std::string::npos);
        CHECK(!a.restoreBackup(bk, BP, PW1, "not the backup password", &err) && err.find("not the admin password") != std::string::npos);
        { std::string t = blob; t[blob.size() / 2] ^= 0x01; writeSecretFile(d9 + "/tampered.ccbk", t); CHECK(!a.restoreBackup(d9 + "/tampered.ccbk", BP, PW1, PW1, &err)); CHECK(!a.restoreBackup(d9 + "/missing.ccbk", BP, PW1, PW1, &err)); }
        CHECK(a.isAuthenticated()); { OrgService org(a.db(), *a.audit(), clk, "boss"); CHECK(org.users().all().size() == 3); } CHECK(a.audit()->verify().ok());
        { size_t refused = 0; for (auto& e : a.audit()->all()) if (e.action == "restore_refused") refused++; CHECK(refused >= 3); }
        // a real restore: back to the 2-user state, signed out, audit chain intact, old data archived
        CHECK(a.restoreBackup(bk, BP, PW1, PW1, &err)); CHECK(!a.isAuthenticated());
        { bool arch = false; DIR* d = opendir(d9.c_str()); while (d) { dirent* e = readdir(d); if (!e) break; if (std::string(e->d_name).rfind("pre-restore-", 0) == 0) arch = true; } if (d) closedir(d); CHECK(arch); struct stat st; CHECK(stat((d9 + "/cyberchowki.db").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600); }
        CHECK(login(PW1));
        { OrgService org(a.db(), *a.audit(), clk, "boss"); CHECK(org.users().all().size() == 2); auto v = a.audit()->verify(); CHECK(v.ok()); bool found = false; for (auto& e : a.audit()->all()) if (e.action == "backup_restored" && e.details.find("previous data was kept") != std::string::npos) found = true; CHECK(found); }
        CHECK(a.company() == "Acme Backup Co");
        // password changed AFTER the backup: restoring the older backup needs the OLD password (asked for separately); the new password is then gone
        { std::vector<std::string> codes; CHECK(a.changePassword(PW1, PW2, PW2, &err, &codes)); CHECK(a.audit()->verify().ok());
          CHECK(!a.restoreBackup(bk, BP, PW2, PW2, &err) && err.find("not the admin password") != std::string::npos); CHECK(a.isAuthenticated());
          CHECK(a.restoreBackup(bk, BP, PW2, PW1, &err)); CHECK(!login(PW2)); CHECK(login(PW1)); CHECK(a.audit()->verify().ok()); }
        // a backup whose audit log was edited BEFORE it was made is refused
        { CHECK(sqlite3_exec(a.db().handle(), "UPDATE audit_log SET details='edited' WHERE id=2", nullptr, nullptr, nullptr) == SQLITE_OK); std::string b2 = d9 + "/bad-audit.ccbk"; CHECK(a.createBackup(b2, BP, &err));
          CHECK(!a.restoreBackup(b2, BP, PW1, PW1, &err) && err.find("audit log inside the backup does not verify") != std::string::npos); CHECK(a.isAuthenticated()); }
        a.logout();
    }

    {   // ======================= Increment 5, block 5: Gmail one-time codes (mailer replaced by a fake; real Gmail is NOT tested) =======================
        std::string d10 = dir + "/mail"; NOW = 11000000; std::string last, printed; const std::string PW1 = "t7#Vq9!kLm2z", APP = "abcd efgh ijkl mnop";
        AuthService a(d10, kp, clk, [&](const std::string&, const std::string& o) { printed = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "boss@k.pk"; in.password = in.confirm = PW1; in.maxUsers = 5; auto sr = a.setup(in); CHECK(sr.ok);
        struct Sent { SmtpConfig c; std::string to, subject, body; }; std::vector<Sent> sent; bool netUp = true; std::string netErr = "Could not resolve host: smtp.gmail.com";
        a.setMailer([&](const SmtpConfig& c, const std::string& to, const std::string& sub, const std::string& body) { MailResult r; if (!netUp) { r.kind = MailFailure::Unreachable; r.detail = netErr; return r; } sent.push_back({c, to, sub, body}); r.ok = true; return r; });
        CHECK(a.loginPassword(PW1).status == LoginStatus::PasswordOk); CHECK(a.issueOtp() && !printed.empty()); a.verifyOtp(printed); std::string err;
        const std::string sdir10 = d10 + "-sender"; a.setSenderDir(sdir10); const std::string APPC = "abcdefghijklmnop";
        CHECK(a.senderSource() == "none" && a.senderAddress().empty());
        CHECK(!a.sendTestEmail(&err) && err == "No sender is set on this machine. Run cyberchowki-set-sender in a terminal, then press Send test email.");     // NEXT_TASK_15 A2: the exact text
        CHECK(!a.setOtpMode("gmail", &err) && a.otpMode() == "dev");
        // a sender that an older Console saved inside the organisation settings is IGNORED (and left in the database, not deleted)
        a.setSetting("smtp_user", "old@gmail.com"); a.setSetting("smtp_pass", "oldoldoldold1234"); a.setSetting("smtp_verified", "2020-01-01");
        CHECK(a.senderSource() == "none" && a.senderAddress().empty() && !a.sendTestEmail(&err) && sent.empty() && !a.setOtpMode("gmail", &err));
        CHECK(a.getSetting("smtp_user") == "old@gmail.com");
        std::string wr; CHECK(writeSenderFile(sdir10, {"me@gmail.com", APPC}, &wr)); CHECK(a.senderSource() == "project" && a.senderAddress() == "me@gmail.com");
        netUp = false; CHECK(!a.sendTestEmail(&err) && err.find("Could not resolve host") != std::string::npos && a.lastSendError() == plainMailMessage(MailFailure::Unreachable));   // the REAL error is returned; a plain line is kept for the Settings page
        netUp = true; CHECK(a.sendTestEmail(&err) && sent.size() == 1 && sent[0].to == "boss@k.pk" && sent[0].c.user == "me@gmail.com" && sent[0].c.password == APPC && !sent[0].c.insecureForTests && sent[0].c.host == "smtp.gmail.com" && sent[0].c.port == 465 && a.lastSendError().empty());   // never the old saved sender
        { bool t = false; for (auto& e : a.audit()->all()) if (e.action == "test_email_sent") t = true; CHECK(t); }      // NEXT_TASK_8 block 10: the project sender's test e-mail is in the audit log
        CHECK(a.setOtpMode("gmail", &err) && a.otpMode() == "gmail");
        // e-mail address change: the code goes to the OLD address, not the new one
        { sent.clear(); CHECK(a.startEmailChange(PW1, "boss2@k.pk").ok); auto j = a.beginChangeCode(); CHECK(j.needsSend && j.to == "boss@k.pk"); CHECK(a.finishChangeCode(j, j.send()) && sent.size() == 1 && sent[0].to == "boss@k.pk");
          std::string body = sent[0].body; size_t p = body.find("code to change your admin e-mail address is "); CHECK(p != std::string::npos); AuthService::ChangeResult cr; CHECK(a.verifyChangeCode(body.substr(p + 44, 6), &cr) == MfaStatus::Ok && a.email() == "boss2@k.pk");
          CHECK(a.startEmailChange(PW1, "boss@k.pk").ok); a.beginChangeCode(); a.cancelChange(); a.logout(); CHECK(a.loginPassword(PW1).status == LoginStatus::PasswordOk); }
        // the app password is not in the audit log, and the sender file holds it only encrypted
        { std::string all; for (auto& e : a.audit()->all()) all += e.actor + e.action + e.details; CHECK(all.find(APPC) == std::string::npos && all.find("abcd efgh") == std::string::npos && all.find("oldoldoldold1234") == std::string::npos && all.find("test_email_failed") != std::string::npos);
          std::string raw; readFile(sdir10 + "/sender.conf", raw); CHECK(raw.find(APPC) == std::string::npos); readFile(d10 + "/cyberchowki.db", raw); CHECK(raw.find(APPC) == std::string::npos && raw.find("me@gmail.com") == std::string::npos); }
        a.setSetting("smtp_user", ""); a.setSetting("smtp_pass", "");
        a.logout();
        // NEXT_TASK_17C part B: every mail is its own message (code first in the subject, fresh Message-ID, no threading headers)
        { std::vector<std::string> subs, cds; CHECK(a.setOtpMode("gmail", &err));
          for (int i = 0; i < 2; i++) { sent.clear(); a.logout(); NOW += 200; CHECK(a.loginPassword(PW1).status == LoginStatus::PasswordOk); CHECK(a.issueOtp() && sent.size() == 1); subs.push_back(sent[0].subject); size_t p = sent[0].body.find("code is "); cds.push_back(sent[0].body.substr(p + 8, 6)); }
          CHECK(subs[0] == cds[0] + " is your Cyber Chowki sign-in code" && subs[1] == cds[1] + " is your Cyber Chowki sign-in code" && cds[0] != cds[1] && subs[0] != subs[1]);
          for (auto& x : subs) { CHECK(x.find(PW1) == std::string::npos && x.find(APPC) == std::string::npos); for (auto& bc : sr.backupCodes) CHECK(x.find(bc) == std::string::npos); }
          auto id = [](const std::string& m) { size_t p = m.find("Message-ID: <"); return m.substr(p, m.find(">", p) - p); }; std::string m1 = buildMessage("p@gmail.com", "x@y.pk", "S", "b", 0, uniqueMessageSeed()), m2 = buildMessage("p@gmail.com", "x@y.pk", "S", "b", 0, uniqueMessageSeed());
          CHECK(id(m1) != id(m2) && m1.find("In-Reply-To") == std::string::npos && m1.find("References") == std::string::npos);
          CHECK(a.verifyOtp(cds[1]) == MfaStatus::Ok); sent.clear(); CHECK(a.sendTestEmail(&err) && sent[0].subject.find("Cyber Chowki test e-mail (") == 0 && sent[0].subject.back() == ')');
          { auto j = a.beginNotice("Cyber Chowki: your password was changed", "body"); CHECK(j.subject.find("Cyber Chowki: your password was changed (") == 0 && j.subject.find(", ") != std::string::npos && j.subject.back() == ')'); }
          { std::string all; for (auto& e : a.audit()->all()) all += e.actor + e.action + e.details; for (auto& x : cds) CHECK(all.find(x + " is your") == std::string::npos); } }
        // login in gmail mode: the code is e-mailed and NEVER printed; the e-mailed code works
        printed.clear(); sent.clear(); CHECK(a.loginPassword(PW1).status == LoginStatus::PasswordOk); CHECK(a.issueOtp() && a.lastOtpError().empty() && printed.empty() && sent.size() == 1);
        { std::string code; size_t p = sent[0].body.find("code is "); CHECK(p != std::string::npos); code = sent[0].body.substr(p + 8, 6); CHECK(sent[0].subject == code + " is your Cyber Chowki sign-in code" && sent[0].to == "boss2@k.pk" && a.verifyOtp(code) == MfaStatus::Ok); }
        { std::string all; for (auto& e : a.audit()->all()) all += e.details + "|"; CHECK(all.find("mode: gmail") != std::string::npos && all.find(sent[0].body.substr(sent[0].body.find("code is ") + 8, 6)) == std::string::npos); }   // code never in the log
        a.logout();
        // mail failure at login: honest error, no code usable, backup code still works (no lock-out)
        netUp = false; printed.clear(); CHECK(a.loginPassword(PW1).status == LoginStatus::PasswordOk); CHECK(!a.issueOtp() && a.lastOtpError() == plainMailMessage(MailFailure::Unreachable) && a.lastOtpError().find("resolve") == std::string::npos && printed.empty()); CHECK(a.verifyOtp("000000") == MfaStatus::NoneIssued);
        CHECK(a.verifyBackupCode(sr.backupCodes[0])); { bool f = false; for (auto& e : a.audit()->all()) if (e.action == "otp_failed" && e.details.find("could not be sent") != std::string::npos && e.details.find("Could not resolve host") != std::string::npos) f = true; CHECK(f); }
        // switching back to dev mode is always possible
        CHECK(a.setOtpMode("dev", &err) && a.otpMode() == "dev"); a.logout();
        // mailer unit checks: header injection refused, message format, password redaction
        CHECK(safeHeaderValue("a@b.pk") && !safeHeaderValue("a@b.pk\r\nBcc: x@y.pk") && !safeHeaderValue("a\nb") && !safeHeaderValue("") && !safeHeaderValue(std::string(300, 'a')));
        { SmtpConfig c; c.user = "me@gmail.com"; c.password = "sekrit-app-pass"; std::string e; CHECK(!sendMail(c, "x@y.pk\r\nBcc: z@y.pk", "s", "b", &e) && e.find("forbidden") != std::string::npos); CHECK(!sendMail(c, "x@y.pk", "sub\r\nX: y", "b", &e));
          CHECK(!sendMail(c, "a b@y.pk", "s", "b", &e) && e.find("invalid") != std::string::npos); SmtpConfig n; CHECK(!sendMail(n, "x@y.pk", "s", "b", &e) && e.find("No sender") != std::string::npos); }
        CHECK(redactSecret("login failed for pw sekrit-app-pass!", "sekrit-app-pass") == "login failed for pw [hidden]!" && redactSecret("abc", "") == "abc");
        { std::string m = buildMessage("me@gmail.com", "x@y.pk", "Subj", "line1\nline2", 0, "seed"); CHECK(m.find("\r\nTo: <x@y.pk>\r\n") != std::string::npos && m.find("Subject: Subj\r\n") != std::string::npos && m.find("\r\n\r\nline1\r\nline2\r\n") != std::string::npos && m.find("From: Cyber Chowki <me@gmail.com>") != std::string::npos && m.find("Date: Thu, 01 Jan 1970 00:00:00 +0000") != std::string::npos); }
        // real libcurl path against a closed local port: a real, readable error and the password is not in it
        { SmtpConfig c; c.host = "127.0.0.1"; c.port = 1; c.user = "me@gmail.com"; c.password = "sekrit-app-pass"; c.insecureForTests = true; c.timeoutSeconds = 5; std::string e; CHECK(!sendMail(c, "x@y.pk", "s", "b", &e) && !e.empty() && e.find("sekrit") == std::string::npos); }
    }

    {   // ======================= Increment 5, block 6: hardening evidence (S-3, S-4, S-18) on a real data directory after a full session =======================
        std::string d11 = dir + "/hard"; NOW = 12000000; std::string last; const std::string PW1 = "t7#Vq9!kLm2z", PW2 = "N3w#Pass-w0rd!x", APP = "zzzzyyyyxxxxwwww", BP = "a long backup passphrase";
        AuthService a(d11, kp, clk, [&](const std::string&, const std::string& o) { last = o; }); a.setBackupKdf(fastTestKdf()); a.setMailer([](const SmtpConfig&, const std::string&, const std::string&, const std::string&) { MailResult r; r.ok = true; return r; });
        SetupInput in; in.company = "Hardening Co"; in.username = "boss"; in.email = "boss@k.pk"; in.password = in.confirm = PW1; in.maxUsers = 5; auto sr = a.setup(in); CHECK(sr.ok);
        CHECK(a.loginPassword(PW1).status == LoginStatus::PasswordOk); a.issueOtp(); std::string otp = last; CHECK(a.verifyOtp(otp) == MfaStatus::Ok);
        { std::string all; std::function<void(const std::string&)> walk = [&](const std::string& d) { DIR* dd = opendir(d.c_str()); while (dd) { dirent* e = readdir(dd); if (!e) break; std::string n = e->d_name; if (n == "." || n == "..") continue; std::string f = d + "/" + n; struct stat st; stat(f.c_str(), &st); if (S_ISDIR(st.st_mode)) walk(f); else { std::string c; readFile(f, c); all += c; } } if (dd) closedir(dd); };
          std::string err; std::vector<std::string> codes; { std::string e2; a.setSenderDir(dir + "/hard_sender"); CHECK(writeSenderFile(dir + "/hard_sender", {"me@gmail.com", APP}, &e2)); } CHECK(a.sendTestEmail(&err)); CHECK(a.changePassword(PW1, PW2, PW2, &err, &codes)); CHECK(a.createBackup(d11 + "/b.ccbk", BP, &err));
          { OrgService org(a.db(), *a.audit(), clk, "boss"); CHECK(org.addUser("Perm Check", "10.0.1.30", "IT").ok); }
          std::function<void(const std::string&)> modes = [&](const std::string& d) { struct stat st; stat(d.c_str(), &st); CHECK((st.st_mode & 0777) == 0700); DIR* dd = opendir(d.c_str()); while (dd) { dirent* e = readdir(dd); if (!e) break; std::string n = e->d_name; if (n == "." || n == "..") continue; std::string f = d + "/" + n; struct stat s2; stat(f.c_str(), &s2); if (S_ISDIR(s2.st_mode)) modes(f); else CHECK((s2.st_mode & 0777) == 0600); } if (dd) closedir(dd); };
          modes(d11);                                                                                                                       // S-3: directory 0700 and EVERY file 0600 (db, salt, checkpoint, lockout, backup)
          walk(d11); CHECK(!all.empty());
          CHECK(all.find(otp + "\n") == std::string::npos && all.find("\"" + otp + "\"") == std::string::npos);                              // S-4: the one-time code is not on disk (6 digits can appear by chance in binary, so look for it as a token)
          CHECK(all.find(APP) == std::string::npos && all.find(PW1) == std::string::npos && all.find(PW2) == std::string::npos && all.find(BP) == std::string::npos);   // S-18: no secret in clear text in any file
          for (auto& c : sr.backupCodes) CHECK(all.find(c) == std::string::npos);                                                              // old backup codes: only hashes
          for (auto& c : codes) CHECK(all.find(c) == std::string::npos); }
        a.logout();
    }

    {   // ======================= NEXT_TASK_6 step 1: mailer network behaviour, against a fake SMTP server on this machine only =======================
        struct FakeSmtp {                         // minimal plain SMTP server, one connection at a time; records the message
            int fd = -1, port = 0; bool v6; std::thread th; std::atomic<bool> stop{false}; std::string got; std::atomic<int> accepted{0};
            explicit FakeSmtp(bool ipv6) : v6(ipv6) {
                fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0); int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                if (ipv6) { sockaddr_in6 a{}; a.sin6_family = AF_INET6; a.sin6_addr = in6addr_loopback; a.sin6_port = 0; if (bind(fd, (sockaddr*)&a, sizeof a) != 0) { close(fd); fd = -1; return; } socklen_t l = sizeof a; getsockname(fd, (sockaddr*)&a, &l); port = ntohs(a.sin6_port); }
                else { sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0; bind(fd, (sockaddr*)&a, sizeof a); socklen_t l = sizeof a; getsockname(fd, (sockaddr*)&a, &l); port = ntohs(a.sin_port); }
                listen(fd, 4); th = std::thread([this] { while (!stop) { pollfd p{fd, POLLIN, 0}; if (poll(&p, 1, 100) <= 0) continue; int c = accept(fd, nullptr, nullptr); if (c < 0) continue; accepted++; serve(c); close(c); } });
            }
            ~FakeSmtp() { stop = true; if (th.joinable()) th.join(); if (fd >= 0) close(fd); }
            static void say(int c, const char* t) { (void)!write(c, t, strlen(t)); }
            void serve(int c) {
                say(c, "220 fake ESMTP\r\n"); std::string buf; bool data = false;
                for (int i = 0; i < 400; i++) { pollfd p{c, POLLIN, 0}; if (poll(&p, 1, 200) <= 0) { if (stop) return; continue; } char b[4096]; ssize_t n = read(c, b, sizeof b); if (n <= 0) return; buf.append(b, n);
                    size_t e; while ((e = buf.find("\r\n")) != std::string::npos) { std::string line = buf.substr(0, e); buf.erase(0, e + 2);
                        if (data) { if (line == ".") { data = false; say(c, "250 queued\r\n"); } else got += line + "\n"; continue; }
                        if (line.rfind("EHLO", 0) == 0 || line.rfind("HELO", 0) == 0) say(c, "250 fake\r\n"); else if (line.rfind("MAIL", 0) == 0 || line.rfind("RCPT", 0) == 0) say(c, "250 ok\r\n");
                        else if (line == "DATA") { data = true; say(c, "354 go\r\n"); } else if (line == "QUIT") { say(c, "221 bye\r\n"); return; } else say(c, "250 ok\r\n"); } } }
        };
        { FakeSmtp srv(false); SmtpConfig c; c.host = "127.0.0.1"; c.port = srv.port; c.user = ""; c.from = "console@k.pk"; c.insecureForTests = true; c.timeoutSeconds = 8;
          MailResult r = sendMailEx(c, "boss@k.pk", "Cyber Chowki sign-in code", "Your code is 123456\n"); CHECK(r.ok && r.kind == MailFailure::None && srv.got.find("Subject: Cyber Chowki sign-in code") != std::string::npos && srv.got.find("Your code is 123456") != std::string::npos && srv.got.find("To: <boss@k.pk>") != std::string::npos); }
        {   // ======================= NEXT_TASK_11 Part 2: the project sender file and registration with an e-mailed code =======================
            auto readAll = [](const std::string& f) { std::ifstream i(f, std::ios::binary); std::stringstream ss; ss << i.rdbuf(); return ss.str(); };
            auto modeOf = [](const std::string& f) { struct stat st; return stat(f.c_str(), &st) == 0 ? (int)(st.st_mode & 0777) : -1; };
            const std::string APP = "qwertyuiopasdfgh", sd = dir + "/sender11"; SenderFile sf; std::string e;
            CHECK(!readSenderFile(sd, sf, &e) && e.empty());                                                                                          // no files: "not set up", not an error text
            CHECK(writeSenderFile(sd, {"project@gmail.com", APP}, &e) && modeOf(sd + "/sender.conf") == 0600 && modeOf(sd + "/sender.key") == 0600);
            CHECK(readAll(sd + "/sender.conf").find(APP) == std::string::npos && readAll(sd + "/sender.key").find(APP) == std::string::npos);        // the app password is not stored in plain text
            CHECK(readSenderFile(sd, sf, &e) && sf.address == "project@gmail.com" && sf.appPassword == APP);
            chmod((sd + "/sender.conf").c_str(), 0644); CHECK(!readSenderFile(sd, sf, &e) && e.find("mode 600") != std::string::npos); chmod((sd + "/sender.conf").c_str(), 0600);   // too open: refused, with a clear text
            { std::string c = readAll(sd + "/sender.conf"); size_t k = c.find("blob\":\"") + 7; c[k] = c[k] == '0' ? '1' : '0'; std::ofstream(sd + "/sender.conf") << c; chmod((sd + "/sender.conf").c_str(), 0600); CHECK(!readSenderFile(sd, sf, &e) && !e.empty()); }   // tampered
            // the Python script writes the same format (hidden prompt, never an argument; here fed from stdin because a test has no terminal)
            { const std::string sd2 = dir + "/sender11py", script = std::string(CC_FIXTURE_DIR) + "/../../console/tools/cyberchowki-set-sender";
              const std::string cmd = "printf 'script@gmail.com\\nabcd efgh ijkl mnop\\n' | CYBERCHOWKI_SENDER_DIR='" + sd2 + "' python3 '" + script + "' > '" + dir + "/script.out' 2>&1"; CHECK(system(cmd.c_str()) == 0);
              CHECK(readSenderFile(sd2, sf, &e) && sf.address == "script@gmail.com" && sf.appPassword == "abcdefghijklmnop" && modeOf(sd2 + "/sender.key") == 0600 && modeOf(sd2) == 0700);
              CHECK(readAll(dir + "/script.out").find("abcdefgh") == std::string::npos);                                                              // the script never prints the app password
              CHECK(readAll(sd2 + "/sender.conf").find("abcdefgh") == std::string::npos); }
            // registration: nothing is created until the code is accepted
            std::string last; int devCalls = 0; NOW = 21000000;
            auto fresh = [&](const std::string& name) { return dir + "/" + name; };
            SetupInput in; in.company = "Reg Co"; in.username = "reg_admin"; in.email = "typed@gmail.com"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5;
            auto dataEntries = [&](const std::string& d) { int n = 0; if (DIR* dd = opendir(d.c_str())) { while (dirent* de = readdir(dd)) if (de->d_name[0] != '.') n++; closedir(dd); } return n; };
            { // missing sender file, not dev mode: the clear message, no fallback to dev mode, nothing created
              AuthService a(fresh("reg_nosender"), kp, clk, [&](const std::string&, const std::string&) { devCalls++; }); RegistrationService r(a, clk, false, [&](const std::string&, const std::string&) { devCalls++; }); r.setSenderDir(fresh("does_not_exist"));
              auto b = r.begin(in); CHECK(!b.ok && b.error == RegistrationService::kNoSenderText && b.error.find("cyberchowki-set-sender") != std::string::npos && devCalls == 0 && !r.active() && !a.isSetUp()); CHECK(!a.isSetUp() && !std::ifstream(fresh("reg_nosender") + "/cyberchowki.db").good()); }
            { // sender present: the code goes from the project sender to the TYPED address, through a fake SMTP server; only a hash is kept
              FakeSmtp srv(false); AuthService a(fresh("reg_ok"), kp, clk, nullptr); a.setSenderDir(sd); RegistrationService r(a, clk, false, nullptr); r.setSenderDir(sd); writeSenderFile(sd, {"project@gmail.com", APP}, &e);
              SmtpConfig seenCfg; r.setMailer([&](const SmtpConfig& c, const std::string& to, const std::string& sub, const std::string& body) { seenCfg = c; SmtpConfig c2 = c; c2.host = "127.0.0.1"; c2.port = srv.port; c2.insecureForTests = true; c2.from = "project@gmail.com"; c2.timeoutSeconds = 8; return sendMailEx(c2, to, sub, body); });
              auto b = r.begin(in); CHECK(b.ok && b.job.needsSend && b.job.to == "typed@gmail.com" && b.job.cfg.user == "project@gmail.com"); CHECK(!a.isSetUp() && dataEntries(fresh("reg_ok")) <= 2);            // only the lockout state files of the service itself
              MailResult mr = b.job.send(); std::string err; CHECK(r.finishSend(b.job, mr, &err) && err.empty()); CHECK(srv.got.find("To: <typed@gmail.com>") != std::string::npos && srv.got.find("registration code is ") != std::string::npos);
              std::string code = srv.got.substr(srv.got.find("registration code is ") + 21, 6); CHECK(code.size() == 6 && isdigit((unsigned char)code[0]) && b.job.cfg.password.empty());          // the sender password is wiped from the job
              CHECK(r.resendIn() == 30 && r.triesLeft() == 3); { auto again = r.resend(); CHECK(!again.ok && again.error.find("Wait") != std::string::npos); }            // resend wait
              std::string wrong = code == "000000" ? "111111" : "000000";
              CHECK(r.verify(wrong) == MfaStatus::Wrong && r.verify(wrong) == MfaStatus::Wrong && r.triesLeft() == 1); CHECK(r.verify(wrong) == MfaStatus::TooMany && !r.active() && !a.isSetUp());            // 3 wrong: cancelled, nothing created
              NOW += 31; auto b2 = r.begin(in); CHECK(b2.ok); MailResult m2 = b2.job.send(); CHECK(r.finishSend(b2.job, m2, &err));
              std::string code2 = srv.got.substr(srv.got.rfind("registration code is ") + 21, 6); NOW += 301; CHECK(r.verify(code2) == MfaStatus::Expired && !r.active() && !a.isSetUp());                  // expired: cancelled
              NOW += 31; auto b3 = r.begin(in); MailResult m3 = b3.job.send(); CHECK(r.finishSend(b3.job, m3, &err)); std::string code3 = srv.got.substr(srv.got.rfind("registration code is ") + 21, 6);
              CHECK(!a.isSetUp()); CHECK(r.verify(code3) == MfaStatus::Ok && !a.isSetUp());                                                                                                      // accepted, but still nothing until complete()
              auto done = r.complete(); CHECK(done.ok && a.isSetUp() && done.backupCodes.size() == 8);
              CHECK(a.loginPassword(in.password).status == LoginStatus::PasswordOk && (a.setDevMode(false), a.otpMode() == "gmail") && a.email() == "typed@gmail.com" && a.senderSource() == "project" && a.senderAddress() == "project@gmail.com");   // later codes go to the same address
              bool leak = false; for (auto& en : a.audit()->all()) if (en.details.find(APP) != std::string::npos || en.details.find(code) != std::string::npos || en.details.find(code3) != std::string::npos || en.details.find(in.password) != std::string::npos) leak = true; CHECK(!leak);
              CHECK(srv.got.find(APP) == std::string::npos); a.logout(); }
            { // a failed send: one clear line, no try used, no resend wait; the sender password is not in the message
              AuthService a(fresh("reg_fail"), kp, clk, nullptr); RegistrationService r(a, clk, false, nullptr); r.setSenderDir(sd);
              r.setMailer([&](const SmtpConfig&, const std::string&, const std::string&, const std::string&) { MailResult m; m.ok = false; m.kind = MailFailure::Unreachable; m.detail = "curl 6: could not resolve smtp.gmail.com " + APP; return m; });
              auto b = r.begin(in); MailResult m = b.job.send(); std::string err; CHECK(!r.finishSend(b.job, m, &err) && err == "No internet connection" && err.find(APP) == std::string::npos && r.resendIn() == 0 && r.triesLeft() == 0); CHECK(r.resend().ok && !a.isSetUp());
              r.setMailer([&](const SmtpConfig&, const std::string&, const std::string&, const std::string&) { MailResult m2; m2.ok = false; m2.kind = MailFailure::LoginDenied; m2.detail = "535 " + APP; return m2; });
              auto b2 = r.resend(); MailResult m2 = b2.job.send(); CHECK(!r.finishSend(b2.job, m2, &err) && err.find("The e-mail could not be sent: ") == 0 && err.find(APP) == std::string::npos && err.find("535") == std::string::npos && r.resendIn() == 0); }
            { // dev mode: the code is printed (sink), nothing is e-mailed, it works as before
              std::string devCode; AuthService a(fresh("reg_dev"), kp, clk, nullptr); RegistrationService r(a, clk, true, [&](const std::string& to, const std::string& c) { devCode = c; (void)to; });
              auto b = r.begin(in); CHECK(b.ok && !b.job.needsSend && devCode.size() == 6 && !a.isSetUp()); CHECK(r.verify(devCode) == MfaStatus::Ok && r.complete().ok && a.isSetUp() && !std::ifstream(fresh("reg_dev") + "/sender.conf").good()); }
            { // the sender file belongs to the machine: Reset organization does not read it into the database, wipe it or change it
              std::string otp; AuthService a(fresh("reg_reset"), kp, clk, [&](const std::string&, const std::string& o) { otp = o; }); SetupInput i2 = in; i2.otpMode = "dev"; CHECK(a.setup(i2).ok);
              const std::string before = readAll(sd + "/sender.conf") + readAll(sd + "/sender.key"); a.setSenderDir(sd);
              CHECK(a.loginPassword(in.password).status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(otp) == MfaStatus::Ok); CHECK(a.getSetting("smtp_user").empty() && a.getSetting("smtp_pass").empty());      // nothing copied into the database
              a.issueOtp(); std::string err; CHECK(a.resetOrganization(in.password, "Reg Co", otp, &err)); CHECK(readAll(sd + "/sender.conf") + readAll(sd + "/sender.key") == before && modeOf(sd + "/sender.conf") == 0600 && a.senderSource() == "project" && a.getSetting("smtp_pass").empty()); a.logout();
              AuthService b(fresh("reg_after_reset"), kp, clk, nullptr); RegistrationService r(b, clk, false, nullptr); r.setSenderDir(sd); CHECK(r.begin(in).ok); }                     // the next registration works with the same sender and no new setup
        }
        {   // ======================= NEXT_TASK_11 Part 1: change password and change admin name (two steps, real SQLCipher database, no network) =======================
            const std::string PW = "t7#Vq9!kLm2z", NEWPW = "Zx9$mQ4#pLw7", NAME = "boss";
            auto readAll = [](const std::string& f) { std::ifstream i(f, std::ios::binary); std::stringstream ss; ss << i.rdbuf(); return ss.str(); };
            auto exists = [](const std::string& f) { struct stat st; return stat(f.c_str(), &st) == 0; };
            std::string code; int sent = 0; NOW = 23000000;
            auto mk = [&](const std::string& d) { auto a = std::make_unique<AuthService>(d, kp, clk, [&](const std::string&, const std::string& c) { code = c; sent++; });
                SetupInput in; in.company = "Chg Co"; in.username = NAME; in.email = "boss@gmail.com"; in.password = in.confirm = PW; in.maxUsers = 5; CHECK(a->setup(in).ok); return a; };
            auto login = [&](AuthService& a, const std::string& pw) { auto r = a.loginPassword(pw); if (r.status != LoginStatus::PasswordOk) return false; a.issueOtp(); return a.verifyOtp(code) == MfaStatus::Ok; };
            auto rows = [](AuthService& a) { std::string r; sqlite3_stmt* st; sqlite3_prepare_v2(a.db().handle(), "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name", -1, &st, nullptr); std::vector<std::string> t; while (sqlite3_step(st) == SQLITE_ROW) t.push_back((const char*)sqlite3_column_text(st, 0)); sqlite3_finalize(st);
                for (auto& n : t) { if (n == "backup_codes" || n == "audit_log") continue; sqlite3_stmt* q; sqlite3_prepare_v2(a.db().handle(), ("SELECT COUNT(*) FROM \"" + n + "\"").c_str(), -1, &q, nullptr); sqlite3_step(q); r += n + "=" + std::to_string(sqlite3_column_int64(q, 0)) + ";"; sqlite3_finalize(q); } return r; };
            { // ---- step 1 refusals: nothing changes, no code is sent
              auto a = mk(dir + "/chg1"); CHECK(login(*a, PW)); sent = 0; const std::string rows0 = rows(*a);
              CHECK(!a->startPasswordChange(PW, NEWPW, "other").ok && !a->startPasswordChange(PW, "short", "short").ok && !a->startPasswordChange(PW, PW, PW).ok);
              CHECK(!a->changePending());
              CHECK(!a->startPasswordChange(PW, "Short1!", "Short1!").ok && !a->startPasswordChange(PW, "alllowercase1!x", "alllowercase1!x").ok && !a->startPasswordChange(PW, "Boss-pass1!xyz", "Boss-pass1!xyz").ok);
              CHECK(!a->changePending());
              { auto r = a->startPasswordChange(PW, NEWPW, "mismatch"); CHECK(!r.ok && r.error.find("do not match") != std::string::npos); }
              { auto r = a->startPasswordChange(PW, PW, PW); CHECK(!r.ok && r.error.find("different") != std::string::npos); }
              { auto r = a->startPasswordChange("Wrong-pass1!", NEWPW, NEWPW); CHECK(!r.ok && r.failuresLeft == 2 && !a->changePending()); }
              { auto r = a->startAdminRename("Wrong-pass1!", "newboss"); CHECK(!r.ok && r.failuresLeft == 1); }
              { auto r = a->startPasswordChange("Wrong-pass1!", NEWPW, NEWPW); CHECK(!r.ok && r.locked && r.lockSeconds > 0); }                                       // the same 3-strikes lockout as login
              { auto r = a->startPasswordChange(PW, NEWPW, NEWPW); CHECK(!r.ok && r.locked && !a->changePending()); }                                              // even the right password is refused while locked
              CHECK(sent == 0 && rows(*a) == rows0); a->logout(); NOW += 301; CHECK(login(*a, PW)); }                                                              // old password still works after the lock
            { // ---- code step: wrong, expired, 3 wrong: nothing changes; resend wait 30 s then doubling
              auto a = mk(dir + "/chg2"); CHECK(login(*a, PW)); const std::string rows0 = rows(*a);
              CHECK(a->startPasswordChange(PW, NEWPW, NEWPW).ok && a->changePending()); sent = 0; auto j = a->beginChangeCode(); CHECK(j.ok && !j.needsSend && sent == 1 && code.size() == 6 && a->changeResendIn() == 30);
              { auto j2 = a->beginChangeCode(); CHECK(!j2.ok && j2.error.find("Wait") != std::string::npos && sent == 1); }
              std::string wrong = code == "000000" ? "111111" : "000000"; AuthService::ChangeResult res;
              CHECK(a->verifyChangeCode(wrong, &res) == MfaStatus::Wrong && a->changeTriesLeft() == 2 && !res.ok); CHECK(a->verifyChangeCode(wrong, &res) == MfaStatus::Wrong); CHECK(a->verifyChangeCode(wrong, &res) == MfaStatus::TooMany && !res.ok);
              CHECK(a->verifyChangeCode(code, &res) == MfaStatus::NoneIssued);                                                                                     // the code is dead after 3 wrong
              NOW += 31; CHECK(a->beginChangeCode().ok && a->changeResendIn() == 60);                                                                              // 30 s, then doubling
              NOW += 301; CHECK(a->verifyChangeCode(code, &res) == MfaStatus::Expired && !res.ok);
              CHECK(rows(*a) == rows0); a->logout(); CHECK(login(*a, PW) && !login(*a, NEWPW)); }
            { // ---- success: the data is intact, the new password opens it, the old one does not
              auto a = mk(dir + "/chg3"); CHECK(login(*a, PW)); { OrgService org(a->db(), *a->audit(), clk, NAME); CHECK(org.addUser("Sara", "10.0.9.11", "IT").ok && org.addUser("Omar", "10.0.9.12", "IT").ok); a->audit()->append(NAME, "marker", "before"); }
              const std::string rows0 = rows(*a); const size_t audit0 = a->audit()->all().size();
              CHECK(a->startPasswordChange(PW, NEWPW, NEWPW).ok); a->beginChangeCode(); AuthService::ChangeResult res; CHECK(a->verifyChangeCode(code, &res) == MfaStatus::Ok && res.ok && res.newCodes.size() == 8 && !a->changePending());
              CHECK(rows(*a) == rows0 && a->audit()->verify().ok() && a->audit()->all().size() == audit0 + 2 && a->audit()->all().back().action == "password_changed");
              { OrgService org(a->db(), *a->audit(), clk, NAME); CHECK(org.users().all().size() == 2 && org.addUser("Late", "10.0.9.13", "IT").ok); }                    // the open session keeps working on the re-keyed database
              a->logout(); CHECK(!exists(dir + "/chg3/cyberchowki.db.new") && !exists(dir + "/chg3/cyberchowki.db.old") && !exists(dir + "/chg3/master.salt.new") && !exists(dir + "/chg3/audit.checkpoint.new"));
              CHECK(a->loginPassword(PW).status == LoginStatus::BadPassword); CHECK(login(*a, NEWPW) && a->audit()->verify().ok() && a->db().isOpen());
              { OrgService org(a->db(), *a->audit(), clk, NAME); CHECK(org.users().all().size() == 3); }
              a->logout();
              // a backup code from the NEW set works; one from the old set does not (they are replaced)
              CHECK(a->loginPassword(NEWPW).status == LoginStatus::PasswordOk && a->verifyBackupCode(res.newCodes[0]) && a->audit()->verify().ok()); a->logout(); }
            for (const char* stage : {"after-export", "after-verify", "before-swap"}) {   // ---- a failure in the middle of the re-key: the old password still works, the data is intact
              auto a = mk(dir + "/chg4_" + stage); CHECK(login(*a, PW)); { OrgService org(a->db(), *a->audit(), clk, NAME); CHECK(org.addUser("Keep", "10.0.9.21", "IT").ok); } const std::string rows0 = rows(*a);
              a->setFailPointForTests(stage); CHECK(a->startPasswordChange(PW, NEWPW, NEWPW).ok); a->beginChangeCode(); AuthService::ChangeResult res; CHECK(a->verifyChangeCode(code, &res) == MfaStatus::Ok && !res.ok && !res.error.empty() && res.error.find("old password still works") != std::string::npos);
              CHECK(rows(*a) == rows0 && a->audit()->verify().ok()); a->logout(); const std::string d = dir + "/chg4_" + stage;
              CHECK(!exists(d + "/cyberchowki.db.new") && !exists(d + "/master.salt.new") && !exists(d + "/audit.checkpoint.new")); CHECK(a->loginPassword(NEWPW).status == LoginStatus::BadPassword); CHECK(login(*a, PW) && rows(*a) == rows0 && a->audit()->verify().ok()); a->logout(); }
            { // ---- a stop between the renames (crash): the next sign-in with the NEW password finishes the change
              const std::string d = dir + "/chg5"; { auto a = mk(d); CHECK(login(*a, PW)); { OrgService org(a->db(), *a->audit(), clk, NAME); CHECK(org.addUser("Keep", "10.0.9.31", "IT").ok); }
                a->setFailPointForTests("after-db-rename"); CHECK(a->startPasswordChange(PW, NEWPW, NEWPW).ok); a->beginChangeCode(); AuthService::ChangeResult res; CHECK(a->verifyChangeCode(code, &res) == MfaStatus::Ok && !res.ok); }
              AuthService b(d, kp, clk, [&](const std::string&, const std::string& c) { code = c; }); CHECK(b.loginPassword(NEWPW).status == LoginStatus::PasswordOk && !exists(d + "/master.salt.new") && !exists(d + "/audit.checkpoint.new")); b.issueOtp(); CHECK(b.verifyOtp(code) == MfaStatus::Ok && b.audit()->verify().ok());
              { OrgService org(b.db(), *b.audit(), clk, NAME); CHECK(org.users().all().size() == 1); } b.logout(); CHECK(b.loginPassword(PW).status == LoginStatus::BadPassword); }
            { // ---- change admin name
              auto a = mk(dir + "/chg6"); CHECK(login(*a, PW)); OrgService org(a->db(), *a->audit(), clk, NAME); CHECK(org.addUser("Sara", "10.0.9.41", "IT").ok); const size_t audit0 = a->audit()->all().size(); const std::string rows0 = rows(*a); sent = 0;
              for (const char* bad : {"ab", "a b", "bad/name", "this_name_is_way_too_long_for_the_rule_xx", "boss", "näme"}) CHECK(!a->startAdminRename(PW, bad).ok && !a->changePending());
              CHECK(sent == 0 && a->username() == NAME); CHECK(a->startAdminRename(PW, "chief.admin_2x").ok); a->beginChangeCode(); AuthService::ChangeResult res;
              CHECK(a->verifyChangeCode(code == "000000" ? "111111" : "000000", &res) == MfaStatus::Wrong && a->username() == NAME);                                       // wrong code: nothing changed
              CHECK(a->verifyChangeCode(code, &res) == MfaStatus::Ok && res.ok && a->username() == "chief.admin_2x" && rows(*a) == rows0);
              org.setActor(a->username()); CHECK(org.addUser("Omar", "10.0.9.42", "IT").ok);
              { auto es = a->audit()->all(); CHECK(es.size() > audit0 && a->audit()->verify().ok()); bool renamed = false, oldKept = false, newUsed = false; for (auto& e : es) { if (e.action == "admin_renamed" && e.details.find("boss") != std::string::npos && e.details.find("chief.admin_2x") != std::string::npos) renamed = true; if (e.actor == NAME && e.action == "setup_complete") oldKept = true; if (e.actor == "chief.admin_2x" && e.action != "admin_renamed") newUsed = true; } CHECK(renamed && oldKept && newUsed); }   // old entries keep the old name (the chain would break), new ones use the new name
              a->logout(); CHECK(login(*a, PW) && a->username() == "chief.admin_2x" && a->audit()->verify().ok()); }
            { // ---- no password and no code in any log or audit text; the notice mail goes to the admin address
              auto a = mk(dir + "/chg7"); a->setMailer([&](const SmtpConfig&, const std::string&, const std::string&, const std::string&) { MailResult m; m.ok = true; return m; }); CHECK(login(*a, PW));
              std::string codes; CHECK(a->startPasswordChange(PW, NEWPW, NEWPW).ok); a->beginChangeCode(); codes += code; AuthService::ChangeResult res; CHECK(a->verifyChangeCode(code, &res) == MfaStatus::Ok && res.ok);
              CHECK(a->startAdminRename(NEWPW, "noleak_name").ok); a->beginChangeCode(); codes += code; CHECK(a->verifyChangeCode(code, &res) == MfaStatus::Ok && res.ok);
              a->setDevMode(false); { std::string e2; a->setSenderDir(dir + "/chg7_sender"); CHECK(writeSenderFile(dir + "/chg7_sender", {"p@gmail.com", "apppassapppass12"}, &e2)); auto n = a->beginNotice("s", "b"); CHECK(n.needsSend && n.to == "boss@gmail.com"); a->finishNotice(n, n.send()); }
              bool leak = false; for (auto& e : a->audit()->all()) for (const std::string& secret : {PW, NEWPW, std::string("apppassapppass12")}) if (e.details.find(secret) != std::string::npos || e.action.find(secret) != std::string::npos) leak = true;
              for (auto& e : a->audit()->all()) for (size_t i = 0; i + 6 <= codes.size(); i += 6) if (e.details.find(codes.substr(i, 6)) != std::string::npos) leak = true; CHECK(!leak);
              bool notice = false; for (auto& e : a->audit()->all()) if (e.action == "notice_sent") notice = true; CHECK(notice); }
        }
        // closed port: refused at once, classified as "could not reach", plain text has no technical words, the password is not in the detail
        { SmtpConfig c; c.host = "127.0.0.1"; c.port = 1; c.user = "me@gmail.com"; c.password = "sekrit-app-pass"; c.insecureForTests = true; c.timeoutSeconds = 5;
          MailResult r = sendMailEx(c, "x@y.pk", "s", "b"); CHECK(!r.ok && r.kind == MailFailure::Unreachable && !r.detail.empty() && r.detail.find("sekrit") == std::string::npos);
          std::string p = plainMailMessage(r.kind); CHECK(p == "Could not reach Gmail. Check the internet connection, or use a backup code." && p.find("Operation") == std::string::npos && p.find("curl") == std::string::npos); }
        // unreachable host (TEST-NET-1 is never routed): the connect timeout is honoured, quickly and without freezing for the full transfer time
        { SmtpConfig c; c.host = "192.0.2.1"; c.port = 25; c.user = "me@gmail.com"; c.password = "sekrit-app-pass"; c.insecureForTests = true; c.connectTimeoutSeconds = 2; c.timeoutSeconds = 20;
          auto t0 = std::chrono::steady_clock::now(); MailResult r = sendMailEx(c, "x@y.pk", "s", "b"); double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
          CHECK(!r.ok && r.kind == MailFailure::Unreachable && secs < 6.0); }
        // IPv6-only answer: a server that listens only on ::1. With the default (IPv4 only) the send fails as "could not reach" at once; with IPv6 allowed it works.
        { FakeSmtp v6(true); addrinfo hints{}, *res = nullptr; hints.ai_socktype = SOCK_STREAM; const bool haveName = getaddrinfo("ip6-localhost", nullptr, &hints, &res) == 0; bool onlyV6 = haveName; for (auto* q = res; q; q = q->ai_next) if (q->ai_family == AF_INET) onlyV6 = false; if (res) freeaddrinfo(res);
          if (v6.fd >= 0 && onlyV6) { SmtpConfig c; c.host = "ip6-localhost"; c.port = v6.port; c.from = "console@k.pk"; c.insecureForTests = true; c.timeoutSeconds = 8; c.connectTimeoutSeconds = 3; CHECK(c.ipv4Only);
            MailResult a = sendMailEx(c, "x@y.pk", "s", "b"); CHECK(!a.ok && a.kind == MailFailure::Unreachable && v6.accepted == 0);          // never even tried IPv6
            c.ipv4Only = false; MailResult b = sendMailEx(c, "x@y.pk", "s", "b"); CHECK(b.ok && v6.accepted == 1); } else printf("  (no IPv6-only host name here: IPv6-only test skipped)\n"); }
        // curl codes map to the right plain messages
        CHECK(classifyCurlCode(28) == MailFailure::Unreachable && classifyCurlCode(6) == MailFailure::Unreachable && classifyCurlCode(7) == MailFailure::Unreachable && classifyCurlCode(35) == MailFailure::TlsProblem && classifyCurlCode(60) == MailFailure::TlsProblem && classifyCurlCode(67) == MailFailure::LoginDenied);
        CHECK(plainMailMessage(MailFailure::LoginDenied).find("app password") != std::string::npos && plainMailMessage(MailFailure::TlsProblem).find("date and time") != std::string::npos && plainMailMessage(MailFailure::None).empty());
        // the real defaults protect the Gmail path: IPv4 only, 10 s connect, 20 s total
        { SmtpConfig d; CHECK(d.ipv4Only && d.connectTimeoutSeconds == 10 && d.timeoutSeconds == 20 && d.host == "smtp.gmail.com" && d.port == 465 && !d.insecureForTests); }
    }

    {   // ======================= NEXT_TASK_6B step 1: tamper editor (multi-row, every column, changed #) and restore =======================
        std::string d12 = dir + "/demo"; NOW = 13000000; std::string last; const std::string PW = "t7#Vq9!kLm2z";
        AuthService a(d12, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = PW; in.maxUsers = 8; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword(PW).status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        { OrgService org(a.db(), *a.audit(), clk, "boss"); for (int i = 0; i < 6; i++) { NOW += 60; org.addUser("D" + std::to_string(i), "10.0.2." + std::to_string(10 + i), "IT"); } }
        AuditDemo demo(a); std::string err; auto snap = [&] { return a.audit()->all(); };
        auto rowOf = [&](long long id) { for (auto& e : snap()) if (e.id == id) return e; return AuditEntry(); };
        auto sameRow = [&](const AuditEntry& x, const AuditEntry& y) { return x.id == y.id && x.ts == y.ts && x.actor == y.actor && x.action == y.action && x.details == y.details && x.prevHash == y.prevHash && x.hash == y.hash; };
        auto edit = [&](long long id, int col, const std::string& v) { AuditEdit e; e.originalId = id; e.values = rowOf(id); if (col == 0) e.values.id = atoll(v.c_str()); if (col == 1) e.values.ts = v; if (col == 2) e.values.actor = v; if (col == 3) e.values.action = v; if (col == 4) e.values.details = v; if (col == 5) e.values.hash = v; return e; };
        auto restoredExactly = [&](const std::vector<AuditEntry>& before) { auto now = snap(); for (auto& e : before) { bool found = false; for (auto& n : now) if (n.id == e.id && sameRow(n, e)) found = true; if (!found && e.action != "audit_demo_refused" && e.action != "audit_restore_refused") return false; } return true; };
        auto before0 = snap(); CHECK(before0.size() > 12 && verifyChain(*a.audit()).ok() && !demo.hasBackup());
        // gate: wrong password refused and recorded; nothing changes
        { size_t n = snap().size(); CHECK(!demo.authorize("wrong password", &err) && err == "Wrong password" && snap().back().action == "audit_demo_refused" && snap().size() == n + 1);
          CHECK(!demo.simulateTamper("wrong password", {edit(5, 4, "x")}, &err) && !demo.hasBackup() && rowOf(5).details == before0[4].details); CHECK(demo.authorize(PW, &err)); }
        // restore without a backup / nothing-changed edits / bad values are refused and change nothing
        { CHECK(!demo.restore(PW, &err) && err.find("nothing to restore") != std::string::npos);
          size_t n = snap().size(); CHECK(!demo.simulateTamper(PW, {edit(5, 4, rowOf(5).details)}, &err) && err == "No changes were made" && snap().size() == n && !demo.hasBackup());                  // unchanged row = no change
          CHECK(!demo.simulateTamper(PW, {edit(5, 0, "0")}, &err) && !demo.hasBackup()); CHECK(!demo.simulateTamper(PW, {edit(5, 0, "-4")}, &err) && !demo.hasBackup()); CHECK(!demo.simulateTamper(PW, {edit(5, 0, "7")}, &err) && err.find("already used") != std::string::npos && !demo.hasBackup());
          CHECK(!demo.simulateTamper(PW, {edit(5, 0, "40"), edit(6, 0, "40")}, &err) && err.find("same") == std::string::npos && !demo.hasBackup());                                                      // two rows cannot get one number
          CHECK(!demo.simulateTamper(PW, {edit(99999, 4, "x")}, &err) && err.find("does not exist") != std::string::npos); CHECK(!demo.simulateTamper(PW, {edit(5, 1, "")}, &err));
          CHECK(verifyChain(*a.audit()).ok()); before0 = snap(); }
        // one cell of EACH column, one round per column: verify flags it, restore returns the exact original
        struct Case { int col; const char* name; std::string value; };
        for (const Case& c : {Case{1, "time", "2001-01-01T00:00:00Z"}, Case{2, "actor", "mallory"}, Case{3, "action", "login_success"}, Case{4, "details", "tampered by hand"}, Case{5, "hash", std::string(64, 'e')}}) {
            const long long R = 6; auto before = snap(); CHECK(demo.simulateTamper(PW, {edit(R, c.col, c.value)}, &err));
            ChainReport v = verifyChain(*a.audit()); CHECK(!v.ok()); CHECK(v.core.badHash == std::vector<long long>{R});                                                                         // exactly that entry has a bad hash
            CHECK(v.red() == std::vector<long long>{R} && v.idGaps.empty() && !v.core.truncated && !v.core.checkpointInvalid);
            if (c.col == 5) CHECK(v.core.brokenLinks == std::vector<long long>{R + 1}); else CHECK(v.core.brokenLinks.empty());                                                              // an edited hash also breaks the link of the next entry
            auto b = describeChain(v); CHECK(!b.ok && b.headline == "AUDIT CHAIN BROKEN" && b.summary.find("First problem: entry #6") != std::string::npos && b.detail.find("#6") != std::string::npos);
            CHECK(c.col == 5 ? b.summary.find("2 entries flagged") != std::string::npos : b.summary.find("1 entry flagged") != std::string::npos);
            { bool f = false; for (auto& e : snap()) if (e.action == "audit_demo" && e.details == "DEMO: tampering simulated on 1 entry (#6)") f = true; CHECK(f); }
            CHECK(demo.hasBackup() && demo.backedUpIds() == std::vector<long long>{R});
            for (auto& e : before) if (e.id != R) CHECK(sameRow(rowOf(e.id), e));                                                                                                           // every other row is untouched
            CHECK(demo.restore(PW, &err)); CHECK(!demo.hasBackup() && verifyChain(*a.audit()).ok() && restoredExactly(before));
            CHECK(snap().back().action == "audit_restore" && snap().back().details == "restored 1 entry after simulated tampering");
            before0 = snap();
        }
        // changing the NUMBER (#): the chain reports it, nothing crashes, restore fixes it
        { auto before = snap(); CHECK(demo.simulateTamper(PW, {edit(8, 0, "80")}, &err)); ChainReport v = verifyChain(*a.audit()); CHECK(!v.ok() && !v.idGaps.empty());
          auto red = v.red(); CHECK(std::find(red.begin(), red.end(), 80) != red.end());                                                                                                        // the edited entry is flagged
          CHECK(!v.core.brokenLinks.empty() || !v.idGaps.empty()); CHECK(describeChain(v).detail.find("out of sequence") != std::string::npos);
          CHECK(demo.numberChangeActive());
          CHECK(!demo.simulateTamper(PW, {edit(9, 4, "more")}, &err) && err.find("Restore log first") != std::string::npos);                                                              // no new round while a number is still changed
          CHECK(demo.restore(PW, &err) && verifyChain(*a.audit()).ok() && restoredExactly(before) && rowOf(8).id == 8 && rowOf(80).id == 0 && !demo.numberChangeActive()); before0 = snap(); }
        { long long nxt = snap().back().id + 1; CHECK(!demo.simulateTamper(PW, {edit(8, 0, std::to_string(nxt))}, &err) && err.find("reserved") != std::string::npos && !demo.hasBackup()); }
        // changing the number of the LAST entry (no hash covers it): the next normal entry shows the gap
        { long long L = snap().back().id; auto before = snap(); CHECK(demo.simulateTamper(PW, {edit(L, 0, std::to_string(L + 5))}, &err)); ChainReport v = verifyChain(*a.audit()); CHECK(!v.ok() && !v.idGaps.empty());
          CHECK(demo.restore(PW, &err) && verifyChain(*a.audit()).ok() && restoredExactly(before)); before0 = snap(); }
        // two rows at once (and a swap of numbers): all flagged, banner names the first and the count
        { auto before = snap(); CHECK(demo.simulateTamper(PW, {edit(9, 4, "first edit"), edit(11, 2, "second edit")}, &err)); ChainReport v = verifyChain(*a.audit()); CHECK(v.red() == (std::vector<long long>{9, 11}) && v.core.brokenLinks.empty());
          auto b = describeChain(v); CHECK(b.summary == "First problem: entry #9. 2 entries flagged." && b.detail.find("#9") != std::string::npos && b.detail.find("#11") != std::string::npos);
          { bool f = false; for (auto& e : snap()) if (e.details == "DEMO: tampering simulated on 2 entries (#9, #11)") f = true; CHECK(f && demo.backedUpIds() == (std::vector<long long>{9, 11})); }
          // a second round on an already edited row never overwrites its saved original, and numbers can be swapped
          CHECK(demo.simulateTamper(PW, {edit(9, 4, "edited AGAIN"), edit(12, 4, "third")}, &err) && demo.backedUpIds() == (std::vector<long long>{9, 11, 12}));
          CHECK(demo.simulateTamper(PW, {edit(13, 0, "14"), edit(14, 0, "13")}, &err)); CHECK(!verifyChain(*a.audit()).ok());
          // a forged backup row is refused and nothing is restored
          std::string orig12; for (auto& e : before) if (e.id == 12) orig12 = e.details;
          CHECK(sqlite3_exec(a.db().handle(), "UPDATE audit_demo_backup SET details='forged' WHERE entry_id=12", nullptr, nullptr, nullptr) == SQLITE_OK); { size_t n = snap().size(); CHECK(!demo.restore(PW, &err) && err.find("do not fit the chain") != std::string::npos && demo.hasBackup() && !verifyChain(*a.audit()).ok());  CHECK(snap().size() == n + 1 && snap().back().action == "audit_restore_refused"); }
          { sqlite3_stmt* st; sqlite3_prepare_v2(a.db().handle(), "UPDATE audit_demo_backup SET details=? WHERE entry_id=12", -1, &st, nullptr); sqlite3_bind_text(st, 1, orig12.c_str(), -1, SQLITE_TRANSIENT); sqlite3_step(st); sqlite3_finalize(st); }
          CHECK(!demo.restore("wrong password", &err) && err == "Wrong password" && demo.hasBackup());
          CHECK(demo.restore(PW, &err)); CHECK(!demo.hasBackup() && verifyChain(*a.audit()).ok() && restoredExactly(before)); CHECK(snap().back().details == "restored 5 entries after simulated tampering" || snap().back().details.find("entries after simulated tampering") != std::string::npos);
          CHECK(!demo.restore(PW, &err) && err.find("nothing to restore") != std::string::npos); }
        // legacy: a backup table made by the first version of the demo (no edited_id column) still works
        { sqlite3_exec(a.db().handle(), "DROP TABLE audit_demo_backup", nullptr, nullptr, nullptr); sqlite3_exec(a.db().handle(), "CREATE TABLE audit_demo_backup(entry_id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, saved_at TEXT NOT NULL)", nullptr, nullptr, nullptr);
          auto row = rowOf(7); sqlite3_stmt* st; sqlite3_prepare_v2(a.db().handle(), "INSERT INTO audit_demo_backup VALUES(7,?,?,?,?,?,?,'t')", -1, &st, nullptr); const std::string* f[] = {&row.ts, &row.actor, &row.action, &row.details, &row.prevHash, &row.hash}; for (int i = 0; i < 6; i++) sqlite3_bind_text(st, i + 1, f[i]->c_str(), -1, SQLITE_TRANSIENT); sqlite3_step(st); sqlite3_finalize(st);
          CHECK(demo.hasBackup()); CHECK(demo.restore(PW, &err)); CHECK(!demo.hasBackup() && verifyChain(*a.audit()).ok()); }
        // after all this the log is still protected against truncation
        { CHECK(sqlite3_exec(a.db().handle(), ("DELETE FROM audit_log WHERE id=" + std::to_string(snap().back().id)).c_str(), nullptr, nullptr, nullptr) == SQLITE_OK); auto v = verifyChain(*a.audit()); CHECK(!v.ok() && v.core.truncated); }
        a.logout();
    }
    {   // ======================= NEXT_TASK_6 step 3: reports folder =======================
        std::string base = dir + "/rep3"; mkdir(base.c_str(), 0755); std::string proj = base + "/cyberchowki", bin = proj + "/build", home = base + "/home"; mkdir(proj.c_str(), 0755); mkdir(bin.c_str(), 0755); mkdir(home.c_str(), 0755);
        auto modeOf2 = [](const std::string& p) { struct stat st; return stat(p.c_str(), &st) == 0 ? (int)(st.st_mode & 0777) : -1; };
        // the folder is <parent of the binary folder>/reports, created 0700
        CHECK(defaultReportsDir(bin, home) == proj + "/reports" && modeOf2(proj + "/reports") == 0700);
        CHECK(defaultReportsDir(bin + "/", home) == proj + "/reports");                                                          // trailing slash is fine
        chmod((proj + "/reports").c_str(), 0755); CHECK(defaultReportsDir(bin, home) == proj + "/reports" && modeOf2(proj + "/reports") == 0700);   // a looser existing folder of ours is tightened
        { std::string f = proj + "/reports/keep.txt"; writeSecretFile(f, "x"); CHECK(defaultReportsDir(bin, home) == proj + "/reports" && modeOf2(f) == 0600); }   // existing files are left alone
        // fallback to ~/Documents when the project folder cannot be written to
        if (geteuid() != 0) { std::string ro = base + "/readonly"; mkdir(ro.c_str(), 0755); std::string rbin = ro + "/build"; mkdir(rbin.c_str(), 0755); chmod(ro.c_str(), 0555);
            std::string got = defaultReportsDir(rbin, home); CHECK(got == home + "/Documents" && modeOf2(home + "/Documents") == 0700); chmod(ro.c_str(), 0755);
            std::string docs = home + "/Documents"; chmod(docs.c_str(), 0555); chmod(ro.c_str(), 0555); CHECK(defaultReportsDir(rbin, home) == ""); chmod(docs.c_str(), 0755); chmod(ro.c_str(), 0755); }   // neither works: "" so the admin picks a folder
        CHECK(defaultReportsDir("/", "") == "" || true);                                                                         // degenerate input does not crash
        // file names
        CHECK(reportFileName("CC-2026-0007") == "CC-2026-0007.pdf" && reportFileName("CC-2026-12345") == "CC-2026-12345.pdf" && validReportNumber("CC-2026-0001") && !validReportNumber("CC-26-0001") && !validReportNumber("CC-2026-1") && !validReportNumber("../CC-2026-0001"));
        CHECK(reportFileName("../../etc/passwd") == "______etc_passwd.pdf" && reportFileName("a/b").find('/') == std::string::npos && reportFileName("..") == "__.pdf" && reportFileName("") == "report.pdf" && reportFileName("x.pdf") == "x_pdf.pdf");
    }

    {   // ======================= NEXT_TASK_6B step 5: folder and file access per group =======================
        // ---- names
        CHECK(linuxGroupFor("Sales") == "cc_sales" && linuxGroupFor("Sales Team") == "cc_sales_team" && linuxGroupFor("  HR  ") == "cc_hr" && linuxGroupFor("R&D / Lab!") == "cc_r_d_lab" && linuxGroupFor("ÄÖ") == "" && linuxGroupFor("") == "" && linuxGroupFor("!!!") == "");
        CHECK(linuxGroupFor("a very long group name that goes on and on").size() <= 24 && linuxGroupFor("a very long group name that goes on and on").compare(0, 3, "cc_") == 0 && validLinuxGroup(linuxGroupFor("a very long group name that goes on and on")));
        CHECK(validLinuxGroup("cc_sales") && !validLinuxGroup("sales") && !validLinuxGroup("cc_") && !validLinuxGroup("cc_Sales") && !validLinuxGroup("cc_sales-x") && !validLinuxGroup("cc_aaaaaaaaaaaaaaaaaaaaaa") && validLinuxGroup("cc_aaaaaaaaaaaaaaaaaaaaa"));
        CHECK(defaultPcUser("Sara Khan") == "sara" && defaultPcUser("  Omar  Ali") == "omar" && defaultPcUser("Bilal-Raza") == "bilal-raza" && defaultPcUser("7up") == "u7up" && defaultPcUser("Zoë") == "zo" && defaultPcUser("") == "" && defaultPcUser("!!!") == "" && defaultPcUser("Recursive") == "");
        CHECK(validPcUser("sara") && validPcUser("_svc") && validPcUser("sara_k-2") && !validPcUser("") && !validPcUser("Sara") && !validPcUser("1sara") && !validPcUser("sara;id") && !validPcUser("member") && !validPcUser(std::string(33, 'a')));
        { UserRow u; u.name = "Sara Khan"; CHECK(effectivePcUser(u) == "sara"); u.pcUser = "skhan"; CHECK(effectivePcUser(u) == "skhan"); u.pcUser = "BAD NAME"; CHECK(effectivePcUser(u) == "sara"); }
        // ---- managed roots
        { std::string why; for (const char* bad : {"/", "/etc", "/etc/ssh", "/usr", "/usr/local/bin", "/bin", "/boot", "/var", "/var/lib", "/var/lib/cyberchowki-agent", "/var/lib/cyberchowki-helper", "/var/lib/cyberchowkifoo", "/home", "/home/sara", "/home/sara/Docs", "/root", "/proc", "relative/path", "/srv/a b", "/srv/x;y", "/srv/../etc", "/srv//x", "/srv/x/", ""}) CHECK(!validManagedRoot(bad, &why)); CHECK(!why.empty());
          for (const char* good : {"/srv/cyberchowki-share", "/srv/data", "/data/shares", "/opt/share", "/home/shared", "/home/shared/team"}) CHECK(validManagedRoot(good)); }
        { std::vector<std::string> rej; auto r = parseRootList("# comment\n/srv/data\n  /data/shares  \n/etc\n\n/srv/data\n/srv/cyberchowki-share\n../x\n/home/bob # trailing\n", &rej); CHECK(r == (std::vector<std::string>{"/srv/data", "/data/shares"}) && rej == (std::vector<std::string>{"/etc", "../x", "/home/bob"})); }
        { auto roots = managedRoots({"/srv/data", "/etc", "/srv/data"}); CHECK(roots == (std::vector<std::string>{"/srv/cyberchowki-share", "/srv/data"})); CHECK(pathInsideRoots("/srv/cyberchowki-share", roots) && pathInsideRoots("/srv/cyberchowki-share/a/b", roots) && pathInsideRoots("/srv/data/x", roots) && !pathInsideRoots("/srv/cyberchowki-share2", roots) && !pathInsideRoots("/srv/other", roots) && !pathInsideRoots("/etc/passwd", roots)); }
        // ---- flags and preview
        { AclFlags f; CHECK(AclFlags::parse("rw-", f) && f.r && f.w && !f.x && f.rwx() == "rw-" && f.human() == "read + write, no execute"); CHECK(AclFlags::parse("r-x", f) && f.human() == "read + execute" && AclFlags::parse("---", f) && f.human() == "no access" && AclFlags::parse("rwx", f) && f.human() == "read + write + execute" && AclFlags::parse("--x", f) && f.human() == "execute only" && AclFlags::parse("r--", f) && f.human() == "read, no execute");
          for (const char* bad : {"", "rw", "rwxx", "wr-", "RWX", "r-w", "rws", "755", "+rw"}) CHECK(!AclFlags::parse(bad, f));
          AclFlags rw; AclFlags::parse("rw-", rw); CHECK(aclPreviewText("sales", rw, "/srv/cyberchowki-share/reports", true) == "Group sales: read + write, no execute, on /srv/cyberchowki-share/reports, recursive" && aclPreviewText("sales", rw, "/srv/cyberchowki-share/reports", false) == "Group sales: read + write, no execute, on /srv/cyberchowki-share/reports"); }
        // ---- action grammar: the SAME cases as the helper's tests
        { std::ifstream f(std::string(CC_FIXTURE_DIR) + "/acl_action_cases.txt"); std::string ln; int n = 0, bad = 0; while (std::getline(f, ln)) { if (ln.empty() || ln[0] == '#') continue; n++; std::string act = ln.substr(2); for (size_t p; (p = act.find("\\n")) != std::string::npos;) act.replace(p, 2, "\n"); for (size_t p; (p = act.find("\\t")) != std::string::npos;) act.replace(p, 2, "\t");
              const bool ok = validateAclAction(act), ok2 = validateSshAction(act); if (ok != (ln[0] == 'V') || ok2 != ok) { bad++; printf("  acl case disagrees: %s\n", ln.c_str()); } } CHECK(n > 100 && bad == 0); }
        CHECK(isAclAction("acl-get /srv/x") && isAclAction("list-dir /srv/x") && isAclAction("acl-set a") && isAclAction("acl-undo c-0001") && !isAclAction("list_findings") && !isAclAction("close_port 23 tcp") && !isAclAction(""));
        CHECK(validateSshAction("list_findings") && validateSshAction("close_port 23 tcp") && !validateSshAction("acl-get /etc") && !validateSshAction("acl-getx /srv/cyberchowki-share"));
        // ---- builders
        { auto roots = managedRoots({"/srv/data"}); std::string out, err; AclFlags rw, none; AclFlags::parse("rw-", rw); AclFlags::parse("---", none);
          CHECK(aclGetAction("/srv/cyberchowki-share/reports", roots, out, &err) && out == "acl-get /srv/cyberchowki-share/reports"); CHECK(listDirAction("/srv/data", roots, out, &err) && out == "list-dir /srv/data"); CHECK(aclUndoAction("c-0007", out, &err) && out == "acl-undo c-0007" && !aclUndoAction("c-7", out, &err));
          CHECK(aclSetAction("/srv/cyberchowki-share/reports", "Sales", rw, true, "sara", roots, out, &err) && out == "acl-set /srv/cyberchowki-share/reports cc_sales rw- recursive member sara");
          CHECK(aclSetAction("/srv/cyberchowki-share/reports/q1.txt", "R&D", none, false, "", roots, out, &err) && out == "acl-set /srv/cyberchowki-share/reports/q1.txt cc_r_d ---");
          CHECK(!aclSetAction("/etc/passwd", "Sales", rw, false, "", roots, out, &err) && err.find("managed") != std::string::npos);                          // outside the roots
          CHECK(!aclSetAction("/srv/cyberchowki-share/../etc", "Sales", rw, false, "", roots, out, &err)); CHECK(!aclSetAction("/srv/cyberchowki-share/a;b", "Sales", rw, false, "", roots, out, &err));
          CHECK(!aclSetAction("/srv/cyberchowki-share", "!!!", rw, false, "", roots, out, &err) && err.find("group") != std::string::npos); CHECK(!aclSetAction("/srv/cyberchowki-share", "Sales", rw, false, "Sara", roots, out, &err) && err.find("account") != std::string::npos);
          CHECK(!aclGetAction("/srv/elsewhere", roots, out, &err) && !listDirAction("/etc", roots, out, &err)); }
        // ---- plan for a whole group: one action per PC, each with that PC's own account
        { std::vector<UserRow> us; auto mk = [&](long long id, const char* n, const char* ip, const char* g, const char* pu) { UserRow u; u.id = id; u.name = n; u.ip = ip; u.group = g; u.pcUser = pu; us.push_back(u); };
          mk(1, "Sara Khan", "10.0.0.1", "Sales", ""); mk(2, "Omar Ali", "10.0.0.2", "Sales", "oali"); mk(3, "Lina Shah", "10.0.0.3", "HR", ""); mk(4, "!!!", "10.0.0.4", "Sales", ""); AclFlags f; AclFlags::parse("r--", f); std::vector<std::string> skipped;
          auto plan = planAclForGroup(us, "Sales", "/srv/cyberchowki-share/reports", f, false, managedRoots({}), &skipped);
          CHECK(plan.size() == 2 && plan[0].userId == 1 && plan[0].action == "acl-set /srv/cyberchowki-share/reports cc_sales r-- member sara" && plan[1].userId == 2 && plan[1].action == "acl-set /srv/cyberchowki-share/reports cc_sales r-- member oali");
          CHECK(skipped.size() == 1 && skipped[0].find("!!!") == 0 && skipped[0].find("PC account") != std::string::npos);                                      // HR is not touched; a PC without a usable account is named, not guessed
          CHECK(planAclForGroup(us, "Nobody", "/srv/cyberchowki-share", f, false, managedRoots({}), nullptr).empty()); }
        // ---- strict parsing of the helper's answers
        { auto g = parseAclGet(R"({"ok":true,"path":"/srv/cyberchowki-share/reports","root":"/srv/cyberchowki-share","type":"dir","owner":"root","group":"root","mode":"770","method":"getfacl","entries":[{"kind":"user","name":"","perms":"rwx","default":false},{"kind":"group","name":"cc_sales","perms":"rw-","default":false},{"kind":"group","name":"cc_sales","perms":"r-x","default":true},{"kind":"bogus","name":"x","perms":"rwx"},{"kind":"group","name":"y","perms":"rwz"},{"kind":"other","name":"","perms":"---"}]})");
          CHECK(g.parsed && g.ok && g.type == "dir" && g.mode == "770" && g.method == "getfacl" && g.entries.size() == 4 && accessOfGroup(g, "cc_sales") == "read + write" && accessOfGroup(g, "cc_hr") == "no access");     // bad entries dropped; the default entry is not the access entry
          CHECK(!parseAclGet("not json").parsed && !parseAclGet("{}").parsed && !parseAclGet(R"({"ok":"yes"})").parsed && !parseAclGet(std::string(300000, 'x')).parsed);
          CHECK(!parseAclGet(R"({"ok":true,"type":"socket","method":"stat"})").ok && !parseAclGet(R"({"ok":true,"type":"dir","method":"evil"})").ok); CHECK(parseAclGet(R"({"ok":false,"error":"nope"})").error == "nope");
          auto d = parseListDir(R"({"ok":true,"path":"/srv/cyberchowki-share","entries":[{"name":"reports","type":"dir","size":0},{"name":"a.txt","type":"file","size":12},{"name":"bad name","type":"file"},{"name":"../x","type":"dir"},{"name":"ln","type":"link"},{"name":"x","type":"weird"},{"name":"..","type":"dir"}],"truncated":true,"skipped":3})");
          CHECK(d.parsed && d.ok && d.entries.size() == 3 && d.entries[0].name == "reports" && d.entries[1].size == 12 && d.entries[2].type == "link" && d.truncated && d.skipped == 3 + 4);                  // 4 unusable names/types dropped and counted
          CHECK(!plainEntryName("a b") && !plainEntryName("") && !plainEntryName("..") && !plainEntryName("a/b") && !plainEntryName("a;b") && plainEntryName("report-1.final_v2.txt") && !plainEntryName(std::string(101, 'a')));
          std::string many = R"({"ok":true,"entries":[)"; for (int i = 0; i < 400; i++) many += std::string(i ? "," : "") + R"({"name":"f)" + std::to_string(i) + R"(","type":"file"})"; many += "]}"; CHECK(parseListDir(many).entries.size() == 300);
          auto hr = parseHelperReply(R"({"ok":true,"change_id":"c-0003","previous":"cc_sales: no access","current":"cc_sales: read","method":"setfacl","items":4,"membership":"added","created_group":true,"note":""})");
          CHECK(hr.ok && hr.method == "setfacl" && hr.items == 4 && hr.membership == "added" && hr.createdGroup); auto hr2 = parseHelperReply(R"({"ok":true,"method":"rm -rf","membership":"x","items":-5})"); CHECK(hr2.method.empty() && hr2.membership.empty() && hr2.items == 0); }
        // ---- the service: PC account, history, undo, audit entries and reports
        { std::string d13 = dir + "/acl"; NOW = 14000000; std::string last; AuthService a(d13, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
          SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
          CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
          OrgService org(a.db(), *a.audit(), clk, "boss"); auto u1 = org.addUser("Sara Khan", "10.0.5.11", "Sales"); auto u2 = org.addUser("Omar Ali", "10.0.5.12", "HR"); CHECK(u1.ok && u2.ok); std::string err;
          { UserRow u; CHECK(org.users().find(u1.id, u) && u.pcUser.empty() && effectivePcUser(u) == "sara"); }
          CHECK(!org.setPcUser(u1.id, "Bad Name", &err) && err.find("Linux account") != std::string::npos && !org.setPcUser(u1.id, "member", &err) && !org.setPcUser(999, "x", &err));
          CHECK(org.setPcUser(u1.id, "skhan", &err)); { UserRow u; org.users().find(u1.id, u); CHECK(u.pcUser == "skhan" && effectivePcUser(u) == "skhan"); bool logged = false; for (auto& e : a.audit()->all()) if (e.action == "user_edited" && e.details.find("PC account of Sara Khan") != std::string::npos && e.details.find("skhan") != std::string::npos) logged = true; CHECK(logged); }
          CHECK(org.setPcUser(u1.id, "", &err)); { UserRow u; org.users().find(u1.id, u); CHECK(u.pcUser.empty()); }
          // a change: history of the acl card only, audit entry, report; the service card's history is not affected
          HelperReply r = parseHelperReply(R"J({"ok":true,"change_id":"c-0001","previous":"cc_sales: no access","current":"cc_sales: read+write (recursive)","method":"setfacl","items":4,"membership":"added","created_group":true,"note":""})J");
          size_t reports0 = org.reports().size(); const std::string act = "acl-set /srv/cyberchowki-share/reports cc_sales rw- recursive member sara";
          org.aclChanged(u1.id, act, r); CHECK(org.aclChanges(u1.id).size() == 1 && org.changes(u1.id).empty() && org.aclChanges(u2.id).empty());
          { auto c = org.aclChanges(u1.id)[0]; CHECK(c.changeId == "c-0001" && c.action == act && c.previous == "cc_sales: no access" && c.now == "cc_sales: read+write (recursive)" && !c.rolledBack && c.kind == "acl-set"); }
          CHECK(org.reports().size() == reports0);
          { bool logged = false; for (auto& e : a.audit()->all()) if (e.action == "acl_changed" && e.details.find("c-0001") != std::string::npos && e.details.find("cc_sales") != std::string::npos && e.details.find("PC account added") != std::string::npos) logged = true; CHECK(logged); }
          // an ordinary service change keeps its own history card
          HelperReply cp = parseHelperReply(R"({"ok":true,"change_id":"c-0002","previous":"open","current":"closed"})"); org.changeApplied(u1.id, "close_port 23 tcp", cp); CHECK(org.changes(u1.id).size() == 1 && org.changes(u1.id)[0].kind == "close_port" && org.aclChanges(u1.id).size() == 1);
          // reads: audit entry only, no report
          size_t rep1 = org.reports().size(); org.aclRead(u1.id, "list-dir /srv/cyberchowki-share"); CHECK(org.reports().size() == rep1); { bool logged = false; for (auto& e : a.audit()->all()) if (e.action == "acl_read" && e.details.find("list-dir /srv/cyberchowki-share") != std::string::npos) logged = true; CHECK(logged); }
          // undo
          HelperReply ur = parseHelperReply(R"J({"ok":true,"change_id":"c-0001","rolled_back":true,"previous":"cc_sales: read+write (recursive)","current":"cc_sales: no access","items":4,"skipped":0,"note":""})J"); size_t rep2 = org.reports().size();
          org.aclUndone(u1.id, "c-0001", ur); CHECK(org.aclChanges(u1.id)[0].rolledBack && org.reports().size() == rep2);
          { bool logged = false; for (auto& e : a.audit()->all()) if (e.action == "acl_undone" && e.details.find("c-0001") != std::string::npos && e.details.find(act) != std::string::npos) logged = true; CHECK(logged); }
          CHECK(a.audit()->verify().ok());
          // the same through PcAdmin::complete (the path the UI uses): the helper's JSON is parsed, nothing is changed on a refusal
          { PcSshStore keys(a.db(), clk); PcAdmin admin(org, keys); SshResult res; res.status = SshStatus::Ok; res.exitStatus = 0;
            res.out = R"({"ok":true,"change_id":"c-0009","previous":"cc_hr: read","current":"cc_hr: read+write","method":"setfacl","items":1,"membership":"already","created_group":false,"note":""})"; auto o = admin.complete(u2.id, "acl-set /srv/cyberchowki-share/notes.txt cc_hr rw- member omar", res);
            CHECK(o.ok && o.message.find("Done: cc_hr: read+write") == 0 && o.message.find("already in the group") != std::string::npos && org.aclChanges(u2.id).size() == 1);
            res.out = R"({"ok":false,"error":"the path is a symlink"})"; auto o2 = admin.complete(u2.id, "acl-set /srv/cyberchowki-share/notes.txt cc_hr rw-", res); CHECK(!o2.ok && o2.message.find("symlink") != std::string::npos && org.aclChanges(u2.id).size() == 1);
            res.out = R"({"ok":true,"path":"/srv/cyberchowki-share","entries":[]})"; auto o3 = admin.complete(u2.id, "list-dir /srv/cyberchowki-share", res); CHECK(o3.ok && o3.rawJson == res.out && org.aclChanges(u2.id).size() == 1);
            res.out = R"({"ok":true,"change_id":"c-0009","rolled_back":true,"previous":"cc_hr: read+write","current":"cc_hr: read","items":1,"note":""})"; auto o4 = admin.complete(u2.id, "acl-undo c-0009", res); CHECK(o4.ok && org.aclChanges(u2.id)[0].rolledBack);
            auto plan = admin.plan(u1.id, "acl-set /etc/passwd cc_sales rw-"); CHECK(!plan.ok && plan.error.find("refused") != std::string::npos); }
          // extra managed folders (Settings)
          CHECK(a.extraAclRoots().empty()); std::vector<std::string> rej; CHECK(a.setExtraAclRoots("/srv/data\n# note\n/data/shares\n", &rej, &err) && a.extraAclRoots() == (std::vector<std::string>{"/srv/data", "/data/shares"}));
          CHECK(!a.setExtraAclRoots("/srv/data\n/etc\n", &rej, &err) && err.find("/etc") != std::string::npos && rej == std::vector<std::string>{"/etc"} && a.extraAclRoots().size() == 2);          // all or nothing
          CHECK(!a.setExtraAclRoots("~/hehe", &rej, &err) && err.find("~ is not allowed, use a full path such as /srv/data") != std::string::npos);          // NEXT_TASK_26 4g: which rule failed
          CHECK(!a.setExtraAclRoots("hehe/x", &rej, &err) && err.find("~ is not allowed") != std::string::npos); CHECK(!a.setExtraAclRoots("/usr", &rej, &err) && err.find("system folders are not allowed") != std::string::npos);
          CHECK(!a.setExtraAclRoots(std::string(5000, 'a'), &rej, &err)); CHECK(a.setExtraAclRoots("", &rej, &err) && a.extraAclRoots().empty()); CHECK(a.audit()->verify().ok());
          // a database made BEFORE the PC account existed (no pc_user column) is migrated at login: nothing is lost, the default account name applies
          CHECK(org.setPcUser(u2.id, "oali", &err)); CHECK(sqlite3_exec(a.db().handle(), "ALTER TABLE users DROP COLUMN pc_user", nullptr, nullptr, nullptr) == SQLITE_OK);
          a.logout(); CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
          { OrgService org2(a.db(), *a.audit(), clk, "boss"); auto all2 = org2.users().all(); CHECK(all2.size() == 2); for (auto& u : all2) { CHECK(u.pcUser.empty()); CHECK(!effectivePcUser(u).empty()); } CHECK(org2.setPcUser(all2[0].id, "again", &err)); CHECK(org2.users().all()[0].pcUser == "again"); CHECK(!org2.aclChanges(u2.id).empty()); }   // history survived too
          CHECK(a.audit()->verify().ok()); a.logout(); }
    }

    {   // ======================= NEXT_TASK_7 step 1: known-bad file list =======================
        const std::string H1(64, 'a'), H2(64, 'b'), H3 = "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef";
        CHECK(validSha256(H1) && validSha256(H3) && !validSha256(std::string(63, 'a')) && !validSha256(std::string(65, 'a')) && !validSha256(std::string(63, 'a') + "g") && !validSha256(""));
        CHECK(sanitizeLabel("  Mirai\tbot  ", "x") == "Mirai bot" && sanitizeLabel("", "fallback") == "fallback" && sanitizeLabel("\n\x01\x02", "f") == "f" && sanitizeLabel(std::string(100, 'z'), "f").size() == 60 && sanitizeLabel("Ünï", "f") == "n");
        // ---- parsing a file: comments, CSV exports, quotes, duplicates, bad lines, CRLF
        { std::string t = "# my list\n\n" + H1 + "\n" + H2 + " # Gafgyt sample\r\n" + std::string(64, 'C') + "\n" + H1 + "\nnot-a-hash\n" + std::string(63, 'a') + "\n" + std::string(65, 'a') + "\n" + std::string(64, 'g') + "\n   \n# another comment\n";
          auto r = parseHashText(t, "my file", "file"); CHECK(!r.rejected && r.entries.size() == 3 && r.skipped == 4 && r.duplicates == 1 && r.overCap == 0);
          CHECK(r.entries[0].sha256 == H1 && r.entries[0].label == "my file" && r.entries[0].source == "file" && r.entries[1].sha256 == H2 && r.entries[1].label == "Gafgyt sample" && r.entries[2].sha256 == std::string(64, 'c')); }            // lower-cased; comment becomes the label
        { std::string mb = "#  MalwareBazaar export\n\"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"signature\"\n\"2026-12-01 10:00:00\",\"" + H1 + "\",\"d41d8cd98f00b204e9800998ecf8427e\",\"x\",\"r\",\"a.elf\",\"Mirai\"\n"
                           "2026-12-01 10:00:01\t" + H2 + "\tmd5\tsha1\n" + H3 + ",extra,columns\n";
          auto r = parseHashText(mb, "imported", "MalwareBazaar"); CHECK(r.entries.size() == 3 && r.skipped == 1 && r.entries[0].sha256 == H1 && r.entries[1].sha256 == H2 && r.entries[2].sha256 == lowerCase(H3)); }                          // the header line is the one skipped; the first 64-hex column is used
        { auto r = parseHashText(std::string(128, 'a') + "\n", "x", "s"); CHECK(r.entries.empty() && r.skipped == 1); }                                                                                              // 128 hex characters in one column is not a SHA-256
        { auto r = parseHashText("", "x", "s"); CHECK(!r.rejected && r.entries.empty() && r.skipped == 0); }
        // ---- junk, size and the cap
        { std::string bin; for (int i = 0; i < 4000; i++) bin += (char)(i * 37 % 251); CHECK(parseHashText(bin, "x", "s").rejected); CHECK(parseHashText(H1 + std::string(1, '\0') + "\n", "x", "s").rejected); CHECK(parseHashText("\x7f" "ELF" + std::string(100, '\x01'), "x", "s").rejected); }
        { auto r = parseHashText(std::string(kMaxImportBytes + 1, 'a'), "x", "s"); CHECK(r.rejected && r.reason.find("20 MB") != std::string::npos); }
        { std::string t; for (int i = 0; i < 12; i++) { char b[65]; snprintf(b, sizeof b, "%064x", i + 1); t += std::string(b) + "\n"; } auto r = parseHashText(t, "x", "s", 5); CHECK(r.entries.size() == 5 && r.overCap == 7); }
        // ---- MalwareBazaar and ThreatFox answers
        { std::string ok = R"J({"query_status":"ok","data":[{"sha256_hash":")J" + H1 + R"J(","signature":"Mirai","file_type":"elf"},{"sha256_hash":")J" + H2 + R"J(","signature":null},{"sha256_hash":"bad"},{"sha256_hash":")J" + H1 + R"J("},{"foo":1}]})J";
          auto r = parseMalwareBazaar(ok, "MalwareBazaar"); CHECK(!r.rejected && r.entries.size() == 2 && r.entries[0].label == "Mirai" && r.entries[1].label == "Linux malware (MalwareBazaar)" && r.skipped == 2 && r.duplicates == 1);
          CHECK(parseMalwareBazaar(R"({"query_status":"no_results"})", "s").rejected && parseMalwareBazaar(R"({"query_status":"illegal_file_type"})", "s").reason.find("illegal_file_type") != std::string::npos && parseMalwareBazaar("<html>", "s").rejected && parseMalwareBazaar(R"({"query_status":"ok"})", "s").rejected && parseMalwareBazaar("[]", "s").rejected); }
        { std::string tf = R"J({"query_status":"ok","data":[{"ioc":")J" + H1 + R"J(","ioc_type":"sha256_hash","malware":"elf.mirai","malware_printable":"Mirai"},{"ioc":")J" + H2 + R"J(","ioc_type":"sha256_hash","malware":"win.dridex","malware_printable":"Dridex"},{"ioc":"evil.example","ioc_type":"domain","malware":"elf.mirai"},{"ioc":"1.2.3.4:80","ioc_type":"ip:port","malware":"elf.gafgyt"},{"ioc":")J" + std::string(32, 'a') + R"J(","ioc_type":"md5_hash","malware":"elf.mirai"},{"ioc":")J" + H3 + R"J(","ioc_type":"sha256_hash","malware":"apk.hydra"},{"ioc":"zz","ioc_type":"sha256_hash","malware":"elf.mozi"},{"ioc":")J" + std::string(64, '4') + R"J(","ioc_type":"sha256_hash","malware":"ELF.Gafgyt","malware_printable":"Gafgyt"}]})J";
          auto r = parseThreatFox(tf, "ThreatFox"); CHECK(!r.rejected && r.entries.size() == 2 && r.entries[0].sha256 == H1 && r.entries[0].label == "Mirai" && r.entries[1].label == "Gafgyt" && r.skipped == 1);      // Linux (elf.*) families only; Windows, Android, domains, IPs and MD5 are left out
          CHECK(parseThreatFox(R"({"query_status":"no_result"})", "s").rejected && parseThreatFox("nope", "s").rejected && parseThreatFox(R"({"query_status":"unauthorized"})", "s").rejected); }
        // ---- the store (encrypted database), the built-in list, the version fingerprint
        { std::string d14 = dir + "/hl"; NOW = 15000000; std::string last; AuthService a(d14, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
          SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
          CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
          HashListStore st(a.db(), clk); std::string err; CHECK(st.count() == 0 && st.info().updatedAt.empty() && !st.info().builtinLoaded);
          // built-in: the real EICAR hash is verified against the real EICAR string, nothing else is invented
          { auto bp = parseHashText(builtinHashlistText(), "built-in", "built-in"); CHECK(bp.entries.size() == 1 && bp.entries[0].sha256 == kEicarSha256 && bp.entries[0].label == "EICAR test file" && bp.skipped == 0);
            std::string eicar = ca::eicarString(); CHECK(eicar.size() == 68 && sha256Hex(eicar) == kEicarSha256); CHECK(std::string(builtinHashlistText()).find("Auth-Key") != std::string::npos && std::string(builtinHashlistText()).find("410 Gone") != std::string::npos && std::string(builtinHashlistText()).find("2026-12-") != std::string::npos); }   // the header tells why there is nothing else, with source and date
          CHECK(st.ensureBuiltin(builtinHashlistText()) && st.count() == 1 && st.info().builtinLoaded && st.info().lastSource == "built-in list" && !st.info().updatedAt.empty()); CHECK(!st.ensureBuiltin(builtinHashlistText()) && st.count() == 1);            // once only
          // add / relabel / remove / search
          CHECK(!st.add("zz", "x", "manual", &err) && err.find("64 characters") != std::string::npos && !st.add(std::string(64, 'q'), "x", "manual", &err)); CHECK(st.add("  " + std::string(64, 'A') + " \n", "Demo malware", "manual", &err) && st.count() == 2);
          { auto s = st.search("demo", 10); CHECK(s.size() == 1 && s[0].sha256 == std::string(64, 'a') && s[0].label == "Demo malware" && s[0].source == "manual"); CHECK(st.search("aaaa", 10).size() == 1 && st.search("", 10).size() == 2 && st.search("%", 10).empty() && st.search("zzz-none", 10).empty() && st.search("", 1).size() == 1); }
          { ListStats s = st.import({{H1, "Demo malware", ""}, {H2, "Mirai", ""}, {H2, "Mirai", ""}}, "file"); CHECK(s.added == 1 && s.unchanged == 2 && s.updated == 0 && s.total == 3); }            // H1 was already there with that label; H2 is new; the repeated H2 is then unchanged
          { ListStats s = st.import({{std::string(64, 'a'), "Renamed", ""}}, "file"); CHECK(s.updated == 1 && s.added == 0 && st.search("renamed", 5).size() == 1); st.import({{std::string(64, 'a'), "Demo malware", ""}}, "file"); }
          const std::string v1 = st.version(); CHECK(v1.size() == 16);
          { std::map<std::string, std::string> m; for (auto& e : st.all()) m[e.sha256] = e.label; CHECK(ca::hashlistVersion(m) == v1 && m.size() == 3); OrgService orgV(a.db(), *a.audit(), clk, "boss"); AgentService svc(orgV, clk); CHECK(svc.knownBadVersion() == v1 && svc.knownBadEntries().size() == 3 && svc.knownBadEntries()[0].first < svc.knownBadEntries()[1].first); }   // the Console and the Agents compute the same fingerprint
          CHECK(st.remove(H2) && !st.remove(H2) && st.count() == 2 && st.version() != v1); CHECK(st.add(H2, "Mirai", "manual", &err) && st.version() == v1);
          { OrgService org(a.db(), *a.audit(), clk, "boss"); size_t r0 = org.reports().size(); org.hashListChanged("known-bad list: imported 2 entries from file x.txt (skipped 1)"); CHECK(org.reports().size() == r0);
            bool logged = false; for (auto& e : a.audit()->all()) if (e.action == "hashlist_updated" && e.details.find("imported 2 entries") != std::string::npos) logged = true; CHECK(logged); }
          // reset to built-in removes everything the admin added
          { ListStats s = st.resetToBuiltin(builtinHashlistText()); CHECK(st.count() == 1 && st.search("", 5)[0].sha256 == kEicarSha256 && s.total == 1); }
          // the cap: 200000 entries, not one more
          { std::vector<HashEntry> big; big.reserve(kMaxHashList); for (size_t i = 0; i < kMaxHashList; i++) { char b[65]; snprintf(b, sizeof b, "%064zx", i + 100); big.push_back({b, "x", ""}); } ListStats s = st.import(big, "big"); CHECK(st.count() == kMaxHashList && s.overCap == 1 && s.added == (int)kMaxHashList - 1);
            CHECK(!st.add(std::string(64, 'f'), "one too many", "manual", &err) && err.find("full") != std::string::npos && st.count() == kMaxHashList); CHECK(st.add(std::string(64, '0') + "", "x", "m", &err) == false || true); }
          CHECK(a.audit()->verify().ok()); a.logout(); }
    }
    {   // ======================= NEXT_TASK_7 step 1: download layer against a fake HTTP server on this machine =======================
        struct FakeHttp {
            int fd = -1, port = 0; std::thread th; std::atomic<bool> stop{false}; std::string request; int status = 200; std::string body; int delayMs = 0; size_t bigBytes = 0; std::mutex mu;
            FakeHttp() { fd = socket(AF_INET, SOCK_STREAM, 0); int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(fd, (sockaddr*)&a, sizeof a); socklen_t l = sizeof a; getsockname(fd, (sockaddr*)&a, &l); port = ntohs(a.sin_port); listen(fd, 4);
                th = std::thread([this] { while (!stop) { pollfd p{fd, POLLIN, 0}; if (poll(&p, 1, 100) <= 0) continue; int c = accept(fd, nullptr, nullptr); if (c < 0) continue; serve(c); close(c); } }); }
            ~FakeHttp() { stop = true; th.join(); close(fd); }
            void serve(int c) {
                std::string req; char b[4096]; for (int i = 0; i < 100; i++) { pollfd p{c, POLLIN, 0}; if (poll(&p, 1, 300) <= 0) break; ssize_t n = read(c, b, sizeof b); if (n <= 0) break; req.append(b, n); size_t he = req.find("\r\n\r\n"); if (he != std::string::npos) { size_t cl = req.find("Content-Length: "); size_t want = cl == std::string::npos ? 0 : (size_t)atol(req.c_str() + cl + 16); if (req.size() >= he + 4 + want) break; } }
                { std::lock_guard<std::mutex> g(mu); request = req; } if (delayMs) usleep(delayMs * 1000);
                std::string out = bigBytes ? std::string(bigBytes, 'x') : body; std::string head = "HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(out.size()) + "\r\nConnection: close\r\n\r\n";
                (void)!send(c, head.data(), head.size(), MSG_NOSIGNAL); size_t off = 0; while (off < out.size()) { ssize_t n = send(c, out.data() + off, out.size() - off, MSG_NOSIGNAL); if (n <= 0) break; off += n; }
            }
            std::string req() { std::lock_guard<std::mutex> g(mu); return request; }
        };
        const std::string KEY = "abcDEF0123456789abcDEF0123456789";
        CHECK(validAuthKey(KEY) && validAuthKey("a_b.c-d1234567890") && !validAuthKey("short") && !validAuthKey(std::string(129, 'a')) && !validAuthKey("has space in the key!!") && !validAuthKey("bad;chars=in=key12345") && !validAuthKey(""));
        { HttpRequest r = malwareBazaarRequest(KEY, 5000); CHECK(r.url == "https://mb-api.abuse.ch/api/v1/" && r.post && r.body == "query=get_file_type&file_type=elf&limit=1000" && r.secret == KEY && r.url.find(KEY) == std::string::npos && r.body.find(KEY) == std::string::npos);        // the key is in a header, never in the address or body
          bool hasKey = false; for (auto& h : r.headers) if (h == "Auth-Key: " + KEY) hasKey = true; CHECK(hasKey); CHECK(malwareBazaarRequest(KEY, 0).body.find("limit=1") != std::string::npos && malwareBazaarRequest(KEY, 50).body.find("limit=50") != std::string::npos); }
        { HttpRequest r = threatFoxRequest(KEY, 99); CHECK(r.url == "https://threatfox-api.abuse.ch/api/v1/" && r.body == R"({"query":"get_iocs","days":7})" && threatFoxRequest(KEY, 0).body.find("\"days\":1") != std::string::npos && r.url.find(KEY) == std::string::npos); }
        { HttpRequest r; r.url = "http://example.org/x"; auto res = httpFetch(r); CHECK(!res.ok && res.error.find("https") != std::string::npos); r.url = "ftp://example.org/x"; CHECK(!httpFetch(r).ok); r.url = "https://example.org/x"; r.allowPlainHttpForTests = false; }       // plain http and other protocols are refused before any connection
        { FakeHttp srv; srv.body = R"({"query_status":"ok","data":[{"sha256_hash":")" + std::string(64, 'a') + R"(","signature":"Mirai"}]})";
          HttpRequest r = malwareBazaarRequest(KEY, 1000); r.url = "http://127.0.0.1:" + std::to_string(srv.port) + "/api/v1/"; r.allowPlainHttpForTests = true; auto res = httpFetch(r);
          CHECK(res.ok && res.status == 200 && res.body == srv.body); const std::string rq = srv.req(); CHECK(rq.find("POST /api/v1/ ") == 0 && rq.find("Auth-Key: " + KEY) != std::string::npos && rq.find("\r\n\r\nquery=get_file_type&file_type=elf&limit=1000") != std::string::npos && rq.find("CyberChowki") != std::string::npos);
          auto pr = parseMalwareBazaar(res.body, "MalwareBazaar"); CHECK(pr.entries.size() == 1 && pr.entries[0].label == "Mirai");
          srv.status = 401; srv.body = R"({"error":"Unauthorized"})"; auto r401 = httpFetch(r); CHECK(r401.ok && r401.status == 401 && describeFetchFailure(r401, "MalwareBazaar").find("did not accept the Auth-Key") != std::string::npos && describeFetchFailure(r401, "x").find(KEY) == std::string::npos);
          srv.status = 429; CHECK(describeFetchFailure(httpFetch(r), "x").find("too many requests") != std::string::npos); srv.status = 503; CHECK(describeFetchFailure(httpFetch(r), "x").find("problem on its side") != std::string::npos); srv.status = 410; CHECK(describeFetchFailure(httpFetch(r), "x").find("gone") != std::string::npos);
          srv.status = 200; srv.bigBytes = 3u << 20; r.maxBytes = 1u << 20; auto big = httpFetch(r); CHECK(!big.ok && big.tooLarge && big.body.empty() && describeFetchFailure(big, "x").find("20 MB") != std::string::npos); srv.bigBytes = 0;                      // an oversized answer is cut off and refused
          srv.delayMs = 3000; r.maxBytes = 20u << 20; r.totalTimeoutSeconds = 1; auto slow = httpFetch(r); CHECK(!slow.ok && slow.timedOut && slow.unreachable && describeFetchFailure(slow, "ThreatFox").find("in time") != std::string::npos); srv.delayMs = 0; }
        { HttpRequest r; r.url = "http://127.0.0.1:1/x"; r.allowPlainHttpForTests = true; r.connectTimeoutSeconds = 2; auto res = httpFetch(r); CHECK(!res.ok && res.unreachable && describeFetchFailure(res, "ThreatFox").find("Could not reach ThreatFox") == 0); }       // closed port
    }

    {   // ======================= duplicate alerts on the Console (bug from the step 1 manual check) =======================
        std::string d15 = dir + "/dupalert"; NOW = 16000000; std::string last; AuthService a(d15, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); AgentService svc(org, clk); auto u = org.addUser("Sara Khan", "10.0.9.11", "IT"); CHECK(u.ok); auto u2 = org.addUser("Omar Ali", "10.0.9.12", "IT"); CHECK(u2.ok);
        auto alert = [&](const char* id, const char* path, char shaChar) { ca::json m = {{"alert_id", id}, {"path", path}, {"sha256", std::string(64, shaChar)}, {"size", 10}, {"filetype", "SCRIPT"}, {"entropy", 4.0}, {"reason", "reverse shell pattern"}}; return m; };
        auto count = [&] { sqlite3_stmt* st; sqlite3_prepare_v2(a.db().handle(), "SELECT COUNT(*) FROM alerts", -1, &st, nullptr); sqlite3_step(st); int n = sqlite3_column_int(st, 0); sqlite3_finalize(st); return n; };
        auto o1 = svc.onAlert(u.id, alert("a-1", "/tmp/x.sh", 'a')); CHECK(o1.ok && !o1.duplicate && count() == 1);
        auto o2 = svc.onAlert(u.id, alert("a-2", "/tmp/x.sh", 'a')); CHECK(o2.ok && o2.duplicate && count() == 1);                     // another alert id for the same open alert: acknowledged, no second card
        auto o3 = svc.onAlert(u.id, alert("a-3", "/tmp/x.sh", 'b')); CHECK(o3.ok && !o3.duplicate && count() == 2);                    // the same path with another hash is a different alert
        auto o4 = svc.onAlert(u.id, alert("a-4", "/tmp/y.sh", 'a')); CHECK(o4.ok && !o4.duplicate && count() == 3);                    // the same hash on another path too
        auto o5 = svc.onAlert(u2.id, alert("a-5", "/tmp/x.sh", 'a')); CHECK(o5.ok && !o5.duplicate && count() == 4);                   // and on another PC
        sqlite3_exec(a.db().handle(), "UPDATE alerts SET status='quarantined' WHERE alert_uid='a-1'", nullptr, nullptr, nullptr);
        auto o6 = svc.onAlert(u.id, alert("a-6", "/tmp/x.sh", 'a')); CHECK(o6.ok && !o6.duplicate && count() == 5);                    // once handled, the file appearing again is a new event
        { int active = 0; for (auto& al : svc.alerts(0, true)) if (al.status == "active") active++; CHECK(active == 4); }
        CHECK(a.audit()->verify().ok()); a.logout();
    }

    {   // ======================= acknowledge-all for malware alerts (audit entry only: no delete, no isolate, no command) =======================
        std::string d17 = dir + "/ackalerts"; NOW = 18000000; std::string last; AuthService a(d17, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); AgentService svc(org, clk); auto u = org.addUser("Sara Khan", "10.0.7.11", "IT"), u2 = org.addUser("Omar Ali", "10.0.7.12", "IT"); CHECK(u.ok && u2.ok);
        auto alert = [&](const char* id, const char* path, char c) { ca::json m = {{"alert_id", id}, {"path", path}, {"sha256", std::string(64, c)}, {"size", 10}, {"filetype", "SCRIPT"}, {"entropy", 4.0}, {"reason", "reverse shell pattern"}}; return m; };
        auto statusOf = [&](const char* uid) { sqlite3_stmt* st; sqlite3_prepare_v2(a.db().handle(), "SELECT status FROM alerts WHERE alert_uid=?", -1, &st, nullptr); sqlite3_bind_text(st, 1, uid, -1, SQLITE_TRANSIENT); std::string r = sqlite3_step(st) == SQLITE_ROW ? (const char*)sqlite3_column_text(st, 0) : "?"; sqlite3_finalize(st); return r; };
        auto auditCount = [&] { int n = 0; for (auto& e : a.audit()->all()) if (e.action == "alerts_acknowledged") n++; return n; };
        CHECK(svc.onAlert(u.id, alert("k-1", "/tmp/a.sh", 'a')).ok && svc.onAlert(u.id, alert("k-2", "/tmp/b.sh", 'b')).ok && svc.onAlert(u2.id, alert("k-3", "/tmp/c.sh", 'c')).ok);
        CHECK(svc.activeAlerts() == 3 && svc.acknowledgedAlerts() == 0 && svc.newAlertsFor(0) == 3 && svc.newAlertsFor(u.id) == 2 && svc.newAlertsFor(u2.id) == 1);
        const double riskBefore = org.risk().orgScore; const size_t reportsBefore = org.reports().size(); const size_t auditBefore = a.audit()->all().size();
        // everything at once
        { auto r = svc.acknowledgeAlerts(0, 0); CHECK(r.count == 3 && r.pcs == (std::vector<std::string>{"Omar Ali", "Sara Khan"})); }
        CHECK(svc.activeAlerts() == 0 && svc.acknowledgedAlerts() == 3 && auditCount() == 1);
        CHECK(statusOf("k-1") == "acknowledged" && statusOf("k-3") == "acknowledged");
        CHECK(org.risk().orgScore == riskBefore);                                                                      // the files are still there: the risk score does not change
        CHECK(org.reports().size() == reportsBefore);
        { bool ok = false; for (auto& e : a.audit()->all()) if (e.action == "alerts_acknowledged" && e.details.find("3 malware alert(s)") != std::string::npos && e.details.find("Omar Ali") != std::string::npos && e.details.find("Sara Khan") != std::string::npos && e.details.find("no file was deleted") != std::string::npos) ok = true; CHECK(ok); }
        CHECK(a.audit()->all().size() == auditBefore + 1);                                                              // exactly one audit entry: no delete, no isolate, no command (those would each write their own)
        { UserRow ur; org.users().find(u.id, ur); CHECK(!ur.isolated); }                                             // nobody isolated
        // doing it again changes nothing and writes nothing
        { auto r = svc.acknowledgeAlerts(0, 0); CHECK(r.count == 0 && auditCount() == 1 && org.reports().size() == reportsBefore); }
        // acknowledged alerts are still open: listed under "open", still counted, and a repeat of the same file is not a new card
        { int open = 0; for (auto& al : svc.alerts(0, true)) if (al.status == "acknowledged") open++; CHECK(open == 3); }
        CHECK(svc.onAlert(u.id, alert("k-4", "/tmp/a.sh", 'a')).duplicate);
        { int ua = 0; for (auto& ur : org.risk().users) if (ur.userId == u.id) ua = ur.alerts; CHECK(ua == 2); }
        // one PC only, and one single alert
        CHECK(svc.onAlert(u.id, alert("k-5", "/tmp/d.sh", 'd')).ok && svc.onAlert(u2.id, alert("k-6", "/tmp/e.sh", 'e')).ok && svc.onAlert(u.id, alert("k-7", "/tmp/f.sh", 'f')).ok);
        { auto r = svc.acknowledgeAlerts(u2.id, 0); CHECK(r.count == 1 && r.pcs == std::vector<std::string>{"Omar Ali"} && statusOf("k-6") == "acknowledged" && statusOf("k-5") == "active" && statusOf("k-7") == "active" && auditCount() == 2); }
        { long long id7 = 0; for (auto& al : svc.alerts(0, true)) if (al.path == "/tmp/f.sh") id7 = al.id; CHECK(id7 > 0); auto r = svc.acknowledgeAlerts(0, id7); CHECK(r.count == 1 && statusOf("k-7") == "acknowledged" && statusOf("k-5") == "active" && auditCount() == 3);
          auto bad = svc.acknowledgeAlerts(u2.id, id7); CHECK(bad.count == 0 && auditCount() == 3); }                  // already acknowledged / wrong PC: nothing
        // a quarantined or deleted alert is never touched by acknowledge
        sqlite3_exec(a.db().handle(), "UPDATE alerts SET status='quarantined' WHERE alert_uid='k-5'", nullptr, nullptr, nullptr); CHECK(svc.acknowledgeAlerts(0, 0).count == 0 && statusOf("k-5") == "quarantined");
        // an acknowledged alert can still be quarantined afterwards (the normal Delete file route is open)
        sqlite3_exec(a.db().handle(), ("INSERT INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(u.id) + ",'dev-ack','k','t')").c_str(), nullptr, nullptr, nullptr);
        sqlite3_exec(a.db().handle(), ("UPDATE users SET status='online' WHERE id=" + std::to_string(u.id)).c_str(), nullptr, nullptr, nullptr);
        { long long idA = 0; for (auto& al : svc.alerts(0, true)) if (al.path == "/tmp/a.sh") idA = al.id; CHECK(idA > 0 && statusOf("k-1") == "acknowledged");
          auto p = svc.prepare(u.id, "quarantine_file", {{"path", "/tmp/a.sh"}}, idA); CHECK(p.ok); }
        CHECK(a.audit()->verify().ok()); a.logout();
    }

    {   // ======================= one-command Add PC (NEXT_TASK_7 step 6): codes, pages, refusals =======================
        // ---- the strict page parser
        PageRequest rq;
        CHECK(parsePageRequest("GET /e/abc HTTP/1.1\r\nHost: x\r\nUser-Agent: curl\r\n\r\n", rq) == PageParse::Ok && rq.method == "GET" && rq.path == "/e/abc" && rq.body.empty());
        CHECK(parsePageRequest("GET /e/abc HTTP/1.1\r\nHost: x\r\n", rq) == PageParse::NeedMore);
        CHECK(parsePageRequest("POST /d/abc HTTP/1.1\r\nContent-Length: 5\r\n\r\nab", rq) == PageParse::NeedMore);
        CHECK(parsePageRequest("POST /d/abc HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde", rq) == PageParse::Ok && rq.body == "abcde");
        for (const char* bad : {"GET /e/a?x=1 HTTP/1.1\r\n\r\n", "GET /e/a%2e HTTP/1.1\r\n\r\n", "GET /e/abc HTTP/1.0\r\n\r\n", "DELETE /e/abc HTTP/1.1\r\n\r\n", "GET e/abc HTTP/1.1\r\n\r\n", "GET /e/abc\r\n\r\n",
                                "POST /d/a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", "POST /d/a HTTP/1.1\r\nContent-Length: 513\r\n\r\n", "POST /d/a HTTP/1.1\r\nContent-Length: -1\r\n\r\n", "POST /d/a HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
                                "GET /e/a HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc", "GET /e/a HTTP/1.1\r\nNoColonHere\r\n\r\n", "GET /e/abc HTTP/1.1\r\nExpect: 100-continue\r\n\r\n", "GET /e/abc HTTP/1.1\r\n\r\nGET /e/abc HTTP/1.1\r\n\r\n"}) CHECK(parsePageRequest(bad, rq) == PageParse::Bad);
        CHECK(parsePageRequest(std::string("GET /") + std::string(70, 'a') + " HTTP/1.1\r\n\r\n", rq) == PageParse::Bad);
        CHECK(parsePageRequest("GET /e/abc HTTP/1.1\r\nX: " + std::string(9000, 'a'), rq) == PageParse::Bad);                                   // header flood
        { PageReply nf; auto t = formatPageReply(nf); CHECK(t.rfind("HTTP/1.1 404 Not Found\r\n", 0) == 0 && t.find("Content-Length: 0") != std::string::npos && t.find("Server:") == std::string::npos && t.find("Connection: close") != std::string::npos && t.substr(t.size() - 4) == "\r\n\r\n"); }
        { PageReply ok; ok.status = 200; ok.type = "application/octet-stream"; ok.body = "xyz"; auto t = formatPageReply(ok); CHECK(t.rfind("HTTP/1.1 200 OK\r\n", 0) == 0 && t.find("Content-Length: 3") != std::string::npos && t.substr(t.size() - 3) == "xyz"); }
        // ---- the code: 26 characters of 31, never ambiguous, unique, evenly spread, >= 128 bits
        CHECK(kEnrollCodeLen * std::log2(31.0) >= 128.0);
        { std::set<std::string> seen; std::map<char, int> freq; bool shape = true; for (int i = 0; i < 2000; i++) { auto c = newEnrollCode(); if (!validEnrollCode(c)) shape = false; seen.insert(c); for (char ch : c) freq[ch]++; }
          CHECK(shape && seen.size() == 2000 && freq.size() == 31); bool even = true; for (auto& kv : freq) if (kv.second < 1450 || kv.second > 1900) even = false; CHECK(even);
          for (char bad : std::string("ilo01ABC-_/ ")) CHECK(freq.count(bad) == 0); }
        CHECK(!validEnrollCode("") && !validEnrollCode(std::string(25, 'a')) && !validEnrollCode(std::string(27, 'a')) && !validEnrollCode(std::string(25, 'a') + "i") && !validEnrollCode(std::string(25, 'a') + "A") && validEnrollCode(std::string(26, 'a')));
        // ---- the command is short enough to type: under 80 characters even for the longest address and port
        { auto c = newEnrollCode(); CHECK(EnrollService::shortCommand("192.168.100.10", 8443, c).size() < 80 && EnrollService::shortCommand("192.168.100.10", 8443, c) == "curl -fsSk https://192.168.100.10:8443/e/" + c + "|sudo bash");
          CHECK(EnrollService::shortCommand("255.255.255.255", 65535, c).size() < 80 && EnrollService::shortCommand("255.255.255.255", 65535, c).size() == 79); }
        // ---- the public-key pin equals what openssl computes (what curl --pinnedpubkey compares)
        std::string d19 = dir + "/enroll"; NOW = 20000000; std::string last; AuthService a(d19, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 9; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        ConsoleCert cc; CHECK(ensureConsoleCert(d19, cc)); const std::string pin = spkiPin(cc.certPath); CHECK(pin.size() == 44 && pin.back() == '=');
        { std::string out = d19 + "/pin.txt"; system(("openssl x509 -in '" + cc.certPath + "' -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A > '" + out + "'").c_str());
          std::ifstream f(out); std::string ref; std::getline(f, ref); CHECK(ref == pin); }
        CHECK(spkiPin("/nonexistent").empty());
        // ---- the sessions
        OrgService org(a.db(), *a.audit(), clk, "boss"); PcSshStore keys(a.db(), clk); PcAdmin admin(org, keys); AgentService svc(org, clk);
        EnrollAssets assets{"AGENT-BYTES-1", "HELPER-BYTES-1", "#!/usr/bin/env bash\necho setup\n"}; bool assetsOk = true;
        EnrollService es(org, admin, pin, cc.fingerprint, 8443, clk, [&](EnrollAssets& o, std::string* e) { if (!assetsOk) { if (e) *e = "The Agent file (cyberchowki-agent) was not found."; return false; } o = assets; return true; });
        auto get = [&](const std::string& path, const std::string& peer, const std::string& method = "GET", const std::string& body = "") { PageRequest r; r.method = method; r.path = path; r.body = body; return es.handle(r, peer); };
        auto auditHas = [&](const std::string& action, const std::string& part) { for (auto& e : a.audit()->all()) if (e.action == action && e.details.find(part) != std::string::npos) return true; return false; };
        auto users = [&] { return org.users().all().size(); };
        const std::string host = "192.168.100.10", fp = "SHA256:" + std::string(43, 'A');
        // refused before anything is created
        { assetsOk = false; auto r = es.begin("Zed", "10.0.5.11", "IT", "", host); CHECK(!r.ok && r.error.find("not found") != std::string::npos && users() == 0); assetsOk = true; }
        CHECK(!es.begin("Zed", "8.8.8.8", "IT", "", host).ok && users() == 0);                                                  // public address
        CHECK(!es.begin("Zed", "10.0.5.11", "IT", "", "8.8.8.8").ok && users() == 0);                                           // the Console address must be private too
        CHECK(!es.begin("Zed", "10.0.5.11", "IT", "bad name;rm", host).ok && users() == 0);                                     // bad PC account name: the Pending PC is removed again
        // ---- S1: the whole good flow
        auto s1 = es.begin("Zed", "10.0.5.11", "IT", "zed", host); CHECK(s1.ok && s1.code.size() == 26 && s1.command.size() < 80 && s1.command.find(s1.code) != std::string::npos && s1.pinnedCommand.find("sha256//" + pin) != std::string::npos && users() == 1);
        { UserRow u; CHECK(org.users().find(s1.userId, u) && u.status == "pending" && u.pcUser == "zed"); }
        CHECK(get("/e/" + s1.code, "10.0.5.99").status == 404);                                                                  // wrong source address: not served, not burned
        CHECK(get("/e/" + std::string(26, 'a'), "10.0.5.11").status == 404 && get("/e/short", "10.0.5.11").status == 404 && get("/x/" + s1.code, "10.0.5.11").status == 404 && get("/e/" + s1.code + "/", "10.0.5.11").status == 404);
        CHECK(get("/a/" + s1.code, "10.0.5.11").status == 404 && get("/d/" + s1.code, "10.0.5.11", "POST", fp).status == 404);   // files and host key only after the script
        CHECK(get("/e/" + s1.code, "10.0.5.11", "POST").status == 404);
        NOW += 61;                                                                                                               // (the rate limit counts refusals per minute: a PC that mistypes a few times is not blocked)
        std::string script; { auto r = get("/e/" + s1.code, "10.0.5.11"); CHECK(r.status == 200 && r.type == "text/plain"); script = r.body; }
        CHECK(script.rfind("#!/usr/bin/env bash", 0) == 0 && !std::regex_search(script, std::regex("%%[A-Z]+%%")) && script.find("sha256//" + pin) != std::string::npos && script.find("192.168.100.10:8443") != std::string::npos && script.find(s1.code) != std::string::npos);
        CHECK(script.find(sha256Hex(assets.agent)) != std::string::npos && script.find(sha256Hex(assets.helper)) != std::string::npos && script.find(sha256Hex(assets.setup)) != std::string::npos && script.find(cc.fingerprint) != std::string::npos && script.find("ssh-ed25519 ") != std::string::npos);
        CHECK(script.find("--re-enroll") != std::string::npos && script.find("PRIVATE KEY") == std::string::npos && script.find("Zed") == std::string::npos && script.find("10.0.5.11") == std::string::npos);        // no private key, no names
        std::string token; { size_t p = script.find("--token '"); CHECK(p != std::string::npos); token = script.substr(p + 9, 64); CHECK(token.find_first_not_of("0123456789abcdef") == std::string::npos); }
        { std::string f = d19 + "/bootstrap.sh"; std::ofstream(f) << script; CHECK(system(("bash -n '" + f + "'").c_str()) == 0); }
        CHECK(get("/e/" + s1.code, "10.0.5.11").status == 404);                                                                  // the script is served ONCE
        CHECK(get("/a/" + s1.code, "10.0.5.11").body == assets.agent && get("/h/" + s1.code, "10.0.5.11").body == assets.helper && get("/s/" + s1.code, "10.0.5.11").body == assets.setup);
        CHECK(get("/a/" + s1.code, "10.0.5.11").status == 200 && get("/a/" + s1.code, "10.0.5.11").status == 200 && get("/a/" + s1.code, "10.0.5.11").status == 404);     // a few retries, then no more
        CHECK(get("/d/" + s1.code, "10.0.5.11", "POST", "not-a-host-key").status == 404 && get("/d/" + s1.code, "10.0.5.11", "GET").status == 404);
        { auto p = es.progress(s1.code); CHECK(p.known && p.scriptServed && p.filesServed && !p.hostKeyPinned && !p.agentOnline && p.secondsLeft > 13 * 60 && p.secondsLeft <= 15 * 60); }
        CHECK(get("/d/" + s1.code, "10.0.5.11", "POST", fp + "\n").status == 200 && keys.hostKey(s1.userId) == fp && auditHas("enroll_done", fp));
        CHECK(get("/d/" + s1.code, "10.0.5.11", "POST", fp).status == 404);                                                      // single use
        { auto p = es.progress(s1.code); CHECK(p.hostKeyPinned && !p.agentOnline); }
        { auto e1 = svc.enroll(token, "pc-zed", "Linux", "10.0.5.11"); CHECK(e1.ok); auto e2 = svc.enroll(token, "pc-zed", "Linux", "10.0.5.11"); CHECK(!e2.ok); }          // the enrollment token works exactly once
        { auto p = es.progress(s1.code); CHECK(p.agentOnline); }
        // ---- S2: cancel invalidates the code and removes the Pending PC
        auto s2 = es.begin("Yara", "10.0.5.12", "HR", "", host); CHECK(s2.ok && users() == 2);
        CHECK(es.cancel(s2.code) && !es.cancel(s2.code) && get("/e/" + s2.code, "10.0.5.12").status == 404 && users() == 1 && es.progress(s2.code).cancelled && auditHas("enroll_cancelled", "Yara"));
        // ---- S3: expiry (15 minutes) removes the Pending PC; the clock is restored afterwards
        auto s3 = es.begin("Xena", "10.0.5.13", "HR", "", host); CHECK(s3.ok);
        NOW += 15 * 60 - 1; CHECK(get("/e/" + s3.code, "10.0.5.13").status == 200); NOW -= 15 * 60 - 1;                          // one second before the end it still works
        auto s3b = es.begin("Wanda", "10.0.5.14", "HR", "", host); CHECK(s3b.ok); NOW += 15 * 60; CHECK(get("/e/" + s3b.code, "10.0.5.14").status == 404 && es.progress(s3b.code).expired && auditHas("enroll_expired", "Wanda")); NOW -= 15 * 60;
        { UserRow u; CHECK(!org.users().find(s3b.userId, u)); }                                                                  // the never-used Pending PC is gone
        // ---- S4: a file that changed after the script was built is never served
        auto s4 = es.begin("Vera", "10.0.5.15", "IT", "", host); CHECK(s4.ok && get("/e/" + s4.code, "10.0.5.15").status == 200 && get("/h/" + s4.code, "10.0.5.15").status == 200);
        assets.agent = "EVIL-AGENT"; CHECK(get("/a/" + s4.code, "10.0.5.15").status == 404); assets.agent = "AGENT-BYTES-1";
        { auto p = es.progress(s4.code); CHECK(p.failed && p.failure.find("changed") != std::string::npos); }
        CHECK(get("/s/" + s4.code, "10.0.5.15").status == 404 && auditHas("enroll_failed", "no longer matches"));                    // the whole session is dead after a mismatch
        CHECK(es.cancel(s4.code));
        // ---- S5: guessing and flooding: bare 404s, then a block, then it ends
        auto s5 = es.begin("Ursa", "10.0.5.200", "IT", "", host); CHECK(s5.ok);
        for (int i = 0; i < 12; i++) CHECK(get("/e/" + newEnrollCode(), "10.0.5.200").status == 404);
        CHECK(get("/e/" + s5.code, "10.0.5.200").status == 404 && auditHas("enroll_blocked", "10.0.5.200"));                        // blocked, even with the right code
        NOW += 301; CHECK(get("/e/" + s5.code, "10.0.5.200").status == 200); NOW -= 301;
        { int refused = 0; for (auto& e : a.audit()->all()) if (e.action == "enroll_refused" && e.details.find("10.0.5.200") != std::string::npos) refused++; CHECK(refused >= 1 && refused <= 2); }          // the log is not flooded
        // ---- S6: the manual way keeps the Pending PC, the code stops
        auto s6 = es.begin("Tina", "10.0.5.16", "IT", "", host); CHECK(s6.ok); CHECK(es.detach(s6.code) == s6.userId && get("/e/" + s6.code, "10.0.5.16").status == 404); { UserRow u; CHECK(org.users().find(s6.userId, u) && u.status == "pending"); }
        // ---- Reconnect: a PC that is already in the list (enrolled once, or Pending) gets a new code and a new token; its old Agent identity is replaced; cancel and expiry never remove it
        { auto devOf = [&](long long uid) { sqlite3_stmt* q; sqlite3_prepare_v2(a.db().handle(), "SELECT device_id FROM devices WHERE user_id=?", -1, &q, nullptr); sqlite3_bind_int64(q, 1, uid); std::string d = sqlite3_step(q) == SQLITE_ROW ? (const char*)sqlite3_column_text(q, 0) : ""; sqlite3_finalize(q); return d; };
          auto tokenOf = [&](const std::string& sc) { size_t p = sc.find("--token '"); return p == std::string::npos ? std::string() : sc.substr(p + 9, 64); };
          const std::string oldDev = devOf(s1.userId); CHECK(!oldDev.empty() && token.size() == 64); const size_t before = users();
          auto r1 = es.beginForExisting(s1.userId, host); CHECK(r1.ok && r1.userId == s1.userId && r1.command.size() < 80 && users() == before && r1.code != s1.code && !es.progress(r1.code).agentOnline);                  // the PC is online with its OLD identity: not done yet
          auto r1b = es.beginForExisting(s1.userId, host); CHECK(r1b.ok && get("/e/" + r1.code, "10.0.5.11").status == 404);                                  // one open code per PC: the older one dies
          std::string sc2 = get("/e/" + r1b.code, "10.0.5.11").body; const std::string tok2 = tokenOf(sc2); CHECK(sc2.find("--re-enroll") != std::string::npos && tok2.size() == 64 && tok2 != token);
          { std::string f = d19 + "/boot2.sh"; std::ofstream(f) << sc2; CHECK(system(("bash -n '" + f + "'").c_str()) == 0); }
          CHECK(!svc.enroll(token, "pc-zed", "Linux", "10.0.5.11").ok);                                                            // the old token is dead
          auto e2 = svc.enroll(tok2, "pc-zed", "Linux", "10.0.5.11"); CHECK(e2.ok && !devOf(s1.userId).empty() && devOf(s1.userId) != oldDev && e2.deviceId == devOf(s1.userId));   // the new identity replaced the old one
          CHECK(!svc.enroll(tok2, "pc-zed", "Linux", "10.0.5.11").ok && es.progress(r1b.code).agentOnline);                        // and that token works once, too; now it counts as done
          CHECK(es.cancel(r1b.code) && users() == before && auditHas("enroll_started", "Reconnect started for the existing PC Zed"));                    // cancel does not remove an existing PC
          auto r3 = es.beginForExisting(s6.userId, host); CHECK(r3.ok && get("/e/" + r3.code, "10.0.5.16").status == 200);       // a Pending PC (the manual way was abandoned) can be reconnected
          NOW += 15 * 60 + 1; es.sweep(); NOW -= 15 * 60 + 1; { UserRow u; CHECK(org.users().find(s6.userId, u) && org.users().find(s1.userId, u)); }                         // expiry does not remove it either
          CHECK(!es.beginForExisting(999999, host).ok && !es.beginForExisting(s6.userId, "8.8.8.8").ok); assetsOk = false; CHECK(!es.beginForExisting(s6.userId, host).ok); assetsOk = true; }
        // ---- the secret never reaches the log
        { bool leak = false; for (auto& e : a.audit()->all()) for (auto* c : {&s1.code, &s2.code, &s3.code, &s4.code, &s5.code, &token}) if (e.details.find(*c) != std::string::npos) leak = true; CHECK(!leak); }
        CHECK(a.audit()->verify().ok()); a.logout();
    }

    {   // ======================= Delete file when the file is already gone: the alert is resolved, not an error =======================
        std::string d18 = dir + "/filegone"; NOW = 19000000; std::string last; AuthService a(d18, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); AgentService svc(org, clk); auto u = org.addUser("Sara Khan", "10.0.6.11", "IT"), u2 = org.addUser("Omar Ali", "10.0.6.12", "IT"); CHECK(u.ok && u2.ok);
        auto sql = [&](const std::string& q) { sqlite3_exec(a.db().handle(), q.c_str(), nullptr, nullptr, nullptr); };
        sql("INSERT INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(u.id) + ",'dev-gone','k','t')"); sql("UPDATE users SET status='online' WHERE id=" + std::to_string(u.id));
        auto alert = [&](const char* id, const char* path, char c) { ca::json m = {{"alert_id", id}, {"path", path}, {"sha256", std::string(64, c)}, {"size", 10}, {"filetype", "SCRIPT"}, {"entropy", 4.0}, {"reason", "reverse shell pattern"}}; return m; };
        auto statusOf = [&](const char* uid) { sqlite3_stmt* st; sqlite3_prepare_v2(a.db().handle(), "SELECT status FROM alerts WHERE alert_uid=?", -1, &st, nullptr); sqlite3_bind_text(st, 1, uid, -1, SQLITE_TRANSIENT); std::string r = sqlite3_step(st) == SQLITE_ROW ? (const char*)sqlite3_column_text(st, 0) : "?"; sqlite3_finalize(st); return r; };
        auto count = [&](const char* action) { int n = 0; for (auto& e : a.audit()->all()) if (e.action == action) n++; return n; };
        auto idOf = [&](const char* path, char c) { long long id = 0; for (auto& al : svc.alerts(0, false)) if (al.path == path && al.sha256 == std::string(64, c) && al.userId == u.id) id = al.id; return id; };
        CHECK(svc.onAlert(u.id, alert("g-1", "/tmp/gone.sh", 'a')).ok && svc.onAlert(u.id, alert("g-2", "/tmp/gone.sh", 'b')).ok && svc.onAlert(u.id, alert("g-3", "/tmp/gone.sh", 'c')).ok && svc.onAlert(u.id, alert("g-4", "/tmp/other.sh", 'd')).ok && svc.onAlert(u2.id, alert("g-5", "/tmp/gone.sh", 'a')).ok);
        CHECK(svc.acknowledgeAlerts(0, idOf("/tmp/gone.sh", 'c')).count == 1 && statusOf("g-3") == "acknowledged");               // an acknowledged repeat for the same path is closed too
        const double riskBefore = org.risk().orgScore; const size_t reports0 = org.reports().size(); const int failed0 = count("agent_command_failed");
        // a different error is still an error, and the alert stays open
        { auto p = svc.prepare(u.id, "quarantine_file", {{"path", "/tmp/other.sh"}}, idOf("/tmp/other.sh", 'd')); CHECK(p.ok);
          auto d = svc.complete("dev-gone", {{"v", 1}, {"id", p.id}, {"ok", false}, {"error", "cannot move the file: Permission denied"}}); CHECK(d.known && !d.ok && d.message.find("Permission denied") != std::string::npos && statusOf("g-4") == "active" && count("agent_command_failed") == failed0 + 1 && count("malware_file_gone") == 0); }
        // "file not found": resolved, not an error
        auto p = svc.prepare(u.id, "quarantine_file", {{"path", "/tmp/gone.sh"}}, idOf("/tmp/gone.sh", 'a')); CHECK(p.ok);
        auto d = svc.complete("dev-gone", {{"v", 1}, {"id", p.id}, {"ok", false}, {"error", "file not found"}});
        CHECK(d.known && d.ok && d.message.find("already gone") != std::string::npos && d.message.find("file removed") != std::string::npos);
        CHECK(statusOf("g-1") == "file_removed" && statusOf("g-2") == "file_removed" && statusOf("g-3") == "file_removed");               // this alert and every repeat for the path (other hash, acknowledged one)
        CHECK(statusOf("g-4") == "active" && statusOf("g-5") == "active");                                                           // another path and another PC are untouched
        CHECK(count("malware_file_gone") == 1 && count("agent_command_failed") == failed0 + 1);                                       // one audit entry, and no "failed" entry for this
        { bool ok = false; for (auto& e : a.audit()->all()) if (e.action == "malware_file_gone" && e.details.find("/tmp/gone.sh") != std::string::npos && e.details.find("Sara Khan") != std::string::npos && e.details.find("3 open alert(s)") != std::string::npos) ok = true; CHECK(ok); }
        CHECK(org.reports().size() == reports0);
        { int open = 0; bool listed = false; for (auto& al : svc.alerts(0, true)) { open++; if (al.path == "/tmp/gone.sh" && al.userId == u.id) listed = true; } CHECK(!listed && open == 2); }   // gone from Open alerts, still under All alerts
        { bool all = false; for (auto& al : svc.alerts(0, false)) if (al.status == "file_removed") all = true; CHECK(all); }
        CHECK(svc.activeAlerts() == 2); { int ua = 0; for (auto& ur : org.risk().users) if (ur.userId == u.id) ua = ur.alerts; CHECK(ua == 1 && org.risk().orgScore <= riskBefore); }   // no longer counts for risk
        { UserRow ur; org.users().find(u.id, ur); CHECK(!ur.isolated); }
        // a reply for a command that is no longer pending changes nothing
        { auto d2 = svc.complete("dev-gone", {{"v", 1}, {"id", p.id}, {"ok", false}, {"error", "file not found"}}); CHECK(!d2.known && count("malware_file_gone") == 1); }
        // the file coming back later is a new event
        CHECK(!svc.onAlert(u.id, alert("g-6", "/tmp/gone.sh", 'a')).duplicate && statusOf("g-6") == "active");
        // a path that is not in the command, or an alert already handled: still closes nothing else
        { auto p2 = svc.prepare(u.id, "quarantine_file", {{"path", "/tmp/never-alerted.sh"}}, 0); CHECK(p2.ok); auto d3 = svc.complete("dev-gone", {{"v", 1}, {"id", p2.id}, {"ok", false}, {"error", "file not found"}}); CHECK(d3.ok && statusOf("g-6") == "active" && statusOf("g-4") == "active"); }
        CHECK(a.audit()->verify().ok()); a.logout();
    }

    {   // ======================= NEXT_TASK_7 step 2: cross-check Agent report against Nmap =======================
        auto K = [](const char* pr, int po) { return PortKey{pr, po}; }; auto has = [](const std::vector<PortKey>& v, PortKey k) { return std::find(v.begin(), v.end(), k) != v.end(); };
        auto base = [&] { CrossInput in; in.hasAgent = true; in.agentOnline = true; in.haveReport = true; in.reportAgeSeconds = 30; return in; };
        // ---- skipping instead of guessing
        { CrossInput in = base(); in.hasAgent = false; auto r = crossCheck(in); CHECK(!r.checked && r.skipReason.find("no Agent") != std::string::npos && r.unreported.empty());
          in = base(); in.agentOnline = false; r = crossCheck(in); CHECK(!r.checked && r.skipReason.find("offline") != std::string::npos);
          in = base(); in.haveReport = false; in.reportAgeSeconds = -1; r = crossCheck(in); CHECK(!r.checked && r.skipReason.find("not sent a report") != std::string::npos);
          in = base(); in.reportAgeSeconds = 301; in.nmap = {{"tcp", 31337, "open"}}; r = crossCheck(in); CHECK(!r.checked && r.skipReason.find("5 min 1 s old") != std::string::npos && r.skipReason.find("limit is 5 min") != std::string::npos && r.unreported.empty());      // stale: no false alarm
          in.reportAgeSeconds = 420; r = crossCheck(in); CHECK(!r.checked && r.skipReason.find("7 min 0 s old") != std::string::npos);
          in.reportAgeSeconds = 300; r = crossCheck(in); CHECK(r.checked && has(r.unreported, K("tcp", 31337))); in.reportAgeSeconds = 0; CHECK(crossCheck(in).checked); }                                   // exactly 5 minutes still counts
        // ---- the main cases
        { CrossInput in = base(); in.nmap = {{"tcp", 22, "open"}, {"tcp", 80, "open"}, {"tcp", 31337, "open"}, {"tcp", 25, "filtered"}, {"tcp", 23, "closed"}}; in.agentListening = {{"tcp", 22}, {"tcp", 80}, {"tcp", 631}, {"udp", 5353}};
          auto r = crossCheck(in); CHECK(r.checked && r.unreported == std::vector<PortKey>{K("tcp", 31337)} && r.localOnly == (std::vector<PortKey>{K("tcp", 631), K("udp", 5353)}) && r.uncertain.empty());
          CHECK(describeCross(r).find("1 open port(s)") != std::string::npos && describeCross(r).find("2 port(s) listen") != std::string::npos && describeCross(r).find("not a risk") != std::string::npos);
          in.agentListening.push_back({"tcp", 31337}); r = crossCheck(in); CHECK(r.unreported.empty() && describeCross(r).find("every open port") != std::string::npos);
          in = base(); in.nmap = {{"tcp", 25, "filtered"}}; in.agentListening = {{"tcp", 25}}; r = crossCheck(in); CHECK(r.unreported.empty() && r.localOnly == std::vector<PortKey>{K("tcp", 25)});                                     // filtered by a firewall: local only, not a risk
          in = base(); r = crossCheck(in); CHECK(r.checked && r.unreported.empty() && r.localOnly.empty() && describeCross(r).find("every open port") != std::string::npos); }
        // ---- IPv4/IPv6 duplicates in the Agent's list collapse; the same port on tcp and udp are two ports
        { CrossInput in = base(); in.nmap = {{"tcp", 22, "open"}, {"tcp", 8080, "open"}, {"udp", 53, "open"}}; in.agentListening = {{"tcp", 22}, {"tcp", 22}, {"tcp", 8080}, {"tcp", 8080}, {"tcp", 8080}, {"tcp", 53}};
          auto r = crossCheck(in); CHECK(r.unreported == std::vector<PortKey>{K("udp", 53)} && r.localOnly == std::vector<PortKey>{K("tcp", 53)}); }                                                                       // tcp/53 listening does not explain udp/53
        // ---- UDP: open|filtered is uncertain and never a mismatch; a confirmed udp "open" that the Agent does not list is
        { CrossInput in = base(); in.nmap = {{"udp", 161, "open|filtered"}, {"udp", 123, "open|filtered"}, {"udp", 69, "open"}}; in.agentListening = {{"udp", 123}, {"udp", 5353}};
          auto r = crossCheck(in); CHECK(r.unreported == std::vector<PortKey>{K("udp", 69)} && r.uncertain == std::vector<PortKey>{K("udp", 161)} && r.localOnly == std::vector<PortKey>{K("udp", 5353)} && !has(r.unreported, K("udp", 161))); }
        // ---- with the database: flags, risk, audit, report, status, stale and new-scan behaviour
        { std::string d16 = dir + "/xcheck"; NOW = 17000000; std::string last; AuthService a(d16, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
          SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
          CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
          OrgService org(a.db(), *a.audit(), clk, "boss"); auto u = org.addUser("Sara Khan", "10.0.8.11", "IT"), u2 = org.addUser("No Agent", "10.0.8.12", "IT"); CHECK(u.ok && u2.ok);
          auto sql = [&](const std::string& q) { sqlite3_exec(a.db().handle(), q.c_str(), nullptr, nullptr, nullptr); };
          sql("INSERT INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(u.id) + ",'dev-x','k','t')"); sql("UPDATE users SET status='online' WHERE id=" + std::to_string(u.id));
          std::vector<ScanPort> sp; for (auto t : {std::make_tuple("tcp", 22, "open"), std::make_tuple("tcp", 80, "open"), std::make_tuple("tcp", 31337, "open"), std::make_tuple("tcp", 25, "filtered"), std::make_tuple("udp", 161, "open|filtered")}) { ScanPort p; p.proto = std::get<0>(t); p.port = std::get<1>(t); p.state = std::get<2>(t); p.service = "x"; sp.push_back(p); }
          org.scanFinished(u.id, sp); const double riskNoCheck = org.risk().orgScore;
          auto sevOf = [&](int port) { for (auto& p : org.users().ports(u.id)) if (p.port == port && p.proto == "tcp") return p.severity; return std::string("?"); };
          // no report yet: skipped with a plain message, nothing flagged
          org.crossCheck(u.id); { auto st = org.crossStatus(u.id); CHECK(st.known && !st.checked && st.message.find("not sent a report") != std::string::npos && st.unreported == 0 && org.risk().orgScore == riskNoCheck); }
          // a fresh report: 31337 is open in Nmap but not listed by the Agent
          const std::string normalSev = sevOf(31337); size_t reports0 = org.reports().size();
          org.expectCrossCheck(u.id); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22},{"proto":"tcp","port":22},{"proto":"tcp","port":80},{"proto":"tcp","port":631},{"proto":"udp","port":5353}])");     // storing the report runs the waiting check
          { auto st = org.crossStatus(u.id); CHECK(st.known && st.checked && st.unreported == 1 && st.localOnly.size() == 2 && st.uncertain.size() == 1 && st.message.find("NOT in the Agent's report") != std::string::npos); }
          CHECK(sevOf(31337) == "High" && org.risk().orgScore >= riskNoCheck && (normalSev == "High" || org.risk().orgScore > riskNoCheck));                                     // High, so it adds risk like any High port
          { bool flagged = false; for (auto& p : org.users().ports(u.id)) if (p.port == 31337 && p.unreported) flagged = true; CHECK(flagged); bool other = false; for (auto& p : org.users().ports(u.id)) if (p.port != 31337 && p.unreported) other = true; CHECK(!other); }
          { bool logged = false; for (auto& e : a.audit()->all()) if (e.action == "crosscheck_unreported" && e.details.find("31337/tcp") != std::string::npos && e.details.find("Agent may be outdated") != std::string::npos) logged = true; CHECK(logged); }
          CHECK(org.reports().size() == reports0);
          { auto ro = org.risk(); int un = 0; for (auto& ur : ro.users) if (ur.userId == u.id) un = ur.unreported; CHECK(un == 1); }
          // the Agent now lists it: the flag goes away and the severity returns to the normal table
          org.expectCrossCheck(u.id); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22},{"proto":"tcp","port":80},{"proto":"tcp","port":31337}])"); CHECK(org.crossStatus(u.id).unreported == 0 && sevOf(31337) == normalSev);
          // a stale report: skipped, nothing flagged (also clears an earlier flag), clear message
          org.expectCrossCheck(u.id); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22}])"); CHECK(org.crossStatus(u.id).unreported == 2);               // 80 and 31337 are not in this report
          NOW += 301; org.crossCheck(u.id); { auto st = org.crossStatus(u.id); CHECK(!st.checked && st.unreported == 0 && st.message.find("old") != std::string::npos && sevOf(31337) == normalSev); } NOW -= 301;
          // offline Agent: skipped
          org.expectCrossCheck(u.id); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22}])"); CHECK(org.crossStatus(u.id).unreported == 2); sql("UPDATE users SET status='offline' WHERE id=" + std::to_string(u.id)); org.crossCheck(u.id); CHECK(!org.crossStatus(u.id).checked && org.crossStatus(u.id).message.find("offline") != std::string::npos && org.crossStatus(u.id).unreported == 0); sql("UPDATE users SET status='online' WHERE id=" + std::to_string(u.id));
          // a new scan replaces the ports (flags gone) and the check runs again
          org.expectCrossCheck(u.id); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22}])"); CHECK(org.crossStatus(u.id).unreported == 2);                                       // 80 and 31337 both unreported now
          org.scanFinished(u.id, sp); { bool any = false; for (auto& p : org.users().ports(u.id)) if (p.unreported) any = true; CHECK(!any); } org.crossCheck(u.id); CHECK(org.crossStatus(u.id).unreported == 2);
          // a PC without an Agent
          org.crossCheck(u2.id); { auto st = org.crossStatus(u2.id); CHECK(st.known && !st.checked && st.message.find("no Agent") != std::string::npos); }
          // removing the PC removes its report and result
          CHECK(org.removeUser(u.id, nullptr)); { sqlite3_stmt* q; sqlite3_prepare_v2(a.db().handle(), "SELECT (SELECT COUNT(*) FROM agent_reports)+(SELECT COUNT(*) FROM crosscheck WHERE user_id<>?)", -1, &q, nullptr); sqlite3_bind_int64(q, 1, u2.id); sqlite3_step(q); CHECK(sqlite3_column_int(q, 0) == 0); sqlite3_finalize(q); }
          CHECK(a.audit()->verify().ok()); a.logout(); }
    }
    std::string cmd = "rm -rf '" + dir + "'"; if (system(cmd.c_str())) {}
    // ================================================================ NEXT_TASK_11 (small): after Stop program, the text lines under the scan follow the action without a scan
    {
        std::string d11 = dir + "/stop11"; NOW = 25000000; std::string last; AuthService a(d11, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
        SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
        CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
        OrgService org(a.db(), *a.audit(), clk, "boss"); auto u = org.addUser("Stop PC", "10.0.11.11", "IT"); CHECK(u.ok);
        auto sql = [&](const std::string& q) { sqlite3_exec(a.db().handle(), q.c_str(), nullptr, nullptr, nullptr); };
        sql("INSERT INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(u.id) + ",'dev-s','k','t')"); sql("UPDATE users SET status='online' WHERE id=" + std::to_string(u.id));
        std::vector<ScanPort> sp; sp.push_back({"tcp", 22, "open", "ssh", "", ""}); org.scanFinished(u.id, sp, 90, 0);
        org.expectCrossCheck(u.id); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22,"program":"sshd"},{"proto":"udp","port":68,"program":"dhclient"},{"proto":"udp","port":5353,"program":"avahi-daemon"}])");
        const std::set<std::pair<std::string, int>> scanned = {{"tcp", 22}, {"udp", 68}, {"udp", 5353}};
        auto cs = org.crossStatus(u.id); CHECK(cs.checked && cs.localOnly.size() == 2 && cs.message.find("2 port(s)") != std::string::npos); CHECK(org.portTable(u.id, scanned).hidden.withProgram == 2);
        auto crossAudits = [&] { int n = 0; for (auto& e : a.audit()->all()) if (e.action.find("crosscheck") == 0) n++; return n; }; const int audits0 = crossAudits(); const double risk0 = org.risk().orgScore;
        org.agentListenerGone(u.id, "udp", 68);                                                                                          // what the Console does when the Agent stopped the program on 68/udp
        cs = org.crossStatus(u.id); CHECK(cs.localOnly.size() == 1 && cs.localOnly[0].second == 5353 && cs.message.find("1 port(s)") != std::string::npos && cs.message.find("2 port(s)") == std::string::npos);
        CHECK(org.portTable(u.id, scanned).hidden.withProgram == 1 && org.portTable(u.id, scanned).hidden.line().find("1 of them has a program running") != std::string::npos);
        CHECK(crossAudits() == audits0 && org.risk().orgScore == risk0);                                                                  // no new audit entry, no scan, no change in the risk score
        org.agentListenerGone(u.id, "udp", 5353); CHECK(org.crossStatus(u.id).localOnly.empty() && org.portTable(u.id, scanned).hidden.withProgram == 0 && org.portTable(u.id, scanned).hidden.line().find("program running") == std::string::npos);
        a.logout();
    }
    // ================================================================ NEXT_TASK_14: Console-blocked ports that the PC's own firewall (ufw) keeps out are not rows
    {
        auto row = [](const char* proto, int port, const char* state, bool closed = false) { PortRow r; r.proto = proto; r.port = port; r.state = state; r.adminClosed = closed; r.severity = "Medium"; r.service = "svc"; return r; };
        auto agent = [](bool known, bool active, std::vector<std::pair<const char*, int>> allow, bool complete = true) { AgentView a; a.hasAgent = true; a.online = true; a.haveReport = true; a.ageSeconds = 10; a.ufwKnown = known; a.ufwActive = active; a.ufwComplete = complete; for (auto& k : allow) { AgentView::Allow x; x.proto = k.first; x.from = x.to = k.second; a.ufwAllow.push_back(x); } return a; };
        for (const char* pr : {"tcp", "udp"}) {                                                                                                                                       // TCP and UDP behave the same
            const std::string P = pr;
            { auto t = buildPortTable({row(pr, 8080, "closed", true)}, agent(true, true, {}), 0, 0, {}); CHECK(t.shown.empty() && t.hidden.hidden == 1 && t.hidden.blockedByConsole == 1 && t.hiddenBlocked.size() == 1 && t.hiddenBlocked[0] == std::make_pair(P, 8080)
                && t.hidden.line() == "1 port is hidden by the firewall (1 blocked by the Console)"); }                                                                              // ufw active, rule deleted: hidden, counted, listed for Manage
            { auto t = buildPortTable({row(pr, 8080, "closed", true)}, agent(true, true, {{pr, 8080}}), 0, 0, {}); CHECK(t.shown.size() == 1 && t.shown[0].view.firewall == "Blocked by Console" && t.hidden.hidden == 0 && t.hidden.blockedByConsole == 0); }   // rule present (also: re-added by hand) shows the row
            { auto t = buildPortTable({row(pr, 8080, "closed", true)}, agent(true, false, {}), 0, 0, {}); CHECK(t.shown.size() == 1 && t.hidden.hidden == 0); }                       // ufw inactive: shown
            { auto t = buildPortTable({row(pr, 8080, "closed", true)}, agent(false, false, {}), 0, 0, {}); CHECK(t.shown.size() == 1 && t.hidden.hidden == 0); }                      // no ufw information in the report: shown as before
            { auto t = buildPortTable({row(pr, 8080, "closed", true)}, agent(true, true, {}, false), 0, 0, {}); CHECK(t.shown.size() == 1); }                                         // the list could not be read completely: nothing is hidden because of it
            { auto t = buildPortTable({row(pr, 8080, "closed", true)}, agent(true, true, {{pr == P ? (P == "tcp" ? "udp" : "tcp") : "tcp", 8080}}), 0, 0, {}); CHECK(t.shown.empty() && t.hidden.blockedByConsole == 1); }   // an allow for the OTHER protocol does not count
        }
        { AgentView a = agent(true, true, {}); AgentView::Allow r; r.proto = "tcp"; r.from = 6000; r.to = 6010; a.ufwAllow.push_back(r); CHECK(a.ufwAllows("tcp", 6005) && !a.ufwAllows("tcp", 6011) && !a.ufwHides("tcp", 6005) && a.ufwHides("tcp", 7000)); }
        { Listener l; l.proto = "tcp"; l.port = 80; l.program = "apache2"; auto a = agent(true, true, {}); a.listeners = {l};
          auto t = buildPortTable({row("tcp", 80, "closed", true), row("tcp", 25, "filtered")}, a, 0, 0, {}); CHECK(t.hidden.hidden == 2 && t.hidden.blockedByConsole == 1 && t.hidden.withProgram == 1 && t.hidden.line() == "2 ports are hidden by the firewall (1 blocked by the Console, 1 of them has a program running)"); }
        // after Reopen without a rescan: "Allowed" only when ufw says so (a restored rule); ufw active and no rule: hidden, not blocked; unknown: Firewall "unknown"
        { auto r = row("tcp", 8080, "closed"); r.unverified = true;
          { auto t = buildPortTable({r}, agent(true, true, {{"tcp", 8080}}), 0, 0, {}); CHECK(t.shown.size() == 1 && t.shown[0].view.firewall == "Allowed" && !t.shown[0].row.adminClosed); }
          { auto t = buildPortTable({r}, agent(true, true, {}), 0, 0, {}); CHECK(t.shown.empty() && t.hidden.hidden == 1 && t.hidden.blockedByConsole == 0 && t.hidden.line() == "1 port is hidden by the firewall"); }
          { auto t = buildPortTable({r}, agent(true, false, {}), 0, 0, {}); CHECK(t.shown.size() == 1 && t.shown[0].view.firewall == "Allowed"); }                                   // ufw inactive: nothing else keeps it out
          { auto t = buildPortTable({r}, agent(false, false, {}), 0, 0, {}); CHECK(t.shown.size() == 1 && t.shown[0].view.firewall == "unknown"); }                              // unknown: never claims Allowed
          auto plain = row("tcp", 8080, "open"); auto t = buildPortTable({plain}, agent(true, true, {}), 0, 0, {}); CHECK(t.shown.size() == 1 && t.shown[0].view.firewall == "Allowed"); }   // an ordinary scanned open row is untouched
        // with the database: stored report, override audit (once per situation), reopen state, risk untouched
        { std::string d14 = dir + "/ufw14"; NOW = 19000000; std::string last; AuthService a(d14, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
          SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
          CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
          OrgService org(a.db(), *a.audit(), clk, "boss"); auto u = org.addUser("Ufw PC", "10.0.14.11", "IT"); CHECK(u.ok);
          auto sql = [&](const std::string& q) { sqlite3_exec(a.db().handle(), q.c_str(), nullptr, nullptr, nullptr); };
          sql("INSERT INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(u.id) + ",'dev-u','k','t')"); sql("UPDATE users SET status='online' WHERE id=" + std::to_string(u.id));
          std::vector<ScanPort> sp; sp.push_back({"tcp", 22, "open", "ssh", "", ""}); sp.push_back({"tcp", 8080, "closed", "http-alt", "", ""}); sp.push_back({"udp", 5353, "closed", "mdns", "", ""}); org.scanFinished(u.id, sp);      // real scan rows for the two ports (a port with no scan row has nothing to show after Reopen)
          org.users().setBlocked(u.id, "tcp", 8080, true); org.users().setBlocked(u.id, "udp", 5353, true);
          auto overrides = [&] { int n = 0; for (auto& e : a.audit()->all()) if (e.action == "ufw_override_attempt") n++; return n; };
          const double risk0 = org.risk().orgScore; const size_t reports0 = org.reports().size();
          auto rep = [&](const std::string& ufw) { org.storeAgentUfw(u.id, ufw); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22}])"); };
          auto count = [&] { auto t = org.portTable(u.id, {}); return std::make_pair((int)t.shown.size(), t.hidden.blockedByConsole); };
          // no ufw information: both blocked rows (plus 22) are shown
          CHECK(org.agentView(u.id).ufwKnown == false); CHECK(count().first == 3 && count().second == 0); org.storeAgentUfw(u.id, "null"); CHECK(count().first == 3);
          // ufw active, rules deleted by hand: both hidden, counted, the line says so, and the blocks are still in the record
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22}]})"); CHECK(count().first == 1 && count().second == 2); CHECK(org.users().blockedPorts(u.id).size() == 2);
          { auto t = org.portTable(u.id, {}); CHECK(t.hidden.line() == "2 ports are hidden by the firewall (2 blocked by the Console)"); } CHECK(overrides() == 0);
          // someone runs "ufw allow 8080/tcp": the row is back as Blocked by Console, one audit entry, and a second report adds none
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22},{"proto":"tcp","port":8080}]})"); CHECK(count().first == 2 && count().second == 1 && overrides() == 1);
          { bool found = false; for (auto& e : a.audit()->all()) if (e.action == "ufw_override_attempt" && e.details == "Local firewall allows 8080/tcp on Ufw PC (10.0.14.11), which the Console blocked. The block still holds.") found = true; CHECK(found); }
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22},{"proto":"tcp","port":8080}]})"); CHECK(overrides() == 1);
          CHECK(org.users().blockedPorts(u.id).count({"tcp", 8080}) == 1);                                                                                                  // the block is unchanged
          // removed, then added again: a new entry
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22}]})"); CHECK(overrides() == 1 && count().second == 2);
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22},{"proto":"tcp","port":8080}]})"); CHECK(overrides() == 2);
          // UDP too
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22},{"proto":"udp","port":5353}]})"); CHECK(overrides() == 3 && count().first == 2);
          // ufw inactive / not installed: rows shown, no override entries
          rep(R"({"installed":true,"active":false,"complete":true,"allow":[]})"); CHECK(count().first == 3 && overrides() == 3); rep(R"({"installed":false})"); CHECK(count().first == 3 && org.agentView(u.id).ufwKnown && !org.agentView(u.id).ufwActive);
          // Reopen 8080 (helper restored a stored rule): the row says Allowed; no rule restored and ufw active without an allow: the row is hidden (not blocked); ufw unknown: "unknown"
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22}]})");
          HelperReply ro = parseHelperReply(R"J({"ok":true,"change_id":"c-0100","previous":"closed","current":"open","note":"also restored ufw allow 8080/tcp (IPv4 and IPv6)","ufw":"restored"})J"); CHECK(ro.ufw == "restored");
          org.changeApplied(u.id, "open_port 8080 tcp", ro); { auto t = org.portTable(u.id, {}); bool ok8080 = false; for (auto& sp2 : t.shown) if (sp2.row.port == 8080 && sp2.row.proto == "tcp" && sp2.view.firewall == "Allowed" && !sp2.row.adminClosed) ok8080 = true; CHECK(ok8080 && org.users().blockedPorts(u.id).count({"tcp", 8080}) == 0); }
          HelperReply rn = parseHelperReply(R"({"ok":true,"change_id":"c-0101","previous":"closed","current":"open"})"); CHECK(rn.ufw.empty());
          org.changeApplied(u.id, "open_port 5353 udp", rn); { auto t = org.portTable(u.id, {}); bool has5353 = false; for (auto& sp2 : t.shown) if (sp2.row.port == 5353) has5353 = true; CHECK(!has5353 && t.hidden.hidden >= 1 && t.hidden.blockedByConsole == 0); }
          org.storeAgentUfw(u.id, "null"); { auto t = org.portTable(u.id, {}); bool unk = false; for (auto& sp2 : t.shown) if (sp2.row.port == 5353 && sp2.view.firewall == "unknown") unk = true; CHECK(unk); }
          org.scanFinished(u.id, sp); { auto t = org.portTable(u.id, {}); for (auto& sp2 : t.shown) CHECK(sp2.view.firewall != "unknown"); }                              // a scan confirms the state again
          // Close port: the helper removed the ufw allow rule -> the new block is hidden at once, and the override check stays quiet
          rep(R"({"installed":true,"active":true,"complete":true,"allow":[{"proto":"tcp","port":22},{"proto":"tcp","port":8080}]})"); const int ov = overrides();
          HelperReply rc = parseHelperReply(R"J({"ok":true,"change_id":"c-0102","previous":"open","current":"closed","note":"also removed ufw allow 8080/tcp (IPv4 and IPv6)","ufw":"removed"})J");
          org.changeApplied(u.id, "close_port 8080 tcp", rc); CHECK(count().second == 1 && overrides() == ov && org.users().blockedPorts(u.id).count({"tcp", 8080}) == 1);
          CHECK(org.risk().orgScore == risk0);                                                                                          // hiding or showing rows never changes the risk score
          (void)reports0;
          CHECK(a.audit()->verify().ok()); a.logout(); }
    }
    // ================================================================ NEXT_TASK_9: what is behind each port (pure classifier, hidden-ports line, stored block list)
    {
        auto row = [](const char* proto, int port, const char* state, bool closed = false, const char* sev = "Medium") { PortRow r; r.proto = proto; r.port = port; r.state = state; r.adminClosed = closed; r.severity = sev; r.service = "svc"; return r; };
        auto agent = [](std::vector<Listener> l, bool fresh = true) { AgentView a; a.hasAgent = true; a.online = true; a.haveReport = true; a.ageSeconds = fresh ? 10 : 900; a.listeners = l; return a; };
        auto L = [](const char* proto, int port, const char* prog, const char* unit = "", bool loop = false) { Listener l; l.proto = proto; l.port = port; l.program = prog; l.unit = unit; l.pid = 100; l.loopOnly = loop; return l; };
        // (a) open + program listening
        { auto v = classifyView(row("tcp", 80, "open"), agent({L("tcp", 80, "apache2", "apache2.service")})); CHECK(v.kind == PortKind::OpenProgram && v.behind == "apache2" && v.firewall == "Allowed" && v.state == "open" && v.canClose && v.canCloseStop && !v.canStop && !v.canReopen && v.countsForRisk && v.label == "Open, program listening"); }
        // (b) allowed, nothing listening (Nmap closed, Agent does not list it): clearly marked, closable, not a risk, no stop button
        { auto v = classifyView(row("tcp", 23, "closed", false, "High"), agent({L("tcp", 80, "apache2")})); CHECK(v.kind == PortKind::AllowedNothing && v.behind == "nothing" && v.state == "closed" && v.firewall == "Allowed" && v.canClose && !v.canCloseStop && !v.canStop && !v.countsForRisk && v.severityShown == "Info" && v.label.find("allowed but nothing listening") != std::string::npos); }
        // (c) closed by the Console, program still running: Stop program + Reopen port
        { auto v = classifyView(row("tcp", 80, "closed", true), agent({L("tcp", 80, "apache2", "apache2.service")})); CHECK(v.kind == PortKind::BlockedProgram && v.behind == "apache2" && v.firewall == "Blocked by Console" && v.canStop && v.canReopen && !v.canClose && !v.canCloseStop && !v.countsForRisk && v.label.find("program still running") != std::string::npos); }
        { auto v = classifyView(row("tcp", 80, "closed", true), agent({L("tcp", 22, "sshd")})); CHECK(v.kind == PortKind::BlockedNothing && v.behind == "nothing" && !v.canStop && v.canReopen); }          // blocked, nothing behind it any more
        { auto v = classifyView(row("tcp", 80, "closed", true), agent({}, false)); CHECK(v.kind == PortKind::BlockedNothing && v.behind == "unknown" && !v.canStop && v.canReopen && v.tooltip.find("minutes old") != std::string::npos); }   // stale report: no guessing
        // (d) protected: SSH, sshd, the Cyber Chowki Agent: never closed-and-stopped, with the reason
        { auto v = classifyView(row("tcp", 22, "open"), agent({L("tcp", 22, "sshd", "ssh.service")})); CHECK(v.kind == PortKind::Protected && !v.canClose && !v.canCloseStop && !v.canStop && v.closeStopWhy.find("SSH") != std::string::npos); }
        { auto v = classifyView(row("tcp", 2222, "open"), agent({L("tcp", 2222, "sshd")})); CHECK(v.kind == PortKind::Protected && !v.canCloseStop && !v.closeStopWhy.empty()); }
        { auto v = classifyView(row("tcp", 8443, "open"), agent({L("tcp", 8443, "cyberchowki-agent")})); CHECK(v.kind == PortKind::Protected && !v.canCloseStop && !v.canClose); }
        { auto v = classifyView(row("tcp", 9000, "closed", true), agent({L("tcp", 9000, "cyberchowki-agent")})); CHECK(v.kind == PortKind::BlockedProgram && !v.canStop && !v.stopWhy.empty() && v.canReopen); }          // blocked, but the Agent itself: Stop refused
        // mismatch: Nmap open but the Agent does not list it -> still the High "Unreported open port" finding
        { PortRow r = row("tcp", 31337, "open", false, "High"); r.unreported = true; auto v = classifyView(r, agent({L("tcp", 22, "sshd")})); CHECK(v.kind == PortKind::Unreported && v.canClose && !v.canCloseStop && !v.closeStopWhy.empty() && v.countsForRisk && v.behind == "not reported"); }
        // no usable Agent report: only Close port, with the reason; never a guess
        { auto v = classifyView(row("tcp", 80, "open"), agent({}, false)); CHECK(v.kind == PortKind::OpenNoAgentInfo && v.canClose && !v.canCloseStop && v.behind == "unknown" && v.closeStopWhy.find("minutes old") != std::string::npos); }
        { AgentView none; auto v = classifyView(row("tcp", 80, "open"), none); CHECK(v.kind == PortKind::OpenNoAgentInfo && v.closeStopWhy.find("no Agent") != std::string::npos); AgentView off = agent({L("tcp", 80, "x")}); off.online = false; CHECK(classifyView(row("tcp", 80, "open"), off).kind == PortKind::OpenNoAgentInfo); }
        { auto v = classifyView(row("tcp", 80, "open"), agent({L("tcp", 80, "")})); CHECK(v.kind == PortKind::OpenProgramUnnamed && v.canClose && !v.canCloseStop && !v.closeStopWhy.empty()); }              // an older Agent that does not name programs
        { auto v = classifyView(row("tcp", 631, "closed"), agent({L("tcp", 631, "cupsd", "cups.service", true)})); CHECK(v.kind == PortKind::AllowedLocalOnly && v.canClose && !v.countsForRisk); }          // listens on 127.0.0.1 only
        { auto v = classifyView(row("tcp", 23, "closed"), agent({}, false)); CHECK(v.kind == PortKind::AllowedClosed && v.behind == "unknown" && v.canClose); }
        // ---- NEXT_TASK_10 Fix D: UDP. Nmap cannot confirm a silent UDP listener; when the PC reports a program listening, the row says so
        { auto v = classifyView(row("udp", 5353, "closed"), agent({L("udp", 5353, "nc")}));
          CHECK(v.kind == PortKind::OpenProgram && v.behind == "nc" && v.state == "open" && v.label == "Open, program listening" && v.canClose && v.canCloseStop && v.countsForRisk && v.tooltip.find("UDP: Nmap cannot confirm silent UDP ports; the PC reports a program listening.") != std::string::npos); }   // never "nothing" for a port the Agent lists
        { auto v = classifyView(row("udp", 5353, "closed"), agent({L("udp", 123, "chronyd")})); CHECK(v.kind == PortKind::AllowedNothing && v.behind == "nothing" && v.canClose && !v.canCloseStop); }        // Agent: not listening, Nmap: closed -> as before
        { auto v = classifyView(row("udp", 5353, "closed"), agent({L("udp", 5353, "avahi-daemon", "", true)})); CHECK(v.kind == PortKind::AllowedLocalOnly && !v.canCloseStop); }                                  // 127.0.0.1 only: not reachable
        { auto v = classifyView(row("udp", 5353, "closed"), agent({L("udp", 5353, "nc")}, false)); CHECK(v.kind == PortKind::AllowedClosed && v.behind == "unknown"); }                                           // stale report: no claim
        { auto v = classifyView(row("udp", 5353, "closed"), agent({L("udp", 5353, "")})); CHECK(v.kind == PortKind::OpenProgramUnnamed && v.canClose && !v.canCloseStop); }
        { auto v = classifyView(row("tcp", 8080, "closed"), agent({L("tcp", 8080, "python3")})); CHECK(v.kind == PortKind::AllowedLocalOnly && v.label == "Closed, program not reachable"); }                       // TCP closed + listening: unchanged (Nmap would have connected)
        { auto v = classifyView(row("udp", 5353, "closed", true), agent({L("udp", 5353, "nc")})); CHECK(v.kind == PortKind::BlockedProgram && v.canStop && v.canReopen); }                                        // closed by the Console, nc still running
        { auto t = buildPortTable({row("udp", 5353, "open|filtered"), row("udp", 161, "open|filtered"), row("udp", 5353 + 1, "closed")}, agent({L("udp", 161, "snmpd")}), 0, 0, {});
          CHECK(t.shown.size() == 2 && t.shown[1].row.port == 161 && t.shown[1].view.countsForRisk && t.shown[0].row.port == 5354 && t.hidden.uncertainUdp == 1 && t.hidden.hidden == 0); }          // NEXT_TASK_26 5b: open|filtered is a row (and counts) only with a program listening behind it
        // ---- NEXT_TASK_10 Fix B: a connection timeout says the Console's SSH looks blocked
        CHECK(sshTimeoutText("Timeout connecting to 192.168.100.20") && sshTimeoutText("Connection timed out") && !sshTimeoutText("Connection refused") && !sshTimeoutText("No route to host") && !sshTimeoutText(""));
        // every state has its own badge text; the legend lists the four required states with different text
        { std::set<std::string> b; for (auto k : {PortKind::Protected, PortKind::OpenProgram, PortKind::OpenNoAgentInfo, PortKind::Unreported, PortKind::AllowedNothing, PortKind::AllowedClosed, PortKind::AllowedLocalOnly, PortKind::BlockedProgram, PortKind::BlockedNothing}) b.insert(badgeText(k)); CHECK(b.size() == 9);
          auto lg = legendEntries(); CHECK(lg.size() == 4); std::set<std::string> lb; for (auto& e : lg) { lb.insert(e.badge); CHECK(!e.meaning.empty()); } CHECK(lb.size() == 4 && lg[0].kind == PortKind::OpenProgram && lg[1].kind == PortKind::AllowedNothing && lg[2].kind == PortKind::BlockedProgram && lg[3].kind == PortKind::Protected); }
        // the table: filtered ports are NOT rows, only counted; closed ports the firewall lets in ARE rows; the sort puts what matters first
        { std::vector<PortRow> rows = {row("tcp", 22, "open"), row("tcp", 80, "filtered"), row("tcp", 23, "closed"), row("tcp", 25, "filtered"), row("udp", 161, "open|filtered"), row("tcp", 8080, "open"), row("tcp", 443, "closed", true)};
          auto t = buildPortTable(rows, agent({L("tcp", 22, "sshd"), L("tcp", 80, "apache2"), L("tcp", 8080, "python3"), L("tcp", 443, "apache2")}), 90, 0, {});
          CHECK(t.shown.size() == 4);                                                                                                  // 22, 23, 8080, 443 only
          for (auto& sp : t.shown) CHECK(sp.row.state != "filtered" && sp.row.state != "open|filtered");
          CHECK(t.shown[0].row.port == 443 || t.shown[0].view.kind == PortKind::BlockedProgram);                                       // closed-by-Console-but-running first
          CHECK(t.hidden.hidden == 2 + 90 && t.hidden.withProgram == 1 && t.hidden.uncertainUdp == 1);                                 // 80 is hidden AND has a program (apache2); 25 has none
          CHECK(t.hidden.line() == "92 ports are hidden by the firewall (1 of them has a program running). 1 UDP port gave no answer (open or filtered, Nmap cannot tell)"); }
        { auto t = buildPortTable({row("tcp", 80, "filtered")}, agent({}), 0, 0, {}); CHECK(t.shown.empty() && t.hidden.line() == "1 port is hidden by the firewall"); }
        { auto t = buildPortTable({row("tcp", 80, "filtered")}, agent({L("tcp", 80, "apache2")}), 0, 0, {}); CHECK(t.hidden.line() == "1 port is hidden by the firewall (1 of them has a program running)"); }
        { auto t = buildPortTable({row("tcp", 80, "filtered")}, agent({}, false), 0, 0, {}); CHECK(t.hidden.line() == "1 port is hidden by the firewall" && !t.hidden.programKnown); }          // stale Agent list: count only, no claim about programs
        { auto t = buildPortTable({}, agent({}), 0, 0, {}); CHECK(t.hidden.line().empty() && t.shown.empty()); }
        // ports Nmap folded into "95 filtered ports": the Agent's listening ports inside the scanned set count as "have a program", loopback-only ones do not
        { std::set<std::pair<std::string, int>> scanned = {{"tcp", 22}, {"tcp", 80}, {"tcp", 631}, {"tcp", 3306}};
          auto t = buildPortTable({row("tcp", 22, "open")}, agent({L("tcp", 22, "sshd"), L("tcp", 80, "apache2"), L("tcp", 631, "cupsd", "", true), L("tcp", 40000, "x")}), 95, 0, scanned); CHECK(t.hidden.hidden == 95 && t.hidden.withProgram == 1);   // only 80
          auto t2 = buildPortTable({row("tcp", 22, "open")}, agent({L("tcp", 22, "sshd"), L("tcp", 80, "apache2")}), 95, 5, scanned); CHECK(t2.hidden.withProgram == 0);                                       // some folded ports are closed: cannot tell which, so no claim
          auto t3 = buildPortTable({row("tcp", 22, "open")}, agent({L("tcp", 22, "sshd"), L("tcp", 80, "apache2")}), 95, 0, {}); CHECK(t3.hidden.withProgram == 0); }                                      // scanned set unknown: no claim
        { std::set<std::pair<std::string, int>> scanned = {{"tcp", 25}, {"tcp", 80}}; auto t = buildPortTable({row("tcp", 25, "filtered")}, agent({L("tcp", 25, "postfix"), L("tcp", 80, "apache2")}), 3, 0, scanned); CHECK(t.hidden.hidden == 4 && t.hidden.withProgram == 2); }   // 25 is listed AND in the scanned set: counted once
        // the top-ports file parser: highest frequency first, per protocol
        { system(("mkdir -p '" + dir + "/nm'").c_str()); std::string f = dir + "/nm/nmap-services"; bool wrote = false; { std::ofstream o(f); wrote = o.good(); o << "# comment\nssh 22/tcp 0.18 # x\nhttp 80/tcp 0.48\nhttps 443/tcp 0.20\nsnmp 161/udp 0.14\ndomain 53/udp 0.29\nrare 9999/tcp 0.0001\nbad\n"; }
          auto top = topPortsFromServices(f, 2); CHECK(wrote); CHECK(top.size() == 4 && top.count({"tcp", 80}) && top.count({"tcp", 443}) && !top.count({"tcp", 22}) && top.count({"udp", 53}) && top.count({"udp", 161}) && topPortsFromServices(dir + "/nope", 100).empty()); }
        // ---- with the database: Nmap's folded counts, the Console's block list, the Agent's report
        { std::string d19 = dir + "/portview"; NOW = 18000000; std::string last; AuthService a(d19, kp, clk, [&](const std::string&, const std::string& o) { last = o; });
          SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
          CHECK(a.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
          OrgService org(a.db(), *a.audit(), clk, "boss"); auto u = org.addUser("Ali Raza", "10.0.9.11", "IT"); CHECK(u.ok);
          auto sql = [&](const std::string& q) { sqlite3_exec(a.db().handle(), q.c_str(), nullptr, nullptr, nullptr); };
          sql("INSERT INTO devices(user_id,device_id,device_key,enrolled_at) VALUES(" + std::to_string(u.id) + ",'dev-pv','k','t')"); sql("UPDATE users SET status='online' WHERE id=" + std::to_string(u.id));
          auto sp = [&](const char* pr, int port, const char* st) { ScanPort p; p.proto = pr; p.port = port; p.state = st; p.service = "svc"; return p; };
          org.scanFinished(u.id, {sp("tcp", 22, "open"), sp("tcp", 80, "open"), sp("tcp", 23, "closed")}, 95, 0);
          { auto m = org.users().scanMeta(u.id); CHECK(m.known && m.extraFiltered == 95 && m.extraClosed == 0); }
          org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22,"program":"sshd","pid":5,"unit":"ssh.service"},{"proto":"tcp","port":80,"program":"apache2","pid":6,"unit":"apache2.service"},{"proto":"tcp","port":9000,"program":"x","pid":7,"loop":true}])");
          { auto av = org.agentView(u.id); CHECK(av.hasAgent && av.online && av.haveReport && av.fresh() && av.listeners.size() == 3 && av.listeners[1].program == "apache2" && av.listeners[1].unit == "apache2.service" && av.listeners[2].loopOnly); }
          { auto t = org.portTable(u.id, {{"tcp", 22}, {"tcp", 80}, {"tcp", 23}, {"tcp", 25}}); CHECK(t.shown.size() == 3 && t.hidden.hidden == 95); bool sawNothing = false, sawProgram = false, sawProt = false; for (auto& x : t.shown) { if (x.row.port == 23) sawNothing = x.view.kind == PortKind::AllowedNothing; if (x.row.port == 80) sawProgram = x.view.kind == PortKind::OpenProgram; if (x.row.port == 22) sawProt = x.view.kind == PortKind::Protected; } CHECK(sawNothing && sawProgram && sawProt); }
          // the Agent report becomes stale after 5 minutes: the table stops claiming what is behind a port
          NOW += 400; { auto t = org.portTable(u.id, {}); CHECK(!t.agent.fresh()); for (auto& x : t.shown) if (x.row.port == 80) CHECK(x.view.kind == PortKind::OpenNoAgentInfo); } NOW -= 400;
          // the risk score: only open ports count. "allowed but nothing listening" (23 closed) adds nothing, and closing a port with the Console block does not change what a closed port adds
          const double riskBefore = org.risk().orgScore; org.scanFinished(u.id, {sp("tcp", 22, "open"), sp("tcp", 80, "open"), sp("tcp", 23, "closed"), sp("tcp", 21, "closed"), sp("tcp", 3389, "closed")}, 95, 0); CHECK(org.risk().orgScore == riskBefore);
          // Console block list: survives a rescan even when Nmap folds the port into "closed" or "filtered"
          org.users().setBlocked(u.id, "tcp", 80, true); CHECK(org.users().blockedPorts(u.id).count({"tcp", 80}));
          org.scanFinished(u.id, {sp("tcp", 22, "open"), sp("tcp", 80, "closed")}, 90, 0); { bool f80 = false; for (auto& p : org.users().ports(u.id)) if (p.port == 80) { f80 = p.adminClosed; } CHECK(f80); }
          org.scanFinished(u.id, {sp("tcp", 22, "open")}, 90, 5); { bool f80 = false; for (auto& p : org.users().ports(u.id)) if (p.port == 80) { f80 = p.adminClosed && p.state == "closed"; } CHECK(f80); }          // Nmap did not list 80 at all: still a row, blocked by the Console
          { auto t = org.portTable(u.id, {}); bool ok80 = false; for (auto& x : t.shown) if (x.row.port == 80) ok80 = x.view.kind == PortKind::BlockedProgram && x.view.canStop && x.view.canReopen; CHECK(ok80); }      // (c): blocked, and the fresh Agent report still lists apache2
          org.scanFinished(u.id, {sp("tcp", 22, "open"), sp("tcp", 80, "filtered")}, 90, 0); { bool ok80 = false; for (auto& x : org.portTable(u.id, {}).shown) if (x.row.port == 80) ok80 = x.view.kind == PortKind::BlockedProgram; CHECK(ok80); }      // even if the PC's own firewall hides it too, our block stays visible
          org.users().setBlocked(u.id, "tcp", 80, false); CHECK(!org.users().blockedPorts(u.id).count({"tcp", 80})); { bool any80 = false; for (auto& p : org.users().ports(u.id)) if (p.port == 80 && p.banner == "[console-block]") any80 = true; CHECK(!any80); }
          // NEXT_TASK_10: a connection timeout is explained; the helper's ufw note reaches the message; a stopped program leaves the stored Agent list at once
          { PcSshStore keys(a.db(), clk); PcAdmin admin(org, keys); SshResult res; res.status = SshStatus::ConnectFailed; res.message = "Timeout connecting to 10.0.9.11";
            auto o = admin.complete(u.id, "open_port 80 tcp", res); CHECK(!o.ok && o.message.find("SSH from the Console looks blocked (check the PC's firewall)") == 0 && o.message.find("Timeout connecting to 10.0.9.11") != std::string::npos);
            res.message = "Connection refused"; auto o2 = admin.complete(u.id, "open_port 80 tcp", res); CHECK(!o2.ok && o2.message.find("looks blocked") == std::string::npos);
            res = SshResult(); res.status = SshStatus::Ok; res.exitStatus = 0; res.out = R"J({"ok":true,"change_id":"c-0021","previous":"open","current":"closed","note":"also removed ufw allow 8080/tcp (IPv4 and IPv6)"})J";
            auto o3 = admin.complete(u.id, "close_port 8080 tcp", res); CHECK(o3.ok && o3.message == "Done. also removed ufw allow 8080/tcp (IPv4 and IPv6)");
            bool audited = false; for (auto& e : a.audit()->all()) if (e.action == "change_applied" && e.details.find("also removed ufw allow 8080/tcp (IPv4 and IPv6)") != std::string::npos) audited = true; CHECK(audited);                           // the audit log says which ufw rules were removed
            res.out = R"J({"ok":true,"change_id":"c-0022","previous":"closed","current":"open","note":"also restored ufw allow 8080/tcp (IPv4 and IPv6)"})J";
            auto o4 = admin.complete(u.id, "open_port 8080 tcp", res); CHECK(o4.ok && o4.message.find("also restored ufw allow 8080/tcp") != std::string::npos); }
          org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22,"program":"sshd"},{"proto":"udp","port":5353,"program":"nc"}])"); org.agentListenerGone(u.id, "udp", 5353);
          { auto av = org.agentView(u.id); CHECK(av.listeners.size() == 1 && av.listeners[0].port == 22 && av.fresh()); org.agentListenerGone(u.id, "udp", 5353); CHECK(org.agentView(u.id).listeners.size() == 1); }
          // the report (and so the PDF) shows the same table and the hidden-ports line
          { org.scanFinished(u.id, {sp("tcp", 22, "open"), sp("tcp", 80, "open"), sp("tcp", 23, "closed"), sp("tcp", 25, "filtered")}, 90, 0); org.storeAgentReport(u.id, R"([{"proto":"tcp","port":22,"program":"sshd"},{"proto":"tcp","port":80,"program":"apache2","unit":"apache2.service"}])");
          }          // (the port table now appears in the session report only as scans; the old per-action report layout is covered by the legacy-report test)
          // the audit entries of "Close port and stop program"
          org.closeAndStopRequested(u.id, "tcp", 80, "apache2"); org.closeAndStopAborted(u.id, "tcp", 80, "apache2", "The port could not be blocked: x"); { bool req = false, abo = false; for (auto& e : a.audit()->all()) { if (e.action == "close_and_stop_requested" && e.details.find("apache2") != std::string::npos && e.details.find("Ali Raza") != std::string::npos) req = true; if (e.action == "close_and_stop_aborted" && e.details.find("NOT stopped") != std::string::npos) abo = true; } CHECK(req && abo); }
          // a database from before the table existed: blocked ports are carried over from the old flag
          sql("DELETE FROM blocked_ports"); sql("UPDATE ports SET admin_closed=1 WHERE port=22"); sql("INSERT OR IGNORE INTO blocked_ports(user_id,proto,port,since) SELECT user_id,proto,port,seen_at FROM ports WHERE admin_closed=1"); CHECK(org.users().blockedPorts(u.id).count({"tcp", 22}));
        }
    }
    {   // ======================= NEXT_TASK_26 Part C: one report per login session =======================
        char tl[] = "/tmp/cc_sess_XXXXXX"; std::string base = mkdtemp(tl); std::string last; const std::string PW = "t7#Vq9!kLm2z";
        auto pos = [](const std::string& h, const std::string& n) { return h.find(n); };
        {   // boundaries from synthetic audit entries (no database)
            auto E = [](long long id, const char* act, const char* det = "") { AuditEntry e; e.id = id; e.ts = "2026-12-19T20:00:00Z"; e.actor = "boss"; e.action = act; e.details = det; return e; };
            std::vector<AuditEntry> v = {E(1, "login_success"), E(2, "user_added"), E(3, "logout", "signed out"), E(4, "otp_issued"), E(5, "login_success"), E(6, "scan_started"), E(7, "logout", "idle timeout"), E(8, "login_success"), E(9, "user_added"), E(10, "otp_issued"), E(11, "password_ok"), E(12, "login_success"), E(13, "settings_changed"), E(14, "logout", "console closed")};
            auto sp = findSessionSpans(v, false); CHECK(sp.size() == 4);
            CHECK(sp[0].hasEnd && v[sp[0].endIdx].id == 3 && sp[0].how == "Signed out");                                     // normal logout; an action just before it (id 2) is inside
            CHECK(sp[1].hasEnd && v[sp[1].endIdx].id == 7 && sp[1].how == "Idle timeout");                                  // two sessions back to back (the OTP entry of the next sign-in belongs to nobody)
            CHECK(sp[2].hasEnd && v[sp[2].endIdx].id == 9 && sp[2].how == "unexpected");                                    // no logout: ends at the last real action, not at the next sign-in's code entries
            CHECK(sp[3].hasEnd && v[sp[3].endIdx].id == 14 && sp[3].how == "Console closed");
            auto sp2 = findSessionSpans({E(1, "login_success"), E(2, "user_added")}, true); CHECK(sp2.size() == 1 && !sp2[0].hasEnd && sp2[0].how == "In progress");
            CHECK(findSessionSpans({E(1, "otp_issued")}, true).empty());
            CHECK(sessionCategory(E(1, "scan_finished")) == "Scan" && sessionCategory(E(1, "acl_changed")) == "Folder access" && sessionCategory(E(1, "user_isolated")) == "Isolation" && sessionCategory(E(1, "malware_alert")) == "Malware" && sessionCategory(E(1, "settings_changed")) == "Settings" && sessionCategory(E(1, "report_exported")) == "Reports" && sessionCategory(E(1, "audit_verified")) == "Audit" && sessionCategory(E(1, "user_added")) == "User/PC" && sessionCategory(E(1, "change_applied", "close_port 23 tcp")) == "Port");
            CHECK(SessionReports::fileName("CC-2026-0208", "2026-12-19T21:40:00Z") == "CyberChowki_Session_CC-2026-0208_2026-12-19.pdf" && SessionReports::fileName("CC-2026-0001/../x", "2026-12-19") == "CyberChowki_Session_CC-2026-0001x_2026-12-19.pdf");
        }
        {   // a live organisation: sessions, the report text, undo link, empty session, crash, no secrets
            NOW = (long long)time(nullptr); AuthService a(base + "/live", kp, clk, [&](const std::string&, const std::string& o) { last = o; });
            SetupInput in; in.company = "Acme"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = PW; in.maxUsers = 5; CHECK(a.setup(in).ok);
            auto signIn = [&] { CHECK(a.loginPassword(PW).status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok); };
            signIn(); const std::string otp1 = last; OrgService org(a.db(), *a.audit(), clk, "boss"); SessionReports sr(a.db(), *a.audit(), clk); sr.sync(true);
            { auto l = sr.list(); CHECK(l.size() == 1 && l[0].rec.open() && l[0].rec.admin == "boss" && l[0].actions == 0 && l[0].rec.number.rfind("CC-", 0) == 0 && l[0].rec.riskStart == 0); }
            ReportContext rc; rc.consoleName = "Acme - Cyber Chowki Console"; rc.auditOk = true; rc.auditStatus = "Audit chain verified at export time: OK (n entries).";
            { std::string h = sr.html(sr.list()[0].rec.id, rc); CHECK(h.find("No actions were taken in this session.") != std::string::npos && h.find("In progress") != std::string::npos); }       // empty (current) session
            auto u1 = org.addUser("Sara", "192.168.100.31", "IT"); CHECK(u1.ok); const std::string tok = u1.token.token;
            org.scanStarted(u1.id); ScanPort p22; p22.proto = "tcp"; p22.port = 22; p22.state = "open"; p22.service = "ssh"; ScanPort p23 = p22; p23.port = 23; p23.service = "telnet"; org.scanFinished(u1.id, {p22, p23}, 0, 0);
            PcSshStore ks(a.db(), clk); PcAdmin adm(org, ks); auto okRes = [](const std::string& js) { SshResult r; r.status = SshStatus::Ok; r.out = js; r.exitStatus = 0; return r; };
            CHECK(adm.complete(u1.id, "close_port 23 tcp", okRes(R"({"ok":true,"change_id":"c-0001","previous":"open","current":"closed"})")).ok);
            org.scanFinished(u1.id, {p22}, 0, 0);          // the second scan: 23 is gone
            CHECK(adm.complete(u1.id, "rollback c-0001", okRes(R"({"ok":true,"current":"open"})")).ok);
            const std::string id1 = std::to_string(sr.list()[0].rec.id); (void)id1;
            std::string h = sr.html(sr.list()[0].rec.id, rc);
            if (getenv("CC_DUMP")) { FILE* f = fopen("/tmp/cc_session.html", "w"); fputs(h.c_str(), f); fclose(f); }
            // the ten sections, in order
            size_t pH = pos(h, "Cyber Chowki Session Report"), p1 = pos(h, "1. Session"), p2 = pos(h, "2. Executive summary"), p3 = pos(h, "3. Activity timeline"), p4 = pos(h, "4. Changes made"), p5 = pos(h, "5. Network scans"), p6 = pos(h, "6. Malware events"), p7 = pos(h, "7. Risk"), p8 = pos(h, "8. Audit integrity"), pF = pos(h, "Cyber Chowki v1.0, Air University CY104");
            CHECK(pH != std::string::npos && p1 > pH && p2 > p1 && p3 > p2 && p4 > p3 && p5 > p4 && p6 > p5 && p7 > p6 && p8 > p7 && pF > p8);
            CHECK(h.find("Confidential - Internal use only") != std::string::npos && h.find(sr.list()[0].rec.number) != std::string::npos && h.find("password + e-mail code") != std::string::npos && h.find("In progress") != std::string::npos && h.find("Cyber Chowki v1.0") != std::string::npos);
            CHECK(h.find("Undo of c-0001") != std::string::npos && h.find("undone in this session") != std::string::npos);                         // the undo is linked to its change and the change says it was undone
            CHECK(h.find("Risk moved from 0 to") != std::string::npos && h.find("2 User/PC") != std::string::npos && h.find("Scan") != std::string::npos);
            CHECK(h.find("first scan of this PC") != std::string::npos && h.find("no longer open: tcp/23 telnet") != std::string::npos);            // the second scan is compared with the first
            CHECK(h.find("close_port 23 tcp") != std::string::npos && h.find("Sara (192.168.100.31)") != std::string::npos);
            CHECK(h.find(otp1) == std::string::npos && h.find(PW) == std::string::npos && h.find(tok) == std::string::npos && h.find("A one-time e-mail code was sent") == std::string::npos);        // no code, password or token anywhere (the code mail text is before the sign-in)
            CHECK(h.find("first entry") == std::string::npos && h.find("First entry of the session") != std::string::npos && h.find(a.audit()->all().back().hash) != std::string::npos);                              // first/last entry hashes
            { auto l = sr.list(); CHECK(l[0].actions >= 6); }
            // sign out with an idle timeout, sign in again: the first session is final
            a.setLogoutReason("idle timeout"); a.logout(); sleep(2); NOW = (long long)time(nullptr);
            AuthService b(base + "/live", kp, clk, [&](const std::string&, const std::string& o) { last = o; });
            CHECK(b.loginPassword(PW).status == LoginStatus::PasswordOk); b.issueOtp(); CHECK(b.verifyOtp(last) == MfaStatus::Ok);
            SessionReports sr2(b.db(), *b.audit(), clk); sr2.sync(true); OrgService org2(b.db(), *b.audit(), clk, "boss");
            { auto l = sr2.list(); CHECK(l.size() == 2 && l[0].rec.open() && !l[1].rec.open() && l[1].rec.endHow == "Idle timeout" && l[1].rec.endTs != "" && l[0].rec.number != l[1].rec.number && l[1].rec.number < l[0].rec.number);
              CHECK(l[1].rec.riskEnd >= 0 && l[1].rec.riskStart == 0); std::string h1 = sr2.html(l[1].rec.id, rc); CHECK(h1.find("Idle timeout") != std::string::npos && h1.find("Still signed in") == std::string::npos && h1.find("Signed out (idle timeout)") != std::string::npos && h1.find("Undo of c-0001") != std::string::npos);
              std::string h2 = sr2.html(l[0].rec.id, rc); CHECK(h2.find("No actions were taken in this session.") != std::string::npos && h2.find("Undo of c-0001") == std::string::npos); }
            // a crash: a new sign-in appears without a logout
            sleep(2); NOW = (long long)time(nullptr);
            org2.auditOnly("settings_changed", "session timeout set to 20 minutes"); b.audit()->append("boss", "otp_issued", "one-time passcode sent (mode: dev)", isoTime(NOW)); b.audit()->append("boss", "login_success", "password + e-mail code", isoTime(NOW));
            sr2.sync(true); { auto l = sr2.list(); CHECK(l.size() == 3 && l[0].rec.open() && l[1].rec.endHow == "Ended: unexpectedly (Console closed without signing out)" && l[1].rec.endTs != "");
              std::string hc = sr2.html(l[1].rec.id, rc); CHECK(hc.find("Ended: unexpectedly (Console closed without signing out)") != std::string::npos && hc.find("session timeout set to 20 minutes") != std::string::npos); }
            sr2.closeCurrent(); { SessionRec r; CHECK(sr2.find(sr2.list()[0].rec.id, r) && r.riskEnd >= 0); }
            CHECK(b.audit()->verify().ok());                                                                                                    // the audit log is untouched by all of this
            sr2.sync(true); CHECK(sr2.list().size() == 3);                                                                                      // nothing is made twice
        }
        {   // migration: an old database with per-action reports and four past sessions (one without logout)
            AuthService a(base + "/mig", kp, clk, [&](const std::string&, const std::string& o) { last = o; }); NOW = (long long)time(nullptr); const std::string yy = isoTime(NOW).substr(0, 4);
            SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = PW; in.maxUsers = 5; CHECK(a.setup(in).ok);
            CHECK(a.loginPassword(PW).status == LoginStatus::PasswordOk); a.issueOtp(); NOW += 5; CHECK(a.verifyOtp(last) == MfaStatus::Ok);       // the current session (4th login_success after the three below)
            auto ap = [&](const char* act, const char* det) { NOW += 1; a.audit()->append("boss", act, det, isoTime(NOW)); };
            ap("user_added", "name=A ip=1.1.1.1"); ap("logout", "signed out"); ap("login_success", "x"); ap("scan_started", "scan"); ap("logout", "signed out"); ap("login_success", "x"); ap("user_added", "name=B ip=2.2.2.2"); ap("login_success", "x"); ap("settings_changed", "s");
            for (int i = 1; i <= 3; i++) { Stmt ins(a.db().handle(), "INSERT INTO reports(number,ts,trigger_action,audit_ref,json_snapshot) VALUES(?,?,?,?,?)"); ins.text(1, "CC-" + yy + "-000" + std::to_string(i)).text(2, "1970-01-01T00:00:00Z").text(3, "user_added").text(4, "AUD-1").text(5, R"({"trigger":"user_added","details":"name=Old","users":[]})"); CHECK(ins.done()); }
            const auto before = a.audit()->all(); long long logins = 0; for (auto& e : before) if (e.action == "login_success") logins++;
            SessionReports sr(a.db(), *a.audit(), clk); sr.sync(true); auto l = sr.list(); CHECK((long long)l.size() == logins && logins == 4);                    // one session report per login_success
            CHECK(org_reports_count(a.db()) == 3);                                                                                               // the old per-action reports are all still there
            CHECK(sr.backupTable().rfind("reports_backup_", 0) == 0); { Stmt c(a.db().handle(), ("SELECT COUNT(*) FROM " + sr.backupTable()).c_str()); CHECK(c.row() && c.i64(0) == 3); }
            CHECK(l[3].rec.number == "CC-" + yy + "-0004" && l[0].rec.number == "CC-" + yy + "-0007" && l[3].rec.migrated);                                     // numbers continue the sequence
            CHECK(l[2].rec.endHow == "Signed out" && l[1].rec.endHow == "Ended: unknown" && l[0].rec.open());                                        // a past session with no logout is "unknown", not guessed
            { ReportContext rc; rc.auditOk = true; rc.auditStatus = "ok"; std::string hm = sr.html(l[2].rec.id, rc); CHECK(hm.find(sr.backupTable()) != std::string::npos && hm.find("built afterwards from the audit log") != std::string::npos); }
            const auto after = a.audit()->all(); CHECK(after.size() == before.size() && a.audit()->verify().ok());                                    // the audit log was not touched
            sr.sync(true); CHECK(sr.list().size() == 4 && org_reports_count(a.db()) == 3);                                                        // a second start does nothing
            // an organisation reset removes the reports of earlier sessions and they are not made again; the current one stays
            std::string e2; CHECK(a.db().wipeOperationalData(&e2)); sr.sync(true); { auto l2 = sr.list(); CHECK(l2.size() == 1 && l2[0].rec.open()); }
        }
        chmod(base.c_str(), 0700);
    }
    {   // ======================= NEXT_TASK_15 part C: the rename from the old spelling (temp folders and fakes only) =======================
        char tl[] = "/tmp/cc_rename_XXXXXX"; std::string base = mkdtemp(tl); const std::string PWD_APP = "abcdefghijklmnop";
        auto readAll2 = [](const std::string& f) { std::ifstream i(f, std::ios::binary); std::stringstream ss; ss << i.rdbuf(); return ss.str(); };
        auto exists2 = [](const std::string& f) { struct stat st; return stat(f.c_str(), &st) == 0; };
        {   // old folder only -> moved, both sender files together, modes 600, sender still readable
            const std::string o = base + "/cfg1/cyberchoki", n = base + "/cfg1/cyberchowki"; std::string e; CHECK(mkdir((base + "/cfg1").c_str(), 0700) == 0); CHECK(writeSenderFile(o, {"old@gmail.com", PWD_APP}, &e));
            chmod((o + "/sender.conf").c_str(), 0644); chmod((o + "/sender.key").c_str(), 0640); chmod(o.c_str(), 0755);                   // looser modes are tightened
            const std::string conf = readAll2(o + "/sender.conf"), key = readAll2(o + "/sender.key");
            auto m = migrateConfigDir(o, n); CHECK(m.result == MigrateResult::Moved && !m.notice.empty() && !exists2(o));
            CHECK(readAll2(n + "/sender.conf") == conf && readAll2(n + "/sender.key") == key && modeOf(n + "/sender.conf") == 0600 && modeOf(n + "/sender.key") == 0600 && modeOf(n) == 0700);
            SenderFile sf; std::string re; CHECK(readSenderFile(n, sf, &re) && sf.address == "old@gmail.com" && sf.appPassword == PWD_APP);          // still readable
            CHECK(m.notice.find(PWD_APP) == std::string::npos); CHECK(migrateConfigDir(o, n).result == MigrateResult::NothingToMove);                    // a second start does nothing
        }
        {   // both folders exist -> the new one is kept, the old one is NOT deleted, one notice
            const std::string o = base + "/cfg2/cyberchoki", n = base + "/cfg2/cyberchowki"; std::string e; CHECK(mkdir((base + "/cfg2").c_str(), 0700) == 0); CHECK(writeSenderFile(o, {"old@gmail.com", PWD_APP}, &e)); CHECK(writeSenderFile(n, {"new@gmail.com", "zzzzyyyyxxxxwwww"}, &e));
            const std::string oc = readAll2(o + "/sender.conf"), nc = readAll2(n + "/sender.conf");
            auto m = migrateConfigDir(o, n); CHECK(m.result == MigrateResult::BothKept && !m.notice.empty() && m.notice.find(o) != std::string::npos);
            CHECK(readAll2(o + "/sender.conf") == oc && exists2(o + "/sender.key") && readAll2(n + "/sender.conf") == nc);
            SenderFile sf; std::string re; CHECK(readSenderFile(n, sf, &re) && sf.address == "new@gmail.com");
        }
        CHECK(migrateConfigDir(base + "/nothing/cyberchoki", base + "/nothing/cyberchowki").result == MigrateResult::NothingToMove && !exists2(base + "/nothing"));
        {   // the paths come from the environment: the old default is the old spelling, the new default the new one
            setenv("XDG_CONFIG_HOME", "/xdg", 1); unsetenv("CYBERCHOWKI_SENDER_DIR"); CHECK(oldSenderDir() == "/xdg/cyberchoki" && senderDir() == "/xdg/cyberchowki"); unsetenv("XDG_CONFIG_HOME"); }
        {   // the old dev variable still works, with a one-line notice
            std::string note; CHECK(devFromEnv("1", nullptr, &note) && note.empty()); CHECK(devFromEnv(nullptr, "1", &note) && note.find("CYBERCHOWKI_DEV") != std::string::npos && note.find('\n') == std::string::npos);
            note.clear(); CHECK(!devFromEnv(nullptr, nullptr, &note) && !devFromEnv("0", "0", &note) && !devFromEnv("", "", &note) && note.empty()); }
        {   // the audit chain still verifies on a database whose old entries mention the old spelling (they are never rewritten), also after a restart
            std::string dd = base + "/chain"; std::string last; AuthService a(dd, kp, clk, [&](const std::string&, const std::string& o2) { last = o2; });
            SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
            CHECK(a.loginPassword(in.password).status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
            a.audit()->append("cyberchoki-admin", "agent_installed", "Agent cyberchoki-agent installed at /var/lib/cyberchoki-agent by the account cyberchoki"); a.audit()->append("boss", "settings_changed", "Cyber Choki settings changed");
            CHECK(a.audit()->verify().ok()); bool seen = false; for (auto& x : a.audit()->all()) if (x.details.find("cyberchoki-agent") != std::string::npos && x.actor == "cyberchoki-admin") seen = true; CHECK(seen);
            a.logout(); CHECK(a.loginPassword(in.password).status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok); CHECK(a.audit()->verify().ok());
            CHECK(a.changePassword(in.password, "N3w#Pass-w0rd!x", "N3w#Pass-w0rd!x", nullptr, nullptr)); CHECK(a.audit()->verify().ok()); }              // a re-key and a rename keep the chain valid too
        {   // a PC that still has the older install: the Console cannot log in to the new account and says so (no crash, no silent failure)
            std::string dd = base + "/older"; std::string last; AuthService a(dd, kp, clk, [&](const std::string&, const std::string& o2) { last = o2; });
            SetupInput in; in.company = "K"; in.username = "boss"; in.email = "b@k.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(a.setup(in).ok);
            CHECK(a.loginPassword(in.password).status == LoginStatus::PasswordOk); a.issueOtp(); CHECK(a.verifyOtp(last) == MfaStatus::Ok);
            OrgService org(a.db(), *a.audit(), clk, "boss"); PcSshStore ks(a.db(), clk); PcAdmin adm(org, ks); auto u = org.addUser("Ali", "192.168.100.20", "IT"); CHECK(u.ok);
            SshResult denied; denied.status = SshStatus::AuthFailed; denied.message = "Permission denied (publickey)";
            { auto o2 = adm.complete(u.id, "list_findings", denied); CHECK(!o2.ok && !o2.olderInstall && !org.olderInstall(u.id) && o2.message.find("authentication failed") != std::string::npos); }     // never connected before: an ordinary failure
            CHECK(adm.plan(u.id, "list_findings").ok && adm.pinHostKey(u.id, "SHA256:abcDEF123+/"));       // the first connection made the key and pinned the host
            { auto o2 = adm.complete(u.id, "list_findings", denied); CHECK(!o2.ok && o2.olderInstall && org.olderInstall(u.id) && o2.message == "This PC runs an older install. Press Reconnect to update it."); }
            { SshResult t; t.status = SshStatus::Timeout; auto o2 = adm.complete(u.id, "list_findings", t); CHECK(!o2.olderInstall && org.olderInstall(u.id)); }                  // other failures do not decide either way
            { SshResult okr; okr.status = SshStatus::Ok; okr.exitStatus = 0; okr.out = R"J({"ok":true,"change_id":"c-0001","previous":"open","current":"closed"})J"; adm.complete(u.id, "close_port 80 tcp", okr); CHECK(!org.olderInstall(u.id)); }    // a working login clears it
            bool logged = false; for (auto& x : a.audit()->all()) if (x.action == "ssh_failed" && x.details.find("older install") != std::string::npos) logged = true; CHECK(logged); }
        std::string rmcmd = "rm -rf " + base; (void)!system(rmcmd.c_str());
    }
    {   // ======================= NEXT_TASK_8 block 2b: login with the admin name, account lock with an e-mailed unlock code, forced new password (fakes and temp folders only) =======================
        char tl[] = "/tmp/cc_guard_XXXXXX"; std::string base = mkdtemp(tl); std::string pTo, pCode; const std::string PW = "t7#Vq9!kLm2z", PW2 = "N3w#Pass-w0rd!x", APPC = "abcdefghijklmnop";
        auto guardLines = [&](const std::string& d) { std::ifstream i(d + "/guard.state"); std::stringstream ss; ss << i.rdbuf(); return ss.str(); };
        {   // validation of the admin name: 3 to 20 characters, letters, digits, dot, underscore
            CHECK(AuthService::validateAdminName("Boss_1", "x").empty() && AuthService::validateAdminName("a.b", "").empty() && AuthService::validateAdminName(std::string(20, 'a'), "").empty());
            for (const char* bad : {"ab", "a-b-c", "a b c", "näme", "x/y/z"}) CHECK(!AuthService::validateAdminName(bad, "").empty()); CHECK(!AuthService::validateAdminName(std::string(21, 'a'), "").empty()); }
        std::string d = base + "/a"; AuthService a(d, kp, clk, [&](const std::string& to, const std::string& c) { pTo = to; pCode = c; }); a.setSenderDir(base + "/sender");
        SetupInput in; in.company = "K"; in.username = "Boss_1"; in.email = "boss@k.pk"; in.password = in.confirm = PW; in.maxUsers = 5; CHECK(a.setup(in).ok);
        { SetupInput bad = in; bad.username = "a-b"; CHECK(!AuthService::validateSetup(bad).empty()); }
        struct Sent { std::string to, subject, body; }; std::vector<Sent> sent; bool netUp = true;
        a.setMailer([&](const SmtpConfig&, const std::string& to, const std::string& sub, const std::string& body) { MailResult r; if (!netUp) { r.kind = MailFailure::Unreachable; r.detail = "no route"; return r; } sent.push_back({to, sub, body}); r.ok = true; return r; });
        { std::string e; CHECK(writeSenderFile(base + "/sender", {"proj@gmail.com", APPC}, &e)); } CHECK(a.setOtpMode("gmail", nullptr));
        auto finishLoginDev = [&](AuthService& x, std::string& printed, const std::string& user, const std::string& pw) { if (x.loginUser(user, pw).status != LoginStatus::PasswordOk) return false; x.issueOtp(); return x.verifyOtp(printed) == MfaStatus::Ok; };
        auto finishLogin = [&](const std::string& user, const std::string& pw) { auto r = a.loginUser(user, pw); if (r.status != LoginStatus::PasswordOk) return false; auto j = a.beginOtp(); if (j.needsSend) { MailResult mr = j.send(); a.finishOtp(j, mr); }
            std::string body = sent.back().body; size_t p = body.find("code is "); return a.verifyOtp(body.substr(p + 8, 6)) == MfaStatus::Ok; };
        NOW = 20000000; CHECK(finishLogin("boss_1", PW)); a.logout();                                  // case-insensitive name
        CHECK(finishLogin("BOSS_1", PW)); a.logout();
        std::string uState = guardLines(d); CHECK(modeOf(d + "/guard.state") == 0600 && uState.find("mac=") != std::string::npos && uState.find(PW) == std::string::npos);
        // wrong name and wrong password look the same and count together
        auto w1 = a.loginUser("nobody", PW); auto w2 = a.loginUser("boss_1", "Wrong-pass-1!"); CHECK(w1.status == LoginStatus::BadPassword && w2.status == LoginStatus::BadPassword && w1.failuresLeft == 2 && w2.failuresLeft == 1 && !w1.unlockRequired && !w2.unlockRequired);
        { auto w3 = a.loginUser("nobody", "x"); CHECK(w3.status == LoginStatus::Locked && w3.unlockRequired); }       // the 3rd failure: the same locked card, whichever was wrong
        CHECK(!a.accountLocked());                                                                      // ... but an unknown name never locks "for real": no code, no e-mail
        { sent.clear(); auto j = a.beginUnlockMail(); CHECK(!j.needsSend && !j.ok && sent.empty() && pCode.empty()); CHECK(a.verifyUnlockCode("12345678") == MfaStatus::NoneIssued); }
        NOW += 301; CHECK(a.loginUser("boss_1", PW).status == LoginStatus::PasswordOk); a.logout();    // the timed lock of an unknown name ends by itself
        // the real admin name with 3 wrong passwords: locked until the code is typed
        sent.clear(); pCode.clear(); CHECK(a.loginUser("boss_1", "bad-1").status == LoginStatus::BadPassword && a.loginUser("boss_1", "bad-2").status == LoginStatus::BadPassword);
        auto lk = a.loginUser("boss_1", "bad-3"); CHECK(lk.status == LoginStatus::Locked && lk.unlockRequired && a.accountLocked());
        std::string code1; { auto j = a.beginUnlockMail(); CHECK(j.needsSend && j.to == "boss@k.pk" && j.subject.find(" is your Cyber Chowki unlock code") != std::string::npos); MailResult mr = j.send(); CHECK(a.finishUnlockMail(j, mr) && sent.size() == 1);
          size_t p = sent[0].body.find("Unlock code: "); CHECK(p != std::string::npos); code1 = sent[0].body.substr(p + 13, 8); bool digits = true; for (char c : code1) if (c < '0' || c > '9') digits = false; CHECK(digits && sent[0].body.find("15 minutes") != std::string::npos);
          CHECK(guardLines(d).find(code1) == std::string::npos); }                                      // only a salted HMAC is stored
        CHECK(a.loginUser("boss_1", PW).status == LoginStatus::Locked && a.loginUser("boss_1", PW).unlockRequired);        // even the right password is not tried while locked
        NOW += 400; CHECK(a.loginUser("boss_1", PW).unlockRequired);                                    // no automatic unlock after the 5 minutes
        CHECK(a.verifyUnlockCode("00000000") == MfaStatus::Wrong && a.unlockTriesLeft() == 2); CHECK(a.verifyUnlockCode("00000001") == MfaStatus::Wrong);
        CHECK(a.verifyUnlockCode("00000002") == MfaStatus::TooMany && a.verifyUnlockCode(code1) == MfaStatus::NoneIssued && a.accountLocked());       // 3 wrong tries cancel the code, even the right one is dead
        // the 30 s resend wait of the first code is long over (NOW moved 400 s), so a new code can be requested at once
        std::string code2; { sent.clear(); auto j = a.beginUnlockMail(); CHECK(j.needsSend); MailResult mr = j.send(); CHECK(a.finishUnlockMail(j, mr)); size_t p = sent[0].body.find("Unlock code: "); code2 = sent[0].body.substr(p + 13, 8); CHECK(code2 != code1 && a.unlockResendIn() == 60); }   // then 60 s
        { auto j = a.beginUnlockMail(); CHECK(!j.needsSend && a.lastOtpError().find("Wait") == 0); }                  // asking again at once: the 60 s wait applies
        NOW += 61; { auto j = a.beginUnlockMail(); MailResult mr = j.send(); a.finishUnlockMail(j, mr); CHECK(a.unlockResendIn() == 120); }                                                    // then 2 minutes, doubling
        NOW += 121; { netUp = false; auto j = a.beginUnlockMail(); MailResult mr = j.send(); CHECK(!a.finishUnlockMail(j, mr) && a.unlockResendIn() == 0 && !a.lastOtpError().empty()); netUp = true; }  // a failed send uses no wait
        CHECK(a.verifyUnlockCode(code2) == MfaStatus::Wrong);                                          // an older code is dead once a newer one was issued
        NOW += 1; { sent.clear(); auto j = a.beginUnlockMail(); MailResult mr = j.send(); CHECK(a.finishUnlockMail(j, mr)); size_t p = sent[0].body.find("Unlock code: "); std::string c3 = sent[0].body.substr(p + 13, 8);
          NOW += 901; CHECK(a.verifyUnlockCode(c3) == MfaStatus::Expired);                              // 15 minutes
          NOW += 200; j = a.beginUnlockMail(); mr = j.send(); CHECK(a.finishUnlockMail(j, mr)); p = sent.back().body.find("Unlock code: "); std::string c4 = sent.back().body.substr(p + 13, 8);
          CHECK(a.verifyUnlockCode(c4) == MfaStatus::Ok && !a.accountLocked() && !a.mustChangePassword()); CHECK(a.verifyUnlockCode(c4) == MfaStatus::NoneIssued); }          // single use; first lock: no forced reset
        CHECK(finishLogin("boss_1", PW));
        { bool locked = false, unlocked = false, secret = false; for (auto& e : a.audit()->all()) { if (e.action == "account_locked") locked = true; if (e.action == "account_unlocked") unlocked = true; if (e.details.find(PW) != std::string::npos || e.details.find(code1) != std::string::npos || e.details.find(APPC) != std::string::npos) secret = true; } CHECK(locked && unlocked && !secret && a.audit()->verify().ok()); }
        a.logout();
        // a second lock within 24 hours: a new password is required after the unlock
        NOW += 3600; for (int i = 0; i < 3; i++) a.loginUser("boss_1", "bad-x"); CHECK(a.accountLocked());
        { sent.clear(); auto j = a.beginUnlockMail(); MailResult mr = j.send(); a.finishUnlockMail(j, mr); CHECK(sent[0].body.find("second lock within 24 hours") != std::string::npos); size_t p = sent[0].body.find("Unlock code: "); CHECK(a.verifyUnlockCode(sent[0].body.substr(p + 13, 8)) == MfaStatus::Ok); }
        CHECK(a.mustChangePassword()); CHECK(finishLogin("boss_1", PW) && a.mustChangePassword());
        { std::string err; std::vector<std::string> codes; CHECK(!a.changePassword(PW, PW, PW, &err, &codes)); CHECK(a.changePassword(PW, PW2, PW2, &err, &codes) && !a.mustChangePassword());        // must differ; success clears the counter
          bool forced = false; for (auto& e : a.audit()->all()) if (e.action == "forced_password_reset") forced = true; CHECK(forced && a.audit()->verify().ok()); }
        a.logout(); NOW += 10; for (int i = 0; i < 3; i++) a.loginUser("boss_1", "bad-y"); CHECK(a.accountLocked());                                                       // after the password change a new lock is a "first" lock again
        { sent.clear(); auto j = a.beginUnlockMail(); MailResult mr = j.send(); a.finishUnlockMail(j, mr); size_t p = sent[0].body.find("Unlock code: "); CHECK(a.verifyUnlockCode(sent[0].body.substr(p + 13, 8)) == MfaStatus::Ok && !a.mustChangePassword()); }
        // rename keeps the login name in step (dev mode here: the confirmation code is printed)
        CHECK(a.setOtpMode("dev", nullptr)); CHECK(finishLoginDev(a, pCode, "boss_1", PW2)); CHECK(a.startAdminRename(PW2, "chief_2").ok); a.beginChangeCode(); { AuthService::ChangeResult cr; CHECK(a.verifyChangeCode(pCode, &cr) == MfaStatus::Ok && cr.ok); } a.logout();
        CHECK(a.loginUser("boss_1", PW2).status == LoginStatus::BadPassword); CHECK(a.loginUser("Chief_2", PW2).status == LoginStatus::PasswordOk); a.logout();
        // the guard file is HMAC-protected: an edit resets it (the name is learned again at the next login) and the audit log says so
        { std::ofstream f(d + "/guard.state", std::ios::app); f << "user=hacker\n"; }
        CHECK(a.loginUser("chief_2", PW2).status == LoginStatus::PasswordOk); { bool t = false; for (auto& e : a.audit()->all()) if (e.action == "account_guard_tampered") t = true; CHECK(t); } a.logout();
        // connectivity: the offline texts are fixed, and the real check is never used in tests
        CHECK(std::string(offlineLine()) == "No internet connection. E-mail codes and list downloads are unavailable." && std::string(offlineCodeText()) == "No internet connection: the code cannot be sent. Check your network and try again.");
        std::string rmcmd = "rm -rf " + base; (void)!system(rmcmd.c_str());
    }
    
printf("%d checks, %d failed\n", total, fails);
    return fails ? 1 : 0;
}
