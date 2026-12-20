// End-to-end test over REAL TLS sockets on this machine's private address: the Console server (Qt, worker thread) and the real
// cyberchowki-agent binary, run unprivileged with temporary folders. No test malware is used: files are harmless and matched by a pushed hash.
#include "auth_service.h"
#include "keys.h"
#include "agent_service.h"
#include "agent_server.h"
#include "agent_controller.h"
#include "cert.h"
#include "crypto_util.h"
#include "timeutil.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <sqlite3.h>
#include <sys/stat.h>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QProcess>
#include <QSslSocket>
#include <QSslConfiguration>
#include <QTimer>
#include <arpa/inet.h>
#include <fstream>
#include <regex>
#include "enroll_service.h"
#include "pc_admin.h"
#include "validation.h"
#include "pc_ssh_store.h"
#include <ifaddrs.h>
#include <unistd.h>
using namespace cc;
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static std::string localPrivateIp() {
    ifaddrs* ifs = nullptr; std::string found; if (getifaddrs(&ifs) != 0) return "";
    for (auto* i = ifs; i; i = i->ifa_next) { if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue; char b[32]; inet_ntop(AF_INET, &((sockaddr_in*)i->ifa_addr)->sin_addr, b, sizeof b); std::string s = b;
        if (s.rfind("192.168.", 0) == 0 || s.rfind("10.", 0) == 0 || s.rfind("172.16.", 0) == 0) { found = s; if (s.rfind("192.168.100.", 0) == 0) break; } }
    freeifaddrs(ifs); return found;
}
static bool waitFor(const std::function<bool()>& cond, int ms) { QElapsedTimer t; t.start(); while (t.elapsed() < ms) { QCoreApplication::processEvents(QEventLoop::AllEvents, 20); if (cond()) return true; usleep(10000); } return cond(); }
struct RunResult { int code = -1; QString out; };
static RunResult runAgent(const QString& bin, const QStringList& args, int ms) {            // the Console's event loop must keep running while the agent talks to it
    QProcess p; p.setProcessChannelMode(QProcess::MergedChannels); p.start(bin, args); RunResult r; if (!p.waitForStarted(5000)) return r;
    waitFor([&] { return p.state() == QProcess::NotRunning; }, ms); if (p.state() != QProcess::NotRunning) { p.kill(); p.waitForFinished(2000); }
    r.code = p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -1; r.out = QString::fromUtf8(p.readAll()); return r;
}
static void writeFile(const std::string& p, const std::string& d) { std::ofstream f(p, std::ios::binary); f << d; }
static std::string readAll(const std::string& p) { std::ifstream f(p); return std::string((std::istreambuf_iterator<char>(f)), {}); }
static int lines(const std::string& s) { int n = 0; for (char c : s) if (c == '\n') n++; return n; }

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv); setvbuf(stdout, nullptr, _IONBF, 0);
    const std::string ip = localPrivateIp(); if (ip.empty()) { printf("SKIPPED: no private IPv4 address on this machine\n"); return 0; }
    const QString agentBin = CC_AGENT_BIN; char tmpl[] = "/tmp/cc_net_XXXXXX"; std::string base = mkdtemp(tmpl);
    const std::string cdir = base + "/console", sdir = base + "/state", wdir = base + "/Downloads", conf = base + "/agent.conf";
    QDir().mkpath(QString::fromStdString(wdir)); std::string cwd; { char b[4096]; if (realpath(wdir.c_str(), b)) cwd = b; }
    auto clock = [] { return (long long)time(nullptr); }; std::string last;
    AuthService auth(cdir, fastTestKdf(), clock, [&](const std::string&, const std::string& o) { last = o; });
    SetupInput in; in.company = "Net"; in.username = "boss"; in.email = "b@n.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 5; CHECK(auth.setup(in).ok);
    CHECK(auth.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); auth.issueOtp(); CHECK(auth.verifyOtp(last) == MfaStatus::Ok);
    ConsoleCert cert; CHECK(ensureConsoleCert(cdir, cert));
    OrgService org(auth.db(), *auth.audit(), clock, "boss"); AgentService svc(org, clock);
    auto u = org.addUser("Ali", ip, "IT"); CHECK(u.ok);
    const std::string badContent = "harmless-test-content-A (not malware; matched by hash only)"; const std::string badHash = sha256Hex(badContent);
    { sqlite3_stmt* s; sqlite3_prepare_v2(auth.db().handle(), "INSERT INTO known_bad_hashes(sha256,label) VALUES(?,'integration test')", -1, &s, nullptr); sqlite3_bind_text(s, 1, badHash.c_str(), -1, SQLITE_TRANSIENT); sqlite3_step(s); sqlite3_finalize(s); }
    AgentServer server(svc, cert, clock); QString err; CHECK(server.start(QString::fromStdString(ip), 0, &err)); const quint16 port = server.port(); CHECK(port > 0);
    AgentController ctl(server);
    const QString addr = QString::fromStdString(ip) + ":" + QString::number(port);

    // ---- TLS: 1.3 only, and the protocol refuses strangers
    { QSslSocket s; s.setPeerVerifyMode(QSslSocket::VerifyNone); QSslConfiguration c = QSslConfiguration::defaultConfiguration(); c.setProtocol(QSsl::TlsV1_2); c.setPeerVerifyMode(QSslSocket::VerifyNone); s.setSslConfiguration(c);
      s.connectToHostEncrypted(QString::fromStdString(ip), port); waitFor([&] { return s.isEncrypted() || s.state() == QAbstractSocket::UnconnectedState; }, 5000); CHECK(!s.isEncrypted()); }                    // TLS 1.2 refused
    auto rogue = [&](const QByteArray& payload, bool expectChallenge = true) {
        QSslSocket s; QSslConfiguration c = QSslConfiguration::defaultConfiguration(); c.setProtocol(QSsl::TlsV1_3); c.setPeerVerifyMode(QSslSocket::VerifyNone); s.setSslConfiguration(c);
        s.connectToHostEncrypted(QString::fromStdString(ip), port); if (!waitFor([&] { return s.isEncrypted(); }, 5000)) return false; CHECK(s.sslConfiguration().sessionProtocol() == QSsl::TlsV1_3);
        QByteArray got; if (expectChallenge) { waitFor([&] { got += s.readAll(); return got.contains('\n'); }, 3000); CHECK(got.contains("\"type\":\"challenge\"") && got.contains("\"v\":1")); }
        s.write(payload); return waitFor([&] { return s.state() == QAbstractSocket::UnconnectedState; }, 5000); };
    CHECK(rogue("garbage\n")); CHECK(rogue("{\"v\":1,\"type\":\"hello\",\"device\":\"x\",\"mac\":\"y\"}\n")); CHECK(rogue("{\"v\":1,\"type\":\"heartbeat\"}\n"));
    CHECK(rogue(QByteArray(1100000, 'a')));                                                                                                                   // more than 1 MiB without a newline
    { QSslSocket s; QSslConfiguration c = QSslConfiguration::defaultConfiguration(); c.setPeerVerifyMode(QSslSocket::VerifyNone); s.setSslConfiguration(c); s.connectToHostEncrypted(QString::fromStdString(ip), port); waitFor([&] { return s.isEncrypted(); }, 5000);
      CHECK(waitFor([&] { return s.state() == QAbstractSocket::UnconnectedState; }, 15000)); }                                                                 // silent client: closed after the 10 s authentication deadline

    // ---- enrollment: a wrong certificate fingerprint is refused and the token stays unused
    std::string wrongFp = cert.fingerprint; wrongFp[0] = wrongFp[0] == 'A' ? 'B' : 'A';
    auto enrollArgs = [&](const std::string& fp) { return QStringList{"enroll", "--console", addr, "--token", QString::fromStdString(u.token.token), "--cert-fingerprint", QString::fromStdString(fp), "--config", QString::fromStdString(conf), "--state-dir", QString::fromStdString(sdir), "--log", QString::fromStdString(base + "/agent.log"), "--watch", QString::fromStdString(wdir)}; };
    auto r = runAgent(agentBin, enrollArgs(wrongFp), 15000); CHECK(r.code != 0 && r.out.contains("CERTIFICATE MISMATCH")); CHECK(!QFile::exists(QString::fromStdString(conf)));
    { UserRow ur; org.users().find(u.id, ur); CHECK(ur.status == "pending"); }
    r = runAgent(agentBin, enrollArgs(cert.fingerprint), 15000); CHECK(r.code == 0 && r.out.contains("enrolled"));
    { UserRow ur; org.users().find(u.id, ur); CHECK(ur.status == "online"); }
    r = runAgent(agentBin, enrollArgs(cert.fingerprint), 15000); CHECK(r.code != 0 && r.out.contains("refused"));                                              // token is burned
    struct stat st; CHECK(stat(conf.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600); CHECK(stat((sdir + "/device.json").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
    std::string dev = readAll(sdir + "/device.json"); CHECK(dev.find("device_key") != std::string::npos); CHECK(readAll(conf).find(dev.substr(dev.find("device_key") + 14, 20)) == std::string::npos);   // the key is not in agent.conf

    // ---- the running Agent
    long long onlineUser = 0; QObject::connect(&server, &AgentServer::agentOnline, [&](long long uid, const QString&) { onlineUser = uid; });
    QProcess agent; agent.setProcessChannelMode(QProcess::MergedChannels); agent.start(agentBin, {"run", "--config", QString::fromStdString(conf)}); CHECK(agent.waitForStarted(5000));
    CHECK(waitFor([&] { return onlineUser == u.id; }, 15000));
    { UserRow ur; org.users().find(u.id, ur); CHECK(ur.status == "online"); }
    writeFile(wdir + "/invoice_A.bin", badContent);                                                                                                           // matches the known-bad hash the Console pushed at connect
    CHECK(waitFor([&] { return svc.alerts().size() == 1; }, 15000));
    { auto al = svc.alerts(); if (!al.empty()) { CHECK(al[0].sha256 == badHash && al[0].path == cwd + "/invoice_A.bin" && al[0].status == "active" && al[0].reason == "Hash match: known-bad list (integration test)" && al[0].size == (long long)badContent.size()); } }
    CHECK(waitFor([&] { return lines(readAll(sdir + "/alerts.queue")) == 0; }, 5000));                                                                      // acknowledged: removed from the Agent's queue
    // the quarantine / delete flow through the controller (two separate steps)
    struct Fin { QString cmd; bool ok = false; QString msg; int n = 0; } fin; QObject::connect(&ctl, &AgentController::finished, [&](long long, const QString& c, bool ok, const QString& m) { fin.cmd = c; fin.ok = ok; fin.msg = m; fin.n++; });
    long long aid = svc.alerts().empty() ? 0 : svc.alerts()[0].id;
    int n0 = fin.n; CHECK(ctl.run(u.id, "quarantine_file", {{"path", cwd + "/invoice_A.bin"}}, aid)); CHECK(waitFor([&] { return fin.n > n0; }, 10000) && fin.ok && fin.cmd == "quarantine_file");
    CHECK(!QFile::exists(QString::fromStdString(cwd + "/invoice_A.bin"))); CHECK(!svc.alerts().empty() && svc.alerts()[0].status == "quarantined" && svc.alerts()[0].quarantineId == "q-0001");
    n0 = fin.n; CHECK(ctl.run(u.id, "delete_file", {{"quarantine_id", "q-0001"}}, aid)); CHECK(waitFor([&] { return fin.n > n0; }, 10000) && fin.ok); CHECK(svc.alerts()[0].status == "deleted");
    QString e2; CHECK(!ctl.run(u.id, "shell", {{"cmd", "id"}}, 0, false, &e2) && e2.contains("refused"));                                                      // not on the whitelist: never sent
    if (geteuid() != 0) { n0 = fin.n; CHECK(ctl.run(u.id, "isolate", {{"revert_after_s", 60}})); CHECK(waitFor([&] { return fin.n > n0; }, 10000) && !fin.ok && fin.msg.contains("nft")); { UserRow ur; org.users().find(u.id, ur); CHECK(!ur.isolated); } }   // not root: the Agent says so and the Console does not claim it is isolated
    else printf("NOTE: running as root, the isolate step is skipped here so this machine's firewall is not touched\n");

    // ---- Console offline: the Agent keeps detecting and queues the alert on disk, then delivers it after reconnecting
    server.stop(); CHECK(waitFor([&] { return true; }, 500));
    writeFile(wdir + "/invoice_B.bin", badContent + " B"); { sqlite3_stmt* s; sqlite3_prepare_v2(auth.db().handle(), "INSERT INTO known_bad_hashes(sha256,label) VALUES(?,'B')", -1, &s, nullptr); std::string h = sha256Hex(badContent + " B"); sqlite3_bind_text(s, 1, h.c_str(), -1, SQLITE_TRANSIENT); sqlite3_step(s); sqlite3_finalize(s); }
    writeFile(wdir + "/invoice_C.bin", badContent);                                                                                                           // known hash A again (new file)
    CHECK(waitFor([&] { return lines(readAll(sdir + "/alerts.queue")) >= 1; }, 10000));                                                                       // detected and queued while the Console is down
    CHECK(svc.alerts().size() == 1 && agent.state() == QProcess::Running);
    CHECK(server.start(QString::fromStdString(ip), port, &err));                                                                                                  // Console comes back on the same port
    CHECK(waitFor([&] { return svc.alerts().size() >= 2; }, 45000));                                                                                          // delivered after reconnect (backoff 1 s up to 60 s)
    // offline catch-up (NEXT_TASK_7 step 1): the list changed while the Console was down; at reconnect the Agent reports its old version and gets the new list in parts, then checks the files it already has
    CHECK(waitFor([&] { return svc.agentListVersion(u.id) == svc.knownBadVersion() && !svc.agentListVersion(u.id).empty(); }, 30000));
    CHECK(waitFor([&] { for (auto& a : svc.alerts()) if (a.path.find("invoice_B.bin") != std::string::npos && a.reason == "Hash match: known-bad list (B)") return true; return false; }, 30000));
    CHECK(waitFor([&] { return lines(readAll(sdir + "/alerts.queue")) == 0; }, 10000));
    { bool leak = false; for (auto& a : svc.alerts()) if (a.path.find("invoice") == std::string::npos) leak = true; CHECK(!leak); }
    // ---- stop the Agent: the Console marks the PC Offline after 90 s (the sweep itself is unit tested with a fake clock)
    agent.terminate(); CHECK(agent.waitForFinished(8000) || (agent.kill(), agent.waitForFinished(3000)));
    { std::string log = readAll(base + "/agent.log"); for (const char* k : {"agent started", "connection to the Console ended", "ALERT", "cmd=quarantine_file"}) { if (log.find(k) == std::string::npos) printf("agent.log is missing \"%s\"; log was:\n%s\n", k, log.c_str()); CHECK(log.find(k) != std::string::npos); } }
    { std::string all; for (auto& x : auth.audit()->all()) all += x.action + "\n"; for (const char* k : {"agent_enrolled", "malware_alert", "malware_quarantined", "malware_deleted", "agent_auth_failed"}) CHECK(all.find(k) != std::string::npos); }
    server.stop(); auth.logout(); QDir(QString::fromStdString(base)).removeRecursively();
    {   // ================= one-command Add PC (NEXT_TASK_7 step 6): real TLS, real curl, the real setup script in dry-run, the real Agent binary =================
        char t2[] = "/tmp/cc_enr_XXXXXX"; const std::string eb = mkdtemp(t2); const std::string ecd = eb + "/console"; std::string elast;
        AuthService ea(ecd, fastTestKdf(), clock, [&](const std::string&, const std::string& o) { elast = o; });
        SetupInput ein; ein.company = "Net"; ein.username = "boss"; ein.email = "b@n.pk"; ein.password = ein.confirm = "t7#Vq9!kLm2z"; ein.maxUsers = 5; CHECK(ea.setup(ein).ok);
        CHECK(ea.loginPassword("t7#Vq9!kLm2z").status == LoginStatus::PasswordOk); ea.issueOtp(); CHECK(ea.verifyOtp(elast) == MfaStatus::Ok);
        ConsoleCert ecert; CHECK(ensureConsoleCert(ecd, ecert));
        OrgService eorg(ea.db(), *ea.audit(), clock, "boss"); PcSshStore ekeys(ea.db(), clock); PcAdmin eadmin(eorg, ekeys); AgentService esvc(eorg, clock);
        AgentServer es(esvc, ecert, clock); QString eerr; CHECK(es.start(QString::fromStdString(ip), 0, &eerr)); const quint16 eport = es.port(); CHECK(eport > 0);
        EnrollAssets assets; assets.agent = readAll(CC_AGENT_BIN); assets.helper = readAll(std::string(CC_PROJECT_DIR) + "/userpc/cyberchowki-helper"); assets.setup = readAll(std::string(CC_PROJECT_DIR) + "/userpc/setup-user-pc.sh");
        CHECK(assets.agent.size() > 100000 && assets.helper.size() > 1000 && assets.setup.size() > 1000);
        long long enow = time(nullptr); const std::string pin = spkiPin(ecert.certPath);
        EnrollService enr(eorg, eadmin, pin, ecert.fingerprint, eport, [&] { return enow; }, [&](EnrollAssets& o, std::string*) { o = assets; return true; }); es.setEnroll(&enr);
        const QString base2 = QString("https://%1:%2").arg(QString::fromStdString(ip)).arg(eport);
        auto curl = [&](QStringList args) { return runAgent("curl", args, 30000); };
        auto fileSha = [&](const std::string& f) { return sha256Hex(readAll(f)); };
        auto Q = [](const std::string& x) { return QString::fromStdString(x); };
        // ---- a session; the command the admin sees is the command that is run (split at the pipe)
        auto st = enr.begin("Zed", ip, "IT", "", ip); CHECK(st.ok && st.command.size() < 80);
        QStringList shown = Q(st.command).split('|').first().split(' '); CHECK(shown.size() == 3 && shown[0] == "curl" && shown[1] == "-fsSk" && shown[2] == base2 + "/e/" + Q(st.code));
        CHECK(Q(st.command).endsWith("|sudo bash"));
        // an Agent-style client (no ALPN) on the same port never gets the script: it is spoken to in the Agent protocol
        { auto r = curl({"-sk", "--no-alpn", "--max-time", "10", "-o", Q(eb + "/noalpn.txt"), shown[2]}); (void)r; CHECK(readAll(eb + "/noalpn.txt").find("#!/usr/bin/env bash") == std::string::npos); }
        // no pin and no -k: curl itself refuses the unknown (self-signed) certificate
        { auto r = curl({"-fsS", "--max-time", "10", "-o", Q(eb + "/x.txt"), shown[2]}); CHECK(r.code == 60); }
        // the displayed command, exactly: the script arrives
        const std::string sfile = eb + "/bootstrap.sh"; { QStringList a = shown.mid(1); a << "-o" << Q(sfile); auto r = curl(a); CHECK(r.code == 0); }
        const std::string script = readAll(sfile); CHECK(script.rfind("#!/usr/bin/env bash", 0) == 0 && script.find("sha256//" + pin) != std::string::npos && script.find(sha256Hex(assets.agent)) != std::string::npos);
        { auto r = curl({"-fsSk", "--max-time", "10", "-o", Q(eb + "/again.txt"), shown[2]}); CHECK(r.code == 22); }                    // single use: 404
        CHECK(system(("bash -n '" + sfile + "'").c_str()) == 0);
        // pinned downloads: the right key works, a wrong key is refused by curl itself
        { auto bad = curl({"-fsSk", "--max-time", "10", "--pinnedpubkey", "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "-o", Q(eb + "/bad.bin"), base2 + "/a/" + Q(st.code)}); CHECK(bad.code == 90);
          auto good = curl({"-fsSk", "--max-time", "60", "--pinnedpubkey", Q("sha256//" + pin), "-o", Q(eb + "/agent.bin"), base2 + "/a/" + Q(st.code)}); CHECK(good.code == 0 && fileSha(eb + "/agent.bin") == sha256Hex(assets.agent)); }
        // wrong code, wrong path: plain 404, nothing else
        { auto r = curl({"-fsSk", "--max-time", "10", "-o", Q(eb + "/w.txt"), base2 + "/e/" + Q(std::string(26, 'a'))}); CHECK(r.code == 22); r = curl({"-fsSk", "--max-time", "10", "-o", Q(eb + "/w2.txt"), base2 + "/"}); CHECK(r.code == 22);
          r = curl({"-sk", "--max-time", "10", "-w", "%{http_code}", "-o", Q(eb + "/w3.txt"), base2 + "/e/" + Q(std::string(26, 'a'))}); CHECK(r.out.trimmed() == "404" && readAll(eb + "/w3.txt").empty()); }
        // run the REAL downloaded script with two changes the test needs (we are not root, and nothing may be installed): skip the root check, make the setup script a dry run
        std::string variant = script; { const std::string rootCheck = "[ \"$(id -u)\" = 0 ] || die \"run this with sudo, for example: curl ... | sudo bash\""; size_t p = variant.find(rootCheck); CHECK(p != std::string::npos); if (p != std::string::npos) variant.replace(p, rootCheck.size(), "true");
          const std::string agentArg = "--agent-binary \"$T/cyberchowki-agent\""; p = variant.find(agentArg); CHECK(p != std::string::npos); if (p != std::string::npos) variant.insert(p + agentArg.size(), " --dry-run --skip-install"); }
        writeFile(eb + "/variant.sh", variant);
        const bool haveHostKey = QFile::exists("/etc/ssh/ssh_host_ed25519_key.pub");
        if (!haveHostKey) printf("NOTE: no /etc/ssh/ssh_host_ed25519_key.pub on this machine: the host key step of the script is not run here\n");
        else {
            auto r = runAgent("bash", {Q(eb + "/variant.sh")}, 90000);
            if (r.code != 0) printf("--- script output ---\n%s\n", r.out.toStdString().c_str());
            CHECK(r.code == 0 && r.out.contains("all three files match") && r.out.contains("DRY RUN") && r.out.contains("Done."));
            auto p = enr.progress(st.code); CHECK(p.scriptServed && p.filesServed && p.hostKeyPinned && !p.agentOnline);
            std::string want; { system(("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print $2}' > '" + eb + "/hk.txt'").c_str()); want = readAll(eb + "/hk.txt"); while (!want.empty() && want.back() == '\n') want.pop_back(); }
            CHECK(!want.empty() && ekeys.hostKey(st.userId) == want);                                                                                              // the Console pinned this PC's host key without the admin comparing anything
            // the real Agent binary enrols with the token that is inside the script, pinned to the certificate fingerprint that is inside the script
            std::smatch m; std::string tok, fpr; if (std::regex_search(script, m, std::regex("--token '([0-9a-f]{64})'"))) tok = m[1]; if (std::regex_search(script, m, std::regex("--cert-fingerprint '([0-9A-F:]{95})'"))) fpr = m[1]; CHECK(tok.size() == 64 && fpr == ecert.fingerprint);
            const std::string sd2 = eb + "/agentstate", wd2 = eb + "/Downloads", cf2 = eb + "/agent.conf"; QDir().mkpath(Q(wd2));
            auto en = runAgent(agentBin, {"enroll", "--console", Q(ip) + ":" + QString::number(eport), "--token", Q(tok), "--cert-fingerprint", Q(fpr), "--config", Q(cf2), "--state-dir", Q(sd2), "--log", Q(eb + "/agent.log"), "--watch", Q(wd2)}, 30000);
            CHECK(en.code == 0); CHECK(waitFor([&] { return enr.progress(st.code).agentOnline; }, 10000));
            auto en2 = runAgent(agentBin, {"enroll", "--console", Q(ip) + ":" + QString::number(eport), "--token", Q(tok), "--cert-fingerprint", Q(fpr), "--config", Q(eb + "/agent2.conf"), "--state-dir", Q(eb + "/agentstate2"), "--log", Q(eb + "/agent2.log"), "--watch", Q(wd2)}, 30000);
            CHECK(en2.code != 0);                                                                                                                                      // the one-time token cannot enrol a second PC
        }
        // ---- an already enrolled PC is reconnected: new code, new token, the Agent drops its old identity (what --re-enroll does on the PC) and enrols again with the same real Agent binary
        if (haveHostKey) {
            auto idOf = [&](const std::string& dir) { std::string j = readAll(dir + "/device.json"); std::smatch m; return std::regex_search(j, m, std::regex("\"device_id\"\\s*:\\s*\"([^\"]+)\"")) ? std::string(m[1]) : std::string(); };
            const std::string sdR = eb + "/agentstate"; const std::string before = idOf(sdR); CHECK(!before.empty());
            auto rc = enr.beginForExisting(st.userId, ip); CHECK(rc.ok && rc.command.size() < 80);
            QStringList sh2 = Q(rc.command).split('|').first().split(' '); QStringList a2 = sh2.mid(1); a2 << "-o" << Q(eb + "/boot2.sh"); CHECK(curl(a2).code == 0);
            const std::string sc2 = readAll(eb + "/boot2.sh"); std::smatch m2; std::string tok2; if (std::regex_search(sc2, m2, std::regex("--token '([0-9a-f]{64})'"))) tok2 = m2[1];
            CHECK(tok2.size() == 64 && sc2.find("--re-enroll") != std::string::npos);
            QFile::remove(Q(sdR + "/device.json")); QFile::remove(Q(eb + "/agent.conf"));                                                                      // what setup-user-pc.sh --re-enroll does to the old identity
            auto en3 = runAgent(agentBin, {"enroll", "--console", Q(ip) + ":" + QString::number(eport), "--token", Q(tok2), "--cert-fingerprint", Q(ecert.fingerprint), "--config", Q(eb + "/agent.conf"), "--state-dir", Q(sdR), "--log", Q(eb + "/agent.log"), "--watch", Q(eb + "/Downloads")}, 30000);
            CHECK(en3.code == 0); const std::string after = idOf(sdR); CHECK(!after.empty() && after != before);
            CHECK(enr.progress(rc.code).agentOnline && eorg.users().all().size() == 1);
        }
        // ---- cancel, expiry, other source address, tampered file: each ends in a plain 404 from curl (exit 22)
        { std::string e; eorg.removeUser(st.userId, &e); }
        { auto c = enr.begin("Yara", ip, "HR", "", ip); CHECK(c.ok); CHECK(enr.cancel(c.code)); auto r = curl({"-fsSk", "--max-time", "10", "-o", Q(eb + "/c.txt"), base2 + "/e/" + Q(c.code)}); CHECK(r.code == 22 && eorg.users().all().empty()); }
        { auto c = enr.begin("Xena", ip, "HR", "", ip); CHECK(c.ok); enow += 15 * 60 + 1; auto r = curl({"-fsSk", "--max-time", "10", "-o", Q(eb + "/e.txt"), base2 + "/e/" + Q(c.code)}); enow -= 15 * 60 + 1; CHECK(r.code == 22 && eorg.users().all().empty()); }
        { std::string other; ifaddrs* ifs = nullptr; if (getifaddrs(&ifs) == 0) { for (auto* i = ifs; i; i = i->ifa_next) { if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue; char b[32]; inet_ntop(AF_INET, &((sockaddr_in*)i->ifa_addr)->sin_addr, b, sizeof b); std::string x = b; if (x != ip && isPrivateIPv4(x)) other = x; } freeifaddrs(ifs); }
          auto c = enr.begin("Wanda", ip, "HR", "", ip); CHECK(c.ok);
          if (other.empty()) printf("NOTE: only one private address on this machine: the wrong-source-address check is covered by the unit tests only\n");
          else { auto r = curl({"-fsSk", "--max-time", "10", "--interface", Q(other), "-o", Q(eb + "/o.txt"), base2 + "/e/" + Q(c.code)}); CHECK(r.code == 22); }
          auto ok = curl({"-fsSk", "--max-time", "10", "-o", Q(eb + "/o2.txt"), base2 + "/e/" + Q(c.code)}); CHECK(ok.code == 0);               // a request from another address did not burn the code
          std::string good = assets.agent; assets.agent = "TAMPERED-AGENT"; auto bad = curl({"-fsSk", "--max-time", "10", "-o", Q(eb + "/t.bin"), base2 + "/a/" + Q(c.code)}); assets.agent = good;
          CHECK(bad.code == 22 && enr.progress(c.code).failed); enr.cancel(c.code); }
        { bool leak = false; for (auto& x : ea.audit()->all()) if (x.details.find(st.code) != std::string::npos) leak = true; CHECK(!leak && ea.audit()->verify().ok()); }
        es.stop(); ea.logout(); QDir(Q(eb)).removeRecursively();
    }
    printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0;
}
