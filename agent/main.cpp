// cyberchowki-agent: runs as a systemd service on the user PC (SPEC 7.1).
//   cyberchowki-agent enroll --console IP:PORT --token HEX64 --cert-fingerprint AB:CD:.. [--config FILE] [--state-dir DIR] [--log FILE] [--watch DIR]...
//   cyberchowki-agent run [--config FILE]
#include "agent_core.h"
#include "config.h"
#include "tls_client.h"
#include "crypto_util.h"
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
using namespace ca;
static std::atomic<bool> g_stop{false};
static void onSignal(int) { g_stop = true; }
static long long nowS() { return (long long)time(nullptr); }
static const char* kDefaultConf = "/etc/cyberchowki-agent/agent.conf";

static int doEnroll(int argc, char** argv) {
    std::string conf = kDefaultConf, console, token, fp; AgentConfig c;
    for (int i = 2; i < argc; i++) { std::string a = argv[i]; auto need = [&](std::string& dst) { if (i + 1 >= argc) return false; dst = argv[++i]; return true; };
        if (a == "--config") { if (!need(conf)) return 2; } else if (a == "--console") { if (!need(console)) return 2; } else if (a == "--token") { if (!need(token)) return 2; } else if (a == "--cert-fingerprint") { if (!need(fp)) return 2; }
        else if (a == "--state-dir") { if (!need(c.stateDir)) return 2; } else if (a == "--log") { if (!need(c.logFile)) return 2; } else if (a == "--watch") { std::string w; if (!need(w)) return 2; c.watchedDirs.push_back(w); }
        else { fprintf(stderr, "unknown option %s\n", a.c_str()); return 2; } }
    if (!parseConsoleAddress(console, c.consoleIp, c.consolePort)) { fprintf(stderr, "ERROR: --console must be a private IPv4 address and port, like 192.168.100.10:8443\n"); return 2; }
    if (!validFingerprint(fp)) { fprintf(stderr, "ERROR: --cert-fingerprint must be 32 colon-separated hex bytes\n"); return 2; }
    if (token.size() != 64) { fprintf(stderr, "ERROR: the token must be 64 hex characters\n"); return 2; }
    c.certFingerprint = fp; auto plat = makeLinuxPlatform();
    TlsClient t; std::string err;
    if (!t.connect(c.consoleIp, c.consolePort, fp, 10, err)) { fprintf(stderr, "ERROR: %s\n", err.c_str()); return 1; }
    LineReader lr; std::string line, buf; json m;
    auto readLine = [&](int sec) { long long end = nowS() + sec; while (nowS() < end) { if (lr.next(line)) return true; buf.clear(); int r = t.readSome(buf, 1000); if (r < 0) return false; if (r > 0 && !lr.feed(buf.data(), buf.size())) return false; } return lr.next(line); };
    if (!readLine(10) || !parseLine(line, m, err) || m.value("type", "") != "challenge") { fprintf(stderr, "ERROR: the Console did not send a challenge\n"); return 1; }
    json e = {{"v", 1}, {"type", "enroll"}, {"token", token}, {"host", plat->hostName()}, {"os", plat->osName()}, {"ip", plat->localIpFor(c.consoleIp)}, {"agent", c.agentVersion}};
    if (!t.writeAll(dumpLine(e))) { fprintf(stderr, "ERROR: could not send the enrollment\n"); return 1; }
    if (!readLine(15) || !parseLine(line, m, err)) { fprintf(stderr, "ERROR: no answer to the enrollment\n"); return 1; }
    if (m.value("type", "") != "enrolled" || !m.contains("device") || !m.contains("key") || !m["device"].is_string() || !m["key"].is_string()) { fprintf(stderr, "ERROR: enrollment refused by the Console (token unknown, expired or already used)\n"); return 1; }
    c.deviceId = m["device"]; c.deviceKey = m["key"]; if (c.deviceKey.size() != 64 || c.deviceId.size() < 8) { fprintf(stderr, "ERROR: bad enrollment answer\n"); return 1; }
    if (c.watchedDirs.empty()) c.watchedDirs = {"/tmp"};
    if (!saveDevice(c, &err) || !saveAgentConfig(conf, c, &err)) { fprintf(stderr, "ERROR: %s\n", err.c_str()); return 1; }
    printf("enrolled: device %s (key stored in %s/device.json, mode 600)\n", c.deviceId.c_str(), c.stateDir.c_str()); return 0;
}

static void logErr(const std::string& logFile, const std::string& m) {
    FILE* f = fopen(logFile.c_str(), "a"); if (!f) return; time_t t = time(nullptr); struct tm g; gmtime_r(&t, &g); char b[32]; strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &g); fprintf(f, "%s %s\n", b, m.c_str()); fclose(f); chmod(logFile.c_str(), 0600);
}
static int doRun(int argc, char** argv) {
    std::string conf = kDefaultConf; for (int i = 2; i + 1 < argc; i++) if (std::string(argv[i]) == "--config") conf = argv[i + 1];
    AgentConfig c; std::string err; if (!loadAgentConfig(conf, c, &err)) { fprintf(stderr, "ERROR: %s\n", err.c_str()); return 1; }
    if (c.deviceId.empty() || c.deviceKey.size() != 64) { fprintf(stderr, "ERROR: this PC is not enrolled (run: cyberchowki-agent enroll ...)\n"); return 1; }
    signal(SIGTERM, onSignal); signal(SIGINT, onSignal); signal(SIGPIPE, SIG_IGN);
    auto plat = makeLinuxPlatform(); Agent agent(c, *plat, nowS);
    if (!agent.start(&err)) { fprintf(stderr, "ERROR: %s\n", err.c_str()); return 1; }
    auto watcher = plat->createWatcher(); std::atomic<bool> alertFlag{false};
    agent.onAlertQueued = [&] { alertFlag = true; };
    agent.onWatchedChanged = [&](const std::vector<std::string>& d) { watcher->setDirs(d); };
    watcher->setDirs(agent.watchedDirs());
    // Detection runs in its own thread: it keeps working, and keeps queueing alerts on disk, while the Console is unreachable.
    std::thread wt([&] { while (!g_stop) { std::vector<std::string> ready; watcher->poll(1000, ready); for (auto& f : ready) agent.onFileReady(f); } });
    logErr(c.logFile, "agent started, watching " + std::to_string(agent.watchedDirs().size()) + " folders, console " + c.consoleIp + ":" + std::to_string(c.consolePort));
    int backoff = 1;
    auto pause = [&](int sec) { for (int i = 0; i < sec * 2 && !g_stop; i++) { if (i % 2 == 0) agent.tick(); usleep(500000); } };
    while (!g_stop) {
        agent.tick(); TlsClient t; std::string e;
        if (!t.connect(c.consoleIp, c.consolePort, c.certFingerprint, 10, e)) { logErr(c.logFile, "cannot connect: " + e + " (retry in " + std::to_string(backoff) + " s)"); pause(backoff); backoff = std::min(backoff * 2, 60); continue; }
        LineReader lr; std::string line, buf; json m; std::string perr; bool ok = false;
        { long long end = nowS() + 10; while (nowS() < end && !lr.next(line)) { buf.clear(); int r = t.readSome(buf, 500); if (r < 0 || (r > 0 && !lr.feed(buf.data(), buf.size()))) break; } }
        if (line.empty() || !parseLine(line, m, perr) || m.value("type", "") != "challenge" || !m.contains("nonce") || !m["nonce"].is_string()) { logErr(c.logFile, "no valid challenge from the Console"); pause(backoff); backoff = std::min(backoff * 2, 60); continue; }
        if (!t.writeAll(agent.helloLine(m["nonce"]))) { pause(backoff); continue; }
        backoff = 1; logErr(c.logFile, "connected to the Console, hello sent");
        std::set<std::string> sent; long long nextHb = nowS(), nextResend = nowS() + 60; (void)ok;
        auto flush = [&] { for (auto& qa : agent.pendingAlerts()) if (!sent.count(qa.alertId)) { if (!t.writeAll(qa.json + "\n")) return false; sent.insert(qa.alertId); } return true; };
        bool alive = flush();
        while (alive && !g_stop) {
            buf.clear(); int r = t.readSome(buf, 1000); if (r < 0) break;
            if (r > 0) { if (!lr.feed(buf.data(), buf.size())) { logErr(c.logFile, "Console sent an oversized line: connection closed"); break; }
                while (alive && lr.next(line)) { json q; std::string pe; if (parseLine(line, q, pe) && q.value("type", "") == "error") { logErr(c.logFile, "the Console refused this connection"); alive = false; break; }
                    std::string reply = agent.handleLine(line); if (!reply.empty() && !t.writeAll(reply)) alive = false; } }
            agent.tick();
            if (nowS() >= nextHb) { if (!t.writeAll(agent.heartbeatLine())) break; nextHb = nowS() + 30; }
            if (alertFlag.exchange(false) && !flush()) break;
            if (nowS() >= nextResend) { sent.clear(); if (!flush()) break; nextResend = nowS() + 60; }      // anything not acknowledged within a minute is sent again
        }
        logErr(c.logFile, "connection to the Console ended"); if (!g_stop) pause(backoff);
    }
    g_stop = true; watcher->wake(); wt.join(); logErr(c.logFile, "agent stopped"); return 0;
}
int main(int argc, char** argv) {
    umask(077);
    if (argc >= 2 && std::string(argv[1]) == "enroll") return doEnroll(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "run") return doRun(argc, argv);
    fprintf(stderr, "usage: cyberchowki-agent enroll --console IP:PORT --token T --cert-fingerprint F | run [--config FILE]\n"); return 2;
}
