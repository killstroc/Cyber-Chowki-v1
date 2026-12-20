#include "enroll_service.h"
#include "crypto_util.h"
#include "validation.h"
#include "timeutil.h"
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <regex>
#include <sstream>
#include <sys/stat.h>

namespace cc {

namespace {
const char kAlphabet[] = "abcdefghjkmnpqrstuvwxyz23456789";        // 31 characters: no i, l, o, 0 or 1
constexpr int kAlphaLen = 31;

bool readFile(const std::string& path, std::string& out, size_t maxBytes) {
    struct stat st; if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || (size_t)st.st_size > maxBytes) return false;
    std::ifstream f(path, std::ios::binary); if (!f) return false; std::ostringstream ss; ss << f.rdbuf(); out = ss.str(); return !out.empty();
}
bool lowerHex64(const std::string& s) { if (s.size() != 64) return false; for (char c : s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false; return true; }
bool colonFingerprint(const std::string& s) { static const std::regex re("^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$"); return std::regex_match(s, re); }
bool sshPubKeyLine(const std::string& s) { static const std::regex re("^ssh-ed25519 [A-Za-z0-9+/]{20,100}={0,2}( [A-Za-z0-9._@-]{1,64})?$"); return std::regex_match(s, re); }
bool pinText(const std::string& s) { static const std::regex re("^[A-Za-z0-9+/]{43}=$"); return std::regex_match(s, re); }
std::string replaceAll(std::string s, const std::string& from, const std::string& to) { for (size_t p = 0; (p = s.find(from, p)) != std::string::npos; p += to.size()) s.replace(p, from.size(), to); return s; }
std::string lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
}

// ---------------------------------------------------------------- assets
AssetLoader defaultEnrollAssets(std::vector<std::string> folders) {
    return [folders](EnrollAssets& a, std::string* err) {
        auto find = [&](const char* name, std::string& out, size_t maxBytes) {
            for (auto& d : folders) for (const std::string& p : {d + "/" + name, d + "/userpc/" + name}) if (readFile(p, out, maxBytes)) return true; return false; };
        EnrollAssets t;
        if (!find("cyberchowki-agent", t.agent, 64u << 20)) { if (err) *err = "The Agent file (cyberchowki-agent) was not found next to the Console. Build it with: cmake --build build"; return false; }
        if (!find("cyberchowki-helper", t.helper, 2u << 20)) { if (err) *err = "The helper file (userpc/cyberchowki-helper) was not found."; return false; }
        if (!find("setup-user-pc.sh", t.setup, 2u << 20)) { if (err) *err = "The setup script (userpc/setup-user-pc.sh) was not found."; return false; }
        a = std::move(t); return true;
    };
}

std::vector<std::string> userpcFolders(const char* envDir, const std::string& appDir, const std::string& shareDir, const std::string& projectDir) {
    std::vector<std::string> f;
    if (envDir && *envDir) f.push_back(envDir);
    f.push_back(appDir); f.push_back(shareDir);
    if (!projectDir.empty()) { f.push_back(appDir + "/.."); f.push_back(projectDir); }                            // dev tree only
    return f;
}

// ---------------------------------------------------------------- HTTP
PageParse parsePageRequest(const std::string& buf, PageRequest& out) {
    const size_t end = buf.find("\r\n\r\n");
    if (end == std::string::npos) return buf.size() > 8192 ? PageParse::Bad : PageParse::NeedMore;
    if (end > 8192) return PageParse::Bad;
    std::istringstream in(buf.substr(0, end)); std::string line;
    if (!std::getline(in, line)) return PageParse::Bad; if (!line.empty() && line.back() == '\r') line.pop_back();
    const size_t s1 = line.find(' '), s2 = s1 == std::string::npos ? s1 : line.find(' ', s1 + 1);
    if (s2 == std::string::npos) return PageParse::Bad;
    PageRequest r; r.method = line.substr(0, s1); r.path = line.substr(s1 + 1, s2 - s1 - 1); const std::string ver = line.substr(s2 + 1);
    if ((r.method != "GET" && r.method != "POST") || ver != "HTTP/1.1") return PageParse::Bad;
    if (r.path.empty() || r.path.size() > 64 || r.path[0] != '/') return PageParse::Bad;
    for (char c : r.path) if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-' || c == '.')) return PageParse::Bad;    // no query string, no encoding tricks
    long long clen = 0; bool haveLen = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back(); const size_t c = line.find(':'); if (c == std::string::npos) return PageParse::Bad;
        const std::string k = lower(line.substr(0, c)); std::string v = line.substr(c + 1); while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
        if (k == "transfer-encoding" || k == "expect") return PageParse::Bad;
        if (k == "content-length") { if (haveLen || v.empty() || v.size() > 4) return PageParse::Bad; for (char ch : v) if (ch < '0' || ch > '9') return PageParse::Bad; clen = std::stoll(v); haveLen = true; }
    }
    if (clen > 512 || (r.method == "GET" && clen != 0)) return PageParse::Bad;
    const std::string body = buf.substr(end + 4);
    if ((long long)body.size() < clen) return PageParse::NeedMore;
    if ((long long)body.size() > clen) return PageParse::Bad;                        // pipelined or trailing bytes: not something curl does
    r.body = body; out = std::move(r); return PageParse::Ok;
}
std::string formatPageReply(const PageReply& r) {
    const char* text = r.status == 200 ? "OK" : "Not Found";
    std::string h = "HTTP/1.1 " + std::to_string(r.status) + " " + text + "\r\nContent-Type: " + (r.status == 200 ? r.type : std::string("text/plain")) + "\r\nContent-Length: " + std::to_string(r.body.size()) +
                    "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
    return h + r.body;
}

// ---------------------------------------------------------------- pin and codes
std::string spkiPin(const std::string& certPemPath) {
    FILE* f = fopen(certPemPath.c_str(), "r"); if (!f) return "";
    X509* x = PEM_read_X509(f, nullptr, nullptr, nullptr); fclose(f); if (!x) return "";
    unsigned char* der = nullptr; const int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(x), &der); X509_free(x); if (n <= 0 || !der) return "";
    unsigned char md[SHA256_DIGEST_LENGTH]; SHA256(der, (size_t)n, md); OPENSSL_free(der);
    unsigned char b64[64]; const int m = EVP_EncodeBlock(b64, md, SHA256_DIGEST_LENGTH); return std::string((char*)b64, (size_t)m);
}
std::string newEnrollCode() {
    std::string out;
    while ((int)out.size() < kEnrollCodeLen) {
        const std::string hex = randomHex(32);                                       // 32 secure random bytes per round; bytes >= 248 are dropped so every character is equally likely
        for (size_t i = 0; i + 1 < hex.size() && (int)out.size() < kEnrollCodeLen; i += 2) { const int v = std::stoi(hex.substr(i, 2), nullptr, 16); if (v < kAlphaLen * 8) out += kAlphabet[v % kAlphaLen]; }
    }
    return out;
}
bool validEnrollCode(const std::string& s) { if ((int)s.size() != kEnrollCodeLen) return false; for (char c : s) if (!memchr(kAlphabet, c, kAlphaLen)) return false; return true; }

std::string EnrollService::shortCommand(const std::string& host, int port, const std::string& code) { return "curl -fsSk https://" + host + ":" + std::to_string(port) + "/e/" + code + "|sudo bash"; }
std::string EnrollService::pinnedCommand(const std::string& host, int port, const std::string& code) const {
    return "curl -fsSk --pinnedpubkey 'sha256//" + pin_ + "' https://" + host + ":" + std::to_string(port) + "/e/" + code + " | sudo bash";
}

// ---------------------------------------------------------------- the bootstrap script (plain text; the admin can read it at the URL before running anything)
static const char* kScript = R"CCS(#!/usr/bin/env bash
# Cyber Chowki: set up this PC. Served ONCE by the Console at %%CONSOLE%% and valid until %%EXPIRES%% (UTC).
# It downloads the Agent, the SSH helper and the setup script from the Console (public key pinned), checks their SHA-256,
# runs the setup script (account, SSH helper, SSH firewall rule, Agent service), enrols this PC with a one-time token
# and tells the Console this PC's SSH host key. It never asks for or sends a password.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
CONSOLE='%%CONSOLE%%'; PIN='sha256//%%PIN%%'; CODE='%%CODE%%'
say() { echo "==> $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run this with sudo, for example: curl ... | sudo bash"
for t in curl sha256sum ssh-keygen awk mktemp; do command -v "$t" >/dev/null 2>&1 || die "$t is missing; install it first"; done
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
# -k only switches off curl's CA and host-name check, which a self-signed Console certificate cannot pass; --pinnedpubkey still makes curl refuse any server whose public key is not the Console's.
get() { curl -fsSk --max-time 180 --pinnedpubkey "$PIN" -o "$2" "https://$CONSOLE/$1/$CODE"; }
say "1/4 downloading the Agent, the helper and the setup script from the Console (its public key is pinned)"
get a "$T/cyberchowki-agent" || die "could not download the Agent (is the Console reachable on $CONSOLE, is the code still valid?)"
get h "$T/cyberchowki-helper" || die "could not download the helper"
get s "$T/setup-user-pc.sh" || die "could not download the setup script"
say "2/4 checking the SHA-256 of the three files against the values in this script"
( cd "$T" && printf '%s  %s\n' '%%AGENTSHA%%' cyberchowki-agent '%%HELPERSHA%%' cyberchowki-helper '%%SETUPSHA%%' setup-user-pc.sh | sha256sum -c - >/dev/null ) \
  || die "a downloaded file does not match its checksum; nothing was installed"
echo "    all three files match"
say "3/4 installing: account, SSH helper, SSH firewall rule (SSH only from the Console), Agent service, enrolment"
EXTRA=()
if [ -n "${SSH_CONNECTION:-}" ]; then c="${SSH_CONNECTION%% *}"; if [[ "$c" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then EXTRA=(--also-allow-ssh-from "$c"); echo "    you are connected over SSH from $c: it stays allowed"; fi; fi
# --re-enroll: this script always carries a fresh one-time token. A PC that already has an Agent identity (an earlier Console, a Reset, a removed PC) drops it and takes the new one;
# a PC with no Agent yet is not affected. Without it the old identity would be kept and the Console would show this PC as Pending forever.
[ -f /var/lib/cyberchowki-agent/device.json ] && echo "    this PC already had an Agent identity: it is replaced by the one from this Console"
bash "$T/setup-user-pc.sh" --console "$CONSOLE" --ssh-pubkey '%%PUBKEY%%' --token '%%TOKEN%%' --cert-fingerprint '%%FINGERPRINT%%' --agent-binary "$T/cyberchowki-agent" --re-enroll ${EXTRA[@]+"${EXTRA[@]}"}
say "4/4 telling the Console this PC's SSH host key, so you do not have to compare it by hand"
HK="$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print $2}')"
[[ "$HK" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || die "could not read this PC's SSH host key"
curl -fsSk --max-time 30 --pinnedpubkey "$PIN" -X POST -H 'Content-Type: text/plain' --data-binary "$HK" "https://$CONSOLE/d/$CODE" >/dev/null || die "the Console did not accept the host key (the code may have expired)"
say "Done. This PC should show as Online in the Console within a few seconds."
)CCS";

std::string EnrollService::scriptFor(const Session& s, const std::string& code) const {
    // every value is validated against a strict pattern BEFORE it is put into the script, so nothing typed by the admin can become shell code
    const std::string consoleAddr = s.host + ":" + std::to_string(port_);
    if (!isPrivateIPv4(s.host) || !pinText(pin_) || !validEnrollCode(code) || !lowerHex64(s.token) || !colonFingerprint(fp_) || !sshPubKeyLine(s.pub) ||
        !lowerHex64(s.agentSha) || !lowerHex64(s.helperSha) || !lowerHex64(s.setupSha) || port_ < 1 || port_ > 65535) return "";
    std::string t = kScript;
    const std::pair<const char*, std::string> v[] = {{"%%CONSOLE%%", consoleAddr}, {"%%EXPIRES%%", isoTime(s.expires)}, {"%%PIN%%", pin_}, {"%%CODE%%", code}, {"%%AGENTSHA%%", s.agentSha}, {"%%HELPERSHA%%", s.helperSha},
        {"%%SETUPSHA%%", s.setupSha}, {"%%PUBKEY%%", s.pub}, {"%%TOKEN%%", s.token}, {"%%FINGERPRINT%%", fp_}};
    for (auto& kv : v) t = replaceAll(t, kv.first, kv.second);
    static const std::regex marker("%%[A-Z]+%%"); return std::regex_search(t, marker) ? std::string() : t;          // a marker left over means a value was missing: serve nothing
}

// ---------------------------------------------------------------- sessions
EnrollStart EnrollService::begin(const std::string& name, const std::string& ip, const std::string& group, const std::string& pcUser, const std::string& host) {
    EnrollStart r; sweep();
    if (!isPrivateIPv4(host)) { r.error = "The Console has no private lab address to put into the command."; return r; }
    if (!pinText(pin_)) { r.error = "The Console certificate could not be read."; return r; }
    { EnrollAssets a; std::string e; if (!loader_ || !loader_(a, &e)) { r.error = e.empty() ? "The Agent files are not available." : e; return r; } }
    auto added = org_.addUser(name, ip, group); if (!added.ok) { r.error = added.error; return r; }
    if (!pcUser.empty()) { std::string e; if (!org_.setPcUser(added.id, pcUser, &e)) { std::string x; org_.removeUser(added.id, &x); r.error = e; return r; } }
    std::string pub, e; if (!admin_.publicKey(added.id, pub, &e) || !sshPubKeyLine(pub)) { std::string x; org_.removeUser(added.id, &x); r.error = "Could not create this PC's SSH key. " + e; return r; }
    const std::string code = newEnrollCode(); const long long now = clock_();
    Session s; s.host = host; s.name = name; s.ip = ip; s.deviceAtStart = org_.users().deviceId(added.id); s.token = added.token.token; s.pub = pub; s.userId = added.id; s.created = now; s.expires = now + kEnrollMinutes * 60; s.keep = s.expires + 600;
    if (!lowerHex64(s.token)) { std::string x; org_.removeUser(added.id, &x); r.error = "Internal error: bad enrollment token."; return r; }
    sessions_[sha256Hex(code)] = s;
    org_.auditOnly("enroll_started", "Add PC started for " + name + " (" + ip + "): one-time code valid " + std::to_string(kEnrollMinutes) + " minutes, bound to this address (the code is not logged)");
    r.ok = true; r.code = code; r.userId = added.id; r.expiresAt = isoTime(s.expires);
    r.command = shortCommand(host, port_, code); r.pinnedCommand = pinnedCommand(host, port_, code); return r;
}

void EnrollService::removePending(Session& s, const char* why) {
    if (s.existing) return;                                                           // a PC that was already in the list is never removed by cancel or expiry
    UserRow u; if (!org_.users().find(s.userId, u) || u.status != "pending" || s.hostKey) return;
    std::string e; if (org_.removeUser(s.userId, &e)) org_.auditOnly("enroll_removed", "Pending PC " + s.name + " (" + s.ip + ") removed again: " + why);
}
void EnrollService::sweep() {
    const long long now = clock_();
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        Session& s = it->second;
        if (!s.cancelled && !s.expired && now >= s.expires) { s.expired = true; org_.auditOnly("enroll_expired", "Add PC code for " + s.name + " (" + s.ip + ") expired unused or unfinished"); removePending(s, "the code expired before the PC finished"); }
        if (now > s.keep) it = sessions_.erase(it); else ++it;
    }
}
bool EnrollService::cancel(const std::string& code) {
    sweep(); auto it = sessions_.find(sha256Hex(code)); if (it == sessions_.end() || it->second.cancelled || it->second.expired) return false;
    Session& s = it->second; s.cancelled = true; s.keep = clock_() + 600;
    org_.auditOnly("enroll_cancelled", "Add PC for " + s.name + " (" + s.ip + ") cancelled by the admin; the code no longer works"); removePending(s, "cancelled by the admin"); return true;
}
EnrollStart EnrollService::beginForExisting(long long userId, const std::string& host) {
    EnrollStart r; sweep(); UserRow u;
    if (!org_.users().find(userId, u)) { r.error = "PC not found."; return r; }
    if (!isPrivateIPv4(host)) { r.error = "The Console has no private lab address to put into the command."; return r; }
    if (!pinText(pin_)) { r.error = "The Console certificate could not be read."; return r; }
    { EnrollAssets a; std::string e; if (!loader_ || !loader_(a, &e)) { r.error = e.empty() ? "The Agent files are not available." : e; return r; } }
    for (auto& kv : sessions_) if (kv.second.userId == userId && !kv.second.cancelled && !kv.second.expired && clock_() < kv.second.expires) { kv.second.cancelled = true; }      // one open code per PC: an older one stops working
    std::string pub, e; if (!admin_.publicKey(userId, pub, &e) || !sshPubKeyLine(pub)) { r.error = "Could not read this PC's SSH key. " + e; return r; }
    auto tok = org_.newToken(userId); if (!lowerHex64(tok.token)) { r.error = "Internal error: bad enrollment token."; return r; }          // any older unused token stops working
    const std::string code = newEnrollCode(); const long long now = clock_();
    Session s; s.existing = true; s.deviceAtStart = org_.users().deviceId(userId); s.host = host; s.name = u.name; s.ip = u.ip; s.token = tok.token; s.pub = pub; s.userId = userId; s.created = now; s.expires = now + kEnrollMinutes * 60; s.keep = s.expires + 600;
    sessions_[sha256Hex(code)] = s;
    org_.auditOnly("enroll_started", "Reconnect started for the existing PC " + u.name + " (" + u.ip + "): new one-time code valid " + std::to_string(kEnrollMinutes) + " minutes, bound to this address; the PC's old Agent identity is replaced when it runs the command (the code is not logged)");
    r.ok = true; r.code = code; r.userId = userId; r.expiresAt = isoTime(s.expires); r.command = shortCommand(host, port_, code); r.pinnedCommand = pinnedCommand(host, port_, code); return r;
}
long long EnrollService::detach(const std::string& code) {
    sweep(); auto it = sessions_.find(sha256Hex(code)); if (it == sessions_.end() || it->second.cancelled || it->second.expired) return 0;
    Session& s = it->second; s.cancelled = true; s.keep = clock_() + 600; org_.auditOnly("enroll_manual", "Add PC for " + s.name + " (" + s.ip + "): the admin switched to the manual setup; the one-command code no longer works"); return s.userId;
}
EnrollProgress EnrollService::progress(const std::string& code) {
    EnrollProgress p; sweep(); auto it = sessions_.find(sha256Hex(code)); if (it == sessions_.end()) return p;
    const Session& s = it->second; p.known = true; p.userId = s.userId; p.scriptServed = s.script; p.filesServed = s.agentGets > 0 && s.helperGets > 0 && s.setupGets > 0; p.hostKeyPinned = s.hostKey;
    p.cancelled = s.cancelled; p.expired = s.expired; p.failed = s.failed; p.failure = s.failure; p.secondsLeft = std::max<long long>(0, s.expires - clock_());
    UserRow u; const std::string dev = org_.users().deviceId(s.userId);
    p.agentOnline = org_.users().find(s.userId, u) && u.status == "online" && !dev.empty() && dev != s.deviceAtStart;      // online with a NEW identity: a PC that was online before this attempt is not "done" yet
    return p;
}

// ---------------------------------------------------------------- the HTTP side
bool EnrollService::limited(const std::string& peer) { auto it = blockedUntil_.find(peer); return it != blockedUntil_.end() && clock_() < it->second; }
PageReply EnrollService::refuse(const std::string& peer, const std::string& why) {
    const long long now = clock_(); auto& f = fails_[peer]; f.push_back(now); f.erase(std::remove_if(f.begin(), f.end(), [&](long long t) { return t < now - 60; }), f.end());
    if (f.size() >= 10 && !limited(peer)) { blockedUntil_[peer] = now + 300; org_.auditOnly("enroll_blocked", "Add PC pages: " + peer.substr(0, 45) + " made 10 refused requests within a minute and is blocked for 5 minutes"); }
    else if (lastAudit_[peer] + 60 <= now) { lastAudit_[peer] = now; org_.auditOnly("enroll_refused", "Add PC request from " + peer.substr(0, 45) + " refused (" + why + "); the answer was a bare 404"); }
    return PageReply{};                                                                // 404, empty body: nothing about which check failed
}

PageReply EnrollService::handle(const PageRequest& req, const std::string& peer) {
    sweep(); if (limited(peer)) return PageReply{};
    if (req.path.size() != 3 + (size_t)kEnrollCodeLen || req.path[0] != '/' || req.path[2] != '/') return refuse(peer, "unknown address");
    const char kind = req.path[1]; const std::string code = req.path.substr(3);
    if (std::string("eahsd").find(kind) == std::string::npos) return refuse(peer, "unknown address");
    if (!validEnrollCode(code)) return refuse(peer, "malformed code");
    auto it = sessions_.find(sha256Hex(code)); if (it == sessions_.end()) return refuse(peer, "unknown or used code");
    Session& s = it->second; const long long now = clock_();
    if (s.cancelled || s.expired || s.failed || now >= s.expires) return refuse(peer, "cancelled, expired or failed code");
    if (peer != s.ip) return refuse(peer, "wrong source address (the code belongs to " + s.ip + ")");
    if (kind == 'd') {
        if (req.method != "POST" || !s.script || s.hostKey) return refuse(peer, "host key not expected now");
        std::string fp = req.body; while (!fp.empty() && (fp.back() == '\n' || fp.back() == '\r' || fp.back() == ' ')) fp.pop_back();
        static const std::regex re("^SHA256:[A-Za-z0-9+/]{43}$"); if (!std::regex_match(fp, re)) return refuse(peer, "bad host key");
        if (!admin_.pinHostKey(s.userId, fp)) return refuse(peer, "host key could not be stored");
        s.hostKey = true; s.keep = std::max(s.keep, now + 600);
        org_.auditOnly("enroll_done", "Add PC for " + s.name + " (" + s.ip + "): the PC reported its SSH host key " + fp + " over the code-protected channel and the Console pinned it; Agent enrolment follows with the one-time token");
        PageReply done; done.status = 200; done.body = "ok\n"; return done;
    }
    if (req.method != "GET") return refuse(peer, "wrong method");
    EnrollAssets a; std::string e; if (!loader_ || !loader_(a, &e)) { s.failed = true; s.failure = e.empty() ? "The Agent files are not available." : e; org_.auditOnly("enroll_failed", "Add PC for " + s.name + ": " + s.failure); return refuse(peer, "files missing"); }
    PageReply ok; ok.status = 200;
    if (kind == 'e') {
        if (s.script) return refuse(peer, "script already served (single use)");
        s.agentSha = sha256Hex(a.agent); s.helperSha = sha256Hex(a.helper); s.setupSha = sha256Hex(a.setup);
        ok.body = scriptFor(s, code); if (ok.body.empty()) { s.failed = true; s.failure = "Internal error: the setup script could not be built."; org_.auditOnly("enroll_failed", "Add PC for " + s.name + ": script could not be built"); return refuse(peer, "script not built"); }
        s.script = true; org_.auditOnly("enroll_script_served", "Add PC for " + s.name + " (" + s.ip + "): the PC fetched the setup script (served once, it cannot be fetched again)"); return ok;
    }
    if (!s.script) return refuse(peer, "files before the script");
    const std::string* bytes = nullptr; const std::string* want = nullptr; int* gets = nullptr;
    if (kind == 'a') { bytes = &a.agent; want = &s.agentSha; gets = &s.agentGets; } else if (kind == 'h') { bytes = &a.helper; want = &s.helperSha; gets = &s.helperGets; } else { bytes = &a.setup; want = &s.setupSha; gets = &s.setupGets; }
    if (*gets >= 3) return refuse(peer, "file already downloaded");
    if (sha256Hex(*bytes) != *want) { s.failed = true; s.failure = "A file changed on the Console while this PC was installing. Start Add PC again."; org_.auditOnly("enroll_failed", "Add PC for " + s.name + ": the served file no longer matches the checksum placed in the script; nothing more is served"); return refuse(peer, "file changed"); }
    const bool first = s.agentGets + s.helperGets + s.setupGets == 0; (*gets)++;
    if (first) org_.auditOnly("enroll_files_served", "Add PC for " + s.name + " (" + s.ip + "): the PC is downloading the Agent, helper and setup script (each checked against its SHA-256 in the script)");
    ok.type = kind == 's' || kind == 'h' ? "text/plain" : "application/octet-stream"; ok.body = *bytes; return ok;
}
}
