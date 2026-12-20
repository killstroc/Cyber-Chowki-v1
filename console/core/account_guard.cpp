#include "account_guard.h"
#include "crypto_util.h"
#include <algorithm>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
namespace cc {
static std::string esc(const std::string& s) { std::string o; for (unsigned char c : s) { if (c == '%' || c == '\n' || c == '|' || c == ',' || c == '=') { char b[4]; snprintf(b, sizeof b, "%%%02x", c); o += b; } else o += (char)c; } return o; }
static std::string unesc(const std::string& s) { std::string o; for (size_t i = 0; i < s.size(); i++) { if (s[i] == '%' && i + 2 < s.size()) { o += (char)std::stoi(s.substr(i + 1, 2), nullptr, 16); i += 2; } else o += s[i]; } return o; }
static std::string lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
AccountGuard::S AccountGuard::load() {
    S s; std::ifstream f(path_); if (!f) return s; std::stringstream ss; ss << f.rdbuf(); std::string all = ss.str(); if (all.empty()) return s;
    size_t p = all.rfind("\nmac="); bool good = false;
    if (p != std::string::npos) { std::string body = all.substr(0, p + 1), mac = all.substr(p + 5); while (!mac.empty() && (mac.back() == '\n')) mac.pop_back(); good = constantTimeEq(hmacSha256Hex(key_, body), mac);
        if (good) { try { std::istringstream in(body); std::string ln; while (std::getline(in, ln)) { size_t e = ln.find('='); if (e == std::string::npos) continue; std::string k = ln.substr(0, e), v = ln.substr(e + 1);
            if (k == "user") s.user = unesc(v); else if (k == "email") s.email = unesc(v); else if (k == "hash") s.hash = v; else if (k == "salt") s.salt = v; else if (k == "locked") s.locked = v == "1"; else if (k == "must") s.must = v == "1";
            else if (k == "exp") s.exp = std::stoll(v); else if (k == "nextat") s.nextAt = std::stoll(v); else if (k == "wait") s.wait = std::stoll(v); else if (k == "tries") s.tries = std::stoi(v);
            else if (k == "locks") { std::istringstream l(v); std::string t; while (std::getline(l, t, ',')) if (!t.empty()) s.lockTimes.push_back(std::stoll(t)); }
            else if (k == "event") s.events.push_back(unesc(v)); } } catch (...) { good = false; } } }
    if (!good) { tampered_ = true; S t; t.events.push_back(esc("account_guard_tampered") + "|" + esc("the account guard file was damaged or edited and was reset (the identity is learned again at the next login)")); save(t); return t; }
    return s;
}
void AccountGuard::save(const S& s) {
    std::ostringstream o; o << "user=" << esc(s.user) << "\nemail=" << esc(s.email) << "\nhash=" << s.hash << "\nsalt=" << s.salt << "\nlocked=" << (s.locked ? 1 : 0) << "\nmust=" << (s.must ? 1 : 0)
        << "\nexp=" << s.exp << "\nnextat=" << s.nextAt << "\nwait=" << s.wait << "\ntries=" << s.tries << "\nlocks="; for (size_t i = 0; i < s.lockTimes.size(); i++) o << (i ? "," : "") << s.lockTimes[i]; o << "\n";
    for (auto& e : s.events) o << "event=" << esc(e) << "\n";
    std::string body = o.str(); std::ofstream f(path_, std::ios::trunc); f << body << "mac=" << hmacSha256Hex(key_, body) << "\n"; f.close(); chmod(path_.c_str(), 0600);
}
bool AccountGuard::hasIdentity() { return !load().user.empty(); }
bool AccountGuard::userMatches(const std::string& user) { S s = load(); return s.user.empty() || lower(user) == s.user; }
std::string AccountGuard::email() { return load().email; }
void AccountGuard::setIdentity(const std::string& user, const std::string& email) { S s = load(); if (s.user == lower(user) && s.email == email) return; s.user = lower(user); s.email = email; save(s); }
bool AccountGuard::emailMatches(const std::string& e) { S s = load(); return !s.email.empty() && lower(e) == lower(s.email); }
void AccountGuard::clearLock() { S s = load(); if (!s.locked && s.hash.empty()) return; s.locked = false; s.hash.clear(); s.salt.clear(); s.wait = 0; s.nextAt = 0; s.tries = 0; save(s); }
bool AccountGuard::locked() { return load().locked; }
std::string AccountGuard::issue(S& s) {
    const unsigned long long v = std::stoull(randomHex(8), nullptr, 16) % 100000000ULL; char b[16]; snprintf(b, sizeof b, "%08llu", v); const std::string code = b;
    s.salt = randomHex(16); s.hash = hmacSha256Hex(key_, s.salt + code); s.exp = clock_() + 900; s.tries = 0;
    s.wait = s.wait == 0 ? 30 : std::min<long long>(s.wait * 2, 3600); s.nextAt = clock_() + s.wait; return code;
}
std::string AccountGuard::startLock() {
    S s = load(); const long long now = clock_(); s.locked = true; s.wait = 0;
    s.lockTimes.erase(std::remove_if(s.lockTimes.begin(), s.lockTimes.end(), [&](long long t) { return now - t >= 86400; }), s.lockTimes.end());
    if (!s.lockTimes.empty()) s.must = true;                                       // a second lock within 24 hours
    s.lockTimes.push_back(now); s.events.push_back(esc("account_locked") + "|" + esc(s.must ? "3 wrong passwords; second lock within 24 hours, a new password is required after the unlock" : "3 wrong passwords; an unlock code was sent to the admin address"));
    const std::string c = issue(s); save(s); return c;
}
long long AccountGuard::resendIn() { S s = load(); long long r = s.nextAt - clock_(); return r > 0 ? r : 0; }
std::string AccountGuard::newUnlockCode() { S s = load(); if (!s.locked || s.nextAt > clock_()) return ""; const std::string c = issue(s); save(s); return c; }          // a resend is not a new lock
void AccountGuard::sendFailed() { S s = load(); s.nextAt = 0; s.wait = s.wait <= 30 ? 0 : s.wait / 2; save(s); }
int AccountGuard::triesLeft() { S s = load(); return s.hash.empty() ? 0 : 3 - s.tries; }
AccountGuard::Result AccountGuard::verifyUnlock(const std::string& code) {
    S s = load(); if (!s.locked || s.hash.empty()) return Result::None;
    if (clock_() > s.exp) { s.hash.clear(); save(s); return Result::Expired; }
    if (constantTimeEq(hmacSha256Hex(key_, s.salt + code), s.hash)) {
        s.locked = false; s.hash.clear(); s.salt.clear(); s.wait = 0; s.nextAt = 0; s.tries = 0; s.events.push_back(esc("account_unlocked") + "|" + esc("unlock code accepted")); if (s.must) s.events.push_back(esc("forced_reset_required") + "|" + esc("a new password must be set before anything else")); save(s); return Result::Ok; }
    if (++s.tries >= 3) { s.hash.clear(); s.salt.clear(); save(s); return Result::TooMany; }                // the code is cancelled; "Send a new code" issues another one
    save(s); return Result::Wrong;
}
bool AccountGuard::mustChangePassword() { return load().must; }
void AccountGuard::passwordChanged() { S s = load(); s.must = false; s.lockTimes.clear(); save(s); }
void AccountGuard::addEvent(const std::string& a, const std::string& d) { S s = load(); s.events.push_back(esc(a) + "|" + esc(d)); save(s); }
std::vector<std::pair<std::string, std::string>> AccountGuard::takeEvents() {
    S s = load(); std::vector<std::pair<std::string, std::string>> o; for (auto& e : s.events) { size_t p = e.find('|'); if (p != std::string::npos) o.push_back({unesc(e.substr(0, p)), unesc(e.substr(p + 1))}); }
    if (!s.events.empty()) { s.events.clear(); save(s); } return o;
}
}
