#include "lockout.h"
#include "crypto_util.h"
#include <fstream>
#include <sys/stat.h>
namespace cc {
Lockout::Lockout(std::string p, std::string k, Clock c, int m, int l) : path_(std::move(p)), key_(std::move(k)), clock_(std::move(c)), max_(m), lockSecs_(l) {}
Lockout::State Lockout::load() {
    State s; std::ifstream f(path_); std::string line;
    if (!f || !std::getline(f, line)) return s;                  // no file: fresh state
    auto p = line.rfind('|');
    bool good = false;
    if (p != std::string::npos) {
        std::string body = line.substr(0, p);
        if (constantTimeEq(hmacSha256Hex(key_, body), line.substr(p + 1))) {
            try {
                size_t a = body.find('|'), b = body.find('|', a + 1);
                s.fails = std::stoi(body.substr(0, a)); s.until = std::stoll(body.substr(a + 1, b - a - 1)); s.pending = std::stoi(body.substr(b + 1));
                good = true;
            } catch (...) {}
        }
    }
    if (!good) {                       // edited or corrupt file: fail closed with a full lock
        tampered_ = true; s = State(); s.until = clock_() + lockSecs_; s.fails = max_; s.pending = 1; save(s);
    }
    return s;
}
void Lockout::save(const State& s) {
    std::string body = std::to_string(s.fails) + "|" + std::to_string(s.until) + "|" + std::to_string(s.pending);
    std::ofstream f(path_, std::ios::trunc); f << body << "|" << hmacSha256Hex(key_, body) << "\n"; f.close();
    chmod(path_.c_str(), 0600);
}
bool Lockout::isLocked() { return remainingSeconds() > 0; }
long long Lockout::remainingSeconds() {
    State s = load(); long long now = clock_();
    if (s.until > now) return s.until - now;
    if (s.until != 0) { s.until = 0; s.fails = 0; save(s); }       // lock expired: fresh start
    return 0;
}
bool Lockout::recordFailure() {
    if (isLocked()) return false;
    State s = load(); s.fails++; s.pending++;
    bool locked = false;
    if (s.fails >= max_) { s.until = clock_() + lockSecs_; locked = true; }
    save(s); return locked;
}
void Lockout::recordSuccess() { State s = load(); s.fails = 0; s.until = 0; save(s); }
int Lockout::failures() { return load().fails; }
int Lockout::takePendingFailures() { State s = load(); int n = s.pending; if (n) { s.pending = 0; save(s); } return n; }
}
