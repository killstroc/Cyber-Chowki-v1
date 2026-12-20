#include "otp.h"
#include "crypto_util.h"
#include <sodium.h>
#include <cstdio>
namespace cc {
OtpManager::OtpManager(std::function<long long()> c, int t, int m) : clock_(std::move(c)), ttl_(t), maxAttempts_(m) {}
std::string OtpManager::issue() {
    char buf[8]; std::snprintf(buf, sizeof buf, "%06u", randombytes_uniform(1000000));   // uniform, no modulo bias
    std::string code = buf;
    salt_ = randomHex(16); hash_ = sha256Hex(salt_ + code); expires_ = clock_() + ttl_; attempts_ = 0;
    return code;
}
OtpManager::Result OtpManager::verify(const std::string& code) {
    if (hash_.empty()) return Result::NoneIssued;
    if (clock_() >= expires_) { clear(); return Result::Expired; }
    if (++attempts_ > maxAttempts_) { clear(); return Result::TooManyAttempts; }
    if (!constantTimeEq(sha256Hex(salt_ + code), hash_)) return Result::Wrong;
    clear(); return Result::Ok;
}
void OtpManager::clear() { hash_.clear(); salt_.clear(); expires_ = 0; attempts_ = 0; }
}
