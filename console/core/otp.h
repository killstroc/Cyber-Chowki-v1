#pragma once
// Email one-time passcode (S-4): 6 digits, 5-minute expiry, single use, CSPRNG, only a hash is kept, memory only.
#include <string>
#include <functional>
namespace cc {
class OtpManager {
public:
    enum class Result { Ok, Wrong, Expired, NoneIssued, TooManyAttempts };
    OtpManager(std::function<long long()> clock, int ttlSeconds = 300, int maxAttempts = 5);
    std::string issue();                     // returns the plain code ONCE for delivery; stores only a salted hash
    Result verify(const std::string& code);  // single use: Ok consumes the code
    bool pending() const { return !hash_.empty(); }
    void clear();
private:
    std::function<long long()> clock_; int ttl_, maxAttempts_;
    std::string salt_, hash_; long long expires_ = 0; int attempts_ = 0;
};
}
