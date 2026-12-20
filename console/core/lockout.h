#pragma once
// Login lockout (S-5): 3 wrong passwords lock for 5 minutes. State is kept in a small HMAC-protected file so a
// restart does not reset it. The clock is injectable so tests can move time.
#include <string>
#include <functional>
namespace cc {
class Lockout {
public:
    using Clock = std::function<long long()>;   // seconds since epoch
    Lockout(std::string path, std::string hmacKey, Clock clock, int maxFails = 3, int lockSeconds = 300);
    bool isLocked();                    // also clears an expired lock
    long long remainingSeconds();       // 0 if not locked
    bool recordFailure();               // returns true if this failure started a lock
    void recordSuccess();               // clears the counter (pending audit counts are kept)
    int failures();
    int takePendingFailures();          // failures not yet written to the audit log (DB is locked before login)
    bool wasTampered() const { return tampered_; }
private:
    struct State { int fails = 0; long long until = 0; int pending = 0; };
    State load(); void save(const State& s);
    std::string path_, key_; Clock clock_; int max_, lockSecs_; bool tampered_ = false;
};
}
