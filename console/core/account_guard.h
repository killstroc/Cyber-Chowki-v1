#pragma once
// NEXT_TASK_8 block 2b: what must be known BEFORE the database can be opened (the database key comes from the password):
//  - the admin name (lower case) and the admin e-mail, so the login can check the name and the alert can be mailed ("login.id" style data, in the guard file),
//  - the account lock: after 3 wrong passwords the account stays locked until an 8-digit unlock code (e-mailed, only its salted HMAC is stored) is typed,
//  - the 24-hour rule: a second lock within 24 hours forces a new password after the unlock,
//  - events that happened while the database was closed (written to the audit log at the next login).
// The file is mode 600 and HMAC-protected with the key of lockout.key; a damaged or edited file is reset to empty and an audit event says so.
#include <functional>
#include <string>
#include <vector>
namespace cc {
class AccountGuard {
public:
    using Clock = std::function<long long()>;
    AccountGuard(std::string path, std::string hmacKey, Clock clock) : path_(std::move(path)), key_(std::move(hmacKey)), clock_(std::move(clock)) {}
    bool hasIdentity(); bool userMatches(const std::string& user); std::string email();
    void setIdentity(const std::string& user, const std::string& email);        // called after every verified login and after a rename / e-mail change
    bool emailMatches(const std::string& email);                                // Forgot password: the typed text may be the admin e-mail too (case-insensitive)
    void clearLock();                                                            // a password reset with a recovery code opens the account again
    bool locked();                                                               // locked until an unlock code was accepted (no automatic unlock)
    // a lock by the real admin name started: returns the plain 8-digit code to e-mail (only its hash is kept); sets "must change the password" on a second lock within 24 hours
    std::string startLock();
    std::string newUnlockCode();                                                 // a fresh code (resend); the same 30 s, 60 s, 2 min, 4 min ... wait applies; "" while waiting
    long long resendIn(); void sendFailed();                                     // a failed send uses no wait
    enum class Result { Ok, Wrong, Expired, TooMany, None };
    Result verifyUnlock(const std::string& code);                                // Ok: unlocked, the code is dead, the resend counter is reset
    bool mustChangePassword(); void passwordChanged();                          // a changed password clears the forced reset and the 24-hour counter
    int triesLeft();
    void addEvent(const std::string& action, const std::string& details); std::vector<std::pair<std::string, std::string>> takeEvents();
    bool tampered() const { return tampered_; }
private:
    struct S { std::string user, email, hash, salt; bool locked = false, must = false; long long exp = 0, nextAt = 0, wait = 0; int tries = 0; std::vector<long long> lockTimes; std::vector<std::string> events; };
    S load(); void save(const S& s); std::string issue(S& s);
    std::string path_, key_; Clock clock_; bool tampered_ = false;
};
}
