#pragma once
// One e-mailed confirmation code for a sensitive step (registration, change password, change admin name): 6 digits, 5 minutes, 3 tries, resend wait 30 s then doubling.
// Only a salted hash of the code is kept (OtpManager). A send that FAILED neither uses a try nor starts the resend wait.
#include "otp.h"
#include <algorithm>
#include <functional>
#include <string>
namespace cc {
class CodeSession {
public:
    using Clock = std::function<long long()>;
    explicit CodeSession(Clock c) : clock_(c), otp_(c, 300, 3) {}
    std::string issue() { wrong_ = 0; return otp_.issue(); }            // the plain code, once, for delivery
    void sent() { wait_ = wait_ == 0 ? 30 : std::min<long long>(wait_ * 2, 900); nextAt_ = clock_() + wait_; }       // the mail left: resend wait 30 s, then 60, 120 ...
    void sendFailed() { otp_.clear(); wrong_ = 0; }                                                         // no try used, no wait started
    long long resendIn() const { const long long r = nextAt_ - clock_(); return r > 0 ? r : 0; }
    bool pending() const { return otp_.pending(); }
    int triesLeft() const { return otp_.pending() ? 3 - wrong_ : 0; }
    OtpManager::Result verify(const std::string& code) {
        auto r = otp_.verify(code); if (r == OtpManager::Result::Wrong && ++wrong_ >= 3) { otp_.clear(); return OtpManager::Result::TooManyAttempts; } return r; }   // the 3rd wrong code ends this code
    void reset() { otp_.clear(); wrong_ = 0; wait_ = 0; nextAt_ = 0; }
private:
    Clock clock_; OtpManager otp_; int wrong_ = 0; long long wait_ = 0, nextAt_ = 0;
};
}
