#pragma once
// Registration with an e-mailed confirmation code (NEXT_TASK_11, Part 2). No GUI. NOTHING is created (no organisation, no admin, no database key, no files)
// until the code is accepted: the typed details live in memory only. The code is sent from the project sender (sender file) to the Gmail the admin typed.
// Dev mode (Console started in dev mode): the code is printed to the terminal instead; without dev mode there is NO fallback to it.
#include "auth_service.h"
namespace cc {
class RegistrationService {
public:
    using Clock = std::function<long long()>;
    RegistrationService(AuthService& auth, Clock clock, bool devMode, std::function<void(const std::string& to, const std::string& code)> devSink)
        : auth_(auth), code_(clock), dev_(devMode), sink_(std::move(devSink)) {}
    bool dev() const { return dev_; }                       // true: the code is printed in the terminal, nothing is e-mailed
    struct Begin { bool ok = false; std::string error; AuthService::MailJob job; };
    Begin begin(const SetupInput& in);              // validates, issues the code; job.needsSend says whether a worker thread must send it (job.cfg holds the sender; wiped by finishSend)
    Begin resend();                                 // refused until the resend wait is over
    bool finishSend(AuthService::MailJob& job, const MailResult& r, std::string* error);   // false = the mail was not sent: no try used, no wait started, one clear line in error
    MfaStatus verify(const std::string& code);     // Ok only when the code is right
    SetupResult complete();                         // after verify()==Ok: creates the organisation and the admin (the first time anything is written)
    long long resendIn() const { return code_.resendIn(); }
    int triesLeft() const { return code_.triesLeft(); }
    bool active() const { return !in_.email.empty(); }
    void cancel() { in_ = SetupInput(); code_.reset(); verified_ = false; }
    static const char* kNoSenderText;
    void setMailer(AuthService::Mailer m) { mailer_ = std::move(m); }
    void setSenderDir(const std::string& d) { senderDir_ = d; }
private:
    Begin issue();
    AuthService& auth_; CodeSession code_; bool dev_, verified_ = false; std::function<void(const std::string&, const std::string&)> sink_;
    SetupInput in_; AuthService::Mailer mailer_; std::string senderDir_ = cc::senderDir();
};
}
