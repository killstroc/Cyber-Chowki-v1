#include "registration.h"
namespace cc {
const char* RegistrationService::kNoSenderText = "The e-mail sender is not set up on this Console. Run cyberchowki-set-sender, or start the Console in dev mode for the lab.";
RegistrationService::Begin RegistrationService::begin(const SetupInput& in) {
    Begin b; cancel(); const std::string why = AuthService::validateSetup(in); if (!why.empty()) { b.error = why; return b; }
    if (auth_.isSetUp()) { b.error = "Already set up"; return b; }
    in_ = in; in_.otpMode = dev_ ? "dev" : "gmail"; Begin r = issue(); if (!r.ok) cancel(); return r;
}
RegistrationService::Begin RegistrationService::resend() {
    Begin b; if (!active()) { b.error = "Start the registration first"; return b; }
    if (code_.pending() && code_.resendIn() > 0) { b.error = "Wait " + std::to_string(code_.resendIn()) + " seconds before asking for another code."; return b; }
    return issue();
}
RegistrationService::Begin RegistrationService::issue() {
    Begin b; SmtpConfig cfg;
    if (!dev_) {                                                                    // the sender is checked BEFORE a code exists; no silent fallback to dev mode
        SenderFile f; std::string e; if (!readSenderFile(senderDir_, f, &e)) { b.error = e.empty() ? kNoSenderText : e; return b; }
        cfg.user = f.address; cfg.password = f.appPassword; wipe(f.appPassword);
    }
    const std::string code = code_.issue();
    if (dev_) { if (sink_) sink_(in_.email, code); code_.sent(); b.ok = true; b.job.ok = true; return b; }
    b.job.needsSend = true; b.job.cfg = cfg; b.job.to = in_.email; b.job.mailer = mailer_; b.job.subject = code + " is your Cyber Chowki registration code";
    b.job.body = "Your Cyber Chowki registration code is " + code + "\n\nIt is valid for 5 minutes. If you did not start a registration, ignore this message.\n"; b.ok = true; return b;
}
bool RegistrationService::finishSend(AuthService::MailJob& job, const MailResult& r, std::string* error) {
    wipe(job.cfg.password);
    if (r.ok) { code_.sent(); return true; }
    code_.sendFailed();                                                             // the code is dropped: no try used, no resend wait started
    if (error) *error = r.kind == MailFailure::Unreachable ? "No internet connection" : "The e-mail could not be sent: " + plainMailMessage(r.kind == MailFailure::None ? MailFailure::Other : r.kind);
    return false;
}
MfaStatus RegistrationService::verify(const std::string& code) {
    if (!active()) return MfaStatus::NoneIssued;
    switch (code_.verify(code)) { case OtpManager::Result::Ok: verified_ = true; return MfaStatus::Ok; case OtpManager::Result::Wrong: return MfaStatus::Wrong; case OtpManager::Result::Expired: cancel(); return MfaStatus::Expired;
        case OtpManager::Result::TooManyAttempts: cancel(); return MfaStatus::TooMany; default: return MfaStatus::NoneIssued; }
}
SetupResult RegistrationService::complete() {
    SetupResult r; if (!verified_) { r.error = "The code was not confirmed"; return r; }
    r = auth_.setup(in_); wipe(in_.password); wipe(in_.confirm); cancel(); return r;
}
}
