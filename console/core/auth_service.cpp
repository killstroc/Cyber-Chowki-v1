#include "auth_service.h"
#include "acl_model.h"
#include "abusech.h"
#include "backup_codes.h"
#include "backup.h"
#include "crypto_util.h"
#include "fsutil.h"
#include "password_policy.h"
#include "recovery.h"
#include "timeutil.h"
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cstdlib>
#include <cstdio>
#include <ctime>
namespace cc {
// NEXT_TASK_17C: the local time for notice subjects, so Gmail does not group the mails into one conversation. "19 Dec, 00:57" (the test mail: "00:57")
static std::string stamp(long long t, bool timeOnly = false) { time_t tt = (time_t)t; struct tm l; localtime_r(&tt, &l); char b[40]; strftime(b, sizeof b, timeOnly ? "%H:%M" : "%d %b, %H:%M", &l); return b; }

static const std::string kNoSenderMsg = "No sender is set on this machine. Run cyberchowki-set-sender in a terminal";

AuthService::AuthService(std::string dir, KdfParams kdf, Clock clock, std::function<void(const std::string&, const std::string&)> sink)
    : dir_(std::move(dir)), kdf_(kdf), kdfBackup_(backupKdf()), clock_(clock), sink_(std::move(sink)), otp_(clock), change_(clock), forgotCode_(clock) {
    initCrypto();
    // The lockout file must be readable BEFORE the password is known, so its HMAC key is a random 0600 key file.
    // (Limitation: someone with write access to the data directory can delete both files. Documented.)
    ensurePrivateDir(dir_);
    std::string k;
    if (!readFile(path("lockout.key"), k) || k.size() != 32) { k = randomHex(16); writeSecretFile(path("lockout.key"), k); }   // 128-bit CSPRNG key
    lockout_.reset(new Lockout(path("lockout.state"), k, clock_)); guard_.reset(new AccountGuard(path("guard.state"), k, clock_)); forgotLock_.reset(new Lockout(path("forgot.state"), k, clock_, 1, 300));
}
AuthService::~AuthService() { logout(); }
bool AuthService::isSetUp() const { struct stat st; return stat(path("master.salt").c_str(), &st) == 0 && stat(dbPath().c_str(), &st) == 0; }
long long AuthService::lockRemaining() { return lockout_->remainingSeconds(); }

std::string AuthService::validateSetup(const SetupInput& in) {
    if (in.company.empty() || in.company.size() > 100) return "Enter a company name (max 100 characters)";
    if (in.maxUsers < 1 || in.maxUsers > 10) return "Maximum users must be 1 to 10";
    { const std::string why = validateAdminName(in.username, ""); if (!why.empty()) return why; }
    if (!isPlausibleEmail(in.email)) return "Enter a valid email address";
    if (in.password != in.confirm) return "Passwords do not match";
    if (!passwordAcceptable(in.password, in.username)) return "Password does not meet all the rules";
    return "";
}
SetupResult AuthService::setup(const SetupInput& in) {
    SetupResult r;
    if (isSetUp()) { r.error = "Already set up"; return r; }
    { const std::string why = validateSetup(in); if (!why.empty()) { r.error = why; return r; } }
    if (!ensurePrivateDir(dir_)) { r.error = "Cannot create the private data directory"; return r; }

    std::string salt = newSalt(), master, err;
    if (!deriveMasterKey(in.password, salt, kdf_, master)) { r.error = "Key derivation failed (not enough memory?)"; return r; }
    auto codes = generateBackupCodes(8); const std::string wraps = buildWraps(codes, master, kdf_, newWrapsId());
    std::string dbKey = subKey(master, 1); hmacKey_ = subKey(master, 2); wipe(master);
    auto fail = [&](const std::string& m) { db_.close(); audit_.reset(); remove(dbPath().c_str()); remove(path("master.salt").c_str()); remove(path("audit.checkpoint").c_str()); remove(path("recovery.wraps").c_str()); r.error = m; return r; };
    if (wraps.empty()) return fail("Key derivation failed (not enough memory?)");
    if (!db_.open(dbPath(), dbKey, &err)) return fail("Cannot create database: " + err);
    wipe(dbKey);
    if (!db_.createSchema(&err)) return fail(err);
    std::string pwHash = hashPassword(in.password, kdf_);       // S-1: Argon2id string, never the password
    if (pwHash.empty()) return fail("Password hashing failed");
    sqlite3_stmt* s;
    auto bindT = [&](int i, const std::string& v) { sqlite3_bind_text(s, i, v.c_str(), -1, SQLITE_TRANSIENT); };
    if (sqlite3_prepare_v2(db_.handle(), "INSERT INTO org(id,name,max_users) VALUES(1,?,?)", -1, &s, nullptr) != SQLITE_OK) return fail("db");
    bindT(1, in.company); sqlite3_bind_int(s, 2, in.maxUsers); bool ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s);
    if (ok) { sqlite3_prepare_v2(db_.handle(), "INSERT INTO admin(id,username,email,pw_hash) VALUES(1,?,?,?)", -1, &s, nullptr);
        bindT(1, in.username); bindT(2, in.email); bindT(3, pwHash); ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); }
    for (size_t i = 0; ok && i < codes.size(); i++) {
        sqlite3_prepare_v2(db_.handle(), "INSERT INTO backup_codes(code_hash) VALUES(?)", -1, &s, nullptr);
        bindT(1, hashBackupCode(hmacKey_, codes[i])); ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s);
    }
    if (!ok) return fail("Could not store the admin account");
    audit_.reset(new AuditLog(db_.handle(), path("audit.checkpoint"), hmacKey_));
    if (!audit_->init(&err)) return fail(err);
    if (!writeSecretFile(path("master.salt"), salt)) return fail("Cannot write salt file");
    if (!writeSecretFileSync(path("recovery.wraps"), wraps)) return fail("Cannot write the recovery file");
    guard_->setIdentity(in.username, in.email);
    audit_->append(in.username, "setup_complete", "organization created; admin account created; 8 recovery codes generated");
    company_ = in.company; username_ = in.username; email_ = in.email;
    // Leave the DB closed: the admin must now log in, which also proves the password works.
    audit_.reset(); db_.close(); hmacKey_.clear();
    r.ok = true; r.backupCodes = codes; return r;
}

bool AuthService::unlock(const std::string& pw, std::string& hmacOut) {
    std::string salt, master, err;
    if (!readFile(path("master.salt"), salt) || !deriveMasterKey(pw, salt, kdf_, master)) return false;
    std::string dbKey = subKey(master, 1); hmacOut = subKey(master, 2); wipe(master_); master_ = master; wipe(master);
    bool ok = db_.open(dbPath(), dbKey, &err); wipe(dbKey);
    std::string salt2;      // a password change that was interrupted after the re-key but before the salt file was replaced
    if (!ok && readFile(path("master.salt.new"), salt2) && deriveMasterKey(pw, salt2, kdf_, master)) {
        dbKey = subKey(master, 1); hmacOut = subKey(master, 2); wipe(master_); master_ = master; wipe(master); ok = db_.open(dbPath(), dbKey, &err); wipe(dbKey);
        if (ok) { if (access(path("recovery.wraps.new").c_str(), F_OK) == 0) rename(path("recovery.wraps.new").c_str(), path("recovery.wraps").c_str());
            if (access(path("audit.checkpoint.new").c_str(), F_OK) == 0) rename(path("audit.checkpoint.new").c_str(), path("audit.checkpoint").c_str());          // finish a password change that stopped between its renames
            rename(path("master.salt.new").c_str(), path("master.salt").c_str()); }
    }
    if (!ok) wipe(master_);
    return ok;
}
void AuthService::flushPendingFailures() {
    int n = lockout_->takePendingFailures();
    if (n > 0 && audit_) audit_->append("system", "login_failed", std::to_string(n) + " wrong password attempt(s) since last successful login");
}

LoginResult AuthService::loginPassword(const std::string& pw) {
    LoginResult r;
    if (!isSetUp()) { r.status = LoginStatus::NotSetUp; return r; }
    long long rem = lockout_->remainingSeconds();
    if (rem > 0) { r.status = LoginStatus::Locked; r.lockSeconds = rem; return r; }    // do not even try the password
    logout();
    std::string hk;
    bool ok = unlock(pw, hk);
    if (ok) {      // double check S-1 hash stored inside the database
        sqlite3_stmt* s; std::string h;
        if (sqlite3_prepare_v2(db_.handle(), "SELECT pw_hash,username,email FROM admin WHERE id=1", -1, &s, nullptr) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) {
            h = (const char*)sqlite3_column_text(s, 0); username_ = (const char*)sqlite3_column_text(s, 1); email_ = (const char*)sqlite3_column_text(s, 2); }
        sqlite3_finalize(s);
        ok = verifyPassword(h, pw);
        if (sqlite3_prepare_v2(db_.handle(), "SELECT name FROM org WHERE id=1", -1, &s, nullptr) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) company_ = (const char*)sqlite3_column_text(s, 0);
        sqlite3_finalize(s);
    }
    if (!ok) {
        db_.close(); hmacKey_.clear(); wipe(master_);
        bool locked = lockout_->recordFailure();      // audit entries for this are flushed at the next successful unlock
        r.status = locked ? LoginStatus::Locked : LoginStatus::BadPassword;
        r.lockSeconds = lockout_->remainingSeconds(); r.failuresLeft = locked ? 0 : 3 - lockout_->failures();
        return r;
    }
    hmacKey_ = hk;
    db_.createSchema();                 // idempotent: adds tables introduced by newer increments to an existing database
    reconcileWraps();
    audit_.reset(new AuditLog(db_.handle(), path("audit.checkpoint"), hmacKey_)); audit_->init();
    flushPendingFailures();
    for (auto& e : guard_->takeEvents()) audit_->append(e.first == "account_locked" || e.first == "unlock_mail_failed" ? "system" : username_, e.first, e.second);      // events that happened while the database was closed
    guard_->setIdentity(username_, email_);
    audit_->append(username_, "password_ok", "password accepted, waiting for second factor");
    pwOk_ = true; r.status = LoginStatus::PasswordOk; return r;
}
LoginResult AuthService::loginUser(const std::string& user, const std::string& pw) {
    LoginResult r; if (!isSetUp()) { r.status = LoginStatus::NotSetUp; return r; }
    if (guard_->locked()) { r.status = LoginStatus::Locked; r.unlockRequired = true; return r; }               // locked until the unlock code is typed: the password is not even tried
    if (!guard_->userMatches(user)) {                                                                            // unknown name: exactly what a wrong password looks like, counted the same, no e-mail
        long long rem = lockout_->remainingSeconds(); if (rem > 0) { r.status = LoginStatus::Locked; r.lockSeconds = rem; r.unlockRequired = true; return r; }
        bool locked = lockout_->recordFailure(); r.status = locked ? LoginStatus::Locked : LoginStatus::BadPassword; r.lockSeconds = lockout_->remainingSeconds(); r.failuresLeft = locked ? 0 : 3 - lockout_->failures(); r.unlockRequired = locked; return r; }
    const bool wasLocked = lockout_->isLocked();
    r = loginPassword(pw);
    if (r.status == LoginStatus::Locked) { r.unlockRequired = true; if (!wasLocked) { pendingUnlock_ = guard_->startLock(); } }     // the 3rd wrong password: the account is locked until the code is typed
    return r;
}
bool AuthService::accountLocked() const { return guard_->locked(); }
AuthService::MailJob AuthService::beginUnlockMail() {
    MailJob j; otpError_.clear(); std::string code = pendingUnlock_; pendingUnlock_.clear();
    if (!guard_->locked()) { return j; }          // no lock by the real admin (e.g. an unknown name): nothing is sent and nothing is said
    if (code.empty()) { if (guard_->resendIn() > 0) { otpError_ = "Wait " + std::to_string(guard_->resendIn()) + " seconds before asking for another code."; j.error = otpError_; return j; } code = guard_->newUnlockCode(); }
    const std::string to = guard_->email(); const bool must = guard_->mustChangePassword();
    const std::string body = "Security alert: your Cyber Chowki admin account was locked after 3 wrong passwords.\n\nUnlock code: " + code + "\n\nIt is valid for 15 minutes and works once. If this was not you, someone is guessing your password." + (must ? "\n\nThis is the second lock within 24 hours: after the unlock you must choose a new password before anything else." : "") + "\n";
    if (otpMode() == "gmail") {
        if (!effectiveSender(j.cfg)) { otpError_ = kNoSenderMsg + std::string("."); lastSendError_ = otpError_; guard_->sendFailed(); j.error = otpError_; return j; }
        j.needsSend = true; j.to = to; j.mailer = mailer_; j.subject = code + " is your Cyber Chowki unlock code"; j.body = body; return j; }
    if (sink_) sink_(to, code);
    j.ok = true; return j;
}
bool AuthService::finishUnlockMail(const MailJob& j, const MailResult& r) {
    wipe(const_cast<MailJob&>(j).cfg.password);
    if (!r.ok) { otpError_ = plainMailMessage(r.kind == MailFailure::None ? MailFailure::Other : r.kind); lastSendError_ = otpError_; guard_->sendFailed(); guard_->addEvent("unlock_mail_failed", "the unlock e-mail could not be sent: " + (r.detail.empty() ? std::string("unknown error") : r.detail)); return false; }
    otpError_.clear(); lastSendError_.clear(); return true;
}
long long AuthService::unlockResendIn() const { return guard_->resendIn(); }
int AuthService::unlockTriesLeft() const { return guard_->triesLeft(); }
MfaStatus AuthService::verifyUnlockCode(const std::string& code) {
    switch (guard_->verifyUnlock(code)) {
        case AccountGuard::Result::Ok: lockout_->recordSuccess(); return MfaStatus::Ok;
        case AccountGuard::Result::Wrong: return MfaStatus::Wrong; case AccountGuard::Result::Expired: return MfaStatus::Expired;
        case AccountGuard::Result::TooMany: return MfaStatus::TooMany; default: return MfaStatus::NoneIssued; }
}
bool AuthService::mustChangePassword() const { return guard_->mustChangePassword(); }
AuthService::MailJob AuthService::beginOtp() {
    MailJob j; otpError_.clear(); if (!pwOk_) { j.error = "Sign in with the password first"; return j; }
    std::string code = otp_.issue(), mode = otpMode();
    if (mode == "gmail") {      // the code goes ONLY to the e-mail address; in this mode it is never printed and there is no fallback to the terminal
        if (!effectiveSender(j.cfg)) { otpError_ = kNoSenderMsg + std::string(". You can still sign in with a backup code."); audit_->append(username_, "otp_failed", "gmail mode without a configured sender"); otp_.clear(); j.error = otpError_; return j; }
        j.needsSend = true; j.to = email_; j.mailer = mailer_;
        j.subject = code + " is your Cyber Chowki sign-in code"; j.body = "Your Cyber Chowki sign-in code is " + code + "\n\nIt is valid for 5 minutes. If you did not try to sign in, ignore this message and change your password.\n"; return j;
    }
    if (sink_) sink_(email_, code);
    audit_->append(username_, "otp_issued", "one-time passcode sent (mode: dev)");    // the code itself is never logged
    j.ok = true; return j;
}
bool AuthService::finishOtp(const MailJob& j, const MailResult& r) {
    wipe(const_cast<MailJob&>(j).cfg.password);
    if (!r.ok) { otpError_ = plainMailMessage(r.kind == MailFailure::None ? MailFailure::Other : r.kind); lastSendError_ = otpError_; otp_.clear();       // the technical text goes to the audit log only
        if (audit_) audit_->append(username_, "otp_failed", "e-mail could not be sent: " + (r.detail.empty() ? std::string("unknown error") : r.detail)); return false; }
    otpError_.clear(); lastSendError_.clear(); audit_->append(username_, "otp_issued", "one-time passcode sent (mode: gmail)"); return true;
}
bool AuthService::issueOtp() {
    MailJob j = beginOtp(); if (!j.needsSend) return j.ok;
    return finishOtp(j, j.send());
}
AuthService::MailJob AuthService::beginTestEmail(std::string* err) {
    MailJob j; if (!authed_) { if (err) *err = "Not logged in"; return j; }
    if (!effectiveSender(j.cfg)) { if (err) *err = kNoSenderMsg + std::string(", then press Send test email."); return j; }
    j.needsSend = true; j.to = email_; j.mailer = mailer_; j.subject = "Cyber Chowki test e-mail (" + stamp(clock_(), true) + ")";
    j.body = "This is a test message from your Cyber Chowki Console. If you can read it, sign-in codes can be delivered to this address.\n"; return j;
}
bool AuthService::finishTestEmail(const MailResult& r, std::string* err) {
    if (!r.ok) { if (err) *err = plainMailMessage(r.kind == MailFailure::None ? MailFailure::Other : r.kind) + " (technical detail: " + (r.detail.empty() ? std::string("unknown") : r.detail) + ")";
        lastSendError_ = plainMailMessage(r.kind == MailFailure::None ? MailFailure::Other : r.kind); audit_->append(username_, "test_email_failed", "test e-mail failed: " + (r.detail.empty() ? std::string("unknown error") : r.detail)); return false; }
    lastSendError_.clear(); audit_->append(username_, "test_email_sent", "test e-mail accepted by the mail server for the admin address"); return true;
}
void AuthService::finishLogin(const char* how) {
    authed_ = true; lockout_->recordSuccess();
    audit_->append(username_, "login_success", how);
}
MfaStatus AuthService::verifyOtp(const std::string& code) {
    if (!pwOk_) return MfaStatus::NoneIssued;
    switch (otp_.verify(code)) {
        case OtpManager::Result::Ok: finishLogin("password + email OTP"); return MfaStatus::Ok;
        case OtpManager::Result::Expired: audit_->append(username_, "otp_failed", "expired"); return MfaStatus::Expired;
        case OtpManager::Result::NoneIssued: return MfaStatus::NoneIssued;
        case OtpManager::Result::TooManyAttempts: audit_->append(username_, "otp_failed", "too many attempts, code invalidated"); return MfaStatus::TooMany;
        default: audit_->append(username_, "otp_failed", "wrong code"); return MfaStatus::Wrong;
    }
}
bool AuthService::consumeBackupCode(const std::string& code) {
    if (!db_.isOpen() || (normalizeBackupCode(code).size() != 20 && normalizeBackupCode(code).size() != 12)) return false;     // 20 = the current format; 12 = codes made before NEXT_TASK_16 (they work until the recovery codes are created)
    std::string h = hashBackupCode(hmacKey_, code); sqlite3_stmt* s; long long id = -1;
    if (sqlite3_prepare_v2(db_.handle(), "SELECT id,code_hash FROM backup_codes WHERE used_at IS NULL", -1, &s, nullptr) == SQLITE_OK)
        while (sqlite3_step(s) == SQLITE_ROW)      // compare every row in constant time
            if (constantTimeEq((const char*)sqlite3_column_text(s, 1), h)) id = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    if (id < 0) return false;
    sqlite3_prepare_v2(db_.handle(), "UPDATE backup_codes SET used_at=? WHERE id=?", -1, &s, nullptr);
    std::string now = isoTime(clock_()); sqlite3_bind_text(s, 1, now.c_str(), -1, SQLITE_TRANSIENT); sqlite3_bind_int64(s, 2, id);
    bool ok = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s); return ok;
}
bool AuthService::verifyBackupCode(const std::string& code) {
    if (!pwOk_) return false;
    if (!consumeBackupCode(code)) { audit_->append(username_, "backup_code_failed", "invalid or already used code"); return false; }
    audit_->append(username_, "backup_code_used", std::to_string(backupCodesLeft()) + " codes left");
    finishLogin("password + backup code"); return true;
}
int AuthService::backupCodesLeft() const {
    if (!db_.isOpen()) return 0;
    sqlite3_stmt* s; int n = 0;
    if (sqlite3_prepare_v2(db_.handle(), "SELECT COUNT(*) FROM backup_codes WHERE used_at IS NULL", -1, &s, nullptr) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) n = sqlite3_column_int(s, 0);
    sqlite3_finalize(s); return n;
}
void AuthService::logout() {
    if (authed_ && audit_) audit_->append(username_, "logout", logoutReason_);
    authed_ = pwOk_ = false; otp_.clear(); audit_.reset(); db_.close(); wipe(hmacKey_); wipe(master_);
}

bool AuthService::resetOrganization(const std::string& pw, const std::string& company, const std::string& code, std::string* err) {
    auto bad = [&](const char* m, const char* why) { if (err) *err = m; if (audit_) audit_->append(username_, "reset_refused", why); return false; };
    if (!authed_) { if (err) *err = "Not logged in"; return false; }
    sqlite3_stmt* s; std::string h;
    if (sqlite3_prepare_v2(db_.handle(), "SELECT pw_hash FROM admin WHERE id=1", -1, &s, nullptr) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) h = (const char*)sqlite3_column_text(s, 0);
    sqlite3_finalize(s);
    if (!verifyPassword(h, pw)) return bad("Wrong password", "wrong password");
    if (company != company_) return bad("Company name does not match", "company name mismatch");
    // Second factor: a fresh OTP (issued by issueOtp() just before) or an unused backup code.
    bool mfa = otp_.verify(code) == OtpManager::Result::Ok || consumeBackupCode(code);
    if (!mfa) return bad("Invalid or expired code", "bad second factor");
    std::string e;
    if (!db_.wipeOperationalData(&e)) { if (err) *err = e; return false; }
    audit_->append(username_, "reset", "organization reset: users, scans, alerts and reports wiped; audit log kept");
    return true;
}

static std::string trimmed(std::string v) { while (!v.empty() && isspace((unsigned char)v.back())) v.pop_back(); size_t i = 0; while (i < v.size() && isspace((unsigned char)v[i])) i++; return v.substr(i); }
std::string AuthService::getSetting(const std::string& key) const {
    if (!db_.isOpen()) return ""; sqlite3_stmt* s; std::string v;
    if (sqlite3_prepare_v2(db_.handle(), "SELECT value FROM settings WHERE key=?", -1, &s, nullptr) == SQLITE_OK) { sqlite3_bind_text(s, 1, key.c_str(), -1, SQLITE_TRANSIENT); if (sqlite3_step(s) == SQLITE_ROW) { auto t = sqlite3_column_text(s, 0); if (t) v = (const char*)t; } }
    sqlite3_finalize(s); return v;
}
bool AuthService::setSetting(const std::string& key, const std::string& value) {
    if (!db_.isOpen()) return false; sqlite3_stmt* s; bool ok = false;
    if (sqlite3_prepare_v2(db_.handle(), "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", -1, &s, nullptr) == SQLITE_OK) { sqlite3_bind_text(s, 1, key.c_str(), -1, SQLITE_TRANSIENT); sqlite3_bind_text(s, 2, value.c_str(), -1, SQLITE_TRANSIENT); ok = sqlite3_step(s) == SQLITE_DONE; }
    sqlite3_finalize(s); return ok;
}
bool AuthService::setAbuseChKey(const std::string& raw, std::string* err) {
    if (!authed_) { if (err) *err = "Not logged in"; return false; }
    std::string k; for (char c : raw) if (!isspace((unsigned char)c)) k += c;
    if (!validAuthKey(k)) { if (err) *err = "That does not look like an abuse.ch Auth-Key (16 to 128 letters, digits, - . _ , no spaces). Copy the whole key from https://auth.abuse.ch/."; return false; }
    if (!setSetting("abusech_key", k)) { wipe(k); if (err) *err = "Could not save the key"; return false; }
    wipe(k); audit_->append(username_, "settings_changed", "abuse.ch Auth-Key stored (encrypted in the database, not logged)"); return true;
}
bool AuthService::clearAbuseChKey() { if (!authed_ || !setSetting("abusech_key", "")) return false; audit_->append(username_, "settings_changed", "abuse.ch Auth-Key removed"); return true; }
bool AuthService::hasAbuseChKey() const { return !getSetting("abusech_key").empty(); }
std::string AuthService::abuseChKey() const { return getSetting("abusech_key"); }
std::vector<std::string> AuthService::extraAclRoots() const { return parseRootList(getSetting("acl_extra_roots")); }
bool AuthService::setExtraAclRoots(const std::string& text, std::vector<std::string>* rejected, std::string* err) {
    if (!authed_) { if (err) *err = "Not logged in"; return false; }
    if (text.size() > 4000) { if (err) *err = "The list is too long"; return false; }
    std::vector<std::string> bad; auto good = parseRootList(text, &bad); if (rejected) *rejected = bad;
    if (!bad.empty()) { if (err) { const std::string& b0 = bad.front();          // NEXT_TASK_26 4g: say which rule failed
            if (!b0.empty() && (b0[0] == '~' || b0[0] != '/')) *err = "Not accepted: " + b0 + ": ~ is not allowed, use a full path such as /srv/data"; else *err = "Not accepted: " + b0 + ": system folders are not allowed (for example /, /etc, /usr, or other users' homes); use a folder such as /srv/data"; } return false; }
    if (good.size() > 20) { if (err) *err = "At most 20 extra folders"; return false; }
    std::string joined; for (auto& g : good) joined += g + "\n";
    if (!setSetting("acl_extra_roots", joined)) { if (err) *err = "Could not save the setting"; return false; }
    audit_->append(username_, "settings_changed", "extra managed folders set: " + (good.empty() ? std::string("(none)") : joined.substr(0, joined.size() - 1)));
    return true;
}
bool AuthService::setOtpMode(const std::string& mode, std::string* err) {          // runtime only: the Console decides from --dev / CYBERCHOWKI_DEV; nothing is stored in the database
    if (mode != "dev" && mode != "gmail") { if (err) *err = "Unknown mode"; return false; }
    if (mode == "gmail" && senderSource() == "none") { if (err) *err = kNoSenderMsg + std::string("."); return false; }
    dev_ = mode == "dev"; return true;
}
int AuthService::sessionTimeoutMinutes() const { int v = atoi(getSetting("session_timeout_min").c_str()); return v < 1 || v > 480 ? 30 : v; }
bool AuthService::setSessionTimeoutMinutes(int m, std::string* err) {
    if (!authed_) { if (err) *err = "Not logged in"; return false; }
    if (m < 1 || m > 480) { if (err) *err = "Choose 1 to 480 minutes"; return false; }
    if (!setSetting("session_timeout_min", std::to_string(m))) { if (err) *err = "Could not save the setting"; return false; }
    audit_->append(username_, "settings_changed", "session timeout set to " + std::to_string(m) + " minutes"); return true;
}
bool AuthService::changePassword(const std::string& cur, const std::string& nw, const std::string& conf, std::string* err, std::vector<std::string>* newCodes) {
    // one-step form kept for scripts and tests: the same checks and the same safe sequence, without the e-mailed code (the Settings page uses startPasswordChange + code)
    ChangeStart st = startPasswordChange(cur, nw, conf); if (!st.ok) { if (err) *err = st.error; return false; }
    ChangeResult r; const bool ok = applyPasswordChange(&r); cancelChange(); if (!ok) { if (err) *err = r.error; return false; } if (newCodes) *newCodes = r.newCodes; return true;
}
static std::string lockText(long long s) { return "Too many wrong passwords. Locked for " + std::to_string(s / 60) + ":" + (s % 60 < 10 ? "0" : "") + std::to_string(s % 60) + " more."; }
AuthService::ChangeStart AuthService::startPasswordChange(const std::string& cur, const std::string& nw, const std::string& conf) {
    ChangeStart r; cancelChange(); if (!authed_) { r.error = "Not logged in"; return r; }
    if (nw != conf) { r.error = "The new passwords do not match"; return r; }
    if (nw == cur) { r.error = "Choose a password different from the current one"; return r; }
    if (!passwordAcceptable(nw, username_, cur)) { r.error = "The new password does not meet all the rules"; return r; }
    if (lockout_->isLocked()) { r.locked = true; r.lockSeconds = lockout_->remainingSeconds(); r.error = lockText(r.lockSeconds); return r; }
    if (!checkAdminPassword(cur)) {                                              // the same lockout as at login: 3 wrong in a row lock for 5 minutes
        const bool locked = lockout_->recordFailure(); lockout_->takePendingFailures(); r.locked = locked; r.lockSeconds = lockout_->remainingSeconds(); r.failuresLeft = locked ? 0 : 3 - lockout_->failures();
        audit_->append(username_, "password_change_refused", "wrong current password"); r.error = locked ? lockText(r.lockSeconds) : "The current password is wrong. " + std::to_string(r.failuresLeft) + " attempt(s) left before a 5-minute lock."; return r; }
    lockout_->recordSuccess(); pend_.kind = 1; pend_.current = cur; pend_.nextPw = nw; r.ok = true; return r;
}
std::string AuthService::validateAdminName(const std::string& n, const std::string& cur) {
    if (n.size() < 3 || n.size() > 20) return "The admin name must be 3 to 20 characters";
    for (unsigned char c : n) if (!(isalnum(c) || c == '.' || c == '_')) return "Use only letters, digits, dot and underscore (no spaces)";
    if (!cur.empty() && n == cur) return "Choose a name different from the current one"; return "";
}
AuthService::ChangeStart AuthService::startAdminRename(const std::string& cur, const std::string& name) {
    ChangeStart r; cancelChange(); if (!authed_) { r.error = "Not logged in"; return r; }
    { const std::string why = validateAdminName(name, username_); if (!why.empty()) { r.error = why; return r; } }
    if (lockout_->isLocked()) { r.locked = true; r.lockSeconds = lockout_->remainingSeconds(); r.error = lockText(r.lockSeconds); return r; }
    if (!checkAdminPassword(cur)) { const bool locked = lockout_->recordFailure(); lockout_->takePendingFailures(); r.locked = locked; r.lockSeconds = lockout_->remainingSeconds(); r.failuresLeft = locked ? 0 : 3 - lockout_->failures();
        audit_->append(username_, "admin_rename_refused", "wrong current password"); r.error = locked ? lockText(r.lockSeconds) : "The current password is wrong. " + std::to_string(r.failuresLeft) + " attempt(s) left before a 5-minute lock."; return r; }
    lockout_->recordSuccess(); pend_.kind = 2; pend_.current = cur; pend_.nextName = name; r.ok = true; return r;
}
AuthService::ChangeStart AuthService::startEmailChange(const std::string& cur, const std::string& email) {
    ChangeStart r; cancelChange(); if (!authed_) { r.error = "Not logged in"; return r; }
    const std::string e = trimmed(email);
    if (!isPlausibleEmail(e) || e.size() > 120) { r.error = "Enter a valid email address"; return r; }
    if (e == email_) { r.error = "Choose an address different from the current one"; return r; }
    if (lockout_->isLocked()) { r.locked = true; r.lockSeconds = lockout_->remainingSeconds(); r.error = lockText(r.lockSeconds); return r; }
    if (!checkAdminPassword(cur)) { const bool locked = lockout_->recordFailure(); lockout_->takePendingFailures(); r.locked = locked; r.lockSeconds = lockout_->remainingSeconds(); r.failuresLeft = locked ? 0 : 3 - lockout_->failures();
        audit_->append(username_, "email_change_refused", "wrong current password"); r.error = locked ? lockText(r.lockSeconds) : "The current password is wrong. " + std::to_string(r.failuresLeft) + " attempt(s) left before a 5-minute lock."; return r; }
    lockout_->recordSuccess(); pend_.kind = 3; pend_.current = cur; pend_.nextEmail = e; r.ok = true; return r;       // the code is sent to the OLD address (email_ is not changed until the code is accepted)
}
bool AuthService::applyEmail(ChangeResult* out) {
    const std::string old = email_, ne = pend_.nextEmail;
    auto fail = [&](const std::string& m) { if (out) out->error = m; audit_->append(username_, "email_change_failed", m); return false; };
    sqlite3_stmt* s; bool ok = false;
    if (sqlite3_prepare_v2(db_.handle(), "UPDATE admin SET email=? WHERE id=1", -1, &s, nullptr) == SQLITE_OK) { sqlite3_bind_text(s, 1, ne.c_str(), -1, SQLITE_TRANSIENT); ok = sqlite3_step(s) == SQLITE_DONE; } sqlite3_finalize(s);
    if (!ok) return fail("Could not save the email address; nothing was changed");
    email_ = ne; guard_->setIdentity(username_, ne); audit_->append(username_, "email_changed", "admin email address changed from " + old + " to " + ne); if (out) out->ok = true; return true;
}
void AuthService::cancelChange() { wipe(pend_.current); wipe(pend_.nextPw); pend_ = Pending(); change_.reset(); }
AuthService::MailJob AuthService::beginChangeCode() {
    MailJob j; otpError_.clear(); if (!authed_ || !pend_.kind) { j.error = "Nothing to confirm"; return j; }
    if (change_.pending() && change_.resendIn() > 0) { otpError_ = "Wait " + std::to_string(change_.resendIn()) + " seconds before asking for another code."; j.error = otpError_; return j; }
    const std::string code = change_.issue(), what = pend_.kind == 1 ? "change your admin password" : pend_.kind == 4 ? "regenerate your recovery codes" : pend_.kind == 2 ? "change your admin name" : "change your admin e-mail address";
    if (otpMode() == "gmail") {
        if (!effectiveSender(j.cfg)) { otpError_ = kNoSenderMsg + std::string("."); lastSendError_ = otpError_; change_.sendFailed(); audit_->append(username_, "otp_failed", "confirmation code: no e-mail sender configured"); j.error = otpError_; return j; }
        j.needsSend = true; j.to = email_; j.mailer = mailer_; j.subject = code + " is your Cyber Chowki confirmation code";
        j.body = "Your Cyber Chowki confirmation code to " + what + " is " + code + "\n\nIt is valid for 5 minutes. If you did not ask for this, ignore this message and change your password.\n"; return j;
    }
    if (sink_) sink_(email_, code);
    change_.sent(); audit_->append(username_, "otp_issued", "confirmation code to " + what + " (mode: dev)"); j.ok = true; return j;
}
bool AuthService::finishChangeCode(const MailJob& j, const MailResult& r) {
    wipe(const_cast<MailJob&>(j).cfg.password);
    if (!r.ok) { otpError_ = plainMailMessage(r.kind == MailFailure::None ? MailFailure::Other : r.kind); lastSendError_ = otpError_; change_.sendFailed();
        if (audit_) audit_->append(username_, "otp_failed", "confirmation e-mail could not be sent: " + (r.detail.empty() ? std::string("unknown error") : r.detail)); return false; }
    otpError_.clear(); change_.sent(); audit_->append(username_, "otp_issued", "confirmation code sent (mode: gmail)"); return true;
}
MfaStatus AuthService::verifyChangeCode(const std::string& code, ChangeResult* out) {
    if (!authed_ || !pend_.kind) return MfaStatus::NoneIssued;
    switch (change_.verify(code)) {
        case OtpManager::Result::Wrong: audit_->append(username_, "otp_wrong", "wrong confirmation code"); return MfaStatus::Wrong;
        case OtpManager::Result::Expired: return MfaStatus::Expired;
        case OtpManager::Result::TooManyAttempts: audit_->append(username_, "otp_failed", "3 wrong confirmation codes; the change was not made"); return MfaStatus::TooMany;
        case OtpManager::Result::NoneIssued: return MfaStatus::NoneIssued;
        case OtpManager::Result::Ok: break; }
    ChangeResult local; ChangeResult* o = out ? out : &local; if (pend_.kind == 1) applyPasswordChange(o); else if (pend_.kind == 2) applyRename(o); else if (pend_.kind == 4) applyRegenerate(o, false); else applyEmail(o);
    cancelChange(); return MfaStatus::Ok;
}
bool AuthService::applyRename(ChangeResult* out) {
    const std::string old = username_, nn = pend_.nextName;
    auto fail = [&](const std::string& m) { if (out) out->error = m; audit_->append(username_, "admin_rename_failed", m); return false; };
    { const std::string why = validateAdminName(nn, old); if (!why.empty()) return fail(why); }
    sqlite3_stmt* st; if (sqlite3_prepare_v2(db_.handle(), "UPDATE admin SET username=? WHERE id=1", -1, &st, nullptr) != SQLITE_OK) return fail("Could not store the new name");
    sqlite3_bind_text(st, 1, nn.c_str(), -1, SQLITE_TRANSIENT); const bool ok = sqlite3_step(st) == SQLITE_DONE; sqlite3_finalize(st); if (!ok) return fail("Could not store the new name; nothing was changed");
    // the audit chain contains the name of the actor: old entries are NOT rewritten (that would break the chain); only new entries carry the new name
    audit_->append(old, "admin_renamed", "admin name changed from " + old + " to " + nn); username_ = nn; guard_->setIdentity(nn, email_); if (out) out->ok = true; return true;
}
bool AuthService::applyPasswordChange(ChangeResult* out) {
    auto fail = [&](const std::string& m) { if (out) out->error = m; if (audit_) audit_->append(username_, "password_change_failed", m); return false; };
    const std::string cur = pend_.current, nw = pend_.nextPw; const bool viaRecovery = pend_.kind == 5;       // kind 5: Forgot password, the old key comes from the unwrapped recovery copy, not from the old password
    if (!audit_->verify().ok()) return fail("The audit log does not verify. Open the Audit Log page and check it before changing the password.");
    std::string oldSalt, master, oldDb, oldHmac;
    if (viaRecovery) master = pend_.master;
    else if (!readFile(path("master.salt"), oldSalt) || !deriveMasterKey(cur, oldSalt, kdf_, master)) return fail("Key derivation failed");
    oldDb = subKey(master, 1); oldHmac = subKey(master, 2); wipe(master);
    const std::string salt = newSalt(); std::string newDb, newHmac;
    if (!deriveMasterKey(nw, salt, kdf_, master)) { wipe(oldDb); wipe(oldHmac); return fail("Key derivation failed (not enough memory?)"); }
    newDb = subKey(master, 1); newHmac = subKey(master, 2); std::string newMaster = master; wipe(master);
    const std::string wrapsNew = path("recovery.wraps.new"), wrapsFile = path("recovery.wraps");
    const std::string pwHash = hashPassword(nw, kdf_), dbNew = dbPath() + ".new", dbOld = dbPath() + ".old", saltNew = path("master.salt.new"), cpNew = path("audit.checkpoint.new"), cp = path("audit.checkpoint");
    auto wipeKeys = [&] { wipe(oldDb); wipe(oldHmac); wipe(newDb); wipe(newHmac); wipe(newMaster); };
    auto drop = [&] { remove(dbNew.c_str()); remove(saltNew.c_str()); remove(cpNew.c_str()); remove(wrapsNew.c_str()); wipeKeys(); };               // before the swap: the old password and data are untouched
    auto stop = [&](const char* at) { return failPoint_ == at; };
    if (pwHash.empty()) { drop(); return fail("Password hashing failed"); }
    std::string e; std::vector<std::string> codes = generateBackupCodes(8);
    // 1. a complete copy of the database under the NEW key, in a temporary file
    if (!db_.exportTo(dbNew, newDb, &e)) { drop(); return fail("Could not write the new database: " + e); }
    if (stop("after-export")) { drop(); return fail("Stopped after writing the new database (test); the old password still works"); }
    // 2. the new password hash, the new backup codes and the re-sealed audit checkpoint go into the COPY
    { Database nd; if (!nd.open(dbNew, newDb, &e)) { drop(); return fail("The new database does not open: " + e); }
      bool ok = nd.exec("BEGIN"); sqlite3_stmt* st;
      if (ok) { sqlite3_prepare_v2(nd.handle(), "UPDATE admin SET pw_hash=? WHERE id=1", -1, &st, nullptr); sqlite3_bind_text(st, 1, pwHash.c_str(), -1, SQLITE_TRANSIENT); ok = sqlite3_step(st) == SQLITE_DONE; sqlite3_finalize(st); }
      if (ok) ok = nd.exec("DELETE FROM backup_codes");
      for (size_t i = 0; ok && i < codes.size(); i++) { sqlite3_prepare_v2(nd.handle(), "INSERT INTO backup_codes(code_hash) VALUES(?)", -1, &st, nullptr); const std::string ch = hashBackupCode(newHmac, codes[i]); sqlite3_bind_text(st, 1, ch.c_str(), -1, SQLITE_TRANSIENT); ok = sqlite3_step(st) == SQLITE_DONE; sqlite3_finalize(st); }
      if (ok) ok = nd.exec("COMMIT"); if (!ok) { nd.exec("ROLLBACK"); nd.close(); drop(); return fail("Could not store the new password; nothing was changed"); }
      if (!copyFileSync(cp, cpNew)) { nd.close(); drop(); return fail("Cannot write the new audit checkpoint"); }
      { AuditLog tmp(nd.handle(), cpNew, oldHmac); if (!tmp.rekey(newHmac)) { nd.close(); drop(); return fail("The audit log does not verify; nothing was changed"); } }
      nd.close(); }
    if (!writeSecretFileSync(saltNew, salt)) { drop(); return fail("Cannot write the new salt file"); }
    // the recovery wraps for the NEW key, written next to the new salt; they replace the old wraps in the same swap
    const std::string wrapsText = buildWraps(codes, newMaster, kdf_, newWrapsId());
    if (wrapsText.empty() || !writeSecretFileSync(wrapsNew, wrapsText)) { drop(); return fail("Cannot write the new recovery file; nothing was changed"); }
    { std::string back; if (!unwrapMaster(wrapsText, codes[0], kdf_, back) || back != newMaster) { wipe(back); drop(); return fail("The new recovery file did not pass the check; nothing was changed"); } wipe(back); }
    // 3. prove it: derive the key again from the NEW password and the new salt file, open the copy, check the hash, the audit chain and every table's row count
    { std::string m2, sl; Database v; bool ok = readFile(saltNew, sl) && deriveMasterKey(nw, sl, kdf_, m2) && v.open(dbNew, subKey(m2, 1), &e);
      if (ok) { sqlite3_stmt* st; std::string h; if (sqlite3_prepare_v2(v.handle(), "SELECT pw_hash FROM admin WHERE id=1", -1, &st, nullptr) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) h = (const char*)sqlite3_column_text(st, 0); sqlite3_finalize(st); ok = verifyPassword(h, nw); }
      if (ok) { AuditLog a2(v.handle(), cpNew, subKey(m2, 2)); ok = a2.verify().ok(); }
      if (ok) { sqlite3_stmt* st; std::vector<std::string> tabs; sqlite3_prepare_v2(db_.handle(), "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'", -1, &st, nullptr); while (sqlite3_step(st) == SQLITE_ROW) tabs.push_back((const char*)sqlite3_column_text(st, 0)); sqlite3_finalize(st);
          auto count = [](sqlite3* d, const std::string& t) { sqlite3_stmt* q; long long n = -1; if (sqlite3_prepare_v2(d, ("SELECT COUNT(*) FROM \"" + t + "\"").c_str(), -1, &q, nullptr) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW) n = sqlite3_column_int64(q, 0); sqlite3_finalize(q); return n; };
          for (auto& t : tabs) if (t != "backup_codes" && count(db_.handle(), t) != count(v.handle(), t)) ok = false; }
      wipe(m2); v.close(); if (!ok) { drop(); return fail("The new database did not pass the check; nothing was changed. The old password still works."); } }
    if (stop("after-verify")) { drop(); return fail("Stopped after the check (test); the old password still works"); }
    if (stop("before-swap")) { drop(); return fail("Stopped before the swap (test); the old password still works"); }
    // 4. swap. The old database file is kept until the new one is open. A stop between the renames is repaired at the next login (unlock looks for master.salt.new).
    db_.close(); remove(dbOld.c_str());
    if (rename(dbPath().c_str(), dbOld.c_str()) != 0) { std::string e2; db_.open(dbPath(), oldDb, &e2); audit_->rebind(db_.handle(), hmacKey_); drop(); return fail("Could not replace the database file; nothing was changed"); }
    if (stop("after-db-rename") && rename(dbNew.c_str(), dbPath().c_str()) == 0) { wipeKeys(); authed_ = false; if (out) out->error = "Stopped between the renames (test): the next sign-in with the new password finishes the change"; return false; }     // simulates a crash here
    if (rename(dbNew.c_str(), dbPath().c_str()) != 0 || !db_.open(dbPath(), newDb, &e)) {
        db_.close(); remove(dbPath().c_str()); rename(dbOld.c_str(), dbPath().c_str()); std::string e2; db_.open(dbPath(), oldDb, &e2); audit_->rebind(db_.handle(), hmacKey_); drop(); return fail("The new database could not be opened after the swap; the old one was put back"); }
    rename(cpNew.c_str(), cp.c_str()); rename(saltNew.c_str(), path("master.salt").c_str()); rename(wrapsNew.c_str(), wrapsFile.c_str()); syncDir(dir_); wipe(master_); master_ = newMaster;
    hmacKey_ = newHmac; audit_->rebind(db_.handle(), hmacKey_); remove(dbOld.c_str());
    if (guard_->mustChangePassword()) audit_->append(username_, "forced_password_reset", "the new password required after a second lock within 24 hours was set");
    guard_->passwordChanged(); lockout_->recordSuccess();
    if (viaRecovery) { guard_->clearLock(); audit_->append(username_, "password_reset_by_recovery", "admin password reset with an e-mailed code and a recovery code; database re-keyed; 8 new recovery codes made; account lock and failed-login counters cleared"); }
    else audit_->append(username_, "password_changed", "admin password changed; database re-keyed; recovery codes regenerated"); wipeKeys();
    if (out) { out->ok = true; out->newCodes = codes; } return true;
}
AuthService::MailJob AuthService::beginNotice(const std::string& subject, const std::string& body) {
    MailJob j; if (!authed_ || otpMode() != "gmail" || !effectiveSender(j.cfg)) { j.ok = true; return j; }          // dev mode: nothing to send
    j.needsSend = true; j.to = email_; j.mailer = mailer_; j.subject = subject + " (" + stamp(clock_()) + ")"; j.body = body; return j;
}
void AuthService::finishNotice(const MailJob& j, const MailResult& r) {
    wipe(const_cast<MailJob&>(j).cfg.password); const std::string what = r.ok ? "notice e-mail sent to the admin address" : "notice e-mail could not be sent: " + (r.detail.empty() ? std::string("unknown error") : r.detail);
    if (audit_) audit_->append(username_, r.ok ? "notice_sent" : "notice_failed", what); else guard_->addEvent(r.ok ? "notice_sent" : "notice_failed", what);       // no database open (after Forgot password): written to the audit log at the next sign-in
}
bool AuthService::effectiveSender(SmtpConfig& cfg) const {          // the project sender file only; anything saved in the organisation settings by an older Console is ignored
    SenderFile f; std::string e; if (readSenderFile(senderDir_, f, &e)) { cfg.user = f.address; cfg.password = f.appPassword; return true; } return false;
}
std::string AuthService::senderSource() const { SenderFile f; std::string e; return readSenderFile(senderDir_, f, &e) ? "project" : "none"; }
std::string AuthService::senderAddress() const { SenderFile f; std::string e; return readSenderFile(senderDir_, f, &e) ? f.address : ""; }

bool AuthService::sendTestEmail(std::string* err) {
    MailJob j = beginTestEmail(err); if (!j.needsSend) return false;
    MailResult r = j.send(); wipe(j.cfg.password); return finishTestEmail(r, err);
}
static bool verifyAdminPassword(sqlite3* db, const std::string& pw) {
    sqlite3_stmt* s; std::string h; if (sqlite3_prepare_v2(db, "SELECT pw_hash FROM admin WHERE id=1", -1, &s, nullptr) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) { auto t = sqlite3_column_text(s, 0); if (t) h = (const char*)t; }
    sqlite3_finalize(s); return !h.empty() && verifyPassword(h, pw);
}
bool AuthService::checkAdminPassword(const std::string& pw) const { return authed_ && db_.isOpen() && verifyAdminPassword(db_.handle(), pw); }
bool AuthService::createBackup(const std::string& outPath, const std::string& pass, std::string* err) {
    if (!authed_) { if (err) *err = "Not logged in"; return false; }
    std::string why; if (!validBackupPassphrase(pass, &why)) { if (err) *err = why; return false; }
    if (outPath.empty() || outPath.find('\0') != std::string::npos) { if (err) *err = "Choose a file name"; return false; }
    BackupFiles f; std::string data;
    if (!db_.exec("BEGIN IMMEDIATE")) { if (err) *err = "The database is busy"; return false; }         // no write can be half-way while we copy the file
    bool ok = readFile(dbPath(), data); db_.exec("ROLLBACK"); if (!ok || data.empty()) { if (err) *err = "Cannot read the database file"; return false; }
    f["cyberchowki.db"] = data; for (const char* n : {"master.salt", "audit.checkpoint", "console_cert.pem", "console_key.pem", "recovery.wraps"}) { std::string d; if (readFile(path(n), d)) f[n] = d; }
    f["backup.info"] = "created=" + isoTime(clock_()) + "\ncompany=" + company_ + "\nformat=1\n";
    if (!f.count("master.salt") || !f.count("audit.checkpoint")) { if (err) *err = "Required data files are missing"; return false; }
    std::string blob = packBackup(f, pass, kdfBackup_, err); wipe(data); if (blob.empty()) return false;
    std::string tmp = outPath + ".part"; if (!writeSecretFile(tmp, blob)) { if (err) *err = "Cannot write " + outPath; return false; }
    if (rename(tmp.c_str(), outPath.c_str()) != 0) { remove(tmp.c_str()); if (err) *err = "Cannot write " + outPath; return false; }
    chmod(outPath.c_str(), 0600); audit_->append(username_, "backup_created", "encrypted backup written (" + std::to_string(blob.size() / 1024) + " KiB); passphrase not stored"); return true;
}
bool AuthService::restoreBackup(const std::string& inPath, const std::string& pass, const std::string& curPw, const std::string& pwAtBackup, std::string* err) {
    if (!authed_) { if (err) *err = "Not logged in"; return false; }
    auto refuse = [&](const std::string& m, const char* why) { if (err) *err = m; audit_->append(username_, "restore_refused", why); return false; };
    if (!verifyAdminPassword(db_.handle(), curPw)) return refuse("The current admin password is wrong", "wrong current password");
    std::string blob; if (!readFile(inPath, blob) || blob.empty()) { if (err) *err = "Cannot read the backup file"; return false; }
    BackupFiles f; std::string e; if (!unpackBackup(blob, pass, f, &e)) return refuse(e, "backup could not be decrypted or was modified");
    // --- stage and verify everything before touching the live data
    char tmpl[512]; snprintf(tmpl, sizeof tmpl, "%s/.restore-XXXXXX", dir_.c_str()); if (!mkdtemp(tmpl)) { if (err) *err = "Cannot create a staging folder"; return false; }
    const std::string stage = tmpl; struct Cleanup { std::string d; ~Cleanup() { if (!d.empty()) { for (const char* n : {"cyberchowki.db", "master.salt", "audit.checkpoint", "console_cert.pem", "console_key.pem", "recovery.wraps"}) remove((d + "/" + n).c_str()); rmdir(d.c_str()); } } } cleanup{stage};
    for (auto& kv : f) if (kv.first != "backup.info" && !writeSecretFile(stage + "/" + kv.first, kv.second)) { if (err) *err = "Cannot write the staging files"; return false; }
    { Database sdb; std::string master, sk, sh, e2; if (!deriveMasterKey(pwAtBackup, f["master.salt"], kdf_, master)) { if (err) *err = "Key derivation failed"; return false; }
      sk = subKey(master, 1); sh = subKey(master, 2); wipe(master);
      if (!sdb.open(stage + "/cyberchowki.db", sk, &e2)) { wipe(sk); return refuse("That is not the admin password of this backup (the restored database does not open)", "restored database did not open"); } wipe(sk);
      if (!verifyAdminPassword(sdb.handle(), pwAtBackup)) return refuse("That is not the admin password of this backup", "backup password mismatch");
      AuditLog sa(sdb.handle(), stage + "/audit.checkpoint", sh); auto v = sa.verify(); if (!v.ok()) return refuse("The audit log inside the backup does not verify (" + std::to_string(v.badHash.size() + v.brokenLinks.size()) + " problem(s)); nothing was restored", "backup audit chain not intact");
      std::string user = username_, info = f.count("backup.info") ? f["backup.info"] : ""; size_t c = info.find("created="); std::string created = c == std::string::npos ? "unknown time" : info.substr(c + 8, info.find('\n', c) - c - 8);
      sdb.createSchema(); sa.append(user, "backup_restored", "restored from an encrypted backup made at " + created + "; the previous data was kept in pre-restore-*"); wipe(sh); }
    // --- apply: archive current files, move the staged ones in; roll back if anything fails
    const std::string arch = dir_ + "/pre-restore-" + std::to_string((long long)clock_()); ensurePrivateDir(arch); logout();
    const char* names[] = {"cyberchowki.db", "master.salt", "audit.checkpoint", "console_cert.pem", "console_key.pem", "recovery.wraps"}; std::vector<std::string> moved;
    auto undo = [&] { for (auto& n : moved) { rename((arch + "/" + n).c_str(), path(n.c_str()).c_str()); } };
    for (auto n : names) { struct stat st; if (stat(path(n).c_str(), &st) == 0) { if (rename(path(n).c_str(), (arch + "/" + n).c_str()) != 0) { undo(); if (err) *err = "Cannot archive the current data; nothing was restored"; return false; } moved.push_back(n); } }
    for (auto n : names) { struct stat st; if (stat((stage + "/" + n).c_str(), &st) == 0 && rename((stage + "/" + n).c_str(), path(n).c_str()) != 0) { for (auto m : names) remove(path(m).c_str()); undo(); if (err) *err = "Cannot move the restored data into place; the previous data was put back"; return false; } }
    for (auto n : names) restrictFile(path(n)); return true;
}

// ================= NEXT_TASK_16: recovery codes, Forgot password =================
bool AuthService::hasRecoveryWraps() const { std::string t; return readFile(path("recovery.wraps"), t) && wrapsWellFormed(t); }
void AuthService::reconcileWraps() {          // a Regenerate that stopped after the database commit but before the file rename: the new file belongs to the database iff its id was committed with the codes
    std::string t, id; if (!readFile(path("recovery.wraps.new"), t)) return;
    if (wrapsWellFormed(t, &id) && getSetting("recovery_wraps_id") == id) rename(path("recovery.wraps.new").c_str(), path("recovery.wraps").c_str()); else remove(path("recovery.wraps.new").c_str());
    syncDir(dir_);
}
AuthService::ChangeStart AuthService::startRegenerate(const std::string& cur) {
    ChangeStart r; cancelChange(); if (!authed_) { r.error = "Not logged in"; return r; }
    if (lockout_->isLocked()) { r.locked = true; r.lockSeconds = lockout_->remainingSeconds(); r.error = lockText(r.lockSeconds); return r; }
    if (!checkAdminPassword(cur)) { const bool locked = lockout_->recordFailure(); lockout_->takePendingFailures(); r.locked = locked; r.lockSeconds = lockout_->remainingSeconds(); r.failuresLeft = locked ? 0 : 3 - lockout_->failures();
        audit_->append(username_, "recovery_regenerate_refused", "wrong current password"); r.error = locked ? lockText(r.lockSeconds) : "The current password is wrong. " + std::to_string(r.failuresLeft) + " attempt(s) left before a 5-minute lock."; return r; }
    lockout_->recordSuccess(); pend_.kind = 4; r.ok = true; return r;
}
bool AuthService::createRecoveryCodes(ChangeResult* out) {
    if (!authed_) { if (out) out->error = "Not logged in"; return false; }
    if (hasRecoveryWraps()) { if (out) out->error = "Recovery codes already exist"; return false; }
    return applyRegenerate(out, true);
}
bool AuthService::applyRegenerate(ChangeResult* out, bool migration) {
    auto fail = [&](const std::string& m) { if (out) out->error = m; if (audit_) audit_->append(username_, migration ? "recovery_codes_failed" : "recovery_regenerate_failed", m); return false; };
    if (!authed_ || !db_.isOpen() || master_.size() != 32) return fail("Not signed in");
    const std::string wNew = path("recovery.wraps.new"), wFile = path("recovery.wraps"), id = newWrapsId();
    const std::string fp = failPoint_; std::vector<std::string> codes = generateBackupCodes(8);
    if (fp == "regen-before-wraps") return fail("Stopped before writing (test); the old codes still work");
    const std::string text = buildWraps(codes, master_, kdf_, id);
    if (text.empty() || !writeSecretFileSync(wNew, text)) { remove(wNew.c_str()); return fail("Cannot write the new recovery file; nothing was changed"); }
    { std::string back; const bool good = unwrapMaster(text, codes[0], kdf_, back) && back == master_; wipe(back); if (!good) { remove(wNew.c_str()); return fail("The new recovery file did not pass the check; nothing was changed"); } }
    if (fp == "regen-after-wraps") { remove(wNew.c_str()); return fail("Stopped after writing the new file (test); the old codes still work"); }
    bool ok = db_.exec("BEGIN"); sqlite3_stmt* st;
    if (ok) ok = db_.exec("DELETE FROM backup_codes");
    for (size_t i = 0; ok && i < codes.size(); i++) { sqlite3_prepare_v2(db_.handle(), "INSERT INTO backup_codes(code_hash) VALUES(?)", -1, &st, nullptr); const std::string ch = hashBackupCode(hmacKey_, codes[i]); sqlite3_bind_text(st, 1, ch.c_str(), -1, SQLITE_TRANSIENT); ok = sqlite3_step(st) == SQLITE_DONE; sqlite3_finalize(st); }
    if (ok) { sqlite3_prepare_v2(db_.handle(), "INSERT OR REPLACE INTO settings(key,value) VALUES('recovery_wraps_id',?)", -1, &st, nullptr); sqlite3_bind_text(st, 1, id.c_str(), -1, SQLITE_TRANSIENT); ok = sqlite3_step(st) == SQLITE_DONE; sqlite3_finalize(st); }
    if (ok && fp == "regen-before-commit") { db_.exec("ROLLBACK"); remove(wNew.c_str()); return fail("Stopped before the commit (test); the old codes still work"); }
    if (ok) ok = db_.exec("COMMIT"); if (!ok) { db_.exec("ROLLBACK"); remove(wNew.c_str()); return fail("Could not store the new codes; nothing was changed"); }
    if (fp == "regen-after-commit") { if (out) out->error = "Stopped between the commit and the file rename (test): the next sign-in finishes it"; return false; }      // simulates a crash here
    rename(wNew.c_str(), wFile.c_str()); syncDir(dir_);
    audit_->append(username_, migration ? "recovery_codes_created" : "recovery_codes_regenerated", migration ? "8 recovery codes created and wrapped around the database key; the old backup codes stopped working" : "8 new recovery codes created; the old codes stopped working");
    if (out) { out->ok = true; out->newCodes = codes; } return true;
}

static std::string trimAll(std::string v) { while (!v.empty() && isspace((unsigned char)v.back())) v.pop_back(); size_t i = 0; while (i < v.size() && isspace((unsigned char)v[i])) i++; return v.substr(i); }
AuthService::ForgotStart AuthService::startForgot(const std::string& who) {
    ForgotStart r; cancelForgot();
    const long long b = forgotLock_->remainingSeconds();
    if (b > 0) { r.lockSeconds = b; r.error = "Forgot password is blocked for " + std::to_string(b / 60) + ":" + (b % 60 < 10 ? "0" : "") + std::to_string(b % 60) + " more minutes after too many wrong codes."; return r; }
    forgot_ = Forgot(); forgot_.active = true; const std::string w = trimAll(who);
    forgot_.real = isSetUp() && !w.empty() && guard_->hasIdentity() && (guard_->userMatches(w) || guard_->emailMatches(w));
    r.ok = true; return r;                                  // the same answer for a real and an unknown name
}
AuthService::MailJob AuthService::beginForgotCode() {
    MailJob j; otpError_.clear(); if (!forgot_.active) { j.error = "Start again"; return j; }
    if (forgotCode_.pending() && forgotCode_.resendIn() > 0) { otpError_ = "Wait " + std::to_string(forgotCode_.resendIn()) + " seconds before asking for another code."; j.error = otpError_; return j; }
    const std::string code = forgotCode_.issue();
    if (!forgot_.real) { forgotCode_.sent(); j.ok = true; return j; }          // an unknown name: the same card, the same wait, nothing is sent and no code can ever be right
    const std::string to = guard_->email();
    if (otpMode() == "gmail") {
        if (!effectiveSender(j.cfg)) { otpError_ = kNoSenderMsg + std::string("."); lastSendError_ = otpError_; forgotCode_.sendFailed(); j.error = otpError_; return j; }
        j.needsSend = true; j.to = to; j.mailer = mailer_; j.subject = code + " is your Cyber Chowki password reset code";
        j.body = "Your Cyber Chowki password reset code is " + code + "\n\nIt is valid for 5 minutes. You will also need one of your recovery codes. If you did not ask for this, ignore this message: nothing changes without a recovery code.\n"; return j;
    }
    if (sink_) sink_(to, code);
    forgotCode_.sent(); j.ok = true; return j;
}
bool AuthService::finishForgotCode(const MailJob& j, const MailResult& r) {
    wipe(const_cast<MailJob&>(j).cfg.password);
    if (!r.ok) { otpError_ = plainMailMessage(r.kind == MailFailure::None ? MailFailure::Other : r.kind); lastSendError_ = otpError_; forgotCode_.sendFailed(); guard_->addEvent("otp_failed", "password reset e-mail could not be sent: " + (r.detail.empty() ? std::string("unknown error") : r.detail)); return false; }
    otpError_.clear(); lastSendError_.clear(); forgotCode_.sent(); return true;
}
int AuthService::forgotTriesLeft() const { if (!forgot_.active) return 0; const int left = 3 - forgot_.fails; return left < 0 ? 0 : left; }
void AuthService::endForgot(const char* why) {
    wipe(forgot_.master); const bool real = forgot_.real; forgot_ = Forgot(); forgot_.ended = true; forgotCode_.reset();
    forgotLock_->recordFailure();                                   // blocks a new Forgot password for 5 minutes (the same file store as the login lockout)
    if (real) guard_->addEvent("forgot_password_blocked", why);
}
void AuthService::cancelForgot() { wipe(forgot_.master); forgot_ = Forgot(); forgotCode_.reset(); }
MfaStatus AuthService::verifyForgotCode(const std::string& code) {
    if (!forgot_.active) return MfaStatus::NoneIssued;
    auto res = forgotCode_.verify(code);
    if (res == OtpManager::Result::Ok && forgot_.real) { forgot_.codeOk = true; return MfaStatus::Ok; }
    if (res == OtpManager::Result::Ok) res = OtpManager::Result::Wrong;       // an unknown name: no code is ever accepted
    switch (res) {
        case OtpManager::Result::Wrong: if (++forgot_.fails >= 3) { endForgot("3 wrong tries (e-mailed code and recovery code together); a new Forgot password is blocked for 5 minutes"); return MfaStatus::TooMany; } return MfaStatus::Wrong;
        case OtpManager::Result::TooManyAttempts: endForgot("3 wrong e-mailed codes; a new Forgot password is blocked for 5 minutes"); return MfaStatus::TooMany;
        case OtpManager::Result::Expired: return MfaStatus::Expired;
        default: return MfaStatus::NoneIssued; }
}
AuthService::RecoveryStatus AuthService::verifyForgotRecovery(const std::string& code) {
    if (!forgot_.active || !forgot_.codeOk) return RecoveryStatus::Ended;
    std::string text; bool good = false;
    if (forgot_.real) {
        if (!readFile(path("recovery.wraps"), text) || !wrapsWellFormed(text)) return RecoveryStatus::NoWraps;      // not a try: there is nothing to guess
        std::string m;
        if (unwrapMaster(text, code, kdf_, m)) {
            Database t; std::string dk = subKey(m, 1), hk = subKey(m, 2), e; const bool opened = t.open(dbPath(), dk, &e); wipe(dk);
            if (!opened) { wipe(m); wipe(hk); return RecoveryStatus::NoWraps; }                                         // the wraps do not belong to this database
            sqlite3_stmt* st; const std::string h = hashBackupCode(hk, code); bool unused = false;
            if (sqlite3_prepare_v2(t.handle(), "SELECT code_hash FROM backup_codes WHERE used_at IS NULL", -1, &st, nullptr) == SQLITE_OK) while (sqlite3_step(st) == SQLITE_ROW) if (constantTimeEq((const char*)sqlite3_column_text(st, 0), h)) unused = true;
            sqlite3_finalize(st);
            if (unused) { if (sqlite3_prepare_v2(t.handle(), "SELECT username FROM admin WHERE id=1", -1, &st, nullptr) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) username_ = (const char*)sqlite3_column_text(st, 0); sqlite3_finalize(st); good = true; forgot_.master = m; }
            t.close(); wipe(hk);
        }
        wipe(m);
    } else { for (int i = 0; i < 8; i++) { std::string d; deriveMasterKey(normalizeBackupCode(code), newSalt(), kdf_, d); wipe(d); } }      // similar timing for an unknown name
    if (!good) { if (++forgot_.fails >= 3) { endForgot("3 wrong tries (e-mailed code and recovery code together); a new Forgot password is blocked for 5 minutes"); return RecoveryStatus::Ended; } return RecoveryStatus::Wrong; }
    forgot_.recoveryOk = true; return RecoveryStatus::Ok;
}
AuthService::ChangeResult AuthService::finishForgot(const std::string& nw, const std::string& conf) {
    ChangeResult r;
    if (!forgot_.active || !forgot_.recoveryOk || forgot_.master.size() != 32) { r.error = "Start again"; return r; }
    if (nw != conf) { r.error = "The new passwords do not match"; return r; }
    if (!passwordAcceptable(nw, username_)) { r.error = "The new password does not meet all the rules"; return r; }
    logout(); std::string dk = subKey(forgot_.master, 1), e; hmacKey_ = subKey(forgot_.master, 2); master_ = forgot_.master;
    const bool opened = db_.open(dbPath(), dk, &e); wipe(dk);
    if (!opened) { logout(); r.error = "Could not open the database with the recovery code"; return r; }
    sqlite3_stmt* st; if (sqlite3_prepare_v2(db_.handle(), "SELECT username,email FROM admin WHERE id=1", -1, &st, nullptr) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) { username_ = (const char*)sqlite3_column_text(st, 0); email_ = (const char*)sqlite3_column_text(st, 1); } sqlite3_finalize(st);
    db_.createSchema(); audit_.reset(new AuditLog(db_.handle(), path("audit.checkpoint"), hmacKey_)); audit_->init();
    pend_.kind = 5; pend_.master = forgot_.master; pend_.nextPw = nw;
    const bool ok = applyPasswordChange(&r); cancelChange();
    if (ok) { guard_->setIdentity(username_, email_); forgotLock_->recordSuccess(); cancelForgot(); r.ok = true; }
    else if (r.error.empty()) r.error = "The password could not be changed";
    logout();                                                         // authed_ is false: no sign-in happened, nothing is appended for a sign-out
    return r;
}
AuthService::MailJob AuthService::beginForgotNotice() {
    MailJob j; if (otpMode() != "gmail" || !effectiveSender(j.cfg)) { j.ok = true; return j; }
    j.needsSend = true; j.to = guard_->email(); j.mailer = mailer_; j.subject = "Cyber Chowki security notice: password reset (" + stamp(clock_()) + ")";
    j.body = "Your Cyber Chowki admin password was reset with an e-mailed code and a recovery code. Your old recovery codes stopped working; new ones were shown on screen.\n\nIf this was not you, someone has your mailbox AND one of your recovery codes: reset the organisation, change your e-mail password and set up again.\n"; return j;
}
bool AuthService::destroyOrganisation(std::string* err) {
    logout(); cancelForgot();
    for (const char* n : {"cyberchowki.db", "cyberchowki.db-journal", "cyberchowki.db-wal", "cyberchowki.db-shm", "cyberchowki.db.new", "cyberchowki.db.old", "master.salt", "master.salt.new", "recovery.wraps", "recovery.wraps.new", "audit.checkpoint", "audit.checkpoint.new", "guard.state"}) remove(path(n).c_str());
    struct stat st; if (stat(dbPath().c_str(), &st) == 0 || stat(path("recovery.wraps").c_str(), &st) == 0) { if (err) *err = "Could not remove the files"; return false; }
    lockout_->recordSuccess(); guard_.reset(new AccountGuard(path("guard.state"), [&] { std::string k; readFile(path("lockout.key"), k); return k; }(), clock_)); return true;      // the sender files live outside this folder and are never touched
}
}
