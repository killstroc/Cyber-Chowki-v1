#pragma once
// Orchestrates setup, login (password -> OTP/backup code), lockout, and Reset Organization.
// No GUI code here. Every security action is appended to the audit log (core/audit.h).
#include "database.h"
#include "lockout.h"
#include "account_guard.h"
#include "otp.h"
#include "keys.h"
#include "audit.h"
#include "mailer.h"
#include "code_session.h"
#include "sender_file.h"
#include "recovery.h"
#include <memory>
#include <string>
#include <vector>
#include <functional>
namespace cc {
struct SetupInput { std::string company, username, email, password, confirm; int maxUsers = 10; std::string otpMode = "dev"; };      // otpMode: "gmail" when the code was e-mailed at registration (later codes then go to the same address)
struct SetupResult { bool ok = false; std::string error; std::vector<std::string> backupCodes; };
enum class LoginStatus { PasswordOk, BadPassword, Locked, NotSetUp, Error };
struct LoginResult { LoginStatus status = LoginStatus::Error; long long lockSeconds = 0; int failuresLeft = 0; std::string error; bool unlockRequired = false; };      // unlockRequired: show the "Account locked" card with the 8-digit code boxes
enum class MfaStatus { Ok, Wrong, Expired, NoneIssued, TooMany };

class AuthService {
public:
    using Clock = std::function<long long()>;
    // otpSink delivers the OTP. In dev mode the app passes a function that prints it to the terminal.
    AuthService(std::string dataDir, KdfParams kdf, Clock clock, std::function<void(const std::string& to, const std::string& otp)> otpSink);
    ~AuthService();

    void setBackupKdf(KdfParams p) { kdfBackup_ = p; }       // tests use a cheap setting; the default is Argon2id MODERATE (256 MiB)
    bool isSetUp() const;
    SetupResult setup(const SetupInput& in);
    static std::string validateSetup(const SetupInput& in);       // "" when the input would be accepted by setup(); the same rules, used before a registration code is sent

    LoginResult loginPassword(const std::string& password);   // opens the encrypted DB on success
    bool issueOtp();                                            // sends a fresh OTP, synchronously (tests); the Console uses beginOtp/finishOtp on a worker thread
    MfaStatus verifyOtp(const std::string& code);               // completes login
    bool verifyBackupCode(const std::string& code);             // completes login, code is consumed
    bool isAuthenticated() const { return authed_; }
    long long lockRemaining();
    void logout();
    void setLogoutReason(const std::string& r) { logoutReason_ = r; }      // "signed out" (default), "idle timeout" or "console closed": written to the audit log with the logout entry
    std::string logoutReason_ = "signed out";

    // S-7: password + fresh OTP or backup code + retyped company name. Keeps audit log, appends "reset".
    bool resetOrganization(const std::string& password, const std::string& company, const std::string& otpOrBackup, std::string* err);

    // Settings (Increment 5). All need a fully logged-in admin.
    // Change password: current password required, new one must pass the policy, the audit chain must verify. The database is re-keyed, the 8 backup codes are
    // REPLACED (their hashes depend on the old key) and returned in newCodes; the audit checkpoint is re-sealed. Other sessions of this admin do not exist.
    bool changePassword(const std::string& current, const std::string& next, const std::string& confirm, std::string* err, std::vector<std::string>* newCodes);
    // ---- NEXT_TASK_11: change password / change admin name, each behind the current password AND an e-mailed code. Nothing changes until the code is accepted.
    struct ChangeStart { bool ok = false, locked = false; std::string error; long long lockSeconds = 0; int failuresLeft = 0; };
    struct ChangeResult { bool ok = false; std::string error; std::vector<std::string> newCodes; };
    static std::string validateAdminName(const std::string& name, const std::string& current);      // "" when acceptable: 3-32 of letters, digits, dot, dash, underscore; different from the current name
    ChangeStart startPasswordChange(const std::string& current, const std::string& next, const std::string& confirm);   // checks everything, sends NO code; the pending change is kept in memory only
    ChangeStart startAdminRename(const std::string& current, const std::string& newName);
    long long changeResendIn() const { return change_.resendIn(); }
    int changeTriesLeft() const { return change_.triesLeft(); }
    bool changePending() const { return pend_.kind != 0; }
    MfaStatus verifyChangeCode(const std::string& code, ChangeResult* out);      // Ok applies the pending change; any other result changes nothing
    void cancelChange();
    void setFailPointForTests(const std::string& stage) { failPoint_ = stage; }   // "after-export", "after-verify", "before-swap": the re-key stops there as if the disk failed
    // ---- the project sender (Part 2): which sender sends the codes
    std::string senderSource() const;                               // "project" (the sender file) or "none"
    std::string senderAddress() const;                              // address only, never the app password
    void setSenderDir(const std::string& d) { senderDir_ = d; }
    std::string senderDir() const { return senderDir_; }
    // ---- NEXT_TASK_15: the ONLY sender is the project sender file; a sender an older Console saved inside the organisation settings is ignored (and never deleted)
    ChangeStart startEmailChange(const std::string& current, const std::string& newEmail);   // current password first; the code goes to the OLD address
    std::string otpMode() const { return dev_ ? "dev" : "gmail"; }   // "dev" only when the Console was started with --dev / CYBERCHOWKI_DEV=1 (or a test asked for it); otherwise the code is e-mailed
    void setDevMode(bool on) { dev_ = on; }
    bool setOtpMode(const std::string& mode, std::string* err);   // runtime only (nothing is stored): "gmail" needs the project sender file
    std::string lastSendError() const { return lastSendError_; }  // plain reason of the last failed code / test e-mail ("" after a success)
    bool sendTestEmail(std::string* err);                         // synchronous (tests, scripts); the Console uses beginTestEmail/finishTestEmail on a worker thread
    std::string lastOtpError() const { return otpError_; }        // plain-language reason the last code could not be sent ("" if it worked); never technical text
    using Mailer = std::function<MailResult(const SmtpConfig&, const std::string& to, const std::string& subject, const std::string& body)>;
    void setMailer(Mailer m) { mailer_ = std::move(m); }          // tests replace the network
    // Sending without freezing the window. beginX and finishX run on the main thread (they touch the database); only job.send() may run on another thread: it uses
    // nothing but the copies inside the job. Dev mode and configuration errors are decided in beginOtp, so job.needsSend is false and job.ok says the result.
    struct MailJob {
        bool needsSend = false, ok = false; SmtpConfig cfg; std::string to, subject, body; Mailer mailer; std::string error;
        MailResult send() const { return (mailer ? mailer : Mailer(sendMailEx))(cfg, to, subject, body); }
    };
    // ---- NEXT_TASK_16: recovery codes (the 8 backup codes, 20 characters) also protect a second copy of the key (recovery.wraps), so a forgotten password can be reset
    bool hasRecoveryWraps() const;                                  // recovery.wraps exists and is well formed
    bool needsRecoveryCodes() const { return authed_ && !hasRecoveryWraps(); }      // an existing organisation made before this feature: the "Create recovery codes" card is required after login
    bool createRecoveryCodes(ChangeResult* out);                    // migration: new codes + wraps from the key held after login; the old backup codes stop working
    ChangeStart startRegenerate(const std::string& current);        // Settings: password first, then the e-mailed code (beginChangeCode / verifyChangeCode); the old codes stop working
    // Forgot password: step 1 name or e-mail, step 2 e-mailed code, step 3 ONE recovery code, step 4 the new password. Nothing changes before step 4.
    struct ForgotStart { bool ok = false; std::string error; long long lockSeconds = 0; };
    enum class RecoveryStatus { Ok, Wrong, NoWraps, Ended };
    ForgotStart startForgot(const std::string& nameOrEmail);        // always ok (no hint whether the account exists), unless a new Forgot password is blocked for 5 minutes
    MailJob beginForgotCode(); bool finishForgotCode(const MailJob& j, const MailResult& r);     // only the STORED admin address is ever mailed; an unknown name sends nothing
    long long forgotResendIn() const { return forgotCode_.resendIn(); } int forgotTriesLeft() const;
    MfaStatus verifyForgotCode(const std::string& code);            // 3 failed tries (this step and the next together) end the flow and block a new one for 5 minutes
    RecoveryStatus verifyForgotRecovery(const std::string& code);
    ChangeResult finishForgot(const std::string& newPassword, const std::string& confirm);       // re-keys with the unwrapped key; the admin is NOT signed in afterwards
    MailJob beginForgotNotice();                                   // "your password was reset" notice to the stored admin address
    bool forgotActive() const { return forgot_.active; } void cancelForgot();
    long long forgotBlockedSeconds() { return forgotLock_->remainingSeconds(); }
    bool destroyOrganisation(std::string* err);                     // "Reset organisation" when nothing else works: removes the database, salt, wraps and checkpoint (never the sender files)
    // abuse.ch Auth-Key for the admin-initiated downloads of the known-bad list: stored inside the encrypted database, never logged, never shown again.
    bool setAbuseChKey(const std::string& key, std::string* err);
    bool clearAbuseChKey();
    bool hasAbuseChKey() const;
    std::string abuseChKey() const;                                 // only for building a request on a worker thread; never display or log it
    // Extra managed folders for "Folder and file access" (the default /srv/cyberchowki-share is always there). The PC's own list decides what the helper accepts; see LIMITATIONS.
    std::vector<std::string> extraAclRoots() const;
    bool setExtraAclRoots(const std::string& text, std::vector<std::string>* rejected, std::string* err);
    int sessionTimeoutMinutes() const;                           // 1..480, default 30
    bool setSessionTimeoutMinutes(int minutes, std::string* err);
    bool checkAdminPassword(const std::string& password) const;   // re-authentication for sensitive actions (needs a logged-in admin)
    std::string getSetting(const std::string& key) const;       // settings table (not secret)
    bool setSetting(const std::string& key, const std::string& value);
    MailJob beginOtp();
    bool finishOtp(const MailJob& job, const MailResult& r);
    MailJob beginTestEmail(std::string* err);
    bool finishTestEmail(const MailResult& r, std::string* err);
    // ---- NEXT_TASK_8 block 2b: the login asks the admin name and the password; 3 wrong passwords lock the account until an e-mailed 8-digit unlock code is typed
    LoginResult loginUser(const std::string& user, const std::string& password);   // wrong name and wrong password give the SAME result; an unknown name never causes an e-mail
    bool accountLocked() const;
    MailJob beginUnlockMail();                                                     // the code of the lock that just started, or a fresh one (resend, after the wait); dev mode: printed
    bool finishUnlockMail(const MailJob& j, const MailResult& r);
    long long unlockResendIn() const; int unlockTriesLeft() const;
    MfaStatus verifyUnlockCode(const std::string& code);                           // Ok: the account is open again
    bool mustChangePassword() const;                                               // second lock within 24 hours: a new password before anything else
    MailJob beginChangeCode();                                      // issues the code for the pending change (dev mode: printed; gmail: a job to send on a worker thread)
    bool finishChangeCode(const MailJob& job, const MailResult& r); // a failed send neither uses a try nor starts the resend wait
    MailJob beginNotice(const std::string& subject, const std::string& body);   // the "your password was changed" notice to the admin address (a failure is audited, never blocks)
    void finishNotice(const MailJob& job, const MailResult& r);

    // Encrypted backup (Argon2id + XChaCha20-Poly1305). Contains the encrypted database, salt, audit checkpoint and the Console certificate. The passphrase is NOT stored anywhere.
    bool createBackup(const std::string& outPath, const std::string& passphrase, std::string* err);
    // Restore replaces ALL current data. Needs the current admin password and the admin password that was valid when the backup was made (it opens the restored database).
    // Everything is checked in a staging folder first (decryption tag, database opens, audit chain + checkpoint verify); the current data is moved to pre-restore-<time>/ and the admin is signed out.
    bool restoreBackup(const std::string& inPath, const std::string& passphrase, const std::string& currentPassword, const std::string& passwordAtBackup, std::string* err);

    std::string company() const { return company_; }
    std::string username() const { return username_; }
    std::string email() const { return email_; }
    int backupCodesLeft() const;
    AuditLog* audit() { return audit_.get(); }
    Database& db() { return db_; }
    std::string dbPath() const { return dir_ + "/cyberchowki.db"; }
private:
    std::string path(const char* name) const { return dir_ + "/" + name; }
    bool unlock(const std::string& password, std::string& masterOut);   // derive key and open DB
    bool consumeBackupCode(const std::string& code);
    void flushPendingFailures();
    void finishLogin(const char* how);
    bool effectiveSender(SmtpConfig& cfg) const;                    // the project sender file only
    bool applyPasswordChange(ChangeResult* out);
    bool applyRename(ChangeResult* out); bool applyEmail(ChangeResult* out); bool applyRegenerate(ChangeResult* out, bool migration); void reconcileWraps();
    struct Forgot { bool active = false, real = false, codeOk = false, recoveryOk = false, ended = false; int fails = 0; std::string master; };
    void endForgot(const char* why);
    struct Pending { int kind = 0; std::string current, nextPw, nextName, nextEmail, master; };     // kind 4 = regenerate recovery codes, 5 = forgot password (master = the unwrapped key)      // 1 = password, 2 = admin name, 3 = admin e-mail; held in memory only and wiped when done
    std::string senderDir_ = cc::senderDir(), failPoint_, lastSendError_; bool dev_ = true; Pending pend_; CodeSession change_{[] { return (long long)time(nullptr); }}, forgotCode_{[] { return (long long)time(nullptr); }}; Forgot forgot_; std::unique_ptr<Lockout> forgotLock_;
    std::string dir_; KdfParams kdf_, kdfBackup_; Clock clock_; Mailer mailer_; std::string otpError_;
    std::function<void(const std::string&, const std::string&)> sink_;
    Database db_; std::unique_ptr<AuditLog> audit_; std::unique_ptr<Lockout> lockout_; std::unique_ptr<AccountGuard> guard_; std::string pendingUnlock_; OtpManager otp_;
    std::string master_, hmacKey_, company_, username_, email_; bool authed_ = false, pwOk_ = false;
};
}
