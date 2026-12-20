#include "pc_admin.h"
#include "ssh_actions.h"
#include <nlohmann/json.hpp>
namespace cc {
const char* const kOlderInstallText = "This PC runs an older install. Press Reconnect to update it.";
// "Timeout connecting to 192.168.100.20": the packets were dropped, the usual sign of a firewall (an unreachable PC says "no route" or "refused" instead).
bool sshTimeoutText(const std::string& m) { std::string l; for (char c : m) l += (char)tolower((unsigned char)c); return l.find("timeout") != std::string::npos || l.find("timed out") != std::string::npos; }
static std::string aclSetMessage(const HelperReply& r) {
    std::string m = "Done: " + r.current + (r.items > 1 ? " (" + std::to_string(r.items) + " items)" : "") + ".";
    if (r.membership == "added") m += " The PC account was added to the group."; else if (r.membership == "already") m += " The PC account was already in the group.";
    if (r.createdGroup) m += " The group was created on the PC.";
    if (!r.note.empty()) m += " " + r.note; return m;
}
SshPlan PcAdmin::plan(long long userId, const std::string& action) {
    SshPlan p; p.action = action; std::string e;
    if (!validateSshAction(action, &e)) { p.error = "Action refused: " + e; return p; }
    UserRow u; if (!org_.users().find(userId, u)) { p.error = "PC not found."; return p; }
    std::string pub; if (!keys_.ensureKey(userId, pub, &e)) { p.error = "Could not create the SSH key: " + e; return p; }
    p.target.ip = u.ip; p.target.privateKey = keys_.privateKey(userId); p.target.pinnedFingerprint = keys_.hostKey(userId);
    p.needHostKey = p.target.pinnedFingerprint.empty(); p.ok = true; return p;
}
bool PcAdmin::pinHostKey(long long userId, const std::string& fp) {
    if (!keys_.pinHostKey(userId, fp)) return false;
    org_.hostKeyPinned(userId, fp); return true;
}
void PcAdmin::forgetHostKey(long long userId) { keys_.clearHostKey(userId); org_.hostKeyForgotten(userId); }

SshOutcome PcAdmin::complete(long long userId, const std::string& action, const SshResult& r) {
    SshOutcome o; o.status = r.status; o.seenFingerprint = r.seenFingerprint;
    std::string kind = action.substr(0, action.find(' '));
    if (r.status == SshStatus::HostKeyMismatch) {
        o.hostKeyMismatch = true; org_.hostKeyMismatch(userId, r.seenFingerprint);
        o.message = "SECURITY WARNING: this PC presented a different SSH host key than the one you confirmed. Nothing was sent and no login was attempted. "
                    "The PC may have been reinstalled, or something is impersonating it. Check it before trusting it again.";
        return o;
    }
    if (r.status == SshStatus::AuthFailed && !keys_.hostKey(userId).empty()) {         // a PC we have connected to before refuses the Console's key: it still has the older install (other account name)
        o.olderInstall = true; o.message = kOlderInstallText; org_.setOlderInstall(userId, true); org_.sshFailed(userId, action, o.message); return o; }
    if (r.ok()) org_.setOlderInstall(userId, false);
    if (!r.ok()) { o.message = std::string(sshStatusText(r.status)) + (r.message.empty() ? "" : ": " + r.message);
        if (r.status == SshStatus::ConnectFailed && sshTimeoutText(r.message)) o.message = "SSH from the Console looks blocked (check the PC's firewall). If ufw is active on the PC, allow the Console: sudo ufw allow from <Console IP> to any port 22 proto tcp, or run the setup script again (Reconnect). Technical detail: " + o.message;
        org_.sshFailed(userId, action, o.message); return o; }
    o.reply = parseHelperReply(r.out);
    if (!o.reply.parsed) { o.message = "The PC's reply could not be read, so nothing was changed on the Console."; org_.sshFailed(userId, action, o.message); return o; }
    if (!o.reply.ok) { o.message = "The PC refused or could not do it: " + o.reply.error; org_.sshFailed(userId, action, o.message); return o; }
    if (r.exitStatus != 0) { o.message = "The helper reported success but exited with an error code; nothing was changed on the Console."; org_.sshFailed(userId, action, o.message); return o; }
    if (o.reply.dryRun) { o.message = "The helper is in dry-run mode: nothing was really changed on the PC."; org_.sshFailed(userId, action, o.message); return o; }
    if (kind == "list_findings") { org_.permissionsChecked(userId, o.reply); o.message = "Checked."; }
    else if (kind == "list_services") {          // NEXT_TASK_26 B1: read-only; the helper returns the raw systemctl output, the Console parses it
        auto j = nlohmann::json::parse(r.out, nullptr, false); if (!j.is_object() || !j.value("ok", false) || !j.contains("units") || !j["units"].is_string() || !j["files"].is_string()) { o.ok = false; o.message = "The PC's service list could not be read."; org_.sshFailed(userId, action, o.message); return o; }
        org_.servicesChecked(userId, j["units"].get<std::string>(), j["files"].get<std::string>()); o.message = "Services read."; }
    else if (kind == "acl-get" || kind == "list-dir") { o.rawJson = r.out; org_.aclRead(userId, action); o.message = "Read."; }                      // read-only: audit entry, no report
    else if (kind == "acl-undo") { org_.aclUndone(userId, action.substr(action.find(' ') + 1), o.reply); o.message = o.reply.note.empty() ? "Undone." : "Undone. " + o.reply.note; }
    else if (kind == "acl-set") { org_.aclChanged(userId, action, o.reply); o.message = aclSetMessage(o.reply); }
    else if (kind == "rollback") { org_.changeRolledBack(userId, action.substr(action.find(' ') + 1), o.reply); o.message = "Undone."; }
    else { org_.changeApplied(userId, action, o.reply); o.message = o.reply.note.empty() ? "Done." : "Done. " + o.reply.note; }
    o.ok = true; return o;
}
SshOutcome PcAdmin::runNow(long long userId, const std::string& action, int timeout) {
    SshPlan p = plan(userId, action);
    if (!p.ok) { SshOutcome o; o.message = p.error; return o; }
    if (p.needHostKey) { SshOutcome o; o.message = "The PC's host key has not been confirmed yet."; return o; }
    return complete(userId, action, sshRun(p.target, action, timeout));
}
}
