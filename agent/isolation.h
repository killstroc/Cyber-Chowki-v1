#pragma once
// Isolation (SPEC 7.5, S-13): nftables rules that leave only loopback, established traffic, the Console IP + TLS port,
// and SSH from the Console. The rules ALWAYS auto-revert (fail-open) unless keep_isolated keeps arriving.
// Table name is "cyberchowki_isolate" (NOT "cyberchowki": the SSH helper owns that table and rewrites it on every change).
#include <string>
namespace ca {
extern const char* const kIsolationTable;
// Returns the nft script, or "" (and err) if the arguments are not safe: console must be a private IPv4, port 1..65535.
std::string isolationRuleset(const std::string& consoleIp, int consolePort, std::string* err = nullptr);
std::string isolationDeleteScript();
// Pure state machine so the timing is testable without a clock or a firewall.
class IsolationState {
public:
    void start(long long now, long long revertAfter) { active_ = true; lastKeep_ = now; revertAfter_ = revertAfter; }
    void keep(long long now) { if (active_) lastKeep_ = now; }
    void stop() { active_ = false; }
    bool active() const { return active_; }
    bool shouldRevert(long long now) const { return active_ && (now < lastKeep_ || now - lastKeep_ >= revertAfter_); }   // a clock that jumped backwards also reverts
    long long revertAfter() const { return revertAfter_; } long long lastKeep() const { return lastKeep_; }
    long long remaining(long long now) const { return active_ ? revertAfter_ - (now - lastKeep_) : 0; }
    void restore(bool active, long long lastKeep, long long revertAfter) { active_ = active; lastKeep_ = lastKeep; revertAfter_ = revertAfter; }
private:
    bool active_ = false; long long lastKeep_ = 0, revertAfter_ = 900;
};
}
