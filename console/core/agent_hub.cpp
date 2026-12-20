#include "agent_hub.h"
#include "crypto_util.h"
namespace cc {
using ca::json;
std::string HubSession::begin() { nonce_ = randomHex(16); started_ = clock_(); begun_ = true; return ca::dumpLine(ca::makeChallenge(nonce_)); }
HubSession::Result HubSession::refuse(const std::string& why, bool audit) {
    Result r; r.close = true; if (audit) svc_.authFailed(peer_, why);
    r.out.push_back(ca::dumpLine({{"v", 1}, {"type", "error"}, {"error", "refused"}}));          // never says which check failed
    return r;
}
HubSession::Result HubSession::onLine(const std::string& line) {
    Result r; json m; std::string err;
    if (!begun_) return refuse("no challenge sent", false);
    if (!ca::parseLine(line, m, err)) return authed_ ? r : refuse("malformed first message: " + err);          // an authenticated Agent's garbage is ignored; before that it ends the connection
    auto str = [&](const char* k, size_t max) { return m.contains(k) && m[k].is_string() ? m[k].get<std::string>().substr(0, max) : std::string(); };
    const std::string type = str("type", 32);
    if (!authed_) {
        if (type == "enroll") {
            EnrollResult e = svc_.enroll(str("token", 80), str("host", 64), str("os", 64), peer_);
            if (!e.ok) return refuse("enrollment refused", false);
            r.out.push_back(ca::dumpLine({{"v", 1}, {"type", "enrolled"}, {"device", e.deviceId}, {"key", e.deviceKey}})); r.enrolled = true; r.close = true; return r;      // the Agent reconnects with hello
        }
        if (type != "hello") return refuse("first message was neither hello nor enroll");
        AuthResult a = svc_.authenticate(str("device", 64), nonce_, str("mac", 80));
        if (!a.ok) return refuse("hello rejected (" + a.error + ")");
        authed_ = true; device_ = str("device", 64); userId_ = a.userId; key_ = a.deviceKey;
        svc_.connected(userId_, str("host", 64), str("os", 64), str("agent", 16), peer_); svc_.setAgentListVersion(userId_, str("list", 16)); r.becameOnline = true; return r;
    }
    if (type == "heartbeat") { svc_.heartbeat(userId_); svc_.setAgentListVersion(userId_, str("list", 16)); return r; }
    if (type == "malware_alert") {
        auto o = svc_.onAlert(userId_, m);
        if (o.ok) r.out.push_back(ca::dumpLine(ca::makeAck(o.alertId, key_)));                      // acknowledged only when stored: the Agent keeps it queued otherwise
        return r;
    }
    if (m.contains("id") && m.contains("ok")) { r.done = svc_.complete(device_, m); return r; }
    return r;                                                                                        // unknown type from an authenticated Agent: ignored
}
}
