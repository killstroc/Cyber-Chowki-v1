#pragma once
// One Agent connection as a pure state machine (no sockets, no Qt): challenge -> hello|enroll -> heartbeats, alerts, replies.
// The TLS server only feeds it lines and sends back what it returns, so the whole protocol is unit-testable.
#include "agent_service.h"
namespace cc {
class HubSession {
public:
    HubSession(AgentService& svc, std::function<long long()> clock, std::string peerIp) : svc_(svc), clock_(std::move(clock)), peer_(std::move(peerIp)) {}
    std::string begin();                                          // the challenge line to send right after the TLS handshake
    struct Result { std::vector<std::string> out; bool close = false; bool becameOnline = false; bool enrolled = false; CommandDone done; /* done.known: an Agent reply completed a pending command */ };
    Result onLine(const std::string& line);
    bool authenticated() const { return authed_; }
    const std::string& deviceId() const { return device_; }
    long long userId() const { return userId_; }
    long long startedAt() const { return started_; }
private:
    Result refuse(const std::string& why, bool audit = true);
    AgentService& svc_; std::function<long long()> clock_; std::string peer_, nonce_, device_, key_; bool authed_ = false, begun_ = false; long long userId_ = 0, started_ = 0;
};
}
