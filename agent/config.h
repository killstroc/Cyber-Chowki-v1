#pragma once
// agent.conf (JSON, 0600) and device.json (device id + key, 0600 in the state folder).
#include "agent_core.h"
namespace ca {
bool loadAgentConfig(const std::string& confPath, AgentConfig& out, std::string* err);       // reads conf + <state_dir>/device.json (device may be missing before enrollment)
bool saveAgentConfig(const std::string& confPath, const AgentConfig& c, std::string* err);   // writes conf (no secrets in it)
bool saveDevice(const AgentConfig& c, std::string* err);
bool parseConsoleAddress(const std::string& s, std::string& ip, int& port);                   // "192.168.100.10:8443" (private IPv4 only)
bool validFingerprint(const std::string& f);                                                  // 32 colon-separated hex bytes
}
