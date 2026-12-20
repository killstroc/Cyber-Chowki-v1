#pragma once
// Short plain-language description and fix recommendation for a port (SPEC 5.4).
#include <string>
namespace cc {
struct PortInfo { std::string description, fix; };
PortInfo describePort(int port, const std::string& proto, const std::string& service);
}
