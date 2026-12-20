#pragma once
// Builds the argument LIST for the Nmap scan (S-9). The builder validates the target first, so an invalid or public
// address never reaches QProcess. Pure function, unit tested.
#include <string>
#include <vector>
namespace cc {
struct ToolJob { std::string program; std::vector<std::string> args; };
bool buildNmapJob(const std::string& ip, ToolJob& out, std::string* err);
}
