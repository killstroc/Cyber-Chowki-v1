#pragma once
#include <string>
#include <vector>
#include <map>
namespace cc {
enum class Sev{High,Medium,Low};
enum class PermState{Risky,Warning,Fixed};
struct OpenPort{ int port; std::string proto; std::string service; Sev sev; };
struct PermFinding{ std::string item; PermState state; };
struct ServiceFinding{ std::string name; int points; };          // an active "Not needed, risky" service: High 5, Medium 3, Low 1
struct UserRiskInput{
    std::vector<OpenPort> openPorts;
    int unresolvedMalware=0;
    std::vector<PermFinding> perms;
    std::vector<ServiceFinding> services;
};
struct RiskResult{
    int score=0;                       // capped at 100
    std::string level;                 // High / Medium / Low
    std::map<std::string,int> factors; // e.g. "TELNET 23" -> 25, "Malware files" -> 30
};
Sev classifyPort(int port,const std::string& proto);   // default severity table
int portWeight(Sev s);
std::string levelFor(int score);
RiskResult computeUserRisk(const UserRiskInput& in);
double averageScore(const std::vector<int>& scores);   // group / organization risk
}
