#pragma once
// Reads the database and applies the existing cc::computeUserRisk (SPEC section 8). No GUI.
#include "database.h"
#include "risk.h"
#include <map>
#include <string>
#include <vector>
namespace cc {
struct UserRisk { long long userId = 0; std::string name, ip, group; RiskResult risk; int openPorts = 0, alerts = 0, unreported = 0; };   // unreported: open ports that the Agent did not report (cross-check)
struct OrgRisk {
    std::vector<UserRisk> users;
    std::map<std::string, double> groupAvg;
    double orgScore = 0;
    std::map<std::string, int> factors;               // summed over all users: "TELNET 23" -> 25, "Malware files" -> 15 ...
    std::map<std::string, int> breakdown;             // "Open ports", "Malware", "Permissions"
};
OrgRisk computeOrgRisk(Database& db);
struct RiskPoint { std::string ts; double score; };
void recordRiskHistory(Database& db, double score, const std::string& ts);
std::vector<RiskPoint> riskHistory(Database& db, int limit = 60);
}
