#pragma once
// NEXT_TASK_26 Part B: the services of a user PC. Parses the read-only `systemctl` output the helper returns, adds what each service is for (the embedded
// knowledge table console/data/services_knowledge.json) and says whether it is needed, how risky it is and what to do.
#include <string>
#include <vector>
namespace cc {
extern const char* const kServicesKnowledgeJson;
struct ServiceRow {
    std::string unit, load, active, sub, enabled, description;       // from systemd: active = active/inactive/failed, sub = running/exited/dead...
    std::string stateText;                                           // Running / Exited / Failed / Inactive
    std::string what, needed, severity, fix; bool known = false, isProtected = false;
    bool runningNow() const { return stateText == "Running"; }
    bool riskyAndActive() const { return needed == "Not needed, risky" && (active == "active" || active == "activating"); }
};
// units: output of `systemctl list-units --type=service --all --no-legend --plain`; files: output of `systemctl list-unit-files --type=service --no-legend`.
std::vector<ServiceRow> parseServices(const std::string& unitsText, const std::string& filesText, const std::string& knowledgeJson = kServicesKnowledgeJson);
std::string serviceStateText(const std::string& active, const std::string& sub);
// the default view: running or enabled; showAll adds disabled and inactive ones
std::vector<ServiceRow> visibleServices(const std::vector<ServiceRow>& all, bool showAll);
struct ServiceSummary { int running = 0, needAttention = 0, unknown = 0; };
ServiceSummary summarizeServices(const std::vector<ServiceRow>& rows);
int serviceRiskPoints(const ServiceRow& r);                          // High 5, Medium 3, Low 1: only for an active "Not needed, risky" service
}
