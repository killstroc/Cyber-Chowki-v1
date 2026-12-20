#include "tool_jobs.h"
#include "validation.h"
namespace cc {
static bool checkTarget(const std::string& ip, std::string* err) {
    if (isPrivateIPv4(ip)) return true;
    if (err) *err = "Refused: the target is not a valid private IPv4 address."; return false;       // S-10
}
bool buildNmapJob(const std::string& ip, ToolJob& o, std::string* err) {
    if (!checkTarget(ip, err)) return false;
    // SPEC 5.4 arguments. "--stats-every 2s" only adds progress lines to the XML for the progress bar.
    o = {"nmap", {"-sS", "-sU", "-Pn", "-T4", "--max-retries", "1", "--top-ports", "100", "--stats-every", "2s", "-oX", "-", ip}}; return true;
}
}
