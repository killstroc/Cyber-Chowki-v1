#include "abusech.h"
#include <algorithm>
namespace cc {
bool validAuthKey(const std::string& k) { if (k.size() < 16 || k.size() > 128) return false; for (unsigned char c : k) if (!(isalnum(c) || c == '_' || c == '.' || c == '-')) return false; return true; }
HttpRequest malwareBazaarRequest(const std::string& key, int limit) {
    HttpRequest r; r.url = "https://mb-api.abuse.ch/api/v1/"; r.post = true; r.body = "query=get_file_type&file_type=elf&limit=" + std::to_string(std::max(1, std::min(limit, 1000)));
    r.headers = {"Auth-Key: " + key, "Content-Type: application/x-www-form-urlencoded"}; r.secret = key; return r;
}
HttpRequest threatFoxRequest(const std::string& key, int days) {
    HttpRequest r; r.url = "https://threatfox-api.abuse.ch/api/v1/"; r.post = true; r.body = "{\"query\":\"get_iocs\",\"days\":" + std::to_string(std::max(1, std::min(days, 7))) + "}";
    r.headers = {"Auth-Key: " + key, "Content-Type: application/json"}; r.secret = key; return r;
}
std::string describeFetchFailure(const HttpResult& r, const std::string& service) {
    if (r.tooLarge) return service + " sent more data than the 20 MB limit, so the answer was refused.";
    if (r.timedOut) return "Could not reach " + service + " in time. Check the internet connection and try again.";
    if (r.unreachable) return "Could not reach " + service + ". Check the internet connection and try again.";
    if (r.status == 401 || r.status == 403) return service + " did not accept the Auth-Key. Check that you pasted the whole key from https://auth.abuse.ch/.";
    if (r.status == 410) return service + " says this address is gone. The Console may need an update.";
    if (r.status == 429) return service + " says there were too many requests. Wait a while and try again.";
    if (r.status >= 500) return service + " has a problem on its side (HTTP " + std::to_string(r.status) + "). Try again later.";
    if (r.status >= 400) return service + " refused the request (HTTP " + std::to_string(r.status) + ").";
    return r.error.empty() ? "The download failed." : r.error;
}
}
