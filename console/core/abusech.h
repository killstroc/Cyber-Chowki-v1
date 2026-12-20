#pragma once
// Requests to the two abuse.ch services (NEXT_TASK_7 step 1). Both need the admin's own FREE Auth-Key (https://auth.abuse.ch/): since 21 Oct 2026 the open file exports
// answer "410 Gone". Verified against the live documentation on 2026-12-12 (https://bazaar.abuse.ch/api/ and https://threatfox.abuse.ch/api/); NOT tested with a real key.
#include "http_fetch.h"
#include <string>
namespace cc {
bool validAuthKey(const std::string& k);                                  // plausible key shape only: 16..128 characters of letters, digits, _ . -
// MalwareBazaar: POST https://mb-api.abuse.ch/api/v1/  header "Auth-Key"  form: query=get_file_type&file_type=elf&limit=<=1000
HttpRequest malwareBazaarRequest(const std::string& authKey, int limit = 1000);
// ThreatFox: POST https://threatfox-api.abuse.ch/api/v1/  header "Auth-Key"  JSON {"query":"get_iocs","days":1..7}
HttpRequest threatFoxRequest(const std::string& authKey, int days = 7);
// Plain-language text for a failed request ("abuse.ch did not accept the Auth-Key ...").
std::string describeFetchFailure(const HttpResult& r, const std::string& service);
}
