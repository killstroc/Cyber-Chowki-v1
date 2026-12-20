#pragma once
#include <string>
#include <ctime>
namespace cc {
// ISO-8601 UTC, fixed width, so string comparison orders times correctly.

inline std::string isoTime(long long t) { time_t tt = (time_t)t; char b[32]; strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", gmtime(&tt)); return b; }
inline long long parseIsoTime(const std::string& s) {   // "YYYY-MM-DDTHH:MM:SSZ" (UTC) -> unix time, 0 if malformed
    struct tm t{}; if (s.size() != 20 || !strptime(s.c_str(), "%Y-%m-%dT%H:%M:%SZ", &t)) return 0; return (long long)timegm(&t); }
}
