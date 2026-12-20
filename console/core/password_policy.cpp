#include "password_policy.h"
#include <algorithm>
#include <cctype>
namespace cc {
static std::string lower(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }
// Small built-in list of very common password words (SPEC 5.1).
static const char* COMMON[] = {"password","passw0rd","admin","qwerty","letmein","welcome","iloveyou","monkey",
    "dragon","football","baseball","master","login","abc123","123456","111111","secret","chowki","cyber","kali","root","changeme","trustno1"};
PasswordReport checkPassword(const std::string& pw, const std::string& user, const std::string& current) {
    PasswordReport r;
    bool lo = false, up = false, dg = false, sy = false;
    for (unsigned char c : pw) {
        if (std::islower(c)) lo = true; else if (std::isupper(c)) up = true;
        else if (std::isdigit(c)) dg = true; else if (c > 32 && c < 127) sy = true;
    }
    r.rules.push_back({"At least 12 characters", pw.size() >= 12});
    r.rules.push_back({"A lowercase letter", lo});
    r.rules.push_back({"An uppercase letter", up});
    r.rules.push_back({"A number", dg});
    r.rules.push_back({"A symbol", sy});
    r.rules.push_back({"No spaces", pw.find(' ') == std::string::npos && pw.find('\t') == std::string::npos});
    std::string lp = lower(pw), lu = lower(user);
    r.rules.push_back({"Does not contain the username", lu.empty() || lp.find(lu) == std::string::npos});
    bool common = false;
    for (const char* w : COMMON) if (lp.find(w) != std::string::npos) common = true;
    r.rules.push_back({"Does not contain a common word", !common});
    if (!current.empty()) r.rules.push_back({"Different from the current password", pw != current});
    return r;
}
int passwordStrength(const std::string& pw) {         // 0 to 4: length and variety, for the bar only (the rules decide what is accepted)
    bool lo = false, up = false, dg = false, sy = false; for (unsigned char c : pw) { if (std::islower(c)) lo = true; else if (std::isupper(c)) up = true; else if (std::isdigit(c)) dg = true; else if (c > 32) sy = true; }
    int kinds = lo + up + dg + sy; if (pw.size() < 8) return pw.empty() ? 0 : 1;
    int s = (pw.size() >= 12 ? 1 : 0) + (pw.size() >= 16 ? 1 : 0) + (kinds >= 3 ? 1 : 0) + (kinds == 4 ? 1 : 0); return s < 1 ? 1 : s > 4 ? 4 : s;
}
bool passwordAcceptable(const std::string& pw, const std::string& user, const std::string& current) { return checkPassword(pw, user, current).ok(); }
bool isPlausibleEmail(const std::string& e) {
    if (e.size() < 5 || e.size() > 254) return false;
    auto at = e.find('@');
    if (at == std::string::npos || at == 0 || e.find('@', at + 1) != std::string::npos) return false;
    auto dot = e.find('.', at);
    if (dot == std::string::npos || dot == at + 1 || dot + 1 >= e.size()) return false;
    for (unsigned char c : e) if (c <= 32 || c >= 127) return false;
    return true;
}
}
