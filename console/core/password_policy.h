#pragma once
// Password strength rules (SPEC 5.1). Pure logic, no GUI. The wizard shows each rule as a checklist.
#include <string>
#include <vector>
namespace cc {
struct PasswordRule { std::string label; bool ok; };
struct PasswordReport {
    std::vector<PasswordRule> rules;
    bool ok() const { for (const auto& r : rules) if (!r.ok) return false; return !rules.empty(); }
};
// username may be empty (then the "must not contain username" rule passes).
// current: the password being replaced ("" when there is none); then a "Different from the current password" rule is added.
// NEXT_TASK_16: ONE policy for registration, Change password and Forgot password: 12 or more characters, upper, lower, number, symbol, no spaces, not containing the admin name.
PasswordReport checkPassword(const std::string& password, const std::string& username, const std::string& current = "");
bool passwordAcceptable(const std::string& password, const std::string& username, const std::string& current = "");   // the single yes/no every flow asks
int passwordStrength(const std::string& password);                                                                      // 0 to 4, for the strength bar
bool isPlausibleEmail(const std::string& email);
}
