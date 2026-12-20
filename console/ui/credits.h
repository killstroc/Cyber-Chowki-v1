#pragma once
#include <string>
// The only place where the author and group names are written. Used by the login dialog (credit lines) and the Developer page.
// The group line must appear on the login page only; the Developer page names the group in its own closing paragraph (kDeveloperClosing).
namespace credits {
constexpr const char* kLoginDevelopedBy = "Developed by Ahmad Abdullah";
constexpr const char* kLoginGroupLine = "Group: Hamza Naveed | Yahya Salman | Abdul Raffay";
constexpr const char* kDeveloperName = "Ahmad Abdullah";   // == kTeam[0].name
// The four names as the sign-in screens show them (short form, this order). The only other place they are written is the table below.
constexpr const char* kShortNames[4] = {"Ahmad Abdullah", "Yahya Salman", "Hamza Naveed", "Abdul Raffay"};
struct TeamMember { const char* name; const char* roll; };
// THE team table: shown on the Developer page, in this order. (The short login line above is separate on purpose.)
constexpr TeamMember kTeam[4] = {{"Ahmad Abdullah", "2603686"}, {"Muhammad Yahya Salman", "2603578"}, {"Muhammad Hamza Naveed", "2603614"}, {"Abdul Raffay Ali", "2603566"}};
// Closing line of the Developer page: the three other members, written with their full names from kTeam.
inline std::string developerClosing() { return std::string("This project was built as a team. ") + kTeam[2].name + ", " + kTeam[1].name + " and " + kTeam[3].name + " were part of the group too."; }
}
