// Dev tool: creates an organization in a data directory without the GUI (for reproducing bugs and for tests with prepared databases).
//   cc_mkdb <data-dir> <company> <username> <password> [users=N] [agents]
// Prints the 8 backup codes. Uses the same AuthService as the Console. NOT shipped to users.
#include "auth_service.h"
#include "org_service.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
int main(int argc, char** argv) {
    if (argc < 5) { fprintf(stderr, "usage: cc_mkdb <data-dir> <company> <username> <password> [users=N]\n"); return 2; }
    std::string otp; cc::AuthService a(argv[1], cc::defaultKdf(), [] { return (long long)time(nullptr); }, [&](const std::string&, const std::string& o) { otp = o; });
    cc::SetupInput in; in.company = argv[2]; in.username = argv[3]; in.email = "admin@example.pk"; in.password = in.confirm = argv[4]; in.maxUsers = 10;
    auto r = a.setup(in); if (!r.ok) { fprintf(stderr, "setup failed: %s\n", r.error.c_str()); return 1; }
    int n = 0; for (int i = 5; i < argc; i++) if (!strncmp(argv[i], "users=", 6)) n = atoi(argv[i] + 6);
    if (n > 0) { if (a.loginPassword(argv[4]).status != cc::LoginStatus::PasswordOk) return 1; a.issueOtp(); if (a.verifyOtp(otp) != cc::MfaStatus::Ok) return 1;
        cc::OrgService org(a.db(), *a.audit(), [] { return (long long)time(nullptr); }, argv[3]); const char* g[] = {"IT", "HR", "Finance"};
        for (int i = 0; i < n; i++) if (!org.addUser("User" + std::to_string(i + 1), "192.168.100." + std::to_string(20 + i), g[i % 3]).ok) { fprintf(stderr, "addUser failed\n"); return 1; } a.logout(); }
    for (auto& c : r.backupCodes) printf("%s\n", c.c_str()); return 0;
}
