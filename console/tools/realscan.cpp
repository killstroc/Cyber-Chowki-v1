// Developer tool: runs the REAL pipeline (ToolRunner -> nmap -> parser -> OrgService -> risk -> audit) against ONE
// registered private-IP machine of the team, in a throw-away data directory. Usage: cc_realscan <data-dir> <private-ip> [name]
#include "auth_service.h"
#include "org_service.h"
#include "tool_runner.h"
#include "tool_jobs.h"
#include "nmap_parser.h"
#include "port_info.h"
#include <QCoreApplication>
#include <cstdio>
#include <ctime>
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    if (argc < 3) { fprintf(stderr, "usage: cc_realscan <data-dir> <private-ip> [name]\n"); return 2; }
    std::string dir = argv[1], ip = argv[2], name = argc > 3 ? argv[3] : "test-pc", otp;
    auto clock = [] { return (long long)time(nullptr); };
    cc::AuthService auth(dir, cc::fastTestKdf(), clock, [&](const std::string&, const std::string& o) { otp = o; });
    if (!auth.isSetUp()) { cc::SetupInput in; in.company = "Real scan test"; in.username = "admin"; in.email = "a@test.pk"; in.password = in.confirm = "t7#Vq9!kLm2z"; in.maxUsers = 10; if (!auth.setup(in).ok) return 1; }
    if (auth.loginPassword("t7#Vq9!kLm2z").status != cc::LoginStatus::PasswordOk) return 1; auth.issueOtp(); if (auth.verifyOtp(otp) != cc::MfaStatus::Ok) return 1;
    cc::OrgService org(auth.db(), *auth.audit(), clock, "admin");
    long long id = 0; for (auto& u : org.users().all()) if (u.ip == ip) id = u.id;
    if (!id) { auto r = org.addUser(name, ip, "IT"); if (!r.ok) { printf("REFUSED: %s\n", r.error.c_str()); return 3; } id = r.id; }
    cc::ToolJob job; std::string err; if (!cc::buildNmapJob(ip, job, &err)) { printf("REFUSED: %s\n", err.c_str()); return 3; }
    printf("command: %s", job.program.c_str()); for (auto& a : job.args) printf(" %s", a.c_str()); printf("\n"); fflush(stdout);
    cc::ToolRunner runner; double before = org.risk().orgScore; org.scanStarted(id);
    QObject::connect(&runner, &cc::ToolRunner::outputChunk, [](const QString& so) { static int last = -2; int p = (int)cc::nmapProgressPercent(so); if (p != last) { last = p; printf("progress: %s %d%%\n", cc::nmapProgressTask(so).toStdString().c_str(), p); fflush(stdout); } });
    int rc = 0;
    QObject::connect(&runner, &cc::ToolRunner::finished, [&](int code, bool cr, bool ca, bool to, const QString& out, const QString& e) {
        cc::ScanResult r; std::string why;
        if (!cc::interpretNmapRun(code, cr, ca, to, out, e, r, why)) { org.scanFailed(id, why, ca); printf("SCAN FAILED: %s\n", why.c_str()); rc = 4; }
        else {
            org.scanFinished(id, r.ports); printf("host state: %s, %zu ports listed (+%d closed, +%d filtered collapsed)\n", r.hostState.c_str(), r.ports.size(), r.extraClosed, r.extraFiltered);
            for (auto& p : org.users().ports(id)) { auto i = cc::describePort(p.port, p.proto, p.service); printf("  %s/%-5d %-14s %-13s %-6s %s\n", p.proto.c_str(), p.port, p.service.c_str(), p.state.c_str(), p.severity.c_str(), i.description.c_str()); }
            printf("summary: %s\n", cc::summarizeScan(r).c_str()); printf("org risk: %.1f -> %.1f\n", before, org.risk().orgScore);
        }
        QCoreApplication::quit(); });
    runner.start(job, 900); app.exec();
    printf("audit entries: %zu, chain verifies: %s, reports: %zu\n", auth.audit()->all().size(), auth.audit()->verify().ok() ? "yes" : "NO", org.reports().size());
    auth.logout(); return rc;
}
