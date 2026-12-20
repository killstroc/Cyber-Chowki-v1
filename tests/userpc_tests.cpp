// Tests of the user-PC bundle lookup order (NEXT_TASK_28): CYBERCHOWKI_USERPC_DIR, next to the binary, the installed share folder, then the dev tree.
#include "enroll_service.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
using namespace cc;
static int fails = 0, total = 0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static void put(const std::string& dir, const std::string& name, const std::string& body) { mkdir(dir.c_str(), 0755); std::ofstream(dir + "/" + name) << body; }
static void bundle(const std::string& dir, const std::string& tag) { put(dir, "cyberchowki-agent", "agent-" + tag); put(dir, "cyberchowki-helper", "helper-" + tag); put(dir, "setup-user-pc.sh", "setup-" + tag); }
int main() {
    char tmpl[] = "/tmp/cc_userpc_XXXXXX"; const std::string root = mkdtemp(tmpl);
    const std::string env = root + "/env", app = root + "/app", share = root + "/share", dev = root + "/dev";
    // order of the folder list
    { auto f = userpcFolders(env.c_str(), app, share, dev); CHECK(f.size() == 5 && f[0] == env && f[1] == app && f[2] == share && f[3] == app + "/.." && f[4] == dev); }
    { auto f = userpcFolders(nullptr, app, share, dev); CHECK(f.size() == 4 && f[0] == app && f[1] == share); }
    { auto f = userpcFolders("", app, share, ""); CHECK(f.size() == 2 && f[0] == app && f[1] == share); }       // packaged build: no dev tree
    // which bundle wins
    mkdir(dev.c_str(), 0755); bundle(dev + "/userpc", "dev");
    EnrollAssets a; std::string err;
    { AssetLoader l = defaultEnrollAssets(userpcFolders(env.c_str(), app, share, dev)); CHECK(l(a, &err) && a.agent == "agent-dev" && a.helper == "helper-dev" && a.setup == "setup-dev"); }
    bundle(share, "share");
    { AssetLoader l = defaultEnrollAssets(userpcFolders(env.c_str(), app, share, dev)); CHECK(l(a, &err) && a.agent == "agent-share"); }
    bundle(app, "app");
    { AssetLoader l = defaultEnrollAssets(userpcFolders(env.c_str(), app, share, dev)); CHECK(l(a, &err) && a.agent == "agent-app" && a.setup == "setup-app"); }
    bundle(env, "env");
    { AssetLoader l = defaultEnrollAssets(userpcFolders(env.c_str(), app, share, dev)); CHECK(l(a, &err) && a.agent == "agent-env" && a.helper == "helper-env" && a.setup == "setup-env"); }
    { AssetLoader l = defaultEnrollAssets(userpcFolders(nullptr, app, share, dev)); CHECK(l(a, &err) && a.agent == "agent-app"); }               // env not set
    { AssetLoader l = defaultEnrollAssets(userpcFolders((root + "/nothing").c_str(), root + "/x", root + "/y", "")); CHECK(!l(a, &err) && !err.empty()); }
    printf("userpc_tests: %d checks, %d failed\n", total, fails);
    std::string cmd = "rm -rf " + root; (void)!system(cmd.c_str());
    return fails ? 1 : 0;
}
