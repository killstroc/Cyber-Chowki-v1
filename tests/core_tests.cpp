#include "../core/crypto_util.h"
#include "../core/validation.h"
#include "../core/risk.h"
#include "../core/audit.h"
#include "../core/protocol.h"
#include <sqlite3.h>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
using namespace cc;
static int fails=0,total=0;
#define CHECK(c) do{ total++; if(!(c)){ fails++; printf("FAIL line %d: %s\n",__LINE__,#c);} }while(0)
static sqlite3* openMem(){ sqlite3* d; sqlite3_open(":memory:",&d); return d; }
int main(){
    // crypto vectors
    CHECK(sha256Hex("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hmacSha256Hex("key","The quick brown fox jumps over the lazy dog")=="f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
    CHECK(randomHex(16).size()==32 && randomHex(16)!=randomHex(16));
    // S-10 private IPs
    for(const char* ok: {"10.0.0.5","172.16.0.1","172.31.255.254","192.168.1.20"}) CHECK(isPrivateIPv4(ok));
    for(const char* bad: {"8.8.8.8","127.0.0.1","169.254.1.1","224.0.0.1","172.32.0.1","192.169.1.1","0.0.0.0","192.168.1","192.168.1.256","192.168.01.1","192.168.1.1.1","","abc","192.168.1.1 ","10.0.0.1;ls"}) CHECK(!isPrivateIPv4(bad));
    // SSH grammar
    std::vector<std::string> t; std::string e;
    CHECK(parseSshAction("close_port 23 tcp",t,e));
    CHECK(parseSshAction("list_findings",t,e));
    CHECK(parseSshAction("stop_service vsftpd",t,e));
    CHECK(parseSshAction("set_sshd_option PermitRootLogin no",t,e));
    for(const char* bad: {"close_port 23 tcp; rm -rf /","close_port $(id) tcp","close_port 23 tcp\nls","close_port 22 tcp","close_port 0 tcp","close_port 70000 tcp","close_port 23 icmp","stop_service sshd","rm -rf /","close_port `id` tcp","close_port 23","set_sshd_option PermitRootLogin maybe","set_path_perm /home/a g 777","list_findings extra","close_port 23 tcp|cat",""}) CHECK(!parseSshAction(bad,t,e));
    // regression: a huge port number must be refused, not throw
    CHECK(!parseSshAction("close_port 99999999999999999999 tcp",t,e) && !parseSshAction("open_port 000000000000000000080 tcp",t,e) && !parseSshAction("close_port 65536 tcp",t,e) && parseSshAction("close_port 65535 tcp",t,e));
    // paths
    std::vector<std::string> roots={"/home/sara/Downloads","/tmp"};
    CHECK(isSafePathUnder("/home/sara/Downloads/a.exe",roots));
    CHECK(!isSafePathUnder("/home/sara/Downloads/../.ssh/id",roots));
    CHECK(!isSafePathUnder("/etc/passwd",roots));
    CHECK(!isSafePathUnder("/home/sara/DownloadsEvil/x",roots));
    CHECK(!isSafePathUnder("/tmp/a;rm",roots));
    CHECK(!isSafePathUnder("relative/path",roots));
    // risk: spec Appendix A example (Ali = 48 + 15 + 16 = 79)
    UserRiskInput ali;
    ali.openPorts={{23,"tcp","telnet",Sev::High},{21,"tcp","ftp",Sev::High},{445,"tcp","smb",Sev::Medium},{80,"tcp","http",Sev::Low}};
    // 25+25+10+3 = 63 is NOT the example; build the 48 explicitly: 25+10+10+3
    ali.openPorts={{23,"tcp","telnet",Sev::High},{445,"tcp","smb",Sev::Medium},{8080,"tcp","http-alt",Sev::Medium},{80,"tcp","http",Sev::Low}};
    ali.unresolvedMalware=1; ali.perms={{"/shared world-writable",PermState::Risky},{"sshd root login",PermState::Risky}};
    auto r=computeUserRisk(ali);
    CHECK(r.score==25+10+10+3+15+16); CHECK(r.score==79); CHECK(r.level=="High");
    CHECK(r.factors["TELNET 23"]==25 && r.factors["Malware files"]==15);
    UserRiskInput big; for(int i=0;i<10;i++) big.openPorts.push_back({1000+i,"tcp","x",Sev::High});
    CHECK(computeUserRisk(big).score==100);
    CHECK(levelFor(59)=="Medium"&&levelFor(60)=="High"&&levelFor(29)=="Low"&&levelFor(30)=="Medium");
    UserRiskInput after=ali; after.openPorts.erase(after.openPorts.begin());       // close telnet
    CHECK(computeUserRisk(after).score<r.score);
    CHECK(averageScore({79,21,50})==50.0 && averageScore({})==0.0);
    CHECK(classifyPort(23,"tcp")==Sev::High && classifyPort(22,"tcp")==Sev::Medium && classifyPort(9999,"tcp")==Sev::Low);
    // audit chain
    const char* cp="/tmp/cc_cp_test.txt"; remove(cp);
    {
        sqlite3* db=openMem(); AuditLog log(db,cp,"ckey"); std::string er; CHECK(log.init(&er));
        for(int i=1;i<=6;i++) log.append("admin","action"+std::to_string(i),"detail "+std::to_string(i),"2026-12-08T10:00:0"+std::to_string(i)+"Z");
        CHECK(log.verify().ok()); CHECK(log.verify().total==6);
        // edit entry 3: ONLY entry 3 must fail
        sqlite3_exec(db,"UPDATE audit_log SET details='tampered' WHERE id=3",0,0,0);
        auto v=log.verify(); CHECK(v.badHash==std::vector<long long>{3}); CHECK(v.brokenLinks.empty()); CHECK(!v.truncated);
        sqlite3_exec(db,"UPDATE audit_log SET details='detail 3' WHERE id=3",0,0,0); CHECK(log.verify().ok());
        // delete entry 4 -> link broken at 5
        sqlite3_exec(db,"DELETE FROM audit_log WHERE id=4",0,0,0);
        v=log.verify(); CHECK(v.brokenLinks==std::vector<long long>{5}); CHECK(v.truncated);
        sqlite3_close(db);
    }
    remove(cp);
    {   // truncation of the tail
        sqlite3* db=openMem(); AuditLog log(db,cp,"ckey"); log.init();
        for(int i=1;i<=5;i++) log.append("a","x"+std::to_string(i),"d");
        sqlite3_exec(db,"DELETE FROM audit_log WHERE id>=4",0,0,0);
        auto v=log.verify(); CHECK(v.truncated); CHECK(v.badHash.empty()&&v.brokenLinks.empty()); sqlite3_close(db);
        // attacker rewrites checkpoint without the key
        FILE* f=fopen(cp,"w"); fputs("3|deadbeef|00\n",f); fclose(f);
        CHECK(log.verify().checkpointInvalid);
    }
    remove(cp);
    // protocol: forged, stale, replayed
    {
        ReplayGuard g(60); std::string key=randomHex(32); long long now=1000000;
        std::string m=commandMac(key,91,now,"quarantine_file","/home/a/x");
        CHECK(g.accept(key,91,now,now+1,"quarantine_file","/home/a/x",m));
        CHECK(!g.accept(key,91,now,now+2,"quarantine_file","/home/a/x",m));          // replay
        CHECK(!g.accept(key,92,now,now,"quarantine_file","/home/a/y",m));            // args changed
        CHECK(!g.accept("wrongkey",93,now,now,"isolate","",commandMac("other",93,now,"isolate","")));
        std::string old=commandMac(key,94,now-500,"isolate","");
        CHECK(!g.accept(key,94,now-500,now,"isolate","",old));                       // stale
        CHECK(helloMac(key,"n1","dev")!=helloMac(key,"n2","dev"));
    }
    printf("%d checks, %d failed\n",total,fails); return fails?1:0;
}
