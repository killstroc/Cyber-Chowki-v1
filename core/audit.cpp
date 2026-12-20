#include "audit.h"
#include "crypto_util.h"
#include <sqlite3.h>
#include <fstream>
#include <sstream>
#include <ctime>
#include <sys/stat.h>
namespace cc {
static const char SEP=0x1F;
static const std::string ZERO(64,'0');
std::string auditHash(const std::string& p,const std::string& ts,const std::string& a,const std::string& ac,const std::string& d){
    std::string m=p; m+=SEP; m+=ts; m+=SEP; m+=a; m+=SEP; m+=ac; m+=SEP; m+=d; return sha256Hex(m); }
static std::string nowIso(){ time_t t=time(nullptr); char b[32]; strftime(b,sizeof b,"%Y-%m-%dT%H:%M:%SZ",gmtime(&t)); return b; }
AuditLog::AuditLog(sqlite3* db,std::string p,std::string k):db_(db),cpPath_(std::move(p)),cpKey_(std::move(k)){}
bool AuditLog::init(std::string* err){
    char* e=nullptr;
    int rc=sqlite3_exec(db_,"CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL,prev_hash TEXT NOT NULL,hash TEXT NOT NULL);",nullptr,nullptr,&e);
    if(rc!=SQLITE_OK){ if(err)*err=e?e:"sql"; sqlite3_free(e); return false; }
    return true; }
long long AuditLog::count() const{
    sqlite3_stmt* s; long long n=0;
    if(sqlite3_prepare_v2(db_,"SELECT COUNT(*) FROM audit_log",-1,&s,nullptr)==SQLITE_OK){ if(sqlite3_step(s)==SQLITE_ROW) n=sqlite3_column_int64(s,0); }
    sqlite3_finalize(s); return n; }
std::string AuditLog::lastHash() const{
    sqlite3_stmt* s; std::string h=ZERO;
    if(sqlite3_prepare_v2(db_,"SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1",-1,&s,nullptr)==SQLITE_OK){
        if(sqlite3_step(s)==SQLITE_ROW) h=(const char*)sqlite3_column_text(s,0); }
    sqlite3_finalize(s); return h; }
void AuditLog::writeCheckpoint(long long n,const std::string& last) const{
    std::string body=std::to_string(n)+"|"+last;
    std::string mac=hmacSha256Hex(cpKey_,body);
    std::ofstream f(cpPath_,std::ios::trunc); f<<body<<"|"<<mac<<"\n"; f.close();
    chmod(cpPath_.c_str(),0600); }
long long AuditLog::append(const std::string& actor,const std::string& action,const std::string& details,const std::string& tsIn){
    std::string ts=tsIn.empty()?nowIso():tsIn, prev=lastHash(), h=auditHash(prev,ts,actor,action,details);
    sqlite3_stmt* s;
    if(sqlite3_prepare_v2(db_,"INSERT INTO audit_log(ts,actor,action,details,prev_hash,hash) VALUES(?,?,?,?,?,?)",-1,&s,nullptr)!=SQLITE_OK) return -1;
    sqlite3_bind_text(s,1,ts.c_str(),-1,SQLITE_TRANSIENT); sqlite3_bind_text(s,2,actor.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(s,3,action.c_str(),-1,SQLITE_TRANSIENT); sqlite3_bind_text(s,4,details.c_str(),-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(s,5,prev.c_str(),-1,SQLITE_TRANSIENT); sqlite3_bind_text(s,6,h.c_str(),-1,SQLITE_TRANSIENT);
    int rc=sqlite3_step(s); sqlite3_finalize(s); if(rc!=SQLITE_DONE) return -1;
    long long id=sqlite3_last_insert_rowid(db_); writeCheckpoint(count(),h); return id; }
std::vector<AuditEntry> AuditLog::all() const{
    std::vector<AuditEntry> v; sqlite3_stmt* s;
    if(sqlite3_prepare_v2(db_,"SELECT id,ts,actor,action,details,prev_hash,hash FROM audit_log ORDER BY id",-1,&s,nullptr)==SQLITE_OK){
        while(sqlite3_step(s)==SQLITE_ROW){
            AuditEntry e; e.id=sqlite3_column_int64(s,0);
            auto t=[&](int i){ auto p=sqlite3_column_text(s,i); return std::string(p?(const char*)p:""); };
            e.ts=t(1); e.actor=t(2); e.action=t(3); e.details=t(4); e.prevHash=t(5); e.hash=t(6); v.push_back(e); } }
    sqlite3_finalize(s); return v; }
bool AuditLog::rekey(const std::string& newKey){
    if(!verify().ok()) return false;
    cpKey_=newKey; writeCheckpoint(count(),lastHash()); return true; }
AuditVerify AuditLog::verify() const{
    AuditVerify r; auto es=all(); r.total=(long long)es.size();
    std::string prevStored=ZERO;
    for(const auto& e: es){
        if(e.prevHash!=prevStored) r.brokenLinks.push_back(e.id);
        // recompute from the STORED previous hash, so only an edited entry fails here
        if(auditHash(e.prevHash,e.ts,e.actor,e.action,e.details)!=e.hash) r.badHash.push_back(e.id);
        prevStored=e.hash; }
    std::ifstream f(cpPath_); std::string line; std::getline(f,line);
    if(line.empty()){ if(!es.empty()) r.checkpointInvalid=true; return r; }
    auto p2=line.rfind('|'); auto p1=line.find('|');
    if(p2==std::string::npos||p1==p2){ r.checkpointInvalid=true; return r; }
    std::string body=line.substr(0,p2), mac=line.substr(p2+1);
    if(!constantTimeEq(hmacSha256Hex(cpKey_,body),mac)){ r.checkpointInvalid=true; return r; }
    long long n=std::stoll(body.substr(0,p1)); std::string last=body.substr(p1+1);
    std::string curLast=es.empty()?ZERO:es.back().hash;
    if(n!=(long long)es.size()||last!=curLast) r.truncated=true;
    return r; }
}
