#include "protocol.h"
#include "crypto_util.h"
namespace cc {
std::string commandMac(const std::string& k,long long id,long long ts,const std::string& cmd,const std::string& args){
    return hmacSha256Hex(k,std::to_string(id)+"\x1f"+std::to_string(ts)+"\x1f"+cmd+"\x1f"+args); }
std::string helloMac(const std::string& k,const std::string& nonce,const std::string& dev){ return hmacSha256Hex(k,nonce+"\x1f"+dev); }
bool ReplayGuard::accept(const std::string& k,long long id,long long ts,long long now,const std::string& cmd,const std::string& args,const std::string& mac){
    long long d=now>ts?now-ts:ts-now; if(d>skew_) return false;
    if(!constantTimeEq(commandMac(k,id,ts,cmd,args),mac)) return false;
    if(seen_.count(id)) return false;
    seen_[id]=ts;
    for(auto it=seen_.begin();it!=seen_.end();) { if(now-it->second>skew_*2) it=seen_.erase(it); else ++it; }
    return true; }
}
