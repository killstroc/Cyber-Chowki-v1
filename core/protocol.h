#pragma once
#include <string>
#include <map>
namespace cc {
// Console->Agent command authentication (spec 7.2): mac = HMAC-SHA256(deviceKey, id|ts|cmd|args)
std::string commandMac(const std::string& deviceKey,long long id,long long ts,const std::string& cmd,const std::string& argsCanonical);
// Agent->Console hello proof: HMAC(deviceKey, nonce||deviceId)
std::string helloMac(const std::string& deviceKey,const std::string& nonce,const std::string& deviceId);
class ReplayGuard{
public:
    explicit ReplayGuard(long long maxSkewSeconds=60):skew_(maxSkewSeconds){}
    // true only if mac correct, timestamp fresh and id never seen before
    bool accept(const std::string& deviceKey,long long id,long long ts,long long nowTs,const std::string& cmd,const std::string& args,const std::string& mac);
private:
    long long skew_; std::map<long long,long long> seen_;
};
}
