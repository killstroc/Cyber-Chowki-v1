#include "risk.h"
#include <algorithm>
#include <set>
namespace cc {
int portWeight(Sev s){ return s==Sev::High?25:(s==Sev::Medium?10:3); }
std::string levelFor(int sc){ return sc>=60?"High":(sc>=30?"Medium":"Low"); }
Sev classifyPort(int port,const std::string& proto){
    static const std::set<int> high={21,23,69,135,137,138,139,445,512,513,514,1433,3306,3389,5900,5432,6379,27017};
    static const std::set<int> med={22,25,53,110,111,143,161,389,5353,8080,8443};
    if(proto=="udp"&&(port==69||port==161||port==137||port==138)) return Sev::High;
    if(high.count(port)) return Sev::High;
    if(med.count(port)) return Sev::Medium;
    return Sev::Low;
}
RiskResult computeUserRisk(const UserRiskInput& in){
    RiskResult r; int raw=0;
    for(const auto& p: in.openPorts){
        int w=portWeight(p.sev); raw+=w;
        std::string name=p.service; std::transform(name.begin(),name.end(),name.begin(),::toupper);
        r.factors[(name.empty()?std::string("PORT"):name)+" "+std::to_string(p.port)]+=w;
    }
    if(in.unresolvedMalware>0){
        int w=15*in.unresolvedMalware; raw+=w; r.factors["Malware files"]+=w;
    }
    for(const auto& f: in.perms){
        int w=f.state==PermState::Risky?8:(f.state==PermState::Warning?3:0);
        if(w){ raw+=w; r.factors[f.item]+=w; }
    }
    for(const auto& sv: in.services){ if(sv.points>0){ raw+=sv.points; r.factors[sv.name]+=sv.points; } }
    r.score=std::min(raw,100); r.level=levelFor(r.score); return r;
}
double averageScore(const std::vector<int>& s){
    if(s.empty()) return 0;
    double t=0; for(int v: s) t+=v;
    return t/s.size();
}
}
