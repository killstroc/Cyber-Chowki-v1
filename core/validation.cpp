#include "validation.h"
#include <cstring>
#include <cctype>
#include <cctype>
#include <set>
#include <sstream>
namespace cc {
bool isPrivateIPv4(const std::string& ip){
    int part[4]; int n=0; size_t i=0;
    while(n<4){
        if(i>=ip.size()||!isdigit((unsigned char)ip[i])) return false;
        size_t st=i; int v=0;
        while(i<ip.size()&&isdigit((unsigned char)ip[i])){ v=v*10+(ip[i]-'0'); if(v>255) return false; i++; }
        if(i-st>1 && ip[st]=='0') return false;            // no leading zeros (avoids octal tricks)
        part[n++]=v;
        if(n<4){ if(i>=ip.size()||ip[i]!='.') return false; i++; }
    }
    if(i!=ip.size()) return false;
    if(part[0]==10) return true;
    if(part[0]==172&&part[1]>=16&&part[1]<=31) return true;
    if(part[0]==192&&part[1]==168) return true;
    return false;
}
bool isValidPort(int p){ return p>=1&&p<=65535; }
bool isValidProto(const std::string& p){ return p=="tcp"||p=="udp"; }

static bool safeToken(const std::string& t){
    if(t.empty()||t.size()>128) return false;
    for(unsigned char c: t){
        if(!(isalnum(c)||c=='_'||c=='-'||c=='.'||c=='/'||c==':'||c=='@')) return false;
    }
    return true;
}
bool isValidServiceUnit(const std::string& u){          // ^[a-zA-Z0-9@._-]+\.service$
    static const std::string suf=".service"; if(u.size()<=suf.size()||u.size()>128||u.compare(u.size()-suf.size(),suf.size(),suf)!=0) return false;
    for(unsigned char c: u) if(!(isalnum(c)||c=='@'||c=='.'||c=='_'||c=='-')) return false; return true;
}
bool isProtectedUnit(const std::string& unit){          // the Console never stops these, whatever the knowledge table says (the helper checks the same list)
    std::string n=unit; if(n.size()>8&&n.compare(n.size()-8,8,".service")==0) n.resize(n.size()-8);
    auto pre=[&](const char* p){ return n.compare(0,strlen(p),p)==0; };
    if(n=="ssh"||n=="sshd"||n=="polkit"||n=="ufw"||n=="nftables"||n=="lightdm"||n=="gdm"||n=="gdm3"||n=="sddm") return true;
    return pre("cyberchowki-")||pre("cyberchoki-")||pre("NetworkManager")||pre("dbus")||pre("systemd-")||pre("getty")||pre("serial-getty")||pre("user@")||pre("user-runtime-dir@")||pre("udev")||pre("polkit")||pre("ssh@");
}
bool parseSshAction(const std::string& line,std::vector<std::string>& tokens,std::string& err){
    tokens.clear();
    if(line.empty()||line.size()>512){ err="bad length"; return false; }
    std::istringstream ss(line); std::string t;
    while(ss>>t){ if(!safeToken(t)){ err="illegal characters"; return false; } tokens.push_back(t); }
    // reject anything that contained characters ss would silently treat as whitespace other than ' '
    for(unsigned char c: line) if(c!=' '&&!safeToken(std::string(1,(char)c))){ err="illegal characters"; return false; }
    if(tokens.empty()){ err="empty"; return false; }
    static const std::set<std::string> acts={"list_findings","close_port","open_port","stop_service","start_service","set_sshd_option","set_path_perm","rollback","list_services","stop_unit","start_unit"};
    const std::string& a=tokens[0];
    if(!acts.count(a)){ err="unknown action"; return false; }
    auto need=[&](size_t n){ if(tokens.size()!=n){ err="wrong argument count"; return false; } return true; };
    if(a=="list_findings"||a=="list_services") return need(1);
    if(a=="stop_unit"||a=="start_unit"){          // NEXT_TASK_26 B4: any listed service unit except the protected ones; only a plain unit name, never a shell fragment
        if(!need(2)) return false;
        if(!isValidServiceUnit(tokens[1])){ err="bad service name"; return false; }
        if(isProtectedUnit(tokens[1])){ err="this service is protected"; return false; } return true; }
    if(a=="close_port"||a=="open_port"){
        if(!need(3)) return false;
        if(tokens[1].size()>5){ err="bad port"; return false; }   // also stops std::stoi from throwing on huge numbers
        for(char c: tokens[1]) if(!isdigit((unsigned char)c)){ err="bad port"; return false; }
        int p=std::stoi(tokens[1]);
        if(!isValidPort(p)||p==22){ err="port refused"; return false; }
        if(!isValidProto(tokens[2])){ err="bad proto"; return false; }
        return true; }
    if(a=="stop_service"||a=="start_service"){
        if(!need(2)) return false;
        static const std::set<std::string> svc={"telnet.socket","vsftpd","smbd","nmbd"};
        if(!svc.count(tokens[1])){ err="service not allowed"; return false; } return true; }
    if(a=="set_sshd_option"){
        if(!need(3)) return false;
        static const std::set<std::string> k={"PermitRootLogin","PasswordAuthentication","X11Forwarding"};
        if(!k.count(tokens[1])||(tokens[2]!="yes"&&tokens[2]!="no")){ err="option not allowed"; return false; } return true; }
    if(a=="set_path_perm"){
        if(!need(4)) return false;
        static const std::set<std::string> modes={"700","750","770","640","600"};
        if(!modes.count(tokens[3])){ err="mode not allowed"; return false; }
        return true; }      // path/group are validated again on the user PC against its allow-list
    if(a=="rollback") return need(2);
    return false;
}
bool isSafePathUnder(const std::string& path,const std::vector<std::string>& roots){
    if(path.empty()||path[0]!='/'||path.size()>4096) return false;
    for(unsigned char c: path) if(c==0||c<32||c==';'||c=='|'||c=='&'||c=='`'||c=='$'||c=='<'||c=='>'||c=='\\') return false;
    if(path.find("/../")!=std::string::npos||(path.size()>=3&&path.compare(path.size()-3,3,"/..")==0)) return false;
    for(const auto& r: roots){
        std::string root=r; if(!root.empty()&&root.back()=='/') root.pop_back();
        if(path==root||(path.size()>root.size()&&path.compare(0,root.size(),root)==0&&path[root.size()]=='/')) return true;
    }
    return false;
}
}
