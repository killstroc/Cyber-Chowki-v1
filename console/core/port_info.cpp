#include "port_info.h"
#include <map>
namespace cc {
PortInfo describePort(int port, const std::string& proto, const std::string& service) {
    static const std::map<int, PortInfo> T = {
        {21, {"FTP sends passwords and files unencrypted.", "Stop the FTP service or replace it with SFTP."}},
        {22, {"SSH remote login (encrypted).", "Keep it key-only and allow it only from the Console."}},
        {23, {"Telnet sends everything, including passwords, in clear text.", "Stop and disable telnet; use SSH."}},
        {25, {"SMTP mail server.", "Close it unless this PC really relays mail."}},
        {53, {"DNS service.", "Close it unless this PC is meant to be a DNS server."}},
        {69, {"TFTP has no authentication.", "Stop the TFTP service."}},
        {80, {"Unencrypted web server.", "Redirect to HTTPS or stop the server if unused."}},
        {110, {"POP3 mail, unencrypted.", "Use the encrypted variant or stop it."}},
        {111, {"RPC portmapper exposes service details.", "Stop rpcbind if NFS is not needed."}},
        {135, {"Windows RPC endpoint mapper.", "Block it with the firewall."}},
        {139, {"NetBIOS session service.", "Block it with the firewall."}},
        {143, {"IMAP mail, unencrypted.", "Use the encrypted variant or stop it."}},
        {161, {"SNMP can leak system information.", "Disable SNMP or use v3 with strong credentials."}},
        {443, {"HTTPS web server.", "Keep the certificate and software up to date."}},
        {445, {"SMB file sharing, a common attack target.", "Block it unless file sharing is needed; keep it patched."}},
        {512, {"rexec remote execution, unencrypted.", "Remove the r-services."}},
        {513, {"rlogin remote login, unencrypted.", "Remove the r-services."}},
        {514, {"rsh remote shell, unencrypted.", "Remove the r-services."}},
        {1433, {"Microsoft SQL Server.", "Allow only the hosts that need it."}},
        {3306, {"MySQL database port.", "Bind it to localhost or firewall it."}},
        {3389, {"Remote Desktop.", "Use a VPN or restrict it; enable network-level authentication."}},
        {5432, {"PostgreSQL database port.", "Bind it to localhost or firewall it."}},
        {5900, {"VNC remote screen, weakly protected.", "Tunnel it through SSH or stop it."}},
        {8080, {"Alternative HTTP server, often an admin panel.", "Stop it or restrict access."}},
    };
    auto it = T.find(port);
    if (it != T.end()) return it->second;
    std::string name = service.empty() ? "unknown service" : service;
    return {"Port " + std::to_string(port) + "/" + proto + " (" + name + ").", "If nothing needs this service, stop it or block the port with the firewall."};
}
}
