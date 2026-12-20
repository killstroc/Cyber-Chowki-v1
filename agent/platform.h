#pragma once
// The only OS-specific surface of the Agent (SPEC 7.1). One Linux implementation (linux_platform.cpp); tests use a fake.
#include <memory>
#include <string>
#include <vector>
namespace ca {
struct IWatcher {
    virtual ~IWatcher() = default;
    virtual void setDirs(const std::vector<std::string>& canonicalDirs) = 0;                 // replaces the watched set (recursive, bounded)
    // Blocks up to timeoutMs; appends paths of files that are finished writing (IN_CLOSE_WRITE, or size unchanged for 2 s).
    virtual void poll(int timeoutMs, std::vector<std::string>& readyFiles) = 0;
    virtual void wake() = 0;                                                                  // makes poll() return (used on shutdown)
};
struct PortOwner { int pid = 0; std::string program, exe, unit; };                           // a process that holds a listening socket ("unit" = its systemd service, "" if none)
struct IPlatform {
    virtual ~IPlatform() = default;
    virtual bool applyFirewall(const std::string& nftScript, std::string& err) = 0;          // feeds "nft -f -" through an argument list, never a shell
    virtual std::string listeningSockets() = 0;                                               // JSON array text: [{"proto":"tcp","port":22,"program":"sshd","pid":812,"unit":"ssh.service"}, ...] (program, pid, unit only when known)
    // Who listens on proto/port (all processes that share the socket, lowest pid first). Defaults: nothing found / not supported, so test fakes need not implement them.
    virtual std::vector<PortOwner> portOwners(const std::string&, int) { return {}; }
    virtual bool stopUnit(const std::string&, std::string& err) { err = "not supported on this platform"; return false; }     // systemctl stop <unit>, argument list, never a shell
    virtual bool stopPid(int, std::string& err) { err = "not supported on this platform"; return false; }                    // SIGTERM, waits for the process to end; never SIGKILL
    virtual int selfPid() { return 0; }
    // Read-only: the text of "ufw status" ("" = cannot be read, "none" = ufw is not installed). Default: unknown, so test fakes need not implement it.
    virtual std::string ufwStatusText() { return ""; }
    virtual std::string hostName() = 0;
    virtual std::string osName() = 0;
    virtual std::string localIpFor(const std::string& consoleIp) = 0;                         // address this PC uses to reach the Console
    virtual std::unique_ptr<IWatcher> createWatcher() = 0;
};
std::unique_ptr<IPlatform> makeLinuxPlatform();
}
