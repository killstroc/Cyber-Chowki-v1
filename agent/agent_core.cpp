#include "agent_core.h"
#include "stop_rules.h"
#include "ufw_state.h"
#include "crypto_util.h"
#include "paths.h"
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <ctime>
#include <cmath>
#include <cerrno>
#include <algorithm>
namespace ca {
static std::string iso(long long t) { time_t tt = (time_t)t; struct tm g; gmtime_r(&tt, &g); char b[32]; strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &g); return b; }
std::string makeAlertId() { return "a-" + cc::randomHex(8); }
Agent::Agent(AgentConfig cfg, IPlatform& p, Clock c) : cfg_(std::move(cfg)), plat_(p), clock_(std::move(c)), queue_(cfg_.stateDir + "/alerts.queue"), quar_(cfg_.stateDir + "/quarantine") {}

static bool writeFile0600(const std::string& path, const std::string& data) {
    std::string tmp = path + ".tmp"; int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600); if (fd < 0) return false;
    bool ok = write(fd, data.data(), data.size()) == (ssize_t)data.size() && fsync(fd) == 0; close(fd); return ok && rename(tmp.c_str(), path.c_str()) == 0;
}
static std::string readFile(const std::string& p) { std::ifstream f(p); std::stringstream ss; ss << f.rdbuf(); return ss.str(); }

void Agent::log(const std::string& line) {
    int fd = open(cfg_.logFile.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600); if (fd < 0) return;
    std::string l = iso(clock_()) + " " + line + "\n"; if (write(fd, l.data(), l.size()) < 0) {} close(fd);
}
bool Agent::start(std::string* err) {
    std::lock_guard<std::mutex> g(mu_);
    if (mkdir(cfg_.stateDir.c_str(), 0700) != 0 && errno != EEXIST) { if (err) *err = "cannot create the state folder"; return false; }
    chmod(cfg_.stateDir.c_str(), 0700);
    if (!quar_.init(err)) return false;
    queue_.load(); loadHashlist(); loadSeen(); loadSelfKnown(); exeSha_ = sha256File(cfg_.selfExe, true); for (auto& f : cfg_.selfFiles) self_.push_back({f, -1, 0, ""}); refreshSelf();
    { json s = json::object(); std::string t = readFile(cfg_.stateDir + "/cmd_state.json"); if (json::accept(t)) s = json::parse(t); if (s.is_object()) lastId_ = s.value("last_id", 0ll); }
    // watched folders: the saved list (set by update_config) wins over the config file; every entry is re-checked
    std::vector<std::string> want = cfg_.watchedDirs; { std::string t = readFile(cfg_.stateDir + "/watched.json"); if (json::accept(t)) { json j = json::parse(t); if (j.is_array()) { want.clear(); for (auto& d : j) if (d.is_string()) want.push_back(d); } } }
    watched_.clear(); for (auto& d : want) { std::string c, e; if (resolveWatchDir(d, c, e)) watched_.push_back(c); }
    // isolation recovery (fail-open): after a restart/reboot keep it only if its timer is still valid
    std::string t = readFile(cfg_.stateDir + "/isolation.json");
    bool keep = false;
    if (json::accept(t)) { json j = json::parse(t); if (j.is_object() && j.value("active", false)) { iso_.restore(true, j.value("last_keep", 0ll), j.value("revert_after", 900ll)); keep = !iso_.shouldRevert(clock_()); } }
    if (keep) { std::string e; if (!applyIsolation(e)) { iso_.stop(); log("isolation could not be restored: " + e); } else log("isolation restored after restart"); }
    else { iso_.stop(); std::string e; plat_.applyFirewall(isolationDeleteScript(), e); persistIsolation(); }
    return true;
}
std::vector<std::string> Agent::watchedDirs() const { std::lock_guard<std::mutex> g(mu_); return watched_; }
bool Agent::isolated() const { std::lock_guard<std::mutex> g(mu_); return iso_.active(); }
size_t Agent::hashCount() const { std::lock_guard<std::mutex> g(mu_); return scan_.badHashes.size(); }
std::string Agent::identityOf(const std::string& path) { struct stat st; if (lstat(path.c_str(), &st) != 0) return ""; return std::to_string((long long)st.st_dev) + ":" + std::to_string((long long)st.st_ino) + ":" + std::to_string((long long)st.st_mtim.tv_sec) + "." + std::to_string((long long)st.st_mtim.tv_nsec) + ":" + std::to_string((long long)st.st_ctim.tv_sec) + "." + std::to_string((long long)st.st_ctim.tv_nsec) + ":" + std::to_string((long long)st.st_size); }
void Agent::loadSeen() { seen_.clear(); std::string t = readFile(cfg_.stateDir + "/alert_seen.json"); if (!json::accept(t)) return; json j = json::parse(t); if (!j.is_array()) return; for (auto& e : j) if (e.is_array() && e.size() == 2 && e[0].is_string() && e[1].is_string() && seen_.size() < 5000) seen_.push_back({e[0], e[1]}); }
void Agent::saveSeen() { json j = json::array(); for (auto& p : seen_) j.push_back({p.first, p.second}); writeFile0600(cfg_.stateDir + "/alert_seen.json", j.dump()); }
void Agent::forgetAlerts(const std::string& path) { const std::string pre = path + "|"; const size_t n = seen_.size(); seen_.erase(std::remove_if(seen_.begin(), seen_.end(), [&](const std::pair<std::string, std::string>& p) { return p.first.compare(0, pre.size(), pre) == 0; }), seen_.end()); if (seen_.size() != n) saveSeen(); }
void Agent::refreshSelf() {      // the exact fingerprints of the Agent's own files: the running program, and the installed Agent and helper (re-hashed when their size or time changes)
    bool changed = false; auto remember = [&](const std::string& h) { if (h.empty() || std::find(selfKnown_.begin(), selfKnown_.end(), h) != selfKnown_.end()) return; selfKnown_.push_back(h); if (selfKnown_.size() > 16) selfKnown_.erase(selfKnown_.begin()); changed = true; };
    remember(exeSha_);
    for (auto& f : self_) { struct stat st; if (stat(f.path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) { f.size = -1; f.sha.clear(); continue; }
        const long long mt = (long long)st.st_mtim.tv_sec * 1000000000ll + st.st_mtim.tv_nsec; if (f.size != (long long)st.st_size || f.mtimeNs != mt || f.sha.empty()) { f.size = st.st_size; f.mtimeNs = mt; f.sha = sha256File(f.path, false); }
        remember(f.sha); }
    if (changed) { json j = json::array(); for (auto& x : selfKnown_) j.push_back(x); writeFile0600(cfg_.stateDir + "/self_hashes.json", j.dump()); }
    selfHashes_.clear(); selfHashes_.insert(selfKnown_.begin(), selfKnown_.end());
}
void Agent::loadSelfKnown() { selfKnown_.clear(); std::string t = readFile(cfg_.stateDir + "/self_hashes.json"); if (!json::accept(t)) return; json j = json::parse(t); if (!j.is_array()) return; for (auto& e : j) if (e.is_string() && e.get<std::string>().size() == 64 && selfKnown_.size() < 16) selfKnown_.push_back(e); }
void Agent::persistIsolation() { writeFile0600(cfg_.stateDir + "/isolation.json", json({{"active", iso_.active()}, {"last_keep", iso_.lastKeep()}, {"revert_after", iso_.revertAfter()}}).dump()); }
void Agent::persistWatched() { writeFile0600(cfg_.stateDir + "/watched.json", json(watched_).dump()); }
static bool isHex64(const std::string& s) { if (s.size() != 64) return false; for (char c : s) if (!isxdigit((unsigned char)c)) return false; return true; }
void Agent::loadHashlist() {                                            // lines: "<64 hex>" (old format) or "<64 hex>\t<label>"
    std::ifstream f(cfg_.stateDir + "/hashlist.txt"); std::string l; scan_.badHashes.clear();
    while (std::getline(f, l)) { std::string h = l.substr(0, 64), lab = l.size() > 65 && l[64] == '\t' ? l.substr(65) : "known-bad list"; if (isHex64(h) && (l.size() == 64 || l[64] == '\t')) scan_.badHashes[h] = lab; }
    listVersion_ = hashlistVersion(scan_.badHashes);
}
void Agent::saveHashlist() { std::string s; for (auto& kv : scan_.badHashes) s += kv.first + "\t" + kv.second + "\n"; writeFile0600(cfg_.stateDir + "/hashlist.txt", s); listVersion_ = hashlistVersion(scan_.badHashes); }
std::string Agent::listVersion() const { std::lock_guard<std::mutex> g(mu_); return listVersion_; }

std::string Agent::helloLine(const std::string& nonce) const {
    return dumpLine(makeHello(cfg_.deviceId, plat_.osName(), plat_.hostName(), plat_.localIpFor(cfg_.consoleIp), cfg_.agentVersion, cc::helloMac(cfg_.deviceKey, nonce, cfg_.deviceId), listVersion()));
}
std::string Agent::heartbeatLine() const { return dumpLine(makeHeartbeat(cfg_.deviceId, clock_(), listVersion())); }

// ------------------------------------------------------------------ commands
std::string Agent::handleLine(const std::string& line) {
    std::lock_guard<std::mutex> g(mu_);
    json msg; std::string err;
    if (!parseLine(line, msg, err)) { log("REJECTED (" + err + ")"); return dumpLine(makeReply(0, false, "bad message: " + err)); }
    if (msg.value("type", "") == "ack") { if (checkAck(msg, cfg_.deviceKey)) queue_.ack(msg["alert_id"]); else log("REJECTED ack with a bad mac"); return ""; }
    Command c; if (!parseCommand(msg, c, err)) { log("REJECTED (" + err + ")"); return dumpLine(makeReply(msg.value("id", 0ll), false, "bad command: " + err)); }
    // authenticate FIRST (mac, freshness, never-seen id), then validate, then execute
    if (!guard_.accept(cfg_.deviceKey, c.id, c.ts, clock_(), c.cmd, argsCanonical(c.args), c.mac) || c.id <= lastId_) {
        log("REJECTED command id=" + std::to_string(c.id) + " (bad mac, stale time or reused id)"); return dumpLine(makeReply(c.id, false, "rejected: authentication failed"));
    }
    lastId_ = c.id; writeFile0600(cfg_.stateDir + "/cmd_state.json", json({{"last_id", lastId_}}).dump());
    if (!validateCommand(c.cmd, c.args, err)) { log("REJECTED command id=" + std::to_string(c.id) + " cmd=" + c.cmd.substr(0, 32) + ": " + err); return dumpLine(makeReply(c.id, false, "rejected: " + err)); }
    json r = execute(c); r["v"] = 1; r["id"] = c.id;
    log("command id=" + std::to_string(c.id) + " cmd=" + c.cmd + " args=" + argsCanonical(c.args).substr(0, 300) + " -> " + (r.value("ok", false) ? "ok" : "error: " + r.value("error", "")));
    return dumpLine(r);
}
json Agent::execute(const Command& c) {
    if (c.cmd == "report") return doReport();
    if (c.cmd == "quarantine_file") return doQuarantine(c);
    if (c.cmd == "delete_file") return doDelete(c);
    if (c.cmd == "restore_file") return doRestore(c);
    if (c.cmd == "stop_program") return doStopProgram(c);
    if (c.cmd == "isolate") return doIsolate(c);
    if (c.cmd == "unisolate") return doUnisolate(c);
    if (c.cmd == "keep_isolated") return doKeep(c);
    if (c.cmd == "scan_folder") return doScanFolder(c);
    if (c.cmd == "update_hashlist") return doHashlist(c);
    if (c.cmd == "update_config") return doConfig(c);
    return makeReply(c.id, false, "unknown command");
}
json Agent::doReport() {
    json socks = json::array(); std::string s = plat_.listeningSockets(); if (json::accept(s)) socks = json::parse(s);
    json rep = {{"listening", socks}};
    { const std::string ut = plat_.ufwStatusText();                                        // NEXT_TASK_14: read-only ufw view; left out when it cannot be read (the Console then treats the firewall as unknown)
      if (ut == "none") rep["ufw"] = {{"installed", false}, {"active", false}, {"complete", true}, {"allow", json::array()}};
      else if (!ut.empty()) { const std::string pj = parseUfwStatus(ut); if (!pj.empty() && json::accept(pj)) rep["ufw"] = json::parse(pj); } }
    return makeReply(0, true, "report", {{"listening", socks}, {"ufw", rep.contains("ufw") ? rep["ufw"] : json(nullptr)}, {"isolated", iso_.active()}, {"queued_alerts", queue_.size()}, {"watched_dirs", watched_}, {"hashes", scan_.badHashes.size()}, {"quarantined", quar_.list().size()}, {"agent", cfg_.agentVersion}});
}
json Agent::doQuarantine(const Command& c) {
    std::string canon, err;
    if (!resolveWatchedFile(c.args["path"].get<std::string>(), watched_, canon, err)) return makeReply(c.id, false, err);
    ScanResult r = scanFile(canon, scan_); if (!r.ok) return makeReply(c.id, false, "cannot read the file: " + r.error);
    QuarantineEntry q; if (!quar_.put(canon, r.sha256, clock_(), q, &err)) return makeReply(c.id, false, err);
    forgetAlerts(canon);                                                         // if the file shows up again later it is a new event
    return makeReply(c.id, true, "file quarantined", {{"quarantine_id", q.id}, {"sha256", q.sha256}});
}
json Agent::doDelete(const Command& c) { std::string err; std::string id = c.args["quarantine_id"].get<std::string>(); if (!quar_.remove(id, &err)) return makeReply(c.id, false, err); return makeReply(c.id, true, "quarantined file deleted permanently", {{"quarantine_id", id}}); }
json Agent::doRestore(const Command& c) { std::string err; std::string id = c.args["quarantine_id"].get<std::string>(); if (!quar_.restore(id, watched_, &err)) return makeReply(c.id, false, err); return makeReply(c.id, true, "file restored", {{"quarantine_id", id}}); }
bool Agent::applyIsolation(std::string& err) {
    std::string rules = isolationRuleset(cfg_.consoleIp, cfg_.consolePort, &err); if (rules.empty()) return false;
    return plat_.applyFirewall(rules, err);
}
json Agent::doStopProgram(const Command& c) {
    const std::string proto = c.args["proto"].get<std::string>(); const int port = c.args["port"].get<int>(); const std::string expect = c.args.value("expect", std::string());
    const std::string what = proto + "/" + std::to_string(port);
    auto owners = plat_.portOwners(proto, port);
    if (owners.empty()) return makeReply(c.id, false, "No program was found listening on " + what + " (it may have stopped already, or the Agent cannot see it).");
    if (owners[0].pid <= 0) return makeReply(c.id, false, "Something listens on " + what + ", but the Agent cannot see which program it is, so it will not stop it.");
    const int me = plat_.selfPid();
    for (auto& o : owners) { const std::string why = stopRefusal(proto, port, o, me); if (!why.empty()) return makeReply(c.id, false, "Refused: " + why); }
    if (!expect.empty()) { bool match = false; for (auto& o : owners) if (o.program == expect || o.unit == expect || o.unit == expect + ".service") match = true;
        if (!match) return makeReply(c.id, false, "Refused: " + what + " is now used by '" + owners[0].program + "', not '" + expect + "'. Scan again and check before stopping anything."); }
    const std::string program = owners[0].program; std::string unit; for (auto& o : owners) if (!o.unit.empty()) { unit = o.unit; break; }
    std::string err, how; std::vector<int> pids; for (auto& o : owners) pids.push_back(o.pid);
    if (!unit.empty()) { how = "systemd unit " + unit; if (!plat_.stopUnit(unit, err)) return makeReply(c.id, false, "Could not stop " + program + " (" + how + "): " + err); }
    else { how = "process " + std::to_string(owners[0].pid); for (auto& o : owners) { if (!plat_.stopPid(o.pid, err)) return makeReply(c.id, false, "Could not stop " + program + " (" + how + "): " + err); } }
    if (!plat_.portOwners(proto, port).empty()) return makeReply(c.id, false, "Asked " + how + " to stop, but " + what + " still has a listening program (it may restart itself).");
    return makeReply(c.id, true, "stopped " + program + " (" + how + "); nothing listens on " + what + " now", {{"program", program}, {"unit", unit}, {"pids", pids}});
}
json Agent::doIsolate(const Command& c) {
    long long secs = c.args.value("revert_after_s", 900ll); std::string err;
    if (cfg_.consoleIp.empty()) return makeReply(c.id, false, "console address missing");
    if (!applyIsolation(err)) return makeReply(c.id, false, err);
    iso_.start(clock_(), secs); persistIsolation();
    return makeReply(c.id, true, "isolated; reverts automatically after " + std::to_string(secs) + " s unless keep_isolated arrives", {{"change_id", "i-" + std::to_string(clock_())}, {"revert_after_s", secs}});
}
json Agent::doUnisolate(const Command& c) {
    std::string err; if (!plat_.applyFirewall(isolationDeleteScript(), err)) return makeReply(c.id, false, "could not remove the isolation rules: " + err);
    iso_.stop(); persistIsolation(); return makeReply(c.id, true, "isolation removed");
}
json Agent::doKeep(const Command& c) { if (!iso_.active()) return makeReply(c.id, false, "not isolated"); iso_.keep(clock_()); persistIsolation(); return makeReply(c.id, true, "isolation kept", {{"remaining_s", iso_.remaining(clock_())}}); }
long long Agent::tick() {
    std::lock_guard<std::mutex> g(mu_);
    if (iso_.active() && iso_.shouldRevert(clock_())) {
        std::string err; if (plat_.applyFirewall(isolationDeleteScript(), err)) { iso_.stop(); persistIsolation(); log("isolation lifted automatically (no keep_isolated received)"); }
        else log("automatic isolation lift FAILED: " + err);
        return 5;
    }
    return iso_.active() ? std::max<long long>(1, std::min<long long>(5, iso_.remaining(clock_()))) : 5;
}
bool Agent::raiseAlert(const ScanResult& r, const std::string& path) {
    const long long now = clock_();
    // ONE alert per file path + SHA-256 + file identity (device, inode, times, size). The same file is not reported again by a later scan, a list update or after a restart,
    // whether or not the admin has handled the alert. It is reported again when the content changes (new hash) or when the file was deleted/quarantined and appears again (new identity).
    const std::string key = path + "|" + r.sha256, ident = identityOf(path);
    for (auto& p : seen_) if (p.first == key && p.second == ident) return false;
    seen_.erase(std::remove_if(seen_.begin(), seen_.end(), [&](const std::pair<std::string, std::string>& p) { return p.first == key; }), seen_.end()); seen_.push_back({key, ident}); if (seen_.size() > 5000) seen_.erase(seen_.begin(), seen_.begin() + (seen_.size() - 5000)); saveSeen();
    const std::string id = makeAlertId();
    json m = {{"v", 1}, {"type", "malware_alert"}, {"device", cfg_.deviceId}, {"alert_id", id}, {"ts", now}, {"path", path}, {"sha256", r.sha256}, {"size", r.size}, {"filetype", r.filetype}, {"entropy", std::round(r.entropy * 100) / 100}, {"reason", r.reason}};
    std::string err; if (!queue_.push(id, m.dump(), &err)) { log("cannot queue alert: " + err); return false; }
    log("ALERT " + path + " sha256=" + r.sha256 + " reason=" + r.reason);
    if (onAlertQueued) onAlertQueued();
    return true;
}
void Agent::onFileReady(const std::string& rawPath) {
    std::unique_lock<std::mutex> g(mu_);
    std::string canon; if (!canonicalize(rawPath, canon)) return;
    if (!isUnderAny(canon, watched_)) return;
    refreshSelf(); ScanOptions o = scan_; const std::set<std::string> self = selfHashes_; g.unlock();           // hashing a big file must not block commands
    ScanResult r = scanFile(canon, o); if (!r.ok || !r.suspicious || self.count(r.sha256)) return;              // the Agent's own files are never reported
    g.lock(); raiseAlert(r, canon);
}
void Agent::scanTree(const std::string& root, const ScanOptions& o, int& files, int budget, json& matches) {
    std::vector<std::pair<std::string, int>> stack{{root, 0}};
    while (!stack.empty() && files < budget) {
        auto [dir, depth] = stack.back(); stack.pop_back(); DIR* d = opendir(dir.c_str()); if (!d) continue;
        while (dirent* e = readdir(d)) {
            std::string n = e->d_name; if (n == "." || n == "..") continue; std::string full = dir + "/" + n; struct stat st; if (lstat(full.c_str(), &st) != 0) continue;
            if (S_ISDIR(st.st_mode) && depth < 6) stack.push_back({full, depth + 1});
            else if (S_ISREG(st.st_mode) && files < budget) { files++; ScanResult r = scanFile(full, o); if (r.ok && r.suspicious && !selfHashes_.count(r.sha256)) { matches.push_back({{"path", full}, {"sha256", r.sha256}, {"reason", r.reason}}); raiseAlert(r, full); } }
        }
        closedir(d);
    }
}
json Agent::doScanFolder(const Command& c) {
    std::string canon, err; if (!resolveWatchDir(c.args["path"].get<std::string>(), canon, err)) return makeReply(c.id, false, err);
    refreshSelf(); json matches = json::array(); int files = 0; ScanOptions o = scan_; scanTree(canon, o, files, 5000, matches);
    return makeReply(c.id, true, "scanned " + std::to_string(files) + " files, " + std::to_string(matches.size()) + " suspicious", {{"matches", matches}, {"files", files}});
}
json Agent::rescanWatched() {          // once after a list update: files that were already on the PC are checked against the new list (bounded: 3000 files in all)
    refreshSelf(); json matches = json::array(); int files = 0; ScanOptions o = scan_; for (const auto& w : watched_) { if (files >= 3000) break; scanTree(w, o, files, 3000, matches); }
    return {{"files", files}, {"matches", matches}};
}
json Agent::doHashlist(const Command& c) {
    if (c.args.contains("entries")) return doHashlistPart(c);
    scan_.badHashes.clear(); for (auto& h : c.args["hashes"]) { std::string s = h.get<std::string>(); for (auto& ch : s) ch = (char)tolower((unsigned char)ch); scan_.badHashes[s] = "known-bad list"; }
    saveHashlist(); json rs = rescanWatched(); return makeReply(c.id, true, "hash list replaced", {{"count", scan_.badHashes.size()}, {"rescanned", rs["files"]}, {"matches", rs["matches"].size()}});
}
json Agent::doHashlistPart(const Command& c) {
    const std::string version = c.args["version"]; const long long part = c.args["part"], parts = c.args["parts"];
    if (part == 1) { staged_.clear(); stagedVersion_ = version; stagedNext_ = 1; stagedParts_ = parts; }                       // part 1 always starts a fresh update
    if (version != stagedVersion_ || parts != stagedParts_ || part != stagedNext_) { staged_.clear(); stagedNext_ = 1; stagedParts_ = 0; return makeReply(c.id, false, "unexpected list part; the update was discarded and the old list is kept"); }
    for (auto& e : c.args["entries"]) { std::string h = e[0], l = e[1]; for (auto& ch : h) ch = (char)tolower((unsigned char)ch); staged_[h] = l; }
    if (staged_.size() > 250000) { staged_.clear(); stagedNext_ = 1; stagedParts_ = 0; return makeReply(c.id, false, "list too large"); }
    if (part < parts) { stagedNext_ = part + 1; return makeReply(c.id, true, "part " + std::to_string(part) + " of " + std::to_string(parts) + " stored"); }
    if (hashlistVersion(staged_) != stagedVersion_) { staged_.clear(); stagedNext_ = 1; stagedParts_ = 0; return makeReply(c.id, false, "the list did not match its version; the old list is kept"); }   // integrity check: nothing half-applied
    scan_.badHashes.swap(staged_); staged_.clear(); stagedNext_ = 1; stagedParts_ = 0; saveHashlist();
    json rs = rescanWatched(); return makeReply(c.id, true, "hash list replaced", {{"count", scan_.badHashes.size()}, {"version", listVersion_}, {"rescanned", rs["files"]}, {"matches", rs["matches"].size()}});
}
json Agent::doConfig(const Command& c) {
    std::vector<std::string> nw; for (auto& d : c.args["watched_dirs"]) { std::string canon, err; if (!resolveWatchDir(d.get<std::string>(), canon, err)) return makeReply(c.id, false, "folder refused (" + std::string(d) + "): " + err); nw.push_back(canon); }
    watched_ = nw; persistWatched(); if (onWatchedChanged) onWatchedChanged(watched_);
    return makeReply(c.id, true, "watched folders updated", {{"watched_dirs", watched_}});
}
}
