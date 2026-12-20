#include "proto.h"
#include "crypto_util.h"
#include "protocol.h"
#include <cctype>
namespace ca {
bool LineReader::feed(const char* d, size_t n) {
    if (failed_) return false;
    buf_.append(d, n);
    size_t nl = buf_.find('\n');
    if ((nl == std::string::npos && buf_.size() > kMaxLine) || (nl != std::string::npos && nl > kMaxLine)) { failed_ = true; buf_.clear(); return false; }
    return true;
}
bool LineReader::next(std::string& line) {
    size_t nl = buf_.find('\n'); if (nl == std::string::npos) return false;
    line = buf_.substr(0, nl); buf_.erase(0, nl + 1);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return true;
}
bool parseLine(const std::string& line, json& out, std::string& err) {
    if (line.size() > kMaxLine) { err = "line too long"; return false; }
    if (!json::accept(line)) { err = "not valid JSON"; return false; }
    out = json::parse(line);
    if (!out.is_object()) { err = "not a JSON object"; return false; }
    if (!out.contains("v") || !out["v"].is_number_integer() || out["v"].get<long long>() != 1) { err = "unsupported protocol version"; return false; }
    return true;
}
std::string argsCanonical(const json& a) { return a.is_null() ? std::string("{}") : a.dump(); }
bool parseCommand(const json& m, Command& c, std::string& err) {
    if (!m.contains("id") || !m["id"].is_number_integer() || m["id"].get<long long>() <= 0) { err = "bad id"; return false; }
    if (!m.contains("ts") || !m["ts"].is_number_integer()) { err = "bad ts"; return false; }
    if (!m.contains("cmd") || !m["cmd"].is_string()) { err = "bad cmd"; return false; }
    if (!m.contains("mac") || !m["mac"].is_string()) { err = "missing mac"; return false; }
    if (m.contains("args") && !m["args"].is_object()) { err = "args must be an object"; return false; }
    c.id = m["id"]; c.ts = m["ts"]; c.cmd = m["cmd"].get<std::string>(); c.mac = m["mac"].get<std::string>(); c.args = m.contains("args") ? m["args"] : json::object();
    return true;
}
json buildCommand(const std::string& key, long long id, long long ts, const std::string& cmd, const json& args) {
    json j = {{"v", 1}, {"id", id}, {"ts", ts}, {"cmd", cmd}, {"args", args}};
    j["mac"] = cc::commandMac(key, id, ts, cmd, argsCanonical(args)); return j;
}
// ------------------------------------------------------------------ whitelist (structure only)
static const char* const kCmds[] = {"report", "quarantine_file", "delete_file", "restore_file", "isolate", "unisolate", "keep_isolated", "scan_folder", "update_hashlist", "update_config"};
const char* const* commandNames() { return kCmds; }
size_t commandCount() { return sizeof kCmds / sizeof *kCmds; }
static bool onlyKeys(const json& a, std::initializer_list<const char*> allowed) {
    for (auto it = a.begin(); it != a.end(); ++it) { bool ok = false; for (auto k : allowed) if (it.key() == k) ok = true; if (!ok) return false; }
    return true;
}
static bool safeText(const std::string& s, size_t max) {                         // no NUL, no control characters, bounded
    if (s.empty() || s.size() > max) return false;
    for (unsigned char c : s) if (c < 0x20 || c == 0x7f) return false;
    return true;
}
bool validateQuarantineId(const std::string& s) {
    if (s.size() < 6 || s.size() > 14 || s.compare(0, 2, "q-") != 0) return false;
    for (size_t i = 2; i < s.size(); i++) if (!isdigit((unsigned char)s[i])) return false; return true;
}
static bool validPathArg(const json& a, std::string& err) {
    if (!a.contains("path") || !a["path"].is_string()) { err = "path is required"; return false; }
    const std::string p = a["path"].get<std::string>();
    if (!safeText(p, 4096)) { err = "bad path"; return false; }
    if (p[0] != '/') { err = "path must be absolute"; return false; }
    return true;
}
bool validateCommand(const std::string& cmd, const json& args, std::string& err) {
    if (!args.is_object()) { err = "args must be an object"; return false; }
    if (cmd == "report" || cmd == "unisolate" || cmd == "keep_isolated") { if (!args.empty()) { err = "this command takes no arguments"; return false; } return true; }
    if (cmd == "quarantine_file" || cmd == "scan_folder") { if (!onlyKeys(args, {"path"}) || !validPathArg(args, err)) { if (err.empty()) err = "unknown argument"; return false; } return true; }
    if (cmd == "delete_file" || cmd == "restore_file") {
        if (!onlyKeys(args, {"quarantine_id"}) || !args.contains("quarantine_id") || !args["quarantine_id"].is_string() || !validateQuarantineId(args["quarantine_id"].get<std::string>())) { err = "bad quarantine_id"; return false; } return true; }
    if (cmd == "stop_program") {
        if (!onlyKeys(args, {"proto", "port", "expect"}) || !args.contains("proto") || !args["proto"].is_string() || !args.contains("port") || !args["port"].is_number_integer()) { err = "stop_program needs proto and port"; return false; }
        const std::string pr = args["proto"].get<std::string>(); if (pr != "tcp" && pr != "udp") { err = "proto must be tcp or udp"; return false; }
        const long long po = args["port"]; if (po < 1 || po > 65535) { err = "port must be 1 to 65535"; return false; }
        if (args.contains("expect")) { if (!args["expect"].is_string()) { err = "expect must be text"; return false; } const std::string e = args["expect"].get<std::string>();
            if (e.empty() || e.size() > 64) { err = "bad expect"; return false; } for (char c : e) if (!isalnum((unsigned char)c) && c != '.' && c != '_' && c != '@' && c != ':' && c != '+' && c != '-') { err = "bad expect"; return false; } }
        return true; }
    if (cmd == "isolate") {
        if (!onlyKeys(args, {"revert_after_s"})) { err = "unknown argument"; return false; }
        if (args.contains("revert_after_s")) { if (!args["revert_after_s"].is_number_integer()) { err = "revert_after_s must be a whole number"; return false; }
            long long v = args["revert_after_s"]; if (v < 60 || v > 3600) { err = "revert_after_s must be 60 to 3600"; return false; } }
        return true; }
    if (cmd == "update_hashlist" && args.contains("entries")) {          // chunked form: the list arrives in parts (a command line is limited to 1 MiB)
        if (!onlyKeys(args, {"version", "part", "parts", "entries"})) { err = "unknown argument"; return false; }
        if (!args.contains("version") || !args["version"].is_string() || args["version"].get<std::string>().size() != 16) { err = "bad list version"; return false; }
        for (char c : args["version"].get<std::string>()) if (!isxdigit((unsigned char)c)) { err = "bad list version"; return false; }
        if (!args.contains("part") || !args["part"].is_number_integer() || !args.contains("parts") || !args["parts"].is_number_integer()) { err = "part and parts must be whole numbers"; return false; }
        const long long part = args["part"], parts = args["parts"]; if (parts < 1 || parts > 100 || part < 1 || part > parts) { err = "bad part numbers"; return false; }
        if (!args["entries"].is_array() || args["entries"].size() > 6000) { err = "1 to 6000 entries per part"; return false; }
        for (auto& e : args["entries"]) {
            if (!e.is_array() || e.size() != 2 || !e[0].is_string() || !e[1].is_string()) { err = "an entry is [hash, label]"; return false; }
            const std::string h = e[0].get<std::string>(), l = e[1].get<std::string>();
            if (h.size() != 64) { err = "hash must be 64 hex characters"; return false; } for (char c : h) if (!isxdigit((unsigned char)c)) { err = "hash must be 64 hex characters"; return false; }
            if (l.empty() || l.size() > 60 || !safeText(l, 60)) { err = "bad label"; return false; } }
        return true; }
    if (cmd == "update_hashlist") {
        if (!onlyKeys(args, {"hashes"}) || !args.contains("hashes") || !args["hashes"].is_array()) { err = "hashes must be a list"; return false; }
        if (args["hashes"].size() > 100000) { err = "too many hashes"; return false; }
        for (auto& h : args["hashes"]) { if (!h.is_string()) { err = "hash must be text"; return false; } const std::string s = h.get<std::string>();
            if (s.size() != 64) { err = "hash must be 64 hex characters"; return false; } for (char c : s) if (!isxdigit((unsigned char)c)) { err = "hash must be 64 hex characters"; return false; } }
        return true; }
    if (cmd == "update_config") {
        if (!onlyKeys(args, {"watched_dirs"}) || !args.contains("watched_dirs") || !args["watched_dirs"].is_array()) { err = "watched_dirs must be a list"; return false; }
        if (args["watched_dirs"].empty() || args["watched_dirs"].size() > 20) { err = "1 to 20 folders"; return false; }
        for (auto& d : args["watched_dirs"]) { if (!d.is_string() || !safeText(d.get<std::string>(), 4096) || d.get<std::string>()[0] != '/') { err = "bad folder"; return false; } }
        return true; }
    err = "unknown command"; return false;
}
// ------------------------------------------------------------------ messages
json makeChallenge(const std::string& n) { return {{"v", 1}, {"type", "challenge"}, {"nonce", n}}; }
json makeHello(const std::string& d, const std::string& os, const std::string& host, const std::string& ip, const std::string& ag, const std::string& mac, const std::string& list) {
    json j = {{"v", 1}, {"type", "hello"}, {"device", d}, {"os", os}, {"host", host}, {"ip", ip}, {"agent", ag}, {"mac", mac}}; if (!list.empty()) j["list"] = list; return j; }
json makeHeartbeat(const std::string& d, long long ts, const std::string& list) { json j = {{"v", 1}, {"type", "heartbeat"}, {"device", d}, {"ts", ts}}; if (!list.empty()) j["list"] = list; return j; }
json makeReply(long long id, bool ok, const std::string& detail, const json& extra) {
    json j = {{"v", 1}, {"id", id}, {"ok", ok}}; j[ok ? "detail" : "error"] = detail; for (auto it = extra.begin(); it != extra.end(); ++it) j[it.key()] = it.value(); return j; }
json makeAck(const std::string& alertId, const std::string& key) { return {{"v", 1}, {"type", "ack"}, {"alert_id", alertId}, {"mac", cc::hmacSha256Hex(key, "ack|" + alertId)}}; }
bool checkAck(const json& m, const std::string& key) {
    if (!m.contains("alert_id") || !m["alert_id"].is_string() || !m.contains("mac") || !m["mac"].is_string()) return false;
    return cc::constantTimeEq(m["mac"].get<std::string>(), cc::hmacSha256Hex(key, "ack|" + m["alert_id"].get<std::string>()));
}
std::string dumpLine(const json& j) { return j.dump() + "\n"; }
}
