#pragma once
// Agent <-> Console wire format (SPEC 7.4). Newline-delimited JSON, max 1 MiB per line, "v":1 on every message.
// No Qt, no network code: pure parsing/building so both the Agent and the Console can use (and test) it.
#include <nlohmann/json.hpp>
#include <string>
namespace ca {
using json = nlohmann::json;
constexpr size_t kMaxLine = 1u << 20;
constexpr long long kMaxSkew = 60;                       // seconds (SPEC 7.2 step 5)

// Collects bytes and hands out complete lines. Fails (and stays failed) if a line grows past kMaxLine.
class LineReader {
public:
    bool feed(const char* data, size_t n);               // false = protocol violation, close the connection
    bool next(std::string& line);                        // true and a line without '\n'
    bool failed() const { return failed_; }
private:
    std::string buf_; bool failed_ = false;
};
bool parseLine(const std::string& line, json& out, std::string& err);   // object, v == 1, "type" or "cmd"/"id" present

struct Command { long long id = 0, ts = 0; std::string cmd; json args = json::object(); std::string mac; };
std::string argsCanonical(const json& args);             // dump() of a std::map-ordered json: sorted keys, no spaces
bool parseCommand(const json& msg, Command& out, std::string& err);
json buildCommand(const std::string& deviceKeyHex, long long id, long long ts, const std::string& cmd, const json& args);

// Structure and argument rules of the whitelist (SPEC 7.5). Does not touch the file system.
bool validateCommand(const std::string& cmd, const json& args, std::string& err);
const char* const* commandNames(); size_t commandCount();

// Messages
json makeChallenge(const std::string& nonce);
json makeHello(const std::string& device, const std::string& os, const std::string& host, const std::string& ip, const std::string& agent, const std::string& mac, const std::string& list = "");
json makeHeartbeat(const std::string& device, long long ts, const std::string& list = "");   // list: version of the Agent's known-bad list
json makeReply(long long id, bool ok, const std::string& detail, const json& extra = json::object());
json makeAck(const std::string& alertId, const std::string& deviceKeyHex);
bool checkAck(const json& msg, const std::string& deviceKeyHex);
std::string dumpLine(const json& j);                     // compact + '\n'
}
