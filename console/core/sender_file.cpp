#include "sender_file.h"
#include "fsutil.h"
#include "crypto_util.h"
#include "keys.h"
#include <nlohmann/json.hpp>
#include <sodium.h>
#include <sys/stat.h>
#include <cstdlib>
namespace cc {
namespace {
std::string hex2bin(const std::string& h) { std::string o; if (h.size() % 2) return ""; for (size_t i = 0; i + 1 < h.size(); i += 2) { unsigned v; if (sscanf(h.substr(i, 2).c_str(), "%2x", &v) != 1) return ""; o += (char)v; } return o; }
std::string hmac(const std::string& key, const std::string& msg) { unsigned char out[crypto_auth_hmacsha256_BYTES]; crypto_auth_hmacsha256_state st; crypto_auth_hmacsha256_init(&st, (const unsigned char*)key.data(), key.size());
    crypto_auth_hmacsha256_update(&st, (const unsigned char*)msg.data(), msg.size()); crypto_auth_hmacsha256_final(&st, out); return std::string((char*)out, sizeof out); }
std::string stream(const std::string& key, const std::string& nonce, size_t n) { std::string ks; for (unsigned i = 0; ks.size() < n; i++) { char c[4] = {(char)(i >> 24), (char)(i >> 16), (char)(i >> 8), (char)i}; ks += hmac(key, "enc" + nonce + std::string(c, 4)); } ks.resize(n); return ks; }
}
std::string senderDir() {
    if (const char* e = getenv("CYBERCHOWKI_SENDER_DIR")) if (*e) return e;
    if (const char* x = getenv("XDG_CONFIG_HOME")) if (*x) return std::string(x) + "/cyberchowki";
    const char* h = getenv("HOME"); return std::string(h ? h : ".") + "/.config/cyberchowki";
}
std::string sealSender(const std::string& plain, const std::string& keyHex, const std::string& nonce) {
    const std::string key = hex2bin(keyHex); std::string ct = plain, ks = stream(key, nonce, plain.size()); for (size_t i = 0; i < ct.size(); i++) ct[i] ^= ks[i];
    return toHex(nonce + ct + hmac(key, "mac" + nonce + ct));
}
bool openSender(const std::string& blobHex, const std::string& keyHex, std::string& plain) {
    const std::string key = hex2bin(keyHex), b = hex2bin(blobHex); if (key.size() != 32 || b.size() < 16 + 32) return false;
    const std::string nonce = b.substr(0, 16), tag = b.substr(b.size() - 32), ct = b.substr(16, b.size() - 48);
    if (!constantTimeEq(toHex(hmac(key, "mac" + nonce + ct)), toHex(tag))) return false;
    plain = ct; const std::string ks = stream(key, nonce, ct.size()); for (size_t i = 0; i < plain.size(); i++) plain[i] ^= ks[i]; return true;
}
bool writeSenderFile(const std::string& dir, const SenderFile& s, std::string* err) {
    if (!ensurePrivateDir(dir)) { if (err) *err = "cannot create " + dir; return false; }
    const std::string key = randomHex(32), nonce = hex2bin(randomHex(16));
    nlohmann::json j = {{"address", s.address}, {"blob", sealSender(s.appPassword, key, nonce)}};
    if (!writeSecretFileSync(dir + "/sender.key", key) || !writeSecretFileSync(dir + "/sender.conf", j.dump())) { if (err) *err = "cannot write the sender files"; return false; }
    return true;
}
bool readSenderFile(const std::string& dir, SenderFile& out, std::string* err) {
    if (err) err->clear(); struct stat a, b; const std::string cf = dir + "/sender.conf", kf = dir + "/sender.key";
    if (stat(cf.c_str(), &a) != 0 || stat(kf.c_str(), &b) != 0) return false;
    if ((a.st_mode & 077) || (b.st_mode & 077)) { if (err) *err = "The sender files must be readable by the Console user only (mode 600)."; return false; }
    std::string c, k; if (!readFile(cf, c) || !readFile(kf, k)) { if (err) *err = "The sender files cannot be read."; return false; }
    while (!k.empty() && isspace((unsigned char)k.back())) k.pop_back();
    auto j = nlohmann::json::parse(c, nullptr, false); std::string pw;
    if (!j.is_object() || !j.value("address", std::string()).size() || !j.value("blob", std::string()).size() || !openSender(j["blob"].get<std::string>(), k, pw)) { if (err) *err = "The sender files are damaged. Run cyberchowki-set-sender again."; return false; }
    out.address = j["address"].get<std::string>(); out.appPassword = pw; wipe(pw); return true;
}
}
