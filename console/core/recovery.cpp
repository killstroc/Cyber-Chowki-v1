#include "recovery.h"
#include "backup_codes.h"
#include "crypto_util.h"
#include <sodium.h>
#include <sstream>
namespace cc {
static const char kMagic[] = "CCW1";
static std::string fromHex(const std::string& h) {
    std::string o; if (h.size() % 2) return ""; o.resize(h.size() / 2); size_t n = 0;
    if (sodium_hex2bin((unsigned char*)&o[0], o.size(), h.c_str(), h.size(), nullptr, &n, nullptr) != 0 || n != o.size()) return ""; return o;
}
std::string newWrapsId() { return randomHex(8); }
std::string buildWraps(const std::vector<std::string>& codes, const std::string& master, const KdfParams& p, const std::string& id) {
    if (master.size() != 32 || codes.empty()) return "";
    std::string out = std::string(kMagic) + " " + id + "\n";
    for (const auto& c : codes) {
        const std::string salt = newSalt(); std::string key;
        if (!deriveMasterKey(normalizeBackupCode(c), salt, p, key)) return "";
        std::string nonce(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, '\0'); randombytes_buf(&nonce[0], nonce.size());
        std::string ct(master.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES, '\0'); unsigned long long cl = 0; const std::string ad = std::string(kMagic) + id;
        crypto_aead_xchacha20poly1305_ietf_encrypt((unsigned char*)&ct[0], &cl, (const unsigned char*)master.data(), master.size(), (const unsigned char*)ad.data(), ad.size(), nullptr, (const unsigned char*)nonce.data(), (const unsigned char*)key.data());
        wipe(key); out += toHex(salt) + " " + toHex(nonce) + " " + toHex(ct) + "\n";
    }
    return out;
}
struct Wrap { std::string salt, nonce, ct; };
static bool parse(const std::string& text, std::string& id, std::vector<Wrap>& w) {
    std::istringstream in(text); std::string head; if (!std::getline(in, head)) return false;
    if (head.size() < 6 || head.compare(0, 5, std::string(kMagic) + " ") != 0) return false; id = head.substr(5);
    if (id.empty() || id.size() > 64) return false;
    std::string ln; while (std::getline(in, ln)) { if (ln.empty()) continue; std::istringstream l(ln); std::string a, b, c, extra; if (!(l >> a >> b >> c) || (l >> extra)) return false;
        Wrap x{fromHex(a), fromHex(b), fromHex(c)}; if (x.salt.size() != crypto_pwhash_SALTBYTES || x.nonce.size() != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES || x.ct.size() != 32 + crypto_aead_xchacha20poly1305_ietf_ABYTES) return false; w.push_back(x); }
    return w.size() == 8;
}
bool wrapsWellFormed(const std::string& t, std::string* idOut) { std::string id; std::vector<Wrap> w; if (!parse(t, id, w)) return false; if (idOut) *idOut = id; return true; }
bool unwrapMaster(const std::string& text, const std::string& code, const KdfParams& p, std::string& out) {
    std::string id; std::vector<Wrap> w; if (!parse(text, id, w)) return false;
    const std::string norm = normalizeBackupCode(code), ad = std::string(kMagic) + id; bool found = false; std::string got;
    for (const auto& x : w) {
        std::string key; if (!deriveMasterKey(norm, x.salt, p, key)) return false;              // every wrap is tried, so a wrong code takes as long as a right one
        std::string pt(32, '\0'); unsigned long long pl = 0;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt((unsigned char*)&pt[0], &pl, nullptr, (const unsigned char*)x.ct.data(), x.ct.size(), (const unsigned char*)ad.data(), ad.size(), (const unsigned char*)x.nonce.data(), (const unsigned char*)key.data()) == 0 && pl == 32 && !found) { found = true; got = pt; }
        wipe(key); wipe(pt);
    }
    if (found) out = got; wipe(got); return found;
}
}
