#include "cert.h"
#include "fsutil.h"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/bn.h>
#include <memory>
#include <cstdio>
namespace cc {
template <class T, void (*F)(T*)> struct Del { void operator()(T* p) const { if (p) F(p); } };
using PKey = std::unique_ptr<EVP_PKEY, Del<EVP_PKEY, EVP_PKEY_free>>;
using X509p = std::unique_ptr<X509, Del<X509, X509_free>>;

static std::string fingerprintOf(X509* x) {
    unsigned char md[EVP_MAX_MD_SIZE]; unsigned int n = 0;
    X509_digest(x, EVP_sha256(), md, &n);
    std::string s; char b[4];
    for (unsigned i = 0; i < n; i++) { snprintf(b, sizeof b, i ? ":%02X" : "%02X", md[i]); s += b; }
    return s;
}
bool ensureConsoleCert(const std::string& dir, ConsoleCert& out, std::string* err) {
    out.certPath = dir + "/console_cert.pem"; out.keyPath = dir + "/console_key.pem";
    auto fail = [&](const char* m) { if (err) *err = m; return false; };
    if (!ensurePrivateDir(dir)) return fail("cannot create data directory");
    FILE* f = fopen(out.certPath.c_str(), "r");
    if (f) {                                                   // already created: load and fingerprint
        X509p x(PEM_read_X509(f, nullptr, nullptr, nullptr)); fclose(f);
        if (!x) return fail("existing certificate is unreadable");
        restrictFile(out.certPath); restrictFile(out.keyPath);
        out.fingerprint = fingerprintOf(x.get()); return true;
    }
    PKey key(EVP_EC_gen("P-256")); if (!key) return fail("key generation failed");
    X509p x(X509_new()); if (!x) return fail("x509 alloc");
    X509_set_version(x.get(), 2);
    unsigned char sn[8]; RAND_bytes(sn, sizeof sn); sn[0] &= 0x7F;
    BIGNUM* bn = BN_bin2bn(sn, sizeof sn, nullptr); BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x.get())); BN_free(bn);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 60L * 60 * 24 * 365 * 10);
    X509_set_pubkey(x.get(), key.get());
    X509_NAME* nm = X509_get_subject_name(x.get());
    X509_NAME_add_entry_by_txt(nm, "O", MBSTRING_ASC, (const unsigned char*)"Cyber Chowki", -1, -1, 0);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char*)"Cyber Chowki Console", -1, -1, 0);
    X509_set_issuer_name(x.get(), nm);                         // self-signed
    if (!X509_sign(x.get(), key.get(), EVP_sha256())) return fail("signing failed");
    // key first, created 0600 from the start (never briefly world-readable)
    if (!writeSecretFile(out.keyPath, "")) return fail("cannot create key file");
    FILE* kf = fopen(out.keyPath.c_str(), "w"); if (!kf) return fail("cannot write key");
    bool ok = PEM_write_PrivateKey(kf, key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1; fclose(kf);
    FILE* cf = fopen(out.certPath.c_str(), "w"); if (!cf) return fail("cannot write cert");
    ok = ok && PEM_write_X509(cf, x.get()) == 1; fclose(cf);
    restrictFile(out.keyPath); restrictFile(out.certPath);
    if (!ok) return fail("PEM write failed");
    out.fingerprint = fingerprintOf(x.get()); return true;
}
}
