#include "scanner.h"
#include "paths.h"
#include <openssl/evp.h>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
namespace ca {
std::string eicarString() {
    // The standard 68-byte EICAR antivirus test string, split so this file is not itself flagged by antivirus products.
    return std::string("X5O!P%@AP[4\\PZX54(P^)7CC)7}$") + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!" + "$H+H*";
}
double shannonEntropy(const std::string& b) {
    if (b.empty()) return 0; double c[256] = {0}; for (unsigned char x : b) c[x]++;
    double h = 0, n = (double)b.size(); for (double v : c) if (v > 0) { double p = v / n; h -= p * std::log2(p); } return h;
}
std::string extensionOf(const std::string& path) {
    size_t sl = path.rfind('/'); std::string name = sl == std::string::npos ? path : path.substr(sl + 1);
    size_t d = name.rfind('.'); if (d == std::string::npos || d == 0 || d + 1 >= name.size()) return "";
    std::string e = name.substr(d + 1); std::transform(e.begin(), e.end(), e.begin(), [](unsigned char c) { return (char)tolower(c); }); return e;
}
static bool starts(const std::string& s, const char* m, size_t n) { return s.size() >= n && memcmp(s.data(), m, n) == 0; }
std::string sniffType(const std::string& h) {
    if (starts(h, "MZ", 2)) return "PE";
    if (starts(h, "\x7f" "ELF", 4)) return "ELF";
    if (starts(h, "PK\x03\x04", 4)) return "ZIP";
    if (starts(h, "%PDF", 4)) return "PDF";
    if (starts(h, "\x89PNG", 4)) return "PNG";
    if (starts(h, "\xff\xd8\xff", 3)) return "JPEG";
    if (starts(h, "GIF8", 4)) return "GIF";
    if (starts(h, "\x1f\x8b", 2)) return "GZIP";
    if (starts(h, "Rar!", 4)) return "RAR";
    if (starts(h, "7z\xbc\xaf", 4)) return "7Z";
    if (starts(h, "\xd0\xcf\x11\xe0", 4)) return "OLE";
    if (starts(h, "#!", 2)) return "SCRIPT";
    size_t n = std::min<size_t>(h.size(), 512); size_t bin = 0; for (size_t i = 0; i < n; i++) { unsigned char c = h[i]; if (c == 0 || (c < 9) || (c > 13 && c < 32)) bin++; }
    return n && bin * 20 < n ? "TEXT" : "DATA";
}
// The detection phrases are stored XOR-encoded (done by the compiler, at compile time) so that they do not appear as readable text in the Agent's own executable.
// This is HARDENING only: it stops the Agent from looking like malware to a text scan of itself. The real protection against flagging the Agent's own files is the exact
// hash exclusion in agent_core.cpp (see docs/LIMITATIONS.md); anyone can still decode these phrases.
template <size_t N> struct Hidden {
    char d[N]; constexpr Hidden(const char (&s)[N]) : d{} { for (size_t i = 0; i < N; i++) d[i] = (char)(s[i] ^ (char)(0x5A + (i % 29))); }
    std::string str() const { std::string o; const volatile char* v = d; for (size_t i = 0; i + 1 < N; i++) o += (char)(v[i] ^ (char)(0x5A + (i % 29))); return o; }     // volatile: a Release build must not fold the decode back into readable text
};
#define CC_HIDE(lit) ([]() -> std::string { static constexpr Hidden<sizeof(lit)> h(lit); return h.str(); }())
struct Phrases {
    std::string devTcp = CC_HIDE("/dev/tcp/"), bashI = CC_HIDE("bash -i"), shI = CC_HIDE("sh -i"), ncE = CC_HIDE("nc -e /bin/"), ncatE = CC_HIDE("ncat -e /bin/"), ncExe = CC_HIDE("nc.exe -e");
    std::string curl = CC_HIDE("curl "), wget = CC_HIDE("wget "), pipeSh = CC_HIDE("| sh"), pipeSh2 = CC_HIDE("|sh"), pipeBash = CC_HIDE("| bash"), pipeBash2 = CC_HIDE("|bash"), b64d = CC_HIDE("base64 -d");
    std::string ps = CC_HIDE("powershell"), enc = CC_HIDE(" -enc "), encCmd = CC_HIDE("-encodedcommand"), nop = CC_HIDE("-nop -w hidden"), invoke = CC_HIDE("invoke-expression"), dls = CC_HIDE("downloadstring");
    std::string evalB64 = CC_HIDE("eval(base64_decode("), evalGz = CC_HIDE("eval(gzinflate("), mimi = CC_HIDE("mimikatz"), sek = CC_HIDE("sekurlsa::");
};
static const Phrases& ph() { static const Phrases p; return p; }
static bool lowerContains(const std::string& low, const std::string& needle) { return low.find(needle) != std::string::npos; }
ScanResult scanBytes(const std::string& path, const std::string& head, long long total, const std::string& sha, const ScanOptions& o) {
    ScanResult r; r.ok = true; r.sha256 = sha; r.size = total; r.filetype = sniffType(head); r.entropy = shannonEntropy(head);
    std::string reasons;
    auto add = [&](const std::string& s) { if (!reasons.empty()) reasons += "; "; reasons += s; };
    { auto it = o.badHashes.find(sha); if (it != o.badHashes.end()) add("Hash match: known-bad list (" + it->second + ")"); }
    if (head.find(eicarString()) != std::string::npos) add("EICAR test file");
    // file type vs extension
    const std::string ext = extensionOf(path); const bool exe = r.filetype == "PE" || r.filetype == "ELF";
    static const char* harmless[] = {"jpg", "jpeg", "png", "gif", "pdf", "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "mp3", "mp4", "csv", "bmp", "rtf", "odt"};
    for (const char* h : harmless) if (ext == h && (exe || r.filetype == "SCRIPT")) { add("type mismatch: ." + ext + " file is really " + r.filetype); break; }
    { size_t sl = path.rfind('/'); std::string name = sl == std::string::npos ? path : path.substr(sl + 1); std::string low = name; std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) { return (char)tolower(c); });
      for (const char* d : {".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".xls.exe", ".pdf.scr", ".doc.scr", ".pdf.sh", ".jpg.sh"}) { size_t L = strlen(d); if (low.size() > L && low.compare(low.size() - L, L, d) == 0) { add("double extension (" + std::string(d) + ")"); break; } } }
    // suspicious content rules: only on executables and text/script-like files
    if (exe || r.filetype == "SCRIPT" || r.filetype == "TEXT") {
        std::string low = head; std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) { return (char)tolower(c); });
        const Phrases& P = ph();
        if (lowerContains(low, P.devTcp) && (lowerContains(low, P.bashI) || lowerContains(low, P.shI))) add("reverse shell pattern");
        if (lowerContains(low, P.ncE) || lowerContains(low, P.ncatE) || lowerContains(low, P.ncExe)) add("netcat shell pattern");
        const bool pipe = lowerContains(low, P.pipeSh) || lowerContains(low, P.pipeSh2) || lowerContains(low, P.pipeBash) || lowerContains(low, P.pipeBash2);
        if ((lowerContains(low, P.curl) || lowerContains(low, P.wget)) && pipe) add("download-and-execute pattern");
        if (lowerContains(low, P.b64d) && pipe) add("encoded payload piped to a shell");
        if (lowerContains(low, P.ps) && (lowerContains(low, P.enc) || lowerContains(low, P.encCmd) || lowerContains(low, P.nop))) add("encoded PowerShell command");
        if (lowerContains(low, P.invoke) && lowerContains(low, P.dls)) add("PowerShell download-and-run");
        if (lowerContains(low, P.evalB64) || lowerContains(low, P.evalGz)) add("obfuscated PHP");
        if (lowerContains(low, P.mimi) || lowerContains(low, P.sek)) add("credential-theft tool name");
    }
    // entropy is a hint only: it is recorded and mentioned, but never raises an alert on its own
    if (!reasons.empty() && r.entropy >= 7.2 && (exe || r.filetype == "ZIP" || r.filetype == "DATA")) add("high entropy " + std::to_string(r.entropy).substr(0, 4) + " (packed or encrypted)");
    r.reason = reasons; r.suspicious = !reasons.empty(); return r;
}
ScanResult scanFile(const std::string& path, const ScanOptions& o) {
    ScanResult r; int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) { r.error = "cannot open"; return r; }
    struct stat st; if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); r.error = "not a regular file"; return r; }
    if (st.st_size > o.maxFileBytes) { close(fd); r.error = "file too large to scan"; return r; }
    EVP_MD_CTX* c = EVP_MD_CTX_new(); EVP_DigestInit_ex(c, EVP_sha256(), nullptr);
    std::string head; char buf[65536]; ssize_t n; long long total = 0;
    while ((n = read(fd, buf, sizeof buf)) > 0) { EVP_DigestUpdate(c, buf, (size_t)n); total += n; if (head.size() < o.maxContentBytes) head.append(buf, std::min<size_t>((size_t)n, o.maxContentBytes - head.size())); }
    close(fd); unsigned char md[EVP_MAX_MD_SIZE]; unsigned len = 0; EVP_DigestFinal_ex(c, md, &len); EVP_MD_CTX_free(c);
    if (n < 0) { r.error = "read error"; return r; }
    static const char* hx = "0123456789abcdef"; std::string sha; for (unsigned i = 0; i < len; i++) { sha += hx[md[i] >> 4]; sha += hx[md[i] & 15]; }
    return scanBytes(path, head, total, sha, o);
}
std::string hashlistVersion(const std::map<std::string, std::string>& list) {
    EVP_MD_CTX* c = EVP_MD_CTX_new(); EVP_DigestInit_ex(c, EVP_sha256(), nullptr);
    for (const auto& kv : list) { std::string line = kv.first + ":" + kv.second + "\n"; EVP_DigestUpdate(c, line.data(), line.size()); }       // std::map is sorted by hash
    unsigned char d[EVP_MAX_MD_SIZE]; unsigned n = 0; EVP_DigestFinal_ex(c, d, &n); EVP_MD_CTX_free(c);
    static const char* hx = "0123456789abcdef"; std::string out; for (unsigned i = 0; i < 8; i++) { out += hx[d[i] >> 4]; out += hx[d[i] & 15]; } return out;
}
std::string sha256File(const std::string& path, bool follow) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | (follow ? 0 : O_NOFOLLOW)); if (fd < 0) return "";
    struct stat st; if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return ""; }
    EVP_MD_CTX* c = EVP_MD_CTX_new(); EVP_DigestInit_ex(c, EVP_sha256(), nullptr); char buf[65536]; ssize_t n; while ((n = read(fd, buf, sizeof buf)) > 0) EVP_DigestUpdate(c, buf, (size_t)n); close(fd);
    unsigned char md[EVP_MAX_MD_SIZE]; unsigned len = 0; EVP_DigestFinal_ex(c, md, &len); EVP_MD_CTX_free(c); if (n < 0) return "";
    static const char* hx = "0123456789abcdef"; std::string sha; for (unsigned i = 0; i < len; i++) { sha += hx[md[i] >> 4]; sha += hx[md[i] & 15]; } return sha;
}
}
