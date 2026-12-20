#pragma once
// Malware scan (SPEC 7.6 step 2): known-bad SHA-256, file type vs extension, entropy (a hint only), a few string rules, EICAR.
// This is hash + heuristic detection. It is NOT an antivirus (docs/LIMITATIONS.md).
#include <map>
#include <set>
#include <string>
namespace ca {
struct ScanResult {
    bool ok = false; std::string error;
    std::string sha256, filetype, reason; long long size = 0; double entropy = 0;
    bool suspicious = false;
};
struct ScanOptions { std::map<std::string, std::string> badHashes;      // sha256 (lower case) -> label ("Mirai", "Demo malware")
     size_t maxContentBytes = 1u << 20; long long maxFileBytes = 512ll << 20; };
double shannonEntropy(const std::string& bytes);                       // 0..8 bits per byte
std::string sniffType(const std::string& head);                        // PE ELF ZIP PDF PNG JPEG GIF GZIP RAR 7Z OLE SCRIPT TEXT DATA
std::string extensionOf(const std::string& path);                      // lower-case last extension without the dot, or ""
// Pure function over bytes (used for files and by the tests, which never write test malware to disk).
ScanResult scanBytes(const std::string& path, const std::string& head, long long totalSize, const std::string& sha256, const ScanOptions& o);
// Reads the file without following symlinks; hashes the whole file, inspects the first maxContentBytes.
ScanResult scanFile(const std::string& path, const ScanOptions& o);
// Fingerprint of a whole list: first 16 hex characters of SHA-256 over the lines "hash:label\n" sorted by hash. Console and Agent compute it the same way,
// so the Console can tell from the heartbeat whether an Agent has the current list.
std::string hashlistVersion(const std::map<std::string, std::string>& list);
// SHA-256 of a whole file. followLinks=true is for "/proc/self/exe" (the running program); everything else is read without following symlinks. "" on error.
std::string sha256File(const std::string& path, bool followLinks);
std::string eicarString();                                             // built at run time so no source file contains the intact test string
}
