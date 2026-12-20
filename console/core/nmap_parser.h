#pragma once
// Parses `nmap -oX -` output with QXmlStreamReader (SPEC 5.4). Pure parsing, no process handling.
#include <string>
#include <vector>
#include <QString>
namespace cc {
struct ScanPort { std::string proto; int port = 0; std::string state; std::string service, product, banner; };  // state: open|closed|filtered|open|filtered
struct ScanResult {
    bool ok = false; std::string error;
    std::string host, hostState;            // hostState "up"/"down"
    std::vector<ScanPort> ports;            // only ports nmap listed individually
    int extraClosed = 0, extraFiltered = 0; // nmap collapses the rest into <extraports>
    double finalPercent = 0;
};
ScanResult parseNmapXml(const QString& xml);
// Last "percent" value from a (possibly unfinished) nmap XML stream, for the progress bar. -1 if none yet.
double nmapProgressPercent(const QString& partialXml);
// Name of the scan phase nmap is in ("SYN Stealth Scan", "UDP Scan", ...), "" if unknown.
QString nmapProgressTask(const QString& partialXml);
// Turns a finished nmap process into a ScanResult or a plain-language failure reason (privileges, timeout, cancel...).
bool interpretNmapRun(int exitCode, bool crashed, bool cancelled, bool timedOut, const QString& out, const QString& err, ScanResult& result, std::string& reason);
std::string summarizeScan(const ScanResult& r);   // one plain line
}
