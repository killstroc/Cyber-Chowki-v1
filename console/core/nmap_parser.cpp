#include "nmap_parser.h"
#include <QXmlStreamReader>
#include <QRegularExpression>
namespace cc {
ScanResult parseNmapXml(const QString& xml) {
    ScanResult r; QXmlStreamReader x(xml); bool sawRun = false, inPorts = false;
    while (!x.atEnd()) {
        x.readNext();
        if (x.isStartElement()) {
            const auto n = x.name();
            if (n == u"nmaprun") sawRun = true;
            else if (n == u"status") r.hostState = x.attributes().value("state").toString().toStdString();
            else if (n == u"address" && x.attributes().value("addrtype") == u"ipv4") r.host = x.attributes().value("addr").toString().toStdString();
            else if (n == u"ports") inPorts = true;
            else if (inPorts && n == u"extraports") {
                int c = x.attributes().value("count").toInt(); QString st = x.attributes().value("state").toString();
                if (st == "closed") r.extraClosed += c; else r.extraFiltered += c;
            } else if (inPorts && n == u"port") {
                ScanPort p; p.proto = x.attributes().value("protocol").toString().toStdString(); p.port = x.attributes().value("portid").toInt();
                while (!(x.isEndElement() && x.name() == u"port") && !x.atEnd()) {
                    x.readNext();
                    if (x.isStartElement() && x.name() == u"state") p.state = x.attributes().value("state").toString().toStdString();
                    else if (x.isStartElement() && x.name() == u"service") {
                        p.service = x.attributes().value("name").toString().toStdString(); p.product = x.attributes().value("product").toString().toStdString();
                        QString v = x.attributes().value("version").toString(); if (!v.isEmpty()) p.banner = (p.product + " " + v.toStdString());
                        else p.banner = p.product;
                    }
                }
                if ((p.proto == "tcp" || p.proto == "udp") && p.port > 0 && p.port < 65536 && !p.state.empty()) r.ports.push_back(p);   // ignore anything malformed
            } else if (n == u"finished") { /* summary only */ }
            else if (n == u"taskprogress") r.finalPercent = x.attributes().value("percent").toDouble();
        } else if (x.isEndElement() && x.name() == u"ports") inPorts = false;
    }
    if (x.hasError()) { r.error = x.errorString().toStdString(); return r; }
    if (!sawRun) { r.error = "not nmap XML output"; return r; }
    r.ok = true; return r;
}
double nmapProgressPercent(const QString& s) {
    static const QRegularExpression re("<taskprogress[^>]*percent=\"([0-9.]+)\""); double last = -1;
    auto it = re.globalMatch(s); while (it.hasNext()) last = it.next().captured(1).toDouble(); return last;
}
QString nmapProgressTask(const QString& s) {
    static const QRegularExpression re("<taskprogress task=\"([^\"]+)\""); QString last;
    auto it = re.globalMatch(s); while (it.hasNext()) last = it.next().captured(1); return last;
}
bool interpretNmapRun(int code, bool crashed, bool cancelled, bool timedOut, const QString& out, const QString& err, ScanResult& r, std::string& reason) {
    if (cancelled) { reason = "cancelled by the admin"; return false; }
    if (timedOut) { reason = "timed out (UDP scans can be slow)"; return false; }
    if (crashed) { reason = "nmap crashed"; return false; }
    if (code != 0) {
        QString e = err.trimmed();
        if (e.contains("root privileges", Qt::CaseInsensitive) || e.contains("requires root", Qt::CaseInsensitive) || e.contains("Operation not permitted", Qt::CaseInsensitive))
            reason = "nmap needs raw-socket privilege. Run: sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which nmap))";
        else reason = "nmap exited with code " + std::to_string(code) + (e.isEmpty() ? "" : ": " + e.left(200).toStdString());
        return false;
    }
    r = parseNmapXml(out);
    if (!r.ok) { reason = "could not read the nmap output: " + r.error; return false; }
    return true;
}
std::string summarizeScan(const ScanResult& r) {
    int open = 0, high = 0; std::string list;
    for (auto& p : r.ports) if (p.state == "open") { open++; if (!list.empty()) list += ", "; list += p.proto + "/" + std::to_string(p.port); }
    if (!open) return "No open ports were found (" + std::to_string(r.extraClosed + (int)r.ports.size()) + " closed, " + std::to_string(r.extraFiltered) + " filtered or open|filtered).";
    (void)high; return std::to_string(open) + " open port(s): " + list + ".";
}
}
