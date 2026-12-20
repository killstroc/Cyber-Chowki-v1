#include "agent_controller.h"
#include <QDateTime>

AgentController::AgentController(AgentServer& s, QObject* parent) : QObject(parent), srv_(s) {
    connect(&srv_, &AgentServer::commandDone, this, &AgentController::onDone);
    connect(&srv_, &AgentServer::dataChanged, this, &AgentController::changed);
    connect(&srv_, &AgentServer::agentOnline, this, [this](long long uid, const QString&) {
        pushHashlist(uid, false); run(uid, "report", ca::json::object(), 0, true);          // catch up with the known-bad list if the Agent's version differs, and learn whether the PC is still isolated
        emit changed(); });
    sweepTimer_.setInterval(10000); connect(&sweepTimer_, &QTimer::timeout, this, &AgentController::sweep); sweepTimer_.start();
    keepTimer_.setInterval(30000); connect(&keepTimer_, &QTimer::timeout, this, &AgentController::keepAlive); keepTimer_.start();
}
bool AgentController::run(long long uid, const QString& cmd, const ca::json& args, long long alertId, bool silent, QString* error) {
    cc::Prepared p = srv_.service().prepare(uid, cmd.toStdString(), args, alertId);
    if (!p.ok) { if (error) *error = QString::fromStdString(p.error); if (!silent) emit finished(uid, cmd, false, QString::fromStdString(p.error)); return false; }
    auto* t = new QTimer(this); t->setSingleShot(true); t->setInterval(20000); timers_.insert(p.id, t); silent_.insert(p.id, silent);
    const long long id = p.id; connect(t, &QTimer::timeout, this, [this, id, uid, cmd] {                                         // no answer in 20 s
        bool sil = silent_.take(id); timers_.take(id)->deleteLater(); srv_.service().commandTimedOut(id);
        if (!sil) emit finished(uid, cmd, false, "The Agent did not answer in time."); emit changed(); });
    t->start(); srv_.sendLine(QString::fromStdString(p.deviceId), QByteArray::fromStdString(p.line)); return true;
}
void AgentController::onDone(const cc::CommandDone& d) {
    if (QTimer* t = timers_.take(d.id)) { t->stop(); t->deleteLater(); } bool sil = silent_.take(d.id);
    if (!sil || !d.ok) { if (!sil) emit finished(d.userId, QString::fromStdString(d.cmd), d.ok, QString::fromStdString(d.message)); }
    emit changed();
}
void AgentController::sweep() {
    if (!srv_.service().sweepOffline().empty()) emit changed();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();                                   // an Agent whose heartbeat shows an old list gets the current one (at most every 2 minutes per PC)
    for (long long uid : srv_.service().onlineUsers()) if (now - lastPush_.value(uid, 0) > 120000) pushHashlist(uid, false);
}
int AgentController::pushHashlist(long long uid, bool force) {
    auto& svc = srv_.service(); const std::string cur = svc.knownBadVersion(), have = svc.agentListVersion(uid);
    if (!force && have == cur) return 0;
    auto entries = svc.knownBadEntries(); lastPush_[uid] = QDateTime::currentMSecsSinceEpoch();
    if (have.empty()) {                                            // an older Agent that does not report a version: the old plain-list form, which fits only a short list in one command
        if (entries.size() > 12000) { svc.noteAudit("hashlist_not_sent", "the known-bad list (" + std::to_string(entries.size()) + " entries) was not sent to a PC whose Agent is too old to take a long list; update that Agent"); return 0; }
        ca::json hl = ca::json::array(); for (auto& e : entries) hl.push_back(e.first); return run(uid, "update_hashlist", {{"hashes", hl}}, 0, true) ? 1 : 0;
    }
    const size_t per = 5000, parts = std::max<size_t>(1, (entries.size() + per - 1) / per); int sent = 0;
    for (size_t p = 1; p <= parts; p++) {
        ca::json arr = ca::json::array(); for (size_t i = (p - 1) * per; i < std::min(entries.size(), p * per); i++) arr.push_back(ca::json::array({entries[i].first, entries[i].second}));
        if (!run(uid, "update_hashlist", {{"version", cur}, {"part", (long long)p}, {"parts", (long long)parts}, {"entries", arr}}, 0, true)) break; sent++;
    }
    return sent;
}
void AgentController::refreshReport(long long uid) {                                          // a fresh list of listening sockets after a port or program change (silent; the page updates when it arrives)
    auto& org = srv_.service().org(); cc::UserRow u; if (!org.users().find(uid, u) || u.status != "online") return; run(uid, "report", ca::json::object(), 0, true);
}
void AgentController::crossCheckAfterScan(long long uid) {
    auto& org = srv_.service().org(); cc::UserRow u; if (!org.users().find(uid, u)) return;
    if (u.status != "online") { org.crossCheck(uid); emit changed(); return; }
    org.expectCrossCheck(uid); if (!run(uid, "report", ca::json::object(), 0, true)) { org.cancelExpectedCrossCheck(uid); org.crossCheck(uid); } emit changed();
}
int AgentController::pushHashlistToAll(bool force, int* online, int* current) { int n = 0, on = 0, cur = 0; for (long long uid : srv_.service().onlineUsers()) { on++; const bool same = srv_.service().agentListVersion(uid) == srv_.service().knownBadVersion(); if (pushHashlist(uid, force) > 0) n++; else if (same && !force) cur++; } if (online) *online = on; if (current) *current = cur; return n; }          // "current": PCs that already have exactly this list (nothing to send)
void AgentController::keepAlive() { for (long long uid : srv_.service().isolatedUsers()) run(uid, "keep_isolated", ca::json::object(), 0, true); }

void AgentController::pause() { sweepTimer_.stop(); keepTimer_.stop(); }
void AgentController::resume() { sweepTimer_.start(); keepTimer_.start(); }
