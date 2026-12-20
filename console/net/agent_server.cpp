#include "agent_server.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QHash>
#include <QHostAddress>
#include <QMetaObject>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslServer>
#include <QSslSocket>
#include <QTimer>
#include <atomic>
#include <memory>

class AgentWorker : public QObject {
    Q_OBJECT
public:
    AgentWorker(AgentServer* owner, QObject* mainSide) : owner_(owner), main_(mainSide) {}
    struct Conn { bool http = false; std::string peer, httpBuf; QSslSocket* sock = nullptr; ca::LineReader reader; std::unique_ptr<cc::HubSession> hub; QTimer* deadline = nullptr; qint64 lastRx = 0; bool closing = false; };
    QSslServer* server = nullptr; QString startError; quint16 boundPort = 0;
    AgentServer* owner_; QObject* main_;
public slots:
    void start(const QString& bind, quint16 port, const QString& certPath, const QString& keyPath) {
        server = new QSslServer(this);
        QSslConfiguration conf = QSslConfiguration::defaultConfiguration();
        auto certs = QSslCertificate::fromPath(certPath); QFile kf(keyPath); QSslKey key; if (kf.open(QIODevice::ReadOnly)) key = QSslKey(&kf, QSsl::Ec, QSsl::Pem);
        if (certs.isEmpty() || key.isNull()) { startError = "cannot load the Console certificate or key"; return; }
        conf.setLocalCertificate(certs.first()); conf.setPrivateKey(key);
        conf.setAllowedNextProtocols({QByteArray("http/1.1")});                 // curl asks for h2/http/1.1: it is answered with http/1.1; the Agent offers nothing
        conf.setProtocol(QSsl::TlsV1_3);                                          // S-15: TLS 1.3 only, nothing older
        conf.setPeerVerifyMode(QSslSocket::VerifyNone);                           // Agents are authenticated by the hello MAC, not by client certificates
        server->setSslConfiguration(conf); server->setHandshakeTimeout(10000);
        connect(server, &QSslServer::pendingConnectionAvailable, this, &AgentWorker::onNew);
        QHostAddress addr = bind.isEmpty() ? QHostAddress(QHostAddress::AnyIPv4) : QHostAddress(bind);
        if (!server->listen(addr, port)) { startError = server->errorString(); return; }
        boundPort = server->serverPort();
    }
    void stopAll() { if (server) { server->close(); } for (auto c : conns_.values()) c->sock->abort(); }
    void send(const QString& dev, const QByteArray& line) { Conn* c = byDevice_.value(dev, nullptr); if (c && !c->closing && c->sock->state() == QAbstractSocket::ConnectedState) c->sock->write(line); }
private:
    template <class R, class F> R call(F f) { R r; QMetaObject::invokeMethod(main_, [&] { r = f(); }, Qt::BlockingQueuedConnection); return r; }     // run on the main thread (database)
private slots:
    void onNew() {
        while (auto* s = qobject_cast<QSslSocket*>(server->nextPendingConnection())) {
            if (conns_.size() >= 64) { s->abort(); s->deleteLater(); continue; }
            auto c = std::make_shared<Conn>(); c->sock = s; c->lastRx = QDateTime::currentMSecsSinceEpoch(); conns_.insert(s, c);
            const std::string peer = s->peerAddress().toString().replace("::ffff:", "").toStdString();
            c->peer = peer; c->hub.reset(new cc::HubSession(owner_->svc_, owner_->clock_, peer));
            c->deadline = new QTimer(s); c->deadline->setSingleShot(true); c->deadline->setInterval(10000);                      // must authenticate within 10 s
            connect(c->deadline, &QTimer::timeout, s, [s, c] { if (!c->http && !c->hub->authenticated()) s->abort(); }); c->deadline->start();
            QTimer* httpEnd = new QTimer(s); httpEnd->setSingleShot(true); httpEnd->setInterval(120000); connect(httpEnd, &QTimer::timeout, s, [s, c] { if (c->http) s->abort(); }); httpEnd->start();     // a download page connection never lives longer than 2 minutes
            QTimer* idle = new QTimer(s); idle->setInterval(15000); connect(idle, &QTimer::timeout, s, [s, c] { if (c->hub->authenticated() && QDateTime::currentMSecsSinceEpoch() - c->lastRx > 150000) s->abort(); }); idle->start();   // heartbeats are every 30 s
            connect(s, &QSslSocket::readyRead, this, [this, c] { onData(c); });
            connect(s, &QSslSocket::disconnected, this, [this, s] { drop(s); });
            connect(s, &QSslSocket::sslErrors, s, [s](const QList<QSslError>&) { s->abort(); });
            auto begin = [this, c] { if (c->sock->sslConfiguration().nextNegotiatedProtocol() == QByteArray("http/1.1")) { c->http = true; return; }     // curl: no Agent challenge, wait for its request
                c->sock->write(QByteArray::fromStdString(call<std::string>([c] { return c->hub->begin(); }))); };
            if (s->isEncrypted()) begin(); else connect(s, &QSslSocket::encrypted, this, begin);
        }
    }
    void onHttp(std::shared_ptr<Conn> c) {
        if (c->closing) return; QByteArray d = c->sock->readAll(); c->httpBuf.append(d.constData(), (size_t)d.size());
        cc::PageRequest req; const cc::PageParse st = cc::parsePageRequest(c->httpBuf, req); if (st == cc::PageParse::NeedMore) return;
        c->closing = true; cc::PageReply rep;                                                                              // everything that is not exactly right gets the bare 404
        if (st == cc::PageParse::Ok && owner_->enroll_) rep = call<cc::PageReply>([&] { return owner_->enroll_->handle(req, c->peer); });
        c->sock->write(QByteArray::fromStdString(cc::formatPageReply(rep))); emit changed(); c->sock->disconnectFromHost();
    }
    void onData(std::shared_ptr<Conn> c) {
        if (c->http) { onHttp(c); return; }
        if (c->closing) return; QByteArray d = c->sock->readAll(); c->lastRx = QDateTime::currentMSecsSinceEpoch();
        if (!c->reader.feed(d.constData(), (size_t)d.size())) { c->sock->abort(); return; }                                  // line over 1 MiB: protocol violation
        std::string line;
        while (!c->closing && c->reader.next(line)) {
            cc::HubSession::Result r = call<cc::HubSession::Result>([&] { return c->hub->onLine(line); });
            for (auto& o : r.out) c->sock->write(QByteArray::fromStdString(o));
            if (r.becameOnline) { const QString dev = QString::fromStdString(c->hub->deviceId()); if (Conn* old = byDevice_.value(dev, nullptr)) if (old != c.get()) { old->closing = true; old->sock->abort(); }
                byDevice_.insert(dev, c.get()); emit online(c->hub->userId(), dev); }
            if (r.done.known) emit done(r.done);
            emit changed();
            if (r.close) { c->closing = true; c->sock->flush(); c->sock->disconnectFromHost(); }
        }
    }
    void drop(QSslSocket* s) { auto c = conns_.take(s); if (c) { for (auto it = byDevice_.begin(); it != byDevice_.end();) { if (it.value() == c.get()) it = byDevice_.erase(it); else ++it; } } s->deleteLater(); emit changed(); }
signals:
    void online(long long userId, const QString& device); void done(const cc::CommandDone&); void changed();
private:
    QHash<QSslSocket*, std::shared_ptr<Conn>> conns_; QHash<QString, Conn*> byDevice_;
};

AgentServer::AgentServer(cc::AgentService& svc, cc::ConsoleCert cert, std::function<long long()> clock, QObject* parent) : QObject(parent), svc_(svc), cert_(std::move(cert)), clock_(std::move(clock)) {
    qRegisterMetaType<cc::CommandDone>();
    worker_ = new AgentWorker(this, this); worker_->moveToThread(&thread_);
    // worker -> main: signals are queued automatically across threads; coalesce 'changed' so heartbeats do not redraw the UI constantly
    connect(worker_, &AgentWorker::online, this, &AgentServer::agentOnline); connect(worker_, &AgentWorker::done, this, &AgentServer::commandDone);
    coalesce_ = new QTimer(this); coalesce_->setSingleShot(true); coalesce_->setInterval(500); connect(coalesce_, &QTimer::timeout, this, &AgentServer::dataChanged);
    connect(worker_, &AgentWorker::changed, this, [this] { if (!coalesce_->isActive()) coalesce_->start(); });
    thread_.start();
}
AgentServer::~AgentServer() { shutdown(); delete worker_; }
bool AgentServer::start(const QString& bind, quint16 port, QString* err) {
    QMetaObject::invokeMethod(worker_, [&] { worker_->start(bind, port, QString::fromStdString(cert_.certPath), QString::fromStdString(cert_.keyPath)); }, Qt::BlockingQueuedConnection);     // main -> worker blocks only for listen(); the worker never waits on main meanwhile
    if (!worker_->startError.isEmpty()) { if (err) *err = worker_->startError; return false; }
    port_ = worker_->boundPort; return true;
}
void AgentServer::stop() {                    // closes the listener and every connection; the worker thread stays alive so start() can be called again
    if (!thread_.isRunning()) return;
    auto done = std::make_shared<std::atomic<bool>>(false);
    QMetaObject::invokeMethod(worker_, [this, done] { worker_->stopAll(); *done = true; }, Qt::QueuedConnection);
    while (!*done) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);        // the worker may be waiting for the main thread (database call): keep serving it
}
void AgentServer::shutdown() {
    if (!thread_.isRunning()) return;
    QMetaObject::invokeMethod(worker_, [this] { worker_->stopAll(); }, Qt::QueuedConnection); thread_.quit();
    // The worker may be waiting for the main thread (database call); keep serving the main event loop until it is done, otherwise both would wait for each other.
    while (!thread_.wait(20)) QCoreApplication::processEvents();
}
void AgentServer::sendLine(const QString& dev, const QByteArray& line) { QMetaObject::invokeMethod(worker_, [this, dev, line] { worker_->send(dev, line); }, Qt::QueuedConnection); }
#include "agent_server.moc"
