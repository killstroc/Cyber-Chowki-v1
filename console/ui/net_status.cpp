#include "net_status.h"
#include <QFutureWatcher>
#include <QTimer>
#include <QtConcurrent/QtConcurrent>
NetStatus::NetStatus(std::function<bool()> check, int ms, QObject* parent) : QObject(parent), check_(std::move(check)) {
    timer_ = new QTimer(this); timer_->setInterval(ms); connect(timer_, &QTimer::timeout, this, &NetStatus::checkNow); timer_->start();
}
void NetStatus::checkNow() {
    if (busy_ || !check_) return; busy_ = true; auto f = check_;
    auto* w = new QFutureWatcher<bool>(this); connect(w, &QFutureWatcher<bool>::finished, this, [this, w] { const bool ok = w->result(); w->deleteLater(); busy_ = false; set(ok); });
    w->setFuture(QtConcurrent::run([f] { return f(); }));
}
void NetStatus::set(bool on) { if (on == online_) return; online_ = on; emit changed(on); }
