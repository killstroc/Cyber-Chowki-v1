#include "idle_watcher.h"
#include <QEvent>
IdleWatcher::IdleWatcher(std::function<long long()> n, std::function<int()> t, QObject* parent) : QObject(parent), now_(std::move(n)), timeout_(std::move(t)), last_(now_()) {}
bool IdleWatcher::check() {
    if (fired_) return false; const long long now = now_();
    if (now < last_) { last_ = now; return false; }                         // clock moved back: restart the idle period
    if (now - last_ >= (long long)timeout_() * 60) { fired_ = true; emit timedOut(); return true; }
    return false;
}
bool IdleWatcher::eventFilter(QObject* o, QEvent* e) {
    switch (e->type()) { case QEvent::MouseButtonPress: case QEvent::MouseMove: case QEvent::KeyPress: case QEvent::Wheel: case QEvent::TouchBegin: poke(); break; default: break; }
    return QObject::eventFilter(o, e);
}
