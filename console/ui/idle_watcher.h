#pragma once
// Signs the admin out after a period without mouse or keyboard input. The decision (check) is pure and testable; the event filter only calls poke().
#include <QObject>
#include <functional>
class IdleWatcher : public QObject {
    Q_OBJECT
public:
    IdleWatcher(std::function<long long()> nowSeconds, std::function<int()> timeoutMinutes, QObject* parent = nullptr);
    void poke() { last_ = now_(); }
    bool check();                         // true (and emits timedOut once) when idle for >= the timeout
protected:
    bool eventFilter(QObject* o, QEvent* e) override;
signals:
    void timedOut();
private:
    std::function<long long()> now_; std::function<int()> timeout_; long long last_; bool fired_ = false;
};
