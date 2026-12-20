#pragma once
// Watches the internet connection every 30 seconds (and on checkNow) on a worker thread; the UI shows the result. The check is injectable so tests use no network.
#include <QObject>
#include <functional>
class QTimer;
class NetStatus : public QObject {
    Q_OBJECT
public:
    explicit NetStatus(std::function<bool()> check, int intervalMs = 30000, QObject* parent = nullptr);
    bool online() const { return online_; }
    void checkNow();                       // asynchronous; emits changed() only when the state differs
    void setOnlineForTests(bool on) { set(on); }
signals:
    void changed(bool online);
private:
    void set(bool on);
    std::function<bool()> check_; bool online_ = true, busy_ = false; QTimer* timer_;
};
