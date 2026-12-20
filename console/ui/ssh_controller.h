#pragma once
// Glue only: runs the blocking SSH calls on a worker thread and shows the host-key confirmation.
// All decisions (validation, pinning, database, audit, reports) are in cc::PcAdmin, which is tested without a GUI.
// The database is only touched on the main thread; the worker gets plain copies of the key and address.
#include "pc_admin.h"
#include <QObject>
#include <QString>
class QWidget;
class SshController : public QObject {
    Q_OBJECT
public:
    explicit SshController(cc::PcAdmin& admin, QObject* parent = nullptr) : QObject(parent), admin_(admin) {}
    bool busy() const { return busy_; }
    // Starts the action; the result arrives through finished(). 'parent' is used for the host-key dialog.
    void run(long long userId, const QString& action, QWidget* parent);
signals:
    void started(long long userId, const QString& action);
    void finished(long long userId, const QString& action, bool ok, const QString& message, bool hostKeyMismatch);
    void replied(long long userId, const QString& action, const QString& rawJson, bool ok);     // emitted just BEFORE finished(): the helper's answer to read actions (acl-get, list-dir)
private:
    void go(long long userId, const cc::SshPlan& plan, QWidget* parent);
    void fail(long long userId, const QString& action, const QString& msg) { busy_ = false; emit finished(userId, action, false, msg, false); }
    cc::PcAdmin& admin_; bool busy_ = false;
};
