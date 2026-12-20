#include "ssh_controller.h"
#include <QFutureWatcher>
#include <QMessageBox>
#include <QPushButton>
#include <QtConcurrent>

void SshController::run(long long userId, const QString& qaction, QWidget* parent) {
    if (busy_) { emit finished(userId, qaction, false, "Another SSH action is still running. Wait for it to finish.", false); return; }
    const std::string action = qaction.toStdString();
    cc::SshPlan plan = admin_.plan(userId, action);
    if (!plan.ok) { emit finished(userId, qaction, false, QString::fromStdString(plan.error), false); return; }
    busy_ = true; emit started(userId, qaction);
    if (!plan.needHostKey) { go(userId, plan, parent); return; }
    // First connection (SPEC 7.3 step 4): fetch the host key WITHOUT logging in, show it, let the admin confirm it.
    const std::string ip = plan.target.ip;
    auto* w = new QFutureWatcher<cc::SshResult>(this);
    connect(w, &QFutureWatcher<cc::SshResult>::finished, this, [this, w, userId, plan, qaction, parent] {
        cc::SshResult r = w->result(); w->deleteLater();
        if (r.status != cc::SshStatus::HostKeyUnknown || r.seenFingerprint.empty()) { fail(userId, qaction, QString("Could not read the PC's SSH host key: ") + cc::sshStatusText(r.status) + (r.message.empty() ? "" : " (" + QString::fromStdString(r.message) + ")")); return; }
        cc::UserRow u; admin_.users().find(userId, u);
        QString fp = QString::fromStdString(r.seenFingerprint);
        QMessageBox box(QMessageBox::Question, "Confirm this PC's SSH host key",
            QString("First connection to <b>%1</b> (%2).<br><br>The PC presented this SSH host key:<br><b><tt>%3</tt></b><br><br>"
                    "Compare it with the fingerprint printed at the end of <tt>setup-user-pc.sh</tt> on that PC. "
                    "Only continue if they are identical. Nothing has been sent to the PC yet.")
                .arg(QString::fromStdString(u.name).toHtmlEscaped(), QString::fromStdString(u.ip), fp.toHtmlEscaped()), QMessageBox::NoButton, parent);
        box.setTextFormat(Qt::RichText);
        auto* yes = box.addButton("They match, trust this PC", QMessageBox::AcceptRole); box.addButton("Cancel", QMessageBox::RejectRole); box.setDefaultButton(nullptr);
        box.exec();
        if (box.clickedButton() != static_cast<QAbstractButton*>(yes)) { fail(userId, qaction, "Cancelled: the host key was not confirmed."); return; }
        if (!admin_.pinHostKey(userId, r.seenFingerprint)) { fail(userId, qaction, "Could not store the host key."); return; }
        go(userId, admin_.plan(userId, plan.action), parent);
    });
    w->setFuture(QtConcurrent::run([ip] { return cc::sshFetchHostKey(ip, 22, 10); }));
}

void SshController::go(long long userId, const cc::SshPlan& plan, QWidget*) {
    if (!plan.ok || plan.needHostKey) { fail(userId, QString::fromStdString(plan.action), "Host key is not confirmed."); return; }
    auto* w = new QFutureWatcher<cc::SshResult>(this);
    const QString qaction = QString::fromStdString(plan.action); const cc::SshTarget target = plan.target; const std::string action = plan.action;
    connect(w, &QFutureWatcher<cc::SshResult>::finished, this, [this, w, userId, action, qaction] {
        cc::SshResult r = w->result(); w->deleteLater();
        cc::SshOutcome o = admin_.complete(userId, action, r);          // main thread: database, audit, report
        busy_ = false; emit replied(userId, qaction, QString::fromStdString(o.rawJson), o.ok); emit finished(userId, qaction, o.ok, QString::fromStdString(o.message), o.hostKeyMismatch);
    });
    w->setFuture(QtConcurrent::run([target, action] { return cc::sshRun(target, action, 20); }));
}
