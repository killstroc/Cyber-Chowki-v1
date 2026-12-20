#include "connect_pc_dialog.h"
#include <QClipboard>
#include <QFont>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

QString ConnectPcDialog::checklistText(const cc::EnrollProgress& p, int row) {
    static const char* names[4] = {"Command received: the PC fetched the setup script", "Files downloaded and checked (Agent, helper, setup script, SHA-256)", "SSH host key reported and pinned by the Console", "Agent enrolled and online"};
    const bool done = row == 0 ? p.scriptServed : row == 1 ? p.filesServed : row == 2 ? p.hostKeyPinned : p.agentOnline;
    return QString(done ? "✔  " : "☐  ") + names[row];
}

ConnectPcDialog::ConnectPcDialog(AppContext& ctx, const cc::EnrollStart& st, const QString& pcName, QWidget* parent) : QDialog(parent), ctx_(ctx), start_(st) {
    setWindowTitle("Connect PC"); setMinimumWidth(820);
    auto* l = new QVBoxLayout(this); l->setContentsMargins(24, 20, 24, 18); l->setSpacing(8);
    auto* h = new QLabel(QString("Connect %1").arg(pcName.toHtmlEscaped())); h->setProperty("h1", true); l->addWidget(h);
    auto* steps = new QLabel("<ol style='margin-left:-18px'>"
        "<li>On the user PC open a terminal. The PC must be able to reach this Console on the lab network.</li>"
        "<li>Type this one command (it is short on purpose, no copy and paste needed) and press Enter. Give the PC's own <b>sudo</b> password when it asks.</li>"
        "<li>Keep this window open. The four ticks below turn green by themselves.</li></ol>");
    steps->setTextFormat(Qt::RichText); steps->setWordWrap(true); l->addWidget(steps);
    cmd_ = new QLineEdit(QString::fromStdString(start_.command)); cmd_->setReadOnly(true); cmd_->setObjectName("enrollCommand"); QFont mono("monospace"); mono.setStyleHint(QFont::Monospace); mono.setPointSize(15); mono.setBold(true); cmd_->setFont(mono); cmd_->setCursorPosition(0); l->addWidget(cmd_);
    left_ = new QLabel; left_->setProperty("muted", true); l->addWidget(left_);
    auto* note = new QLabel("<b>How this is protected.</b> The code is random, works once, expires in 15 minutes and only answers the PC address you typed. The <i>first</i> download of this short command does not check the Console's identity "
        "(a check would not fit in a command you can type). Everything after it is pinned to this Console's public key and checked by SHA-256, and the Agent pins the Console certificate. "
        "On an untrusted network use the longer, fully pinned command below instead.");
    note->setTextFormat(Qt::RichText); note->setWordWrap(true); note->setProperty("muted", true); l->addWidget(note);
    pinned_ = new QLineEdit(QString::fromStdString(start_.pinnedCommand)); pinned_->setReadOnly(true); pinned_->setObjectName("pinnedCommand"); pinned_->setCursorPosition(0); pinned_->hide(); l->addWidget(pinned_);
    for (int i = 0; i < 4; i++) { rows_[i] = new QLabel; rows_[i]->setObjectName(QString("enrollRow%1").arg(i)); l->addWidget(rows_[i]); }
    msg_ = new QLabel; msg_->setWordWrap(true); msg_->setObjectName("enrollMessage"); l->addWidget(msg_);
    auto* b = new QHBoxLayout; auto* copy = new QPushButton("Copy command"); auto* longer = new QPushButton("Show fully pinned command"); auto* adv = new QPushButton("Advanced: manual setup…"); close_ = new QPushButton("Cancel");
    b->addWidget(copy); b->addWidget(longer); b->addWidget(adv); b->addStretch(); b->addWidget(close_); l->addLayout(b);
    connect(copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(cmd_->text()); });
    connect(longer, &QPushButton::clicked, this, [this, longer] { const bool show = pinned_->isHidden(); pinned_->setVisible(show); longer->setText(show ? "Hide fully pinned command" : "Show fully pinned command"); });
    connect(adv, &QPushButton::clicked, this, [this] { manual_ = true; ctx_.enroll->detach(start_.code); finished_ = true; accept(); });
    connect(close_, &QPushButton::clicked, this, [this] { finished_ ? accept() : reject(); });
    timer_ = new QTimer(this); timer_->setInterval(1000); connect(timer_, &QTimer::timeout, this, &ConnectPcDialog::tick); timer_->start(); tick();
}
void ConnectPcDialog::tick() {
    auto p = ctx_.enroll->progress(start_.code);
    for (int i = 0; i < 4; i++) rows_[i]->setText(checklistText(p, i));
    emit ctx_.bus->changed();
    if (p.agentOnline) { finished_ = true; close_->setText("Done"); left_->setText("Finished."); msg_->setStyleSheet("color:#7cc08a;font-weight:600"); msg_->setText("The PC is online. It now appears in Users & Groups; scan it from Network Scan."); timer_->stop(); return; }
    if (p.failed) { msg_->setStyleSheet("color:#e5736b;font-weight:600"); msg_->setText(QString::fromStdString(p.failure)); }
    if (!p.known || p.expired || p.cancelled) { left_->setText("This code has expired or was cancelled. Close this window and start Add PC again."); timer_->stop(); if (p.expired) { msg_->setStyleSheet("color:#e5736b;font-weight:600"); msg_->setText("The code expired before the PC finished. The Pending PC was removed again."); } return; }
    left_->setText(QString("One-time code expires in %1:%2 (the code is inside the command)").arg(p.secondsLeft / 60).arg(p.secondsLeft % 60, 2, 10, QChar('0')));
}
void ConnectPcDialog::reject() {
    if (!finished_) { ctx_.enroll->cancel(start_.code); emit ctx_.bus->changed(); }
    QDialog::reject();
}
