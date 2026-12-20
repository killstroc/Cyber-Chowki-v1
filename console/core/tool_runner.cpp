#include "tool_runner.h"
#include <QProcess>
#include <QTimer>
#include <QStringList>
namespace cc {
ToolRunner::ToolRunner(QObject* parent) : QObject(parent), proc_(new QProcess(this)), killTimer_(new QTimer(this)), timeout_(new QTimer(this)) {
    killTimer_->setSingleShot(true); timeout_->setSingleShot(true);
    connect(proc_, &QProcess::readyReadStandardOutput, this, [this] { out_ += QString::fromUtf8(proc_->readAllStandardOutput()); emit outputChunk(out_); });
    connect(proc_, &QProcess::readyReadStandardError, this, [this] { err_ += QString::fromUtf8(proc_->readAllStandardError()); });
    connect(proc_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError e) { if (e == QProcess::FailedToStart) emit failedToStart("Could not start " + proc_->program() + ". Is it installed?"); });
    connect(proc_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus st) {
        killTimer_->stop(); timeout_->stop();
        out_ += QString::fromUtf8(proc_->readAllStandardOutput()); err_ += QString::fromUtf8(proc_->readAllStandardError());
        emit finished(code, st == QProcess::CrashExit && !cancelled_ && !timedOut_, cancelled_, timedOut_, out_, err_);
    });
    connect(killTimer_, &QTimer::timeout, this, [this] { if (running()) proc_->kill(); });
    connect(timeout_, &QTimer::timeout, this, [this] { timedOut_ = true; cancel(); });
}
bool ToolRunner::running() const { return proc_->state() != QProcess::NotRunning; }
bool ToolRunner::start(const ToolJob& job, int timeoutSeconds) {
    if (running() || job.program.empty()) return false;
    out_.clear(); err_.clear(); cancelled_ = timedOut_ = false;
    QStringList args; for (const auto& a : job.args) args << QString::fromStdString(a);
    proc_->start(QString::fromStdString(job.program), args);        // program + argument list: no shell involved
    if (timeoutSeconds > 0) timeout_->start(timeoutSeconds * 1000);
    return true;
}
void ToolRunner::cancel() { if (!running()) return; if (!timedOut_) cancelled_ = true; proc_->terminate(); killTimer_->start(2000); }
}
