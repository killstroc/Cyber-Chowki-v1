#pragma once
// Runs one external tool through QProcess with an argument list (S-9). Never a shell string.
#include "tool_jobs.h"
#include <QObject>
#include <QString>
class QProcess; class QTimer;
namespace cc {
class ToolRunner : public QObject {
    Q_OBJECT
public:
    explicit ToolRunner(QObject* parent = nullptr);
    bool start(const ToolJob& job, int timeoutSeconds = 0);
    void cancel();
    bool running() const;
signals:
    void outputChunk(const QString& stdoutSoFar);        // growing stdout, for progress parsing
    void finished(int exitCode, bool crashed, bool cancelled, bool timedOut, const QString& out, const QString& err);
    void failedToStart(const QString& message);
private:
    QProcess* proc_; QTimer* killTimer_; QTimer* timeout_; QString out_, err_; bool cancelled_ = false, timedOut_ = false;
};
}
