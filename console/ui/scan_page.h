#pragma once
// Network Scan page (SPEC 5.4, section 6): selected PC in the middle, TCP ports branch left (cyan), UDP right (gold).
#include "app_context.h"
#include "tool_runner.h"
#include "port_view.h"
#include <QWidget>
#include <QTimer>
#include <set>
#include <vector>
class QComboBox; class QLabel; class QProgressBar; class QPushButton; class QTableWidget;
class PortMapWidget : public QWidget {
    Q_OBJECT
public:
    explicit PortMapWidget(QWidget* p = nullptr);
    void setTarget(const QString& name, const QString& ip, int risk, bool hasTarget);
    void setPorts(const std::vector<cc::ShownPort>& ports);
    void setScanning(bool s, const QString& status) { scanning_ = s; status_ = status; update(); }
    bool animating() const { return false; }          // a still picture: no timer
    bool hasScan() const { return !ports_.empty() || risk_ >= 0; }
    void setStatus(const QString& s) { status_ = s; update(); }
signals:
    void circleClicked();
protected:
    void paintEvent(QPaintEvent*) override; void mouseMoveEvent(QMouseEvent*) override; void mousePressEvent(QMouseEvent*) override;
private:
    struct Node { QRectF box; cc::ShownPort sp; QPointF dot; };
    void layoutNodes(); QRectF cardRect() const; int legendH() const; QPointF ringCentre() const { return {cardRect().center().x(), cardRect().top() + 262}; }
    QString name_, ip_; int risk_ = 0; bool hasTarget_ = false, scanning_ = false; QString status_;
    std::vector<cc::ShownPort> ports_; std::vector<Node> nodes_;
};
class ScanPage : public QWidget {
    Q_OBJECT
public:
    explicit ScanPage(AppContext& ctx, QWidget* parent = nullptr);
    void selectUser(long long id);
    // NEXT_TASK_13: the page shows a PC's scan only if that PC was scanned during this run of the Console. The stored scan stays in the database (risk score, Reports), it is just not shown on start.
    bool scannedThisSession(long long userId) const { return sessionScanned_.count(userId) != 0; }
    void markScannedThisSession(long long userId);       // what a finished scan does; also used by tests and the screenshot tool to stand in for a scan
public slots:
    void refresh();
private:
    void start(); void cancel(); void changePort(int port, const QString& proto, bool reopen); void manageBlocked(); void showStored();
    void setResult(const QString& text, bool rowsUpdatedFromAction = false);
    void closeAndStop(const cc::ShownPort& sp); void stopOnly(const cc::ShownPort& sp); void onSshDone(long long uid, const QString& action, bool ok, const QString& msg);
    void onAgentDone(long long uid, const QString& cmd, bool ok, const QString& msg); long long currentUser() const;
    void onFinished(int code, bool crashed, bool cancelled, bool timedOut, const QString& out, const QString& err);
    AppContext& ctx_; QComboBox* target_; QPushButton *scan_, *cancel_; QProgressBar* bar_; QLabel *status_, *cross_, *hidden_, *result_, *note_; QPushButton* manage_ = nullptr; PortMapWidget* map_; QTableWidget* table_; class TableSlider* slider_ = nullptr;
    cc::ToolRunner* runner_; long long scanning_ = 0; std::set<long long> sessionScanned_; QLabel* empty_ = nullptr;
    struct PendingStop { long long uid = 0; std::string proto, program, unit; int port = 0; bool waitingClose = false, waitingStop = false; } pending_;    // "Close port and stop program": close first (safe, reversible), then stop
};
