#pragma once
// NEXT_TASK_18 part A: the Overview curtain (cover) and the decorative globe.
// Cover: cached background + slow, cheap animated layer (half-resolution image, 12 fps, light mode) that runs ONLY while the cover is really on screen.
// Globe: a still picture the user rotates by dragging; no timer at all.
#include <QWidget>
#include <QPixmap>
#include <QImage>
#include <QElapsedTimer>
#include <QList>
class QTimer; class QPropertyAnimation;

class OverviewCover : public QWidget {
    Q_OBJECT
    Q_PROPERTY(double lift READ lift WRITE setLift)
public:
    explicit OverviewCover(QWidget* page);                      // child of the Overview page; it covers the page while the curtain is down
    void setLiveText(const QString& t);                         // "N/M agents online · K active alerts"
    QString liveText() const { return live_; }
    bool curtainUp() const { return up_; }
    double lift() const { return lift_; }                       // 0 = down, 1 = fully up
    void setLift(double v);
    void pullUp(bool animate = true); void dropDown(bool animate = true);
    bool animating() const;                                     // the pull animation is running
    // run state (tests read these)
    bool timerActive() const; int intervalMs() const; bool halfResolution() const; bool lightMode() const; bool still() const { return still_; }
    void reportFrameMs(int ms);                                 // paint code reports; tests report fake frame times
    int staticRenders() const { return staticRenders_; } double lastPaintMs() const { return lastPaintMs_; } int paintCount() const { return paintCount_; } QRectF titleGroupRect() const { return groupRect_; }          // title + chips, for the centring test
    void setActiveForTests(bool on) { forcedActive_ = on ? 1 : 0; evaluate(); }
    void expireInactiveForTests() { forcedActive_ = 0; inactiveExpired_ = true; evaluate(); }
    void setModalForTests(bool on) { modalOpen_ = on; evaluate(); }
    QRect handleRect() const;
signals:
    void liftChangedLive();                                    // the curtain starts to move (the page content must be visible under it)
    void liftedChanged(bool up);                                // the curtain finished moving up or down
protected:
    void paintEvent(QPaintEvent*) override; void resizeEvent(QResizeEvent*) override; void showEvent(QShowEvent*) override; void hideEvent(QHideEvent*) override;
    void mousePressEvent(QMouseEvent*) override; void mouseMoveEvent(QMouseEvent*) override; void mouseReleaseEvent(QMouseEvent*) override; void keyPressEvent(QKeyEvent*) override;
    bool eventFilter(QObject*, QEvent*) override;
private:
    void evaluate(); void rebuildStill(); void rebuildStatic(); void rebuildOverlay(); void renderLayer(QImage& img, double scale, double t, int particles); QRect layerRect() const; void place(); double now() const;
    QRectF groupRect_;
    QString live_; bool up_ = false; double lift_ = 0; QPropertyAnimation* anim_ = nullptr; QTimer* timer_ = nullptr; QTimer* inactive_ = nullptr;
    QPixmap bg_, overlay_, stillPm_; bool stillDirty_ = true; bool bgDirty_ = true, overlayDirty_ = true; QImage layer_; QSize layerSize_;
    bool still_ = false, light_ = false, inactiveExpired_ = false, modalOpen_ = false; int forcedActive_ = -1; int staticRenders_ = 0, paintCount_ = 0; double lastPaintMs_ = 0;
    QList<int> frames_; int lowMs_ = 0; QElapsedTimer clock_; bool dragging_ = false; int dragStartY_ = 0; double dragStartLift_ = 0; QElapsedTimer dragClock_; double lastLift_ = 0, velocity_ = 0; qint64 lastMoveMs_ = 0;
};

