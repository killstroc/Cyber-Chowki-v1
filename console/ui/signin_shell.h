#pragma once
// NEXT_TASK_17: the sign-in window shell. LOOK ONLY: it owns the background (grid, glow, slowly turning cube), the big two-line "Cyber / Chowki" title, the credit lines,
// the glass card on the right (cards swap inside it with a short fade, every card sits in a scroll area), the footer and the offline line under the card.
// No sign-in logic lives here; LoginDialog, SetupWizard and the recovery-code windows derive from it and put their pages into cards().
#include <QDialog>
#include <QLabel>
#include <QPixmap>
#include <QStackedWidget>
class QStackedWidget; class QElapsedTimer; class QKeyEvent; class QCloseEvent; class QScrollArea; class QLabel; class QTimer; class QPropertyAnimation; class FitLabel; class TitleWidget;
class SignInShell : public QDialog {
    Q_OBJECT
public:
    explicit SignInShell(bool withTitle = true, QWidget* parent = nullptr);   // withTitle=false: a compact card-only window (recovery codes inside the app)
    QStackedWidget* cards() const { return stack_; }
    void fitStack(); bool eventFilter(QObject*, QEvent*) override;
    void swapTo(int index);                         // fades the new card in (about 180 ms); without animation when the window is hidden
    bool titleBlockVisible() const;                 // false below 1000 px width: only the card is shown
    bool animating() const;                         // the cube timer runs only while the window is shown and not minimised
    QLabel* offlineLabel() const { return offline_; }
    QRect cardRect() const { return cardRect_; }
    static QString cardStyle();                     // the one style sheet of the sign-in cards (palette of design/Cyber_Chowki_App_Login.html)
    static QStringList fontFamilies();              // the HTML font stack, then the system fallback (no font download)
    static QString namesLine();
    static QString family();                        // the ONE font family of the sign-in screens: first installed of Sora, Inter, Noto Sans, Cantarell, DejaVu Sans
    void polishTypography();                        // letter spacing, sizes and capitals exactly as the HTML (the style sheet cannot set letter spacing)
    // window behaviour (NEXT_TASK_17B)
    void rememberGeometry(bool on);                 // saves the normal size and maximised state when the window closes; full screen is never remembered
    void toggleFullScreen();
    // animation (NEXT_TASK_17B): the cube set, the particles and the radar sweep run on one timer, about 30 fps, 15 fps when a frame is slow
    int frameIntervalMs() const;
    void reportFrameMs(int ms);
    // NEXT_TASK_17C: the still picture is the default; the animation is OFF unless CC_ANIMATION=1 or the --animate flag
    static bool animationWanted();
    static bool& entryAllowed() { static bool e = true; return e; }       // tests switch the slide-in off while they count timer ticks
    bool animated() const { return animate_; }
    bool animTimerExists() const { return anim_ != nullptr; }
    bool lightMode() const { return light_; }
    int sceneRenders() const { return sceneRenders_; }          // how often the cached picture was rendered (once per size)
    int paintCount() const { return paintCount_; }
    double lastSceneMs() const { return lastSceneMs_; }
    void renderSceneNow() { staticDirty_ = true; update(); }                     // the paint code reports every frame; tests report a fake slow one
    void setFxTimeForTests(qint64 ms);              // freezes the animation clock at ms
    void setInnerCubeVisibleForTests(bool on) { innerCube_ = on; staticDirty_ = true; update(); }
    QRect cubeRegion() const;
    QRect titleRect() const;                        // the two-line title text box (window coordinates)
    static bool& calmZone() { static bool c = true; return c; }       // the dark feathered zone behind the title (tests switch it off to measure it)                       // where the cube set is drawn (empty when the title block is hidden)
    QWidget* sweepLayer() const { return sweep_; }  // the radar sweep inside the card; it sits BELOW the form in the stacking order
    QWidget* cardHost() const { return host_; }
    bool entryRunning() const;
    void finishEntryForTests();
    static void setSettingsGroupForTests(const QString& org) { settingsOrg_() = org; }                     // the names line as plain text, as namesLine() returns it
protected:
    void keyPressEvent(QKeyEvent*) override;
    void closeEvent(QCloseEvent*) override;
    void done(int) override;
    void paintEvent(QPaintEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    void showEvent(QShowEvent*) override;
    void hideEvent(QHideEvent*) override;
    void changeEvent(QEvent*) override;
private:
    friend class SweepLayer; static QString& settingsOrg_() { static QString o = "CyberChowki"; return o; }
    void relayout(); void startStop(); void rebuildStatic(); void saveGeometryNow(); qint64 fxTime() const; QPoint titleCentre() const; double fxScale() const;
    bool fitting_ = false; bool titled_; QStackedWidget* stack_; QScrollArea* scroll_; QLabel *offline_, *footer_; QTimer* anim_; double angle_ = 0.6; QWidget* left_ = nullptr; TitleWidget* title_ = nullptr; FitLabel* names_ = nullptr; QRect cardRect_; QWidget *host_ = nullptr, *sweep_ = nullptr; QPixmap static_; bool staticDirty_ = true, innerCube_ = true, remember_ = false, wasMax_ = false; qint64 frozen_ = -1; int slowFrames_ = 0, fastFrames_ = 0; void drawFx(class QPainter&, double t, int particles, double opacity); QElapsedTimer* clock_ = nullptr; double entry_ = 1.0; int tickNo_ = 0; bool animate_ = false, light_ = false; int sceneRenders_ = 0, paintCount_ = 0; double lastSceneMs_ = 0; QList<int> frames_; QTimer* inactive_ = nullptr; QPixmap sweepCache_; QRect restoreRect_;
    QPropertyAnimation* fade_ = nullptr;
};
class FitLabel : public QLabel {                     // one line that never wraps: the font shrinks until the text fits the width
    Q_OBJECT
public: explicit FitLabel(QWidget* parent = nullptr); void setFit(const QString& plain, const QString& html, int maxPx, int minPx); int pixelSizeNow() const { return cur_; } void refit(int w = -1);
protected: void resizeEvent(QResizeEvent*) override; void paintEvent(QPaintEvent*) override; void changeEvent(QEvent*) override;
private: bool fixing_ = false; QString plain_; int max_ = 22, min_ = 9, cur_ = 22;
};
