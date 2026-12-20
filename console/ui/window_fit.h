#pragma once
// Layout only (NEXT_TASK_12): keeps the Console inside the screen. No business logic.
//  - wrapInScroll(): a page goes into a QScrollArea, so a page can never widen the window (its own minimum width only makes the page scroll)
//  - ScreenFitFilter: every QDialog that is shown is limited to 90 percent of the available screen; if its content does not fit, the content scrolls inside it
#include <QObject>
#include <QSize>
class QScrollArea; class QWidget; class QScreen;
QScrollArea* wrapInScroll(QWidget* page);
QSize availableScreenSize(const QWidget* w);                   // the usable area of the screen the widget is on (never zero)
void wrapLongLabels(QWidget* root, int minChars = 50);         // long text labels wrap instead of forcing a wide minimum width
class ScreenFitFilter : public QObject {
    Q_OBJECT
public:
    explicit ScreenFitFilter(QObject* parent = nullptr) : QObject(parent) {}
    static void polish(class QDialog* d);                      // dialog field captions (layout/look only)
    static void fit(class QDialog* d);                         // used by the filter, also callable directly
protected:
    bool eventFilter(QObject* o, QEvent* e) override;
};
