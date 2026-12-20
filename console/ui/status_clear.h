#pragma once
// NEXT_TASK_26 4f: a status line belongs to its page. It is cleared when the page is left and about 30 seconds after the last message.
#include <QObject>
class QLabel; class QTimer; class QWidget;
class StatusAutoClear : public QObject {
    Q_OBJECT
public:
    StatusAutoClear(QWidget* page, QLabel* label, bool hideWhenEmpty = false, int ms = 30000);
protected:
    bool eventFilter(QObject*, QEvent*) override;
private:
    void clearNow(); QWidget* page_; QLabel* label_; QTimer* timer_; bool hide_;
};
