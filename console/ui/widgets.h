#pragma once
// Small custom-painted widgets: parallelogram sidebar toggle and the notification bell.
#include <QAbstractButton>
class QLabel;
// A status badge must always show its whole text: minimum width = text width (Sora SemiBold 11 px) + the side padding + border.
void fitBadge(QLabel* badge, int padding = 20, int minWidth = 64);
class ParallelogramToggle : public QAbstractButton {
    Q_OBJECT
public:
    explicit ParallelogramToggle(QWidget* parent = nullptr);
    QSize sizeHint() const override { return {40, 40}; }
    void setCollapsed(bool c) { collapsed_ = c; update(); }
protected:
    void paintEvent(QPaintEvent*) override;
    void enterEvent(QEnterEvent*) override { hover_ = true; update(); }
    void leaveEvent(QEvent*) override { hover_ = false; update(); }
private:
    bool collapsed_ = false, hover_ = false;
};
class BellButton : public QAbstractButton {
    Q_OBJECT
public:
    explicit BellButton(QWidget* parent = nullptr);
    QSize sizeHint() const override { return {42, 42}; }
    void setCount(int n) { count_ = n; update(); }
protected:
    void paintEvent(QPaintEvent*) override;
    void enterEvent(QEnterEvent*) override { hover_ = true; update(); }
    void leaveEvent(QEvent*) override { hover_ = false; update(); }
private:
    int count_ = 0; bool hover_ = false;
};

class QLabel; class QWidget;
QLabel* makeCodeHint(bool dev, QWidget* parent = nullptr);       // small muted line under a code field: Spam-folder hint (e-mail mode) or "printed in the terminal" (dev mode); objectName "codeHint"
