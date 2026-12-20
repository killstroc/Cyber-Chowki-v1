#pragma once
// NEXT_TASK_16 Part C: a code field drawn as separate boxes (6 for e-mailed codes, 8 for the unlock code). It IS a QLineEdit underneath, so it exposes ONE logical value
// (text / setText / clear / returnPressed) and every existing test and caller keeps working. Typing fills the next box, Backspace empties the previous one,
// pasting a full code fills all boxes, Enter submits. Digits only: anything else (spaces, dashes in a pasted code) is dropped.
#include <QLineEdit>
class CodeBoxes : public QLineEdit {
    Q_OBJECT
public:
    explicit CodeBoxes(int boxes = 6, QWidget* parent = nullptr);
    int boxes() const { return n_; }
    QSize sizeHint() const override;
    void setLongMode(bool on, int maxLen = 32);          // one long plain field (the 20-character recovery / backup code); false goes back to the boxes
    bool longMode() const { return long_; }
protected:
    void paintEvent(QPaintEvent*) override;
    void keyPressEvent(QKeyEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void mouseDoubleClickEvent(QMouseEvent* e) override { mousePressEvent(e); }
    void contextMenuEvent(QContextMenuEvent*) override {}
    void inputMethodEvent(QInputMethodEvent*) override;
private:
    void fill(const QString& raw); int n_; bool long_ = false;
};
