#pragma once
// NEXT_TASK_26 Part A: a table inside a card with its own horizontal slider. The table keeps its natural width (every column at least as wide as its header text,
// its minimum width and, for short columns, its content); the user slides left and right. Text never elides: wrapped columns grow the row instead.
// The page itself never gets a horizontal scroll bar. With setMaxHeight() the card also scrolls vertically.
#include <QScrollArea>
#include <QList>
#include <QString>
#include <Qt>
class QTableWidget;
class TableSlider : public QScrollArea {
    Q_OBJECT
public:
    explicit TableSlider(QTableWidget* table, QWidget* parent = nullptr);
    QTableWidget* table() const { return t_; }
    void setMinWidths(const QList<int>& w) { min_ = w; }                 // per column, px
    void setWrapColumns(const QList<int>& c) { wrap_ = c; }              // texts wrap: width = minimum width, the row grows
    void setStretchColumns(const QList<int>& c) { stretch_ = c; }        // take the extra space when the card is wider than the table
    void setMaxHeight(int h) { maxH_ = h; } void setMinHeight(int h) { minH_ = h; }                              // 0: as tall as the table (the page scrolls)
    void refit();                                                        // call after the rows changed
    int naturalWidth() const { return natural_; } bool sliding() const { return natural_ > viewportWidth_; }
    int columnWidthFor(int c) const;
protected:
    bool eventFilter(QObject*, QEvent*) override;
private:
    QTableWidget* t_; QList<int> min_, wrap_, stretch_; int maxH_ = 0, minH_ = 0, natural_ = 0, viewportWidth_ = 0; bool busy_ = false;
};
class QPushButton; class QWidget;
// A button for a table cell: as wide as its whole text plus padding (never below minW), normal text colour, looks like the other buttons of the app.
QPushButton* tableButton(const QString& text, int minW = 0);
// Puts a widget in a cell wrapper with margins, aligned (default: right end of the cell).
QWidget* cellWrap(QWidget* w, Qt::Alignment a = Qt::AlignRight | Qt::AlignVCenter);
