#pragma once
// A wrapping row layout (like CSS flex-wrap: wrap): items keep their size hint and flow onto the next line when the row is full.
#include <QLayout>
#include <QStyle>
#include <QWidget>
class FlowLayout : public QLayout {
public:
    explicit FlowLayout(QWidget* parent = nullptr, int hSpacing = 6, int vSpacing = 6) : QLayout(parent), h_(hSpacing), v_(vSpacing) { setContentsMargins(0, 0, 0, 0); }
    ~FlowLayout() override { qDeleteAll(items_); }
    void addItem(QLayoutItem* it) override { items_.append(it); }
    int count() const override { return int(items_.size()); }
    QLayoutItem* itemAt(int i) const override { return i >= 0 && i < items_.size() ? items_[i] : nullptr; }
    QLayoutItem* takeAt(int i) override { return i >= 0 && i < items_.size() ? items_.takeAt(i) : nullptr; }
    Qt::Orientations expandingDirections() const override { return {}; }
    bool hasHeightForWidth() const override { return true; }
    int heightForWidth(int w) const override { return doLayout(QRect(0, 0, w, 0), true); }
    void setGeometry(const QRect& r) override { QLayout::setGeometry(r); doLayout(r, false); }
    QSize sizeHint() const override { return minimumSize(); }
    QSize minimumSize() const override { QSize s; for (auto* it : items_) s = s.expandedTo(it->minimumSize()); const auto m = contentsMargins(); return s + QSize(m.left() + m.right(), m.top() + m.bottom()); }
private:
    int doLayout(const QRect& rect, bool test) const {
        const auto m = contentsMargins(); const QRect eff = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom()); int x = eff.x(), y = eff.y(), lineH = 0;
        for (auto* it : items_) { const QSize sz = it->sizeHint(); int nx = x + sz.width() + h_; if (nx - h_ > eff.right() + 1 && lineH > 0) { x = eff.x(); y += lineH + v_; nx = x + sz.width() + h_; lineH = 0; }
            if (!test) it->setGeometry(QRect(QPoint(x, y), sz)); x = nx; lineH = qMax(lineH, sz.height()); }
        return y + lineH - rect.y() + m.bottom();
    }
    QList<QLayoutItem*> items_; int h_, v_;
};
