#include "table_slider.h"
#include <QTableWidget>
#include <QHeaderView>
#include <QScrollBar>
#include <QLayout>
#include <QEvent>
#include <QFontMetrics>
#include <QMetaObject>
#include <algorithm>
#include <QPushButton>
#include <QHBoxLayout>
TableSlider::TableSlider(QTableWidget* t, QWidget* parent) : QScrollArea(parent), t_(t) {
    setObjectName("sliderCard"); setFrameShape(QFrame::NoFrame); setWidgetResizable(false); setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded); setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    t_->setTextElideMode(Qt::ElideNone); t_->setWordWrap(true); t_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff); t_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    t_->horizontalHeader()->setStretchLastSection(false); t_->horizontalHeader()->setSectionResizeMode(QHeaderView::Fixed); t_->horizontalHeader()->setTextElideMode(Qt::ElideNone); t_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter); t_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    setWidget(t_); viewport()->installEventFilter(this); viewport()->setAutoFillBackground(false); setStyleSheet("QScrollArea#sliderCard{background:transparent;border:none}");
}
int TableSlider::columnWidthFor(int c) const {
    const QHeaderView* hh = t_->horizontalHeader(); const QString head = t_->horizontalHeaderItem(c) ? t_->horizontalHeaderItem(c)->text() : QString();
    int w = std::max(c < min_.size() ? min_[c] : 60, QFontMetrics(hh->font()).horizontalAdvance(head) + 34);          // header text plus its padding and the sort/arrow room
    if (!wrap_.contains(c)) for (int r = 0; r < t_->rowCount(); r++) if (auto* it = t_->item(r, c)) w = std::max(w, std::min(QFontMetrics(it->font()).horizontalAdvance(it->text()) + 24, 700));
    return w;
}
void TableSlider::refit() {
    if (busy_) return; busy_ = true;
    const int fw = t_->frameWidth(), sb = horizontalScrollBar()->sizeHint().height(), vsb = verticalScrollBar()->sizeHint().width();
    QList<int> w; int total = 0; for (int c = 0; c < t_->columnCount(); c++) { w << columnWidthFor(c); total += w.last(); }
    natural_ = total + 2 * fw;
    auto layoutAt = [&](int vw, bool vbar) {
        QList<int> cw = w; int tot = total; const int avail = vw - 2 * fw - (vbar ? vsb : 0);
        if (avail > tot) { QList<int> st = stretch_.isEmpty() ? wrap_ : stretch_; if (st.isEmpty()) st << (t_->columnCount() - 1); const int extra = avail - tot; for (int i = 0; i < st.size(); i++) cw[st[i]] += extra / st.size() + (i == 0 ? extra % st.size() : 0); tot = avail; }
        for (int c = 0; c < cw.size(); c++) t_->setColumnWidth(c, cw[c]);
        t_->resizeRowsToContents();
        int rows = 0; for (int r = 0; r < t_->rowCount(); r++) {
            int h = std::max(t_->rowHeight(r), 34);
            for (int c = 0; c < t_->columnCount(); c++) if (QWidget* cwid = t_->cellWidget(r, c)) { QLayout* l = cwid->layout(); const int hh = l && l->hasHeightForWidth() ? l->totalHeightForWidth(cw[c]) : cwid->sizeHint().height(); h = std::max(h, hh + 8); }
            t_->setRowHeight(r, h); rows += h; }
        const int th = t_->horizontalHeader()->height() + rows + 2 * fw; t_->setFixedSize(tot + 2 * fw, th); return th; };
    int vw = width() - 2 * frameWidth(); if (vw <= 0) vw = std::max(viewport()->width(), 200);
    int th = layoutAt(vw, false); bool vbar = false; const bool hbar = natural_ > vw;
    if (maxH_ > 0 && th + (hbar ? sb : 0) > maxH_) { vbar = true; setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded); th = layoutAt(vw, true); } else setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    const int need = std::max(minH_, th + (hbar ? sb : 0)) + 2 * frameWidth(); setFixedHeight(maxH_ > 0 ? std::min(need, maxH_ + 2 * frameWidth()) : need);
    viewportWidth_ = vw; (void)vbar; busy_ = false;
}
bool TableSlider::eventFilter(QObject* o, QEvent* e) {
    if (o == viewport() && e->type() == QEvent::Resize && !busy_) QMetaObject::invokeMethod(this, [this] { const int vw = width() - 2 * frameWidth(); if (vw != viewportWidth_) refit(); }, Qt::QueuedConnection);
    return QScrollArea::eventFilter(o, e);
}
QPushButton* tableButton(const QString& text, int minW) { auto* b = new QPushButton(text); b->setCursor(Qt::PointingHandCursor); b->setMinimumWidth(std::max(minW, b->fontMetrics().horizontalAdvance(text) + 32)); b->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed); return b; }
QWidget* cellWrap(QWidget* w, Qt::Alignment a) { auto* c = new QWidget; c->setObjectName("cellWrap"); c->setStyleSheet("QWidget#cellWrap{background:transparent}"); auto* l = new QHBoxLayout(c); l->setContentsMargins(6, 4, 10, 4); l->addWidget(w, 0, a); return c; }
