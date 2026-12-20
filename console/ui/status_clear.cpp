#include "status_clear.h"
#include <QLabel>
#include <QTimer>
#include <QEvent>
StatusAutoClear::StatusAutoClear(QWidget* page, QLabel* label, bool hideWhenEmpty, int ms) : QObject(page), page_(page), label_(label), hide_(hideWhenEmpty) {
    timer_ = new QTimer(this); timer_->setSingleShot(true); timer_->setInterval(ms); connect(timer_, &QTimer::timeout, this, &StatusAutoClear::clearNow);         // a logic timer, no animation
    page_->installEventFilter(this); label_->installEventFilter(this);
}
void StatusAutoClear::clearNow() { timer_->stop(); label_->clear(); if (hide_) label_->hide(); }
bool StatusAutoClear::eventFilter(QObject* o, QEvent* e) {
    if (o == page_ && e->type() == QEvent::Hide && !page_->isVisible()) clearNow();
    else if (o == label_ && (e->type() == QEvent::Show || e->type() == QEvent::Paint) && !label_->text().isEmpty() && !timer_->isActive()) timer_->start();
    return false;
}
