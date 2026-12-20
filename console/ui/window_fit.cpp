#include "window_fit.h"
#include "app_font.h"
#include <QLabel>
#include <QLineEdit>
#include <QComboBox>
#include <QAbstractSpinBox>
#include <QBoxLayout>
#include <QApplication>
#include <QDialog>
#include <QEvent>
#include <QFrame>
#include <QGuiApplication>
#include <QLabel>
#include <QLayout>
#include <QScreen>
#include <QScrollArea>
#include <QVBoxLayout>
#include <QWidget>

QSize availableScreenSize(const QWidget* w) {
    QScreen* s = w && w->screen() ? w->screen() : QGuiApplication::primaryScreen();
    QSize a = s ? s->availableGeometry().size() : QSize(1280, 800);
    return QSize(qMax(400, a.width()), qMax(300, a.height()));
}
QScrollArea* wrapInScroll(QWidget* page) {
    auto* sa = new QScrollArea; sa->setObjectName("pageScroll"); sa->setWidgetResizable(true); sa->setFrameShape(QFrame::NoFrame);
    sa->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded); sa->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    sa->setStyleSheet("QScrollArea#pageScroll{background:transparent;border:none} QScrollArea#pageScroll > QWidget > QWidget{background:transparent}");
    sa->setWidget(page); return sa;
}
void wrapLongLabels(QWidget* root, int minChars) {
    for (QLabel* l : root->findChildren<QLabel*>()) {
        if (l->pixmap().isNull() == false || l->wordWrap() || l->property("noWrap").toBool() || l->text().size() < minChars) continue;
        l->setWordWrap(true); l->setMinimumWidth(0);
    }
}
void ScreenFitFilter::fit(QDialog* d) {
    if (!d || d->property("ccFitted").toBool()) return;
    d->setProperty("ccFitted", true);
    const QSize avail = availableScreenSize(d); const QSize cap(avail.width() * 9 / 10, avail.height() * 9 / 10);
    // a fixed or minimum size larger than the cap would win over the maximum: bring it down first
    d->setMinimumSize(qMin(d->minimumWidth(), cap.width()), qMin(d->minimumHeight(), cap.height()));
    d->setMaximumSize(qMin(d->maximumWidth(), cap.width()), qMin(d->maximumHeight(), cap.height()));
    const QSize need = d->layout() ? d->layout()->totalMinimumSize() : QSize();
    if (d->layout() && (need.width() > cap.width() || need.height() > cap.height()) && qobject_cast<QVBoxLayout*>(d->layout()) && !d->findChild<QScrollArea*>("dialogScroll", Qt::FindDirectChildrenOnly)) {
        // move the dialog's items into a scroll area (QVBoxLayout only; other layouts are clamped but not wrapped)
        QLayout* old = d->layout(); const QMargins m = old->contentsMargins(); const int sp = old->spacing();
        auto* inner = new QWidget; auto* nl = new QVBoxLayout(inner); nl->setContentsMargins(m); nl->setSpacing(sp);
        while (QLayoutItem* it = old->takeAt(0)) nl->addItem(it);
        auto* sa = new QScrollArea; sa->setObjectName("dialogScroll"); sa->setWidgetResizable(true); sa->setFrameShape(QFrame::NoFrame); sa->setWidget(inner);
        sa->setStyleSheet("QScrollArea#dialogScroll{background:transparent;border:none} QScrollArea#dialogScroll > QWidget > QWidget{background:transparent}");
        delete old;
        for (QWidget* c : d->findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) { if (c == inner || c == sa) continue; const bool hid = c->isHidden() && c->testAttribute(Qt::WA_WState_ExplicitShowHide); c->setParent(inner); if (!hid) c->show(); }   // addItem does not reparent widgets
        auto* nd = new QVBoxLayout(d); nd->setContentsMargins(0, 0, 0, 0); nd->addWidget(sa);
        d->setMinimumSize(qMin(d->minimumWidth(), 320), qMin(d->minimumHeight(), 240));
    }
    wrapLongLabels(d, 60);
    d->resize(qMin(d->width(), cap.width()), qMin(d->height(), cap.height()));
}
void ScreenFitFilter::polish(QDialog* d) {          // a short caption directly above an input becomes the preview's small spaced capital caption (the text itself is unchanged)
    if (d->property("fieldsPolished").toBool()) return; d->setProperty("fieldsPolished", true);
    for (QLabel* lb : d->findChildren<QLabel*>()) {
        const QString t = lb->text(); if (lb->wordWrap() || !lb->objectName().isEmpty() || t.isEmpty() || t.size() > 60 || t.contains('<') || t.endsWith('.') || lb->pixmap().isNull() == false) continue;
        if (lb->property("muted").isValid() || lb->property("h1").isValid() || lb->property("bad").isValid() || lb->property("ok").isValid()) continue;
        QWidget* host = lb->parentWidget(); QLayout* ly = host ? host->layout() : nullptr; auto* bl = qobject_cast<QBoxLayout*>(ly); if (!bl) continue;
        const int i = bl->indexOf(lb); if (i < 0 || i + 1 >= bl->count()) continue; QWidget* nx = bl->itemAt(i + 1)->widget();
        if (!nx || !(qobject_cast<QLineEdit*>(nx) || qobject_cast<QComboBox*>(nx) || qobject_cast<QAbstractSpinBox*>(nx))) continue;
        lb->setStyleSheet("color:#9eb4d9;background:transparent"); QFont f = appfont::font(11, 400); f.setCapitalization(QFont::AllUppercase); f.setLetterSpacing(QFont::AbsoluteSpacing, 1.1); lb->setFont(f); lb->setWordWrap(true);
    }
}
bool ScreenFitFilter::eventFilter(QObject* o, QEvent* e) {
    if (e->type() == QEvent::Show) if (auto* d = qobject_cast<QDialog*>(o)) { polish(d); fit(d); }
    return QObject::eventFilter(o, e);
}
