#include <QFontDatabase>
#include "code_boxes.h"
#include <QClipboard>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QInputMethodEvent>
#include <QPainter>
#include <QRegularExpression>
CodeBoxes::CodeBoxes(int boxes, QWidget* parent) : QLineEdit(parent), n_(boxes) {
    setMaxLength(n_); setAlignment(Qt::AlignCenter); setFixedHeight(46); setMinimumWidth(n_ * 32); setCursor(Qt::IBeamCursor); setFrame(false);
    setStyleSheet("QLineEdit{background:transparent;color:transparent;selection-background-color:transparent;border:none}"); setContextMenuPolicy(Qt::NoContextMenu);
}
QSize CodeBoxes::sizeHint() const { return long_ ? QLineEdit::sizeHint() : QSize(n_ * 46, 46); }
void CodeBoxes::setLongMode(bool on, int maxLen) {
    long_ = on; clear();
    if (on) { setMaxLength(maxLen); setStyleSheet(""); setFrame(true); setMinimumWidth(0); setFixedHeight(QLineEdit::sizeHint().height()); setContextMenuPolicy(Qt::DefaultContextMenu); setAlignment(Qt::AlignCenter); }
    else { setMaxLength(n_); setStyleSheet("QLineEdit{background:transparent;color:transparent;selection-background-color:transparent;border:none}"); setFrame(false); setFixedHeight(46); setMinimumWidth(n_ * 32); setContextMenuPolicy(Qt::NoContextMenu); }
    update();
}
void CodeBoxes::fill(const QString& raw) { QString d; for (QChar c : raw) if (c.isDigit()) d += c; setText(d.left(n_)); setCursorPosition(text().size()); }
void CodeBoxes::keyPressEvent(QKeyEvent* e) {
    if (long_) { QLineEdit::keyPressEvent(e); return; }
    if (e->matches(QKeySequence::Paste)) { fill(QGuiApplication::clipboard()->text()); return; }
    if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) { emit returnPressed(); return; }
    if (e->key() == Qt::Key_Backspace) { if (!text().isEmpty()) { setText(text().left(text().size() - 1)); setCursorPosition(text().size()); } return; }       // back to the previous box
    if (e->key() == Qt::Key_Delete || e->key() == Qt::Key_Left || e->key() == Qt::Key_Right || e->key() == Qt::Key_Home || e->key() == Qt::Key_End) return;
    if (e->matches(QKeySequence::SelectAll) || e->matches(QKeySequence::Copy) || e->matches(QKeySequence::Cut)) return;
    const QString t = e->text(); if (t.isEmpty()) { QLineEdit::keyPressEvent(e); return; }
    if (t.size() == 1 && t[0].isDigit()) { if (text().size() < n_) { setText(text() + t); setCursorPosition(text().size()); } return; }                      // the next box
    if (t.size() > 1) { fill(text() + t); return; }
    if (!t[0].isPrint()) QLineEdit::keyPressEvent(e);
}
void CodeBoxes::mousePressEvent(QMouseEvent* e) { if (long_) { QLineEdit::mousePressEvent(e); return; } setFocus(); setCursorPosition(text().size()); }
void CodeBoxes::inputMethodEvent(QInputMethodEvent* e) { if (long_) { QLineEdit::inputMethodEvent(e); return; } if (!e->commitString().isEmpty()) fill(text() + e->commitString()); e->accept(); }
void CodeBoxes::paintEvent(QPaintEvent* ev) {
    if (long_) { QLineEdit::paintEvent(ev); return; }
    QPainter p(this); p.setRenderHint(QPainter::Antialiasing); const int gap = 8, bw = (width() - gap * (n_ - 1)) / n_, bh = height() - 4; const int cur = text().size();
    QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont); f.setPixelSize(n_ >= 8 ? 17 : 20); f.setBold(true); p.setFont(f);
    for (int i = 0; i < n_; i++) {
        const QRect r(i * (bw + gap), 2, bw, bh); const bool active = hasFocus() && i == (cur < n_ ? cur : n_ - 1);
        p.setBrush(QColor(4, 9, 18, 204)); p.setPen(QPen(active ? QColor("#5b98ee") : QColor(109, 143, 202, 82), 1)); p.drawRoundedRect(r, 10, 10);
        if (i < cur) { p.setPen(QColor("#ffffff")); p.drawText(r, Qt::AlignCenter, QString(text()[i])); }
    }
}
