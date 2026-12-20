#include "password_edit.h"
#include <QAction>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>

// Eye icon drawn with QPainter (no image files). slashed = text is hidden, so pressing shows it.
static QIcon eyeIcon(bool open) {
    QPixmap pm(32, 32); pm.fill(Qt::transparent); QPainter p(&pm); p.setRenderHint(QPainter::Antialiasing);
    QPen pen(QColor(open ? "#6c9edf" : "#748599"), 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin); p.setPen(pen);
    QPainterPath eye; eye.moveTo(4, 16); eye.quadTo(16, 3, 28, 16); eye.quadTo(16, 29, 4, 16); p.drawPath(eye);
    p.drawEllipse(QPointF(16, 16), 4.5, 4.5);
    if (!open) p.drawLine(QPointF(6, 27), QPointF(26, 5));
    return QIcon(pm);
}
PasswordLineEdit::PasswordLineEdit(QWidget* parent) : QLineEdit(parent) {
    setEchoMode(QLineEdit::Password);
    setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText | Qt::ImhNoAutoUppercase | Qt::ImhSensitiveData);
    eye_ = addAction(eyeIcon(false), QLineEdit::TrailingPosition);
    eye_->setCheckable(true); eye_->setToolTip("Show password");
    connect(eye_, &QAction::toggled, this, [this](bool on) { setRevealed(on); });
}
void PasswordLineEdit::setRevealed(bool on) {
    setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
    eye_->setIcon(eyeIcon(on)); eye_->setToolTip(on ? "Hide password" : "Show password");
    if (eye_->isChecked() != on) { eye_->blockSignals(true); eye_->setChecked(on); eye_->blockSignals(false); }
}
void PasswordLineEdit::hideEvent(QHideEvent* e) { setRevealed(false); QLineEdit::hideEvent(e); }
