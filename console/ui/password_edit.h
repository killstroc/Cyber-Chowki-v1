#pragma once
// One reusable password field with an eye button inside the field. Hidden by default, toggles on click, and goes back
// to hidden whenever the field is hidden (page switched, dialog closed). The typed text is never stored or logged here.
#include <QLineEdit>
class QAction;
class PasswordLineEdit : public QLineEdit {
    Q_OBJECT
public:
    explicit PasswordLineEdit(QWidget* parent = nullptr);
    bool revealed() const { return echoMode() == QLineEdit::Normal; }
    void setRevealed(bool on);
    QAction* eyeAction() const { return eye_; }       // exposed so tests can click it
protected:
    void hideEvent(QHideEvent*) override;
private:
    QAction* eye_;
};
