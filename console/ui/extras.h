#pragma once
// NEXT_TASK_16 shared pieces (UI only): the password strength bar, the Terms / Privacy popup and the "save your recovery codes" window.
#include <QDialog>
#include <QStringList>
#include <QWidget>
class StrengthBar : public QWidget {            // 4 segments; the score comes from cc::passwordStrength (the rules decide what is accepted, the bar only shows)
    Q_OBJECT
public:
    explicit StrengthBar(QWidget* parent = nullptr); void setPassword(const QString& pw); int level() const { return level_; }
protected: void paintEvent(QPaintEvent*) override;
private: int level_ = 0;
};
class TermsDialog : public QDialog {            // the draft text of design/Cyber_Chowki_App_Login.html, copied as it is
public: explicit TermsDialog(QWidget* parent = nullptr, bool privacyFirst = false);
};
class QCheckBox; class QPushButton;
namespace cc { class AuthService; }
class RecoveryCodesCard : public QWidget {      // NEXT_TASK_17: the "Save your recovery codes" card: 8 codes in two columns, Copy codes, "I saved them" tick, Continue disabled until ticked
    Q_OBJECT
public:
    RecoveryCodesCard(const QStringList& codes, const QString& intro, QWidget* parent = nullptr);
    bool confirmed() const;
signals:
    void done();
private:
    QCheckBox* tick_; QPushButton* ok_;
};
// The required "Create recovery codes" card for an organisation made before recovery codes existed: explains, creates on the button, then shows the codes card. False when it could not be finished.
bool runCreateRecoveryCodes(QWidget* parent, cc::AuthService& auth);
// Shows the 8 recovery codes once. The OK button stays disabled until "I saved them" is ticked; the window cannot be closed without it. Returns after the admin confirmed.
void showRecoveryCodes(QWidget* parent, const QStringList& codes, const QString& intro);
