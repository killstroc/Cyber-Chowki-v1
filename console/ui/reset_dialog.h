#pragma once
// Reset Organization (S-7): password + fresh OTP or backup code + retyped company name.
#include <QDialog>
namespace cc { class AuthService; }
class QLineEdit; class QLabel; class QPushButton;
class ResetDialog : public QDialog {
    Q_OBJECT
public:
    explicit ResetDialog(cc::AuthService& auth, QWidget* parent = nullptr);
    void setNetStatus(class NetStatus* n);        // offline: no code can be sent, the send button stays off and no try is used
private:
    void submit(); void netChanged(); bool offline() const; cc::AuthService& auth_; QLineEdit *pw_, *company_; class CodeBoxes* code_; QLabel *msg_, *offline_; QPushButton* send_; class NetStatus* net_ = nullptr;
};
