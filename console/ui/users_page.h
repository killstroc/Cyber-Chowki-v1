#pragma once
// Users & Groups page (SPEC 5.3, section 6). UI only: all rules live in UserRepo / OrgService.
#include "app_context.h"
#include <QWidget>
#include <QDialog>
class QComboBox; class QVBoxLayout; class QLineEdit; class QLabel; class QWidget;
class UserDialog : public QDialog {
    Q_OBJECT
public:
    UserDialog(AppContext& ctx, long long editId, QWidget* parent = nullptr);   // editId 0 = add
    QString name() const; QString ip() const; QString group() const; QString pcUser() const;     // pcUser: "" = default from the name
private:
    void check(); AppContext& ctx_; long long id_; QLineEdit *name_, *ip_, *pcUser_; QComboBox* group_; QLabel* msg_; QPushButton* ok_;
};
class TokenDialog : public QDialog {
    Q_OBJECT
public:
    // token may be empty (Permissions page "Setup command"): the command is then shown without --token.
    TokenDialog(AppContext& ctx, const QString& userName, const QString& token, const QString& expires, long long userId, QWidget* parent = nullptr);
};
class UsersPage : public QWidget {
    Q_OBJECT
public:
    explicit UsersPage(AppContext& ctx, QWidget* parent = nullptr);
public slots:
    void refresh();
private:
    void addUser(); void editUser(long long id); void removeUser(long long id); void newToken(long long id); void reconnect(long long id);
    AppContext& ctx_; QComboBox *fGroup_, *fStatus_, *fLevel_; QVBoxLayout* body_; QLabel* count_;
};
