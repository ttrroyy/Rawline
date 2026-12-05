#pragma once
#include <QWidget>
#include <QLineEdit>
#include <QComboBox>
#include <QSpinBox>
#include <memory>
#include "profile_editor.h"
class QFormLayout;
class QLabel;

class EditMRTT : public QWidget, public ProfileEditor {
    Q_OBJECT
public:
    explicit EditMRTT(QWidget *parent = nullptr);
    void onStart(std::shared_ptr<Configs::Profile> ent) override;
    bool onEnd() override;
private:
    std::shared_ptr<Configs::Profile> ent;
    QFormLayout *form;
    QLineEdit *password;
    QComboBox *provider;
    QComboBox *source;
    QComboBox *account;
    QLabel *modeHint;
    QSpinBox *workers;
    QComboBox *transport;
    QComboBox *srtp;
    QLineEdit *customTurnIps;
    void fillAccounts();
    void updateMode();
    void showRow(QWidget *field, bool visible);
};
