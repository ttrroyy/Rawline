#pragma once
#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QWidget>
#include "profile_editor.h"

class EditOpenFluxKey : public QWidget, public ProfileEditor {
    Q_OBJECT
public:
    explicit EditOpenFluxKey(QWidget *parent = nullptr);
    void onStart(std::shared_ptr<Configs::Profile>) override;
    bool onEnd() override;
private:
    void updateFields();
    void setRowShown(QWidget *field, bool shown);
    std::shared_ptr<Configs::Profile> ent;
    QFormLayout *form;
    QComboBox *transport;
    QLineEdit *document, *key, *maxUid, *maxToken, *okToken;
    QComboBox *dionGuests;
    QPlainTextEdit *documents;
    QCheckBox *e2e;
    QLabel *e2eNote;
};
