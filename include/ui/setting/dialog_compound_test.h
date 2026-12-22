#pragma once

#include <QDialog>

#include "include/engine/tests/TestRunner.h"

class QCheckBox;
class QListWidget;
class QPushButton;

// Picks the compound test's steps and services; accepting saves them for the next run.
class DialogCompoundTest : public QDialog {
    Q_OBJECT

public:
    explicit DialogCompoundTest(QWidget *parent = nullptr);

    [[nodiscard]] Engine::TestRunner::CompoundPlan plan() const;

    void accept() override;

private:
    void loadServices(const Engine::ServiceChecks::Definitions &definitions);

    [[nodiscard]] QStringList serviceIds() const;

    void updateState();

    QCheckBox *url_ = nullptr;
    QCheckBox *removeUnavailable_ = nullptr;
    QCheckBox *services_ = nullptr;
    QCheckBox *speed_ = nullptr;
    QListWidget *serviceList_ = nullptr;
    QPushButton *start_ = nullptr;
    // The saved ids stand until the definitions arrive.
    bool loaded_ = false;
};
