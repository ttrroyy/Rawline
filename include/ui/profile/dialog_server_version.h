#pragma once
#include "include/configs/common/Outbound.h"
#include <QDialog>

class QButtonGroup;

// Asked once, on the first connection of a profile whose link does not say which version its server speaks.
class DialogServerVersion : public QDialog {
    Q_OBJECT
public:
    DialogServerVersion(const QString &name, const QList<Configs::outbound::ServerVersion> &versions, QWidget *parent = nullptr);
    QString version() const;

private:
    QButtonGroup *choice;
};
