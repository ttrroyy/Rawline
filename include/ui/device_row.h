#pragma once
#include "include/global/RuText.h"
#include <QDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QToolButton>
#include <QVBoxLayout>

inline QToolButton *addDeviceRow(QVBoxLayout *layout, const QString &title, const QString &id = {}) {
    auto *row = new QHBoxLayout;
    auto *name = new QLabel(id.isEmpty() || id == title ? title : title + "\n" + id);
    name->setTextFormat(Qt::PlainText);
    name->setTextInteractionFlags(Qt::TextSelectableByMouse);
    name->setWordWrap(true);
    row->addWidget(name, 1);
    auto *button = new QToolButton;
    button->setText(QStringLiteral("×"));
    button->setAutoRaise(true);
    button->setMinimumSize(32, 32);
    button->setToolTip(RuText("Отвязать устройство %1").arg(title));
    button->setAccessibleName(button->toolTip());
    row->addWidget(button);
    layout->addLayout(row);
    return button;
}

inline bool confirmDeviceUnlink(QWidget *parent, const QString &device) {
    QMessageBox box(QMessageBox::Question, RuText("Отвязать устройство?"),
                    device + RuText("\nМесто освободится. При следующем подключении устройство сможет привязаться снова, если есть свободное место."),
                    QMessageBox::Yes | QMessageBox::Cancel, parent);
    box.setTextFormat(Qt::PlainText);
    box.setDefaultButton(QMessageBox::Cancel);
    return box.exec() == QMessageBox::Yes;
}
