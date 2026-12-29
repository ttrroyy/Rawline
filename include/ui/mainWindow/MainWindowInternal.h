#pragma once

// Shared internals of src/ui/mainWindow/: everything must be inline or a macro (unity builds).

#include <QDialog>

#include "include/global/Configs.hpp"
#include "include/database/GroupsRepo.h"

#include <QPointer>

// Read freely, but set only through MainWindow::setDialogInUse, which keeps the command palette in step.
inline bool dialog_is_using = false;
inline QPointer<QDialog> active_modal_dialog;

inline bool mw_sub_updating = false;

// Expands inside a MainWindow member function: uses `this` and `connect`.
#define USE_DIALOG(a)                                    \
    if (dialog_is_using) {                               \
        if (active_modal_dialog) {                       \
            if (active_modal_dialog->isMinimized()) active_modal_dialog->showNormal(); \
            active_modal_dialog->show();                 \
            active_modal_dialog->raise();                \
            active_modal_dialog->activateWindow();       \
            return;                                      \
        }                                                \
        setDialogInUse(false);                           \
    }                                                    \
    setDialogInUse(true);                                \
    auto dialog = new a(this);                           \
    active_modal_dialog = dialog;                        \
    connect(dialog, &QDialog::finished, this, [=, this] { \
        if (active_modal_dialog == dialog) active_modal_dialog = nullptr; \
        dialog->deleteLater();                           \
        setDialogInUse(false);                           \
    });                                                  \
    dialog->show();

inline int tabIndex2GroupId(int index) {
    auto tabOrder = Configs::dataManager->groupsRepo->GetGroupsTabOrder();
    if (tabOrder.length() <= index) return -1;
    return tabOrder[index];
}

inline int groupId2TabIndex(int gid) {
    auto tabOrder = Configs::dataManager->groupsRepo->GetGroupsTabOrder();
    for (int key = 0; key < tabOrder.count(); key++) {
        if (tabOrder[key] == gid) return key;
    }
    return 0;
}
