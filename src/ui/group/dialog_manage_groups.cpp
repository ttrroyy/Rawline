#include "include/ui/group/dialog_manage_groups.h"

#include "include/configs/sub/GroupUpdater.hpp"
#include "include/ui/utils/GuiUtils.hpp"
#include "include/ui/group/GroupItem.h"
#include "include/ui/group/dialog_edit_group.h"

#include <QInputDialog>
#include <QListWidgetItem>
#include <QMessageBox>
#include <QSet>
#include <QShortcut>

#include "include/database/DatabaseManager.h"
#include "include/database/GroupsRepo.h"
#include "include/engine/EngineEvents.h"
#include "include/engine/services/GroupService.h"


DialogManageGroups::DialogManageGroups(QWidget *parent) : QDialog(parent), ui(new Ui::DialogManageGroups) {
    ui->setupUi(this);

    for (auto id: Configs::dataManager->groupsRepo->GetGroupsTabOrder()) {
        addGroupItem(id);
    }

    connect(ui->listWidget, &QListWidget::itemDoubleClicked, this, [=,this](QListWidgetItem *wI) {
        auto w = dynamic_cast<GroupItem *>(ui->listWidget->itemWidget(wI));
        emit w->edit_clicked();
    });
    // Queued: never remove a row inside the GroupItem handler whose delete emitted it.
    connect(Engine::EngineEvents::instance(), &Engine::EngineEvents::groupsChanged, this, &DialogManageGroups::refreshGroups, Qt::QueuedConnection);
    connect(Engine::EngineEvents::instance(), &Engine::EngineEvents::groupTabOrderChanged, this, &DialogManageGroups::refreshGroups);

    connect(ui->listWidget, &ReorderListWidget::reorderRequested, this, &DialogManageGroups::moveGroup);
    for (const int step : {-1, 1}) {
        auto *sc = new QShortcut(QKeySequence(Qt::ALT | (step < 0 ? Qt::Key_Up : Qt::Key_Down)), this);
        connect(sc, &QShortcut::activated, this, [this, step] {
            const int row = ui->listWidget->currentRow();
            if (row >= 0) moveGroup(row, row + step);
        });
    }
}

DialogManageGroups::~DialogManageGroups() {
    delete ui;
}

void DialogManageGroups::addGroupItem(int groupId) {
    auto ent = Configs::dataManager->groupsRepo->GetGroup(groupId);
    if (ent == nullptr) return;
    auto wI = new QListWidgetItem();
    auto w = new GroupItem(this, ent, wI);
    wI->setData(114514, groupId);
    ui->listWidget->addItem(wI);
    ui->listWidget->setItemWidget(wI, w);
}

int DialogManageGroups::groupIdAt(int row) const {
    return ui->listWidget->item(row)->data(114514).toInt();
}

void DialogManageGroups::moveGroup(int from, int to) {
    const int count = ui->listWidget->count();
    if (from < 0 || from >= count || to < 0 || to >= count || from == to) return;

    QList<int> order;
    for (int row = 0; row < count; ++row) order << groupIdAt(row);
    order.move(from, to);
    // The rows follow in refreshGroups(), which groupTabOrderChanged runs before Reorder returns.
    Engine::GroupService::Reorder(order);
    ui->listWidget->scrollToItem(ui->listWidget->item(to));
}

void DialogManageGroups::refreshGroups() {
    QSet<int> listed;
    for (int row = ui->listWidget->count() - 1; row >= 0; --row) {
        auto wI = ui->listWidget->item(row);
        const int id = wI->data(114514).toInt();
        if (Configs::dataManager->groupsRepo->GetGroup(id) == nullptr) {
            delete wI;
            continue;
        }
        listed << id;
        if (auto w = dynamic_cast<GroupItem *>(ui->listWidget->itemWidget(wI))) w->refresh_data();
    }
    const auto order = Configs::dataManager->groupsRepo->GetGroupsTabOrder();
    for (auto id: order) {
        if (!listed.contains(id)) addGroupItem(id);
    }

    int target = 0;
    for (auto id: order) {
        int row = target;
        while (row < ui->listWidget->count() && groupIdAt(row) != id) ++row;
        if (row == ui->listWidget->count()) continue;
        // A model move keeps the row's widget and the selection; takeItem() would delete the widget.
        if (row != target) ui->listWidget->model()->moveRow({}, row, {}, target);
        ++target;
    }
}

std::optional<Engine::ServiceError> DialogManageGroups::deleteGroup(int groupId, bool checkOnly) {
    return checkOnly ? Engine::GroupService::CheckDelete(groupId) : Engine::GroupService::Delete(groupId);
}

void DialogManageGroups::on_add_clicked() {
    auto ent = Configs::dataManager->groupsRepo->NewGroup();
    auto dialog = new DialogEditGroup(ent, this);
    int ret = dialog->exec();
    dialog->deleteLater();

    if (ret == QDialog::Accepted && Configs::dataManager->groupsRepo->AddGroup(ent)) {
        addGroupItem(ent->id);
        Engine::EngineEvents::GroupCreated(ent->id);
    }
}

void DialogManageGroups::on_update_all_clicked() {
    if (QMessageBox::question(this, tr("Confirmation"), tr("Update all subscriptions?")) == QMessageBox::StandardButton::Yes) {
        Subscription::updater()->RefreshAll();
    }
}
