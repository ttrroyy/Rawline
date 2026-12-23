#include "include/ui/setting/dialog_compound_test.h"

#include "include/database/SettingsRepo.h"
#include "include/global/Configs.hpp"
#include "include/global/RuText.h"
#include "include/global/Utils.hpp"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QLabel>
#include <QListWidget>
#include <QPointer>
#include <QPushButton>
#include <QStyle>
#include <QVBoxLayout>

DialogCompoundTest::DialogCompoundTest(QWidget *parent) : QDialog(parent) {
    setObjectName(QStringLiteral("compoundTest"));
    setWindowTitle(RuText("Комплексный тест"));
    const auto &settings = Configs::dataManager->settingsRepo;

    auto *layout = new QVBoxLayout(this);
    auto *intro = new QLabel(RuText("Каждый шаг проверяет только серверы, прошедшие предыдущий."), this);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    url_ = new QCheckBox(RuText("Проверка задержки"), this);
    url_->setChecked(settings->compound_test_url);
    layout->addWidget(url_);
    const int indent = style()->pixelMetric(QStyle::PM_IndicatorWidth, nullptr, url_)
                       + style()->pixelMetric(QStyle::PM_CheckBoxLabelSpacing, nullptr, url_);
    const auto indented = [layout, indent](QWidget *widget) {
        auto *row = new QVBoxLayout;
        row->setContentsMargins(indent, 0, 0, 0);
        row->addWidget(widget);
        layout->addLayout(row);
    };

    removeUnavailable_ = new QCheckBox(RuText("Удалить недоступные серверы"), this);
    removeUnavailable_->setToolTip(RuText("Удаляются только серверы, не ответившие дважды подряд."));
    removeUnavailable_->setChecked(settings->compound_test_remove_unavailable);
    indented(removeUnavailable_);

    services_ = new QCheckBox(RuText("Проверка сервисов"), this);
    services_->setToolTip(RuText("Сервер проходит дальше, если открывает все отмеченные сервисы."));
    services_->setChecked(settings->compound_test_services);
    layout->addWidget(services_);

    serviceList_ = new QListWidget(this);
    serviceList_->setSelectionMode(QAbstractItemView::NoSelection);
    serviceList_->setMinimumSize(300, 170);
    serviceList_->addItem(RuText("Загружаю список сервисов…"));
    indented(serviceList_);

    speed_ = new QCheckBox(RuText("Проверка скорости"), this);
    speed_->setChecked(settings->compound_test_speed);
    layout->addWidget(speed_);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    start_ = buttons->button(QDialogButtonBox::Ok);
    start_->setText(RuText("Начать"));
    buttons->button(QDialogButtonBox::Cancel)->setText(RuText("Отмена"));
    layout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    for (auto *step : {url_, services_, speed_}) connect(step, &QCheckBox::toggled, this, &DialogCompoundTest::updateState);
    connect(serviceList_, &QListWidget::itemChanged, this, &DialogCompoundTest::updateState);
    updateState();

    runOnNewThread([self = QPointer<DialogCompoundTest>(this)] {
        const auto definitions = Engine::ServiceChecks::Prepare();
        runOnUiThread([self, definitions] {
            if (self) self->loadServices(definitions);
        });
    });
}

void DialogCompoundTest::loadServices(const Engine::ServiceChecks::Definitions &definitions) {
    serviceList_->clear();
    if (!definitions.error.isEmpty() || definitions.checks.isEmpty()) {
        serviceList_->addItem(RuText("Список сервисов не загрузился: %1").arg(definitions.error));
        updateState();
        return;
    }
    const auto chosen = Configs::dataManager->settingsRepo->compound_test_service_ids;
    {
        const QSignalBlocker quiet(serviceList_);
        for (const auto &check : definitions.checks) {
            auto *item = new QListWidgetItem(check.name, serviceList_);
            item->setData(Qt::UserRole, check.id);
            item->setSizeHint(QSize(1, serviceList_->fontMetrics().height() + 8));
            item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsUserCheckable);
            item->setCheckState(chosen.contains(check.id) ? Qt::Checked : Qt::Unchecked);
        }
    }
    loaded_ = true;
    updateState();
}

QStringList DialogCompoundTest::serviceIds() const {
    if (!loaded_) return Configs::dataManager->settingsRepo->compound_test_service_ids;
    QStringList ids;
    for (int i = 0; i < serviceList_->count(); ++i) {
        if (const auto *item = serviceList_->item(i); item->checkState() == Qt::Checked) ids << item->data(Qt::UserRole).toString();
    }
    return ids;
}

Engine::TestRunner::CompoundPlan DialogCompoundTest::plan() const {
    Engine::TestRunner::CompoundPlan plan;
    plan.url = url_->isChecked();
    plan.removeUnavailable = plan.url && removeUnavailable_->isChecked();
    plan.services = services_->isChecked();
    plan.speed = speed_->isChecked();
    plan.serviceIds = serviceIds();
    return plan;
}

void DialogCompoundTest::accept() {
    const auto &settings = Configs::dataManager->settingsRepo;
    settings->compound_test_url = url_->isChecked();
    settings->compound_test_remove_unavailable = removeUnavailable_->isChecked();
    settings->compound_test_services = services_->isChecked();
    settings->compound_test_speed = speed_->isChecked();
    settings->compound_test_service_ids = serviceIds();
    settings->Save();
    QDialog::accept();
}

void DialogCompoundTest::updateState() {
    removeUnavailable_->setEnabled(url_->isChecked());
    const bool services = services_->isChecked();
    serviceList_->setEnabled(services && loaded_);
    const bool anyStep = url_->isChecked() || services || speed_->isChecked();
    start_->setEnabled(anyStep && (!services || !serviceIds().isEmpty()));
}
