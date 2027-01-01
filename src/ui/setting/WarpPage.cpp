#include "include/ui/setting/WarpPage.h"

#include <QTimer>
#include <QCheckBox>
#include <QComboBox>
#include <QCompleter>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QScreen>
#include <QSignalBlocker>
#include <QStandardItemModel>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <climits>
#include <utility>

#include "include/configs/generate.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/engine/EngineEvents.h"
#include "include/global/Configs.hpp"
#include "include/global/RuText.h"
#include "include/global/Utils.hpp"
#include "include/scanner/ScanProfiles.h"
#include "include/ui/profile/dialog_edit_profile.h"
#include "include/ui/scanner/dialog_warp_finder.h"
#include "include/ui/setting/dialog_manage_routes.h"
#include "include/ui/utils/GuiUtils.hpp"
#include "include/ui/utils/ValidationForm.h"

namespace {
    // Rows of the identities older versions kept in the settings instead of a profile.
    constexpr int kWarpPageBuiltinWireguard = -2;
    constexpr int kWarpPageBuiltinMasque = -3;

    enum WarpPageColumn { kWarpPageName, kWarpPageMode, kWarpPageGroup, kWarpPageAddress, kWarpPageResult, kWarpPageColumns };

    QLabel *warpPageHint(const QString &text, QWidget *parent) {
        auto *label = new QLabel(text, parent);
        label->setWordWrap(true);
        label->setTextFormat(Qt::PlainText);
        label->setProperty("newRole", QStringLiteral("muted"));
        return label;
    }

    QString warpPageModeName(const Configs::Profile &profile) {
        auto &copy = const_cast<Configs::Profile &>(profile);
        const auto *wireguard = copy.Wireguard();
        if (const auto *masque = copy.Masque(); masque != nullptr) {
            if (!masque->handshake_region.isEmpty()) {
                return masque->detour_handshake_only
                    ? RuText("MASQUE · %1 (регион через Psiphon, трафик напрямую)").arg(masque->handshake_region)
                    : RuText("MASQUE · %1 (весь трафик через Psiphon)").arg(masque->handshake_region);
            }
            if (masque->detour_handshake_only) return RuText("MASQUE (регион через сервер, трафик напрямую)");
        }
        return wireguard == nullptr ? QStringLiteral("MASQUE") : wireguard->enable_amnezia ? QStringLiteral("AmneziaWG") : QStringLiteral("WireGuard");
    }

    QString warpPageBuiltinMode(int row) {
        if (row == kWarpPageBuiltinMasque) return QStringLiteral("masque");
        return Configs::dataManager->settingsRepo->warp_mode == QLatin1String("amnezia") ? QStringLiteral("amnezia") : QStringLiteral("wireguard");
    }

    // A saved profile, or the built-in identity as one.
    std::shared_ptr<Configs::Profile> warpPageProfile(int row) {
        if (row >= 0) return Configs::dataManager->profilesRepo->GetProfile(row);
        return Configs::WarpConfigured(warpPageBuiltinMode(row)) ? Configs::BuiltinWarpProfile(warpPageBuiltinMode(row)) : nullptr;
    }

    // The row all traffic uses, on or not; INT_MIN when nothing is chosen.
    int warpPageChosen() {
        const auto &settings = Configs::dataManager->settingsRepo;
        if (!Configs::WarpReady()) return INT_MIN;
        if (settings->warp_profile >= 0) return settings->warp_profile;
        return settings->warp_mode == QLatin1String("masque") ? kWarpPageBuiltinMasque : kWarpPageBuiltinWireguard;
    }

    QString warpPageCheckText(const Configs_network::WarpCheck &check) {
        if (check.unsupported) return RuText("заранее не проверить");
        if (!check.connected()) return RuText("не подключается");
        const auto latency = RuText("%1 мс").arg(check.latencyMs);
        return check.node.isEmpty() ? latency : QStringLiteral("%1, %2").arg(latency, check.node);
    }

    // The WARP group by name, made on demand; null when it could not be saved.
    std::shared_ptr<Configs::Group> warpPageGroup(int groupId) {
        const auto &groups = Configs::dataManager->groupsRepo;
        if (auto group = groupId >= 0 ? groups->GetGroup(groupId) : nullptr; group != nullptr) return group;
        for (const int id : groups->GetGroupsTabOrder()) {
            const auto group = groups->GetGroup(id);
            if (group != nullptr && !group->archive && group->url.isEmpty() && group->name == QLatin1String("WARP")) return group;
        }
        auto group = Configs::GroupsRepo::NewGroup();
        group->name = QStringLiteral("WARP");
        if (!groups->AddGroup(group)) return nullptr;
        Engine::EngineEvents::GroupCreated(group->id);
        return group;
    }

    QString warpPageFreeName() {
        QStringList taken;
        const auto &repo = Configs::dataManager->profilesRepo;
        for (const int id : repo->GetProfileIdsByType("wireguard") + repo->GetProfileIdsByType("masque")) {
            if (const auto ent = repo->GetProfile(id); ent != nullptr && ent->outbound != nullptr) taken << ent->outbound->name;
        }
        int number = 1;
        while (taken.contains(QStringLiteral("WARP %1").arg(number))) ++number;
        return QStringLiteral("WARP %1").arg(number);
    }

    // Mirrors the core's warp defaultAPIHosts.
    QStringList defaultWarpApiHosts() {
        return {QStringLiteral("api.cloudflareclient.com"), QStringLiteral("api.devices.cloudflare.com")};
    }

    // The same trimming as the core's warp normalizeHosts.
    QString normalizeWarpApiHost(const QString &line) {
        static const QRegularExpression pathStart("[/?#]");
        QString host = line.trimmed().toLower();
        if (host.startsWith("https://")) host.remove(0, 8);
        else if (host.startsWith("http://")) host.remove(0, 7);
        if (const auto end = host.indexOf(pathStart); end >= 0) host.truncate(end);
        return host;
    }

    QStringList normalizeWarpApiHosts(const QString &text) {
        QStringList hosts;
        for (const auto &line : text.split('\n')) {
            const auto host = normalizeWarpApiHost(line);
            if (!host.isEmpty() && !hosts.contains(host)) hosts << host;
        }
        return hosts;
    }

    void editWarpApiHosts(QWidget *parent) {
        auto w = new QDialog(parent);
        w->setWindowTitle(DialogManageRoutes::tr("WARP Registration Domains"));
        w->setWindowModality(Qt::ApplicationModal);

        auto layout = new QVBoxLayout(w);

        auto hint = new QLabel(DialogManageRoutes::tr("One domain per line. They are tried in order and the first one that accepts the registration is used. "
                                                      "Leave empty to use %1.").arg(defaultWarpApiHosts().join(", ")), w);
        hint->setWordWrap(true);
        layout->addWidget(hint);

        const auto &saved = Configs::dataManager->settingsRepo->warp_api_hosts;
        auto tEdit = new QPlainTextEdit(w);
        tEdit->setPlainText((saved.isEmpty() ? defaultWarpApiHosts() : saved).join('\n'));
        layout->addWidget(tEdit);

        auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, w);
        layout->addWidget(buttons);

        auto popupForm = new Validation::Form(w);
        popupForm->attachStatus(buttons);
        popupForm->bindLines(tEdit, [](const QString &line) {
            const auto host = normalizeWarpApiHost(line);
            if (host.isEmpty()) return QString();
            // The core requests "https://" + host, where a bare IPv6 address reads as host:port.
            if (host.count(':') > 1 && !host.startsWith('['))
                return DialogManageRoutes::tr("Put an IPv6 address in brackets, for example [2606:4700::1].");
            return Validation::HostPort(host, false);
        }).label(w->windowTitle());
        popupForm->markAll();

        QObject::connect(buttons, &QDialogButtonBox::accepted, w, [=] {
            if (!popupForm->validateAll()) return;
            auto hosts = normalizeWarpApiHosts(tEdit->toPlainText());
            // Saving the defaults verbatim would freeze them and miss later changes to the built-in list.
            if (hosts == defaultWarpApiHosts()) hosts.clear();
            Configs::dataManager->settingsRepo->warp_api_hosts = hosts;
            Configs::dataManager->settingsRepo->Save();
            w->accept();
        });
        QObject::connect(buttons, &QDialogButtonBox::rejected, w, &QDialog::reject);

        w->resize(w->sizeHint().boundedTo(parent->screen()->availableGeometry().size()));
        w->exec();
        w->deleteLater();
    }

    void editWarpAdvanced(QWidget *parent) {
        auto w = new QDialog(parent);
        w->setWindowTitle(DialogManageRoutes::tr("Advanced WARP Settings"));
        w->setWindowModality(Qt::ApplicationModal);

        auto *settings = Configs::dataManager->settingsRepo.get();
        auto layout = new QVBoxLayout(w);

        auto registration = new QGroupBox(DialogManageRoutes::tr("Registration"), w);
        auto registrationForm = new QFormLayout(registration);
        auto hint = new QLabel(DialogManageRoutes::tr("Applies only when registration connects directly, not through a running profile."),
                               registration);
        hint->setWordWrap(true);
        registrationForm->addRow(hint);
        auto fragment = new QCheckBox(DialogManageRoutes::tr("Fragment TLS"), registration);
        fragment->setChecked(settings->warp_api_tls_fragment);
        registrationForm->addRow(fragment);
        auto recordFragment = new QCheckBox(DialogManageRoutes::tr("Record fragment"), registration);
        recordFragment->setChecked(settings->warp_api_tls_record_fragment);
        registrationForm->addRow(recordFragment);
        auto fallbackDelay = new QLineEdit(settings->warp_api_tls_fragment_fallback_delay, registration);
        fallbackDelay->setPlaceholderText(QStringLiteral("500ms"));
        registrationForm->addRow(DialogManageRoutes::tr("Fallback delay"), fallbackDelay);
        const auto syncFallbackDelay = [=] {
            fallbackDelay->setEnabled(fragment->isChecked());
            if (auto *label = registrationForm->labelForField(fallbackDelay)) label->setEnabled(fragment->isChecked());
        };
        QObject::connect(fragment, &QCheckBox::toggled, w, syncFallbackDelay);
        syncFallbackDelay();
        layout->addWidget(registration);

        auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, w);
        layout->addWidget(buttons);

        auto popupForm = new Validation::Form(w);
        popupForm->attachStatus(buttons);
        popupForm->bind(fallbackDelay, Validation::Rules::Duration());
        popupForm->markAll();

        QObject::connect(buttons, &QDialogButtonBox::accepted, w, [=] {
            if (!popupForm->validateAll()) return;
            settings->warp_api_tls_fragment = fragment->isChecked();
            settings->warp_api_tls_record_fragment = recordFragment->isChecked();
            settings->warp_api_tls_fragment_fallback_delay = fallbackDelay->text().trimmed();
            settings->Save();
            w->accept();
        });
        QObject::connect(buttons, &QDialogButtonBox::rejected, w, &QDialog::reject);

        w->resize(w->sizeHint().boundedTo(parent->screen()->availableGeometry().size()));
        w->exec();
        w->deleteLater();
    }
}

WarpPage::WarpPage(Host host_, QWidget *parent) : QScrollArea(parent), host(std::move(host_)) {
    setObjectName(QStringLiteral("warpPage"));
    setFrameShape(QFrame::NoFrame);
    setWidgetResizable(true);
    auto *content = new QWidget(this);
    auto *layout = new QVBoxLayout(content);

    auto *all = new QGroupBox(RuText("Весь трафик через WARP"), content);
    auto *allLayout = new QVBoxLayout(all);
    enable = new QCheckBox(RuText("Пускать весь трафик через WARP"), all);
    enable->setObjectName(QStringLiteral("warpEnable"));
    allLayout->addWidget(enable);
    path = new QLabel(all);
    path->setWordWrap(true);
    path->setTextFormat(Qt::PlainText);
    allLayout->addWidget(path);
    auto *chosenRow = new QFormLayout();
    chosen = new QComboBox(all);
    chosenRow->addRow(RuText("Какой WARP использовать"), chosen);
    allLayout->addLayout(chosenRow);
    allLayout->addWidget(warpPageHint(RuText("Сайты увидят адрес Cloudflare вместо адреса вашего сервера. Отдельные сайты можно пустить мимо: "
                                             "в правилах маршрутизации выберите «В обход WARP»."), all));
    layout->addWidget(all);

    auto *mine = new QGroupBox(RuText("Мои WARP"), content);
    auto *mineLayout = new QVBoxLayout(mine);
    mineLayout->addWidget(warpPageHint(RuText("Это обычные профили: к WARP можно подключиться и отдельно, поставить его в цепочку после сервера "
                                              "или выбрать в правиле маршрутизации."), mine));
    empty = new QLabel(RuText("Пока ни одного. Нажмите «Добавить WARP»: Rawline зарегистрирует его в Cloudflare, проверит подключение "
                              "и только после этого добавит."), mine);
    empty->setWordWrap(true);
    mineLayout->addWidget(empty);
    list = new QTreeWidget(mine);
    list->setObjectName(QStringLiteral("warpList"));
    list->setColumnCount(kWarpPageColumns);
    list->setHeaderLabels({RuText("Название"), RuText("Вид"), RuText("Группа"), RuText("Адрес"), RuText("Проверка")});
    list->setRootIsDecorated(false);
    list->setUniformRowHeights(true);
    list->setAllColumnsShowFocus(true);
    list->setMinimumHeight(170);
    list->header()->setStretchLastSection(true);
    list->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    mineLayout->addWidget(list, 1);

    addButton = new QPushButton(RuText("Добавить WARP"), mine);
    addButton->setObjectName(QStringLiteral("warpProfileCreate"));
    checkButton = new QPushButton(RuText("Проверить"), mine);
    checkButton->setToolTip(RuText("Открывает страницу через этот WARP: напрямую и через сервер, выбранный в списке."));
    findButton = new QPushButton(RuText("Найти адрес"), mine);
    findButton->setToolTip(RuText("Подбирает адрес Cloudflare, который работает в вашей сети."));
    editButton = new QPushButton(RuText("Изменить"), mine);
    removeButton = new QPushButton(RuText("Удалить"), mine);
    // Two rows: the new interface goes down to a phone's width.
    auto *first = new QHBoxLayout();
    first->addWidget(addButton);
    first->addStretch();
    mineLayout->insertLayout(1, first);
    auto *second = new QHBoxLayout();
    for (auto *button : {checkButton, findButton, editButton, removeButton}) second->addWidget(button);
    second->addStretch();
    mineLayout->addLayout(second);
    layout->addWidget(mine, 1);

    auto *extra = new QGroupBox(RuText("Дополнительно"), content);
    auto *extraLayout = new QVBoxLayout(extra);
    extraLayout->addWidget(warpPageHint(RuText("Нужно, только если Cloudflare не отвечает при добавлении WARP."), extra));
    auto *extraRow = new QHBoxLayout();
    auto *hosts = new QPushButton(RuText("Домены регистрации"), extra);
    auto *fragment = new QPushButton(RuText("Фрагментация TLS"), extra);
    extraRow->addWidget(hosts);
    extraRow->addWidget(fragment);
    extraRow->addStretch();
    extraLayout->addLayout(extraRow);
    layout->addWidget(extra);
    setWidget(content);
    // Enter in the settings window is for its OK button.
    for (auto *button : content->findChildren<QPushButton *>()) button->setAutoDefault(false);

    connect(enable, &QCheckBox::clicked, this, [this](bool on) {
        if (on && !Configs::WarpReady()) {
            enable->setChecked(false);
            add();
            return;
        }
        host.setEnabled(on);
        refresh();
    });
    connect(chosen, &QComboBox::activated, this, [this] { choose(chosen->currentData().toInt()); });
    connect(list, &QTreeWidget::itemSelectionChanged, this, &WarpPage::updateButtons);
    connect(list, &QTreeWidget::itemDoubleClicked, this, [this] { edit(); });
    connect(addButton, &QPushButton::clicked, this, &WarpPage::add);
    connect(checkButton, &QPushButton::clicked, this, &WarpPage::check);
    connect(findButton, &QPushButton::clicked, this, &WarpPage::find);
    connect(editButton, &QPushButton::clicked, this, &WarpPage::edit);
    connect(removeButton, &QPushButton::clicked, this, &WarpPage::remove);
    connect(hosts, &QPushButton::clicked, this, [this] { editWarpApiHosts(this); });
    connect(fragment, &QPushButton::clicked, this, [this] { editWarpAdvanced(this); });
}

void WarpPage::showEvent(QShowEvent *event) {
    QScrollArea::showEvent(event);
    refresh();
}

int WarpPage::selectedRow() const {
    const auto items = list->selectedItems();
    return items.isEmpty() ? INT_MIN : items.first()->data(0, Qt::UserRole).toInt();
}

int WarpPage::checkServer() const {
    const int id = host.currentServer();
    const auto ent = id >= 0 ? Configs::dataManager->profilesRepo->GetProfile(id) : nullptr;
    if (ent == nullptr || ent->outbound == nullptr || ent->type == "chain" || ent->type == "autoselector" || ent->outbound->IsExtraCore() ||
        Configs_network::IsWarpProfile(*ent))
        return -1;
    return id;
}

void WarpPage::refresh() {
    if (loading) return;
    loading = true;
    const auto &settings = Configs::dataManager->settingsRepo;
    const auto &repo = Configs::dataManager->profilesRepo;
    const int current = selectedRow();
    const int used = warpPageChosen();
    const QSignalBlocker quietList(list);
    const QSignalBlocker quietChosen(chosen);
    list->clear();
    chosen->clear();

    const auto addRow = [&](int id, const QString &title, const Configs::Profile &profile, const QString &groupName) {
        auto *item = new QTreeWidgetItem(list, {title, warpPageModeName(profile), groupName, profile.outbound->DisplayAddress(), results.value(id)});
        item->setData(0, Qt::UserRole, id);
        if (id == current) item->setSelected(true);
        chosen->addItem(QStringLiteral("%1 · %2").arg(title, warpPageModeName(profile)), id);
    };
    for (const int id : repo->GetProfileIdsByType("wireguard") + repo->GetProfileIdsByType("masque")) {
        const auto ent = repo->GetProfile(id);
        if (ent == nullptr || ent->outbound == nullptr || !Configs_network::IsWarpProfile(*ent)) continue;
        const auto group = Configs::dataManager->groupsRepo->GetGroup(ent->gid);
        addRow(id, ent->outbound->name, *ent, group != nullptr ? group->name : QString());
    }
    for (const int row : {kWarpPageBuiltinWireguard, kWarpPageBuiltinMasque}) {
        if (const auto ent = warpPageProfile(row); ent != nullptr) addRow(row, RuText("Общий WARP"), *ent, RuText("вне групп"));
    }
    if (list->selectedItems().isEmpty() && list->topLevelItemCount() > 0) list->topLevelItem(0)->setSelected(true);

    const bool any = list->topLevelItemCount() > 0;
    empty->setVisible(!any);
    list->setVisible(any);
    for (auto *button : {checkButton, findButton, editButton, removeButton}) button->setVisible(any);
    chosen->setEnabled(any);
    if (!any) chosen->addItem(RuText("Сначала добавьте WARP"), INT_MIN);
    const int usedIndex = chosen->findData(used);
    if (usedIndex < 0 && any) chosen->insertItem(0, RuText("Не выбран"), INT_MIN);
    chosen->setCurrentIndex(std::max(0, usedIndex));

    const bool on = settings->enable_warp && !settings->enable_tor;
    enable->setChecked(on);
    const int serverId = host.currentServer();
    const auto server = serverId >= 0 ? repo->GetProfile(serverId) : nullptr;
    const auto serverName = server != nullptr && server->outbound != nullptr ? QStringLiteral("«%1»").arg(server->outbound->name) : RuText("сервер");
    if (on && used == INT_MIN) path->setText(RuText("Включено, но WARP не выбран: подключение не запустится. Выберите WARP ниже или добавьте новый."));
    else if (const auto warp = on ? warpPageProfile(used) : nullptr; warp != nullptr && warp->Masque() != nullptr && warp->Masque()->detour_handshake_only)
        path->setText((warp->Masque()->handshake_region.isEmpty()
                           ? RuText("Сейчас: вы → WARP «%2» → сайт. Регион даёт %1, трафик через него не идёт.")
                           : RuText("Сейчас: вы → WARP «%2» → сайт. Регион даёт Psiphon (%1), трафик через него не идёт."))
                          .arg(warp->Masque()->handshake_region.isEmpty() ? serverName : warp->Masque()->handshake_region, chosen->currentText().section(QStringLiteral(" · "), 0, 0)));
    else if (on) path->setText(RuText("Сейчас: вы → %1 → WARP «%2» → сайт").arg(serverName, chosen->currentText().section(QStringLiteral(" · "), 0, 0)));
    else path->setText(RuText("Сейчас: вы → %1 → сайт. WARP не участвует.").arg(serverName));
    loading = false;
    updateButtons();
}

void WarpPage::updateButtons() {
    const bool one = selectedRow() != INT_MIN;
    checkButton->setEnabled(one && checking == 0);
    checkButton->setText(checking > 0 ? RuText("Проверяю…") : RuText("Проверить"));
    findButton->setEnabled(one);
    editButton->setEnabled(one);
    removeButton->setEnabled(one);
}

void WarpPage::choose(int row) {
    if (row == INT_MIN || row == warpPageChosen()) return;
    auto &settings = Configs::dataManager->settingsRepo;
    settings->warp_profile = row >= 0 ? row : -1;
    if (row < 0) settings->warp_mode = warpPageBuiltinMode(row);
    settings->Save();
    refresh();
    if (settings->enable_warp) host.restart();
}

void WarpPage::add() {
    auto *dialog = new WarpAddDialog(checkServer(), this);
    connect(dialog, &WarpAddDialog::added, this, [this](int id) {
        // The first one is ready for the switch right away; the switch itself stays the user's.
        if (!Configs::WarpReady()) {
            Configs::dataManager->settingsRepo->warp_profile = id;
            Configs::dataManager->settingsRepo->Save();
        }
        refresh();
        for (int i = 0; i < list->topLevelItemCount(); ++i) {
            list->topLevelItem(i)->setSelected(list->topLevelItem(i)->data(0, Qt::UserRole).toInt() == id);
        }
    });
    dialog->open();
}

WarpPage::~WarpPage() {
    if (checking > 0) Configs_network::CancelWarpCheck(checkSession);
}

void WarpPage::check() {
    const int row = selectedRow();
    const auto profile = row != INT_MIN ? warpPageProfile(row) : nullptr;
    if (profile == nullptr || checking > 0) return;
    ++checking;
    results[row] = RuText("Проверяю…");
    refresh();
    const int serverId = checkServer();
    const auto server = serverId >= 0 ? Configs::dataManager->profilesRepo->GetProfile(serverId) : nullptr;
    const auto serverName = server != nullptr ? server->outbound->name : QString();
    checkSession = Configs_network::NewWarpCheckSession();
    runOnNewThread([self = QPointer<WarpPage>(this), profile, row, serverId, serverName, session = checkSession] {
        const auto direct = Configs_network::CheckWarp(profile, -1, session);
        auto text = RuText("напрямую: %1").arg(warpPageCheckText(direct));
        QStringList errors;
        if (!direct.error.isEmpty()) errors << direct.error;
        if (serverId >= 0) {
            const auto behind = Configs_network::CheckWarp(profile, serverId, session);
            text += QStringLiteral(" · ") + RuText("через «%1»: %2").arg(serverName, warpPageCheckText(behind));
            if (!behind.error.isEmpty()) errors << behind.error;
        }
        for (const auto &error : std::as_const(errors)) MW_show_log(QStringLiteral("[WARP] ") + error);
        runOnUiThread([self, row, text] {
            if (self == nullptr) return;
            --self->checking;
            self->results[row] = text;
            self->refresh();
        });
    });
}

int WarpPage::makeProfileOf(int row) {
    if (row >= 0) return row;
    auto profile = warpPageProfile(row);
    const auto group = profile != nullptr ? warpPageGroup(-1) : nullptr;
    if (group == nullptr) return -1;
    auto &settings = Configs::dataManager->settingsRepo;
    const bool used = warpPageChosen() == row;
    profile->outbound->name = warpPageFreeName();
    if (!Configs::dataManager->profilesRepo->AddProfile(profile, group->id)) {
        MessageBoxWarning(QStringLiteral("WARP"), RuText("Не удалось сохранить профиль."));
        return -1;
    }
    Configs_network::KeepOnUpdate(profile->id);
    if (row == kWarpPageBuiltinMasque) settings->warp_masque_private_key.clear();
    else settings->warp_private_key.clear();
    if (used) settings->warp_profile = profile->id;
    settings->Save();
    MW_dialog_message(MwMessage::ProfileChanged, {});
    refresh();
    return profile->id;
}

void WarpPage::edit() {
    const int row = selectedRow();
    const int id = row != INT_MIN ? makeProfileOf(row) : -1;
    if (id < 0) return;
    DialogEditProfile editor("", id, this);
    if (editor.exec() == QDialog::Accepted) results.remove(id);
    refresh();
}

void WarpPage::find() {
    const int row = selectedRow();
    const int id = row != INT_MIN ? makeProfileOf(row) : -1;
    if (id < 0) return;
    DialogWarpFinder::Open(id, this, [self = QPointer<WarpPage>(this), id] {
        if (self == nullptr) return;
        self->results.remove(id);
        self->refresh();
        if (Configs::dataManager->settingsRepo->enable_warp && warpPageChosen() == id) self->host.restart();
    });
}

void WarpPage::remove() {
    const int row = selectedRow();
    if (row == INT_MIN) return;
    const bool used = warpPageChosen() == row;
    const auto question = used && Configs::dataManager->settingsRepo->enable_warp
        ? RuText("Через этот WARP сейчас идёт весь трафик. Удалить его и выключить WARP?")
        : RuText("Удалить этот WARP? Цепочки и правила, где он используется, перестанут работать.");
    if (QMessageBox::question(this, RuText("Удалить"), question) != QMessageBox::Yes) return;
    auto &settings = Configs::dataManager->settingsRepo;
    const bool wasOn = used && settings->enable_warp;
    QList<int> ids{row};
    if (row >= 0) Configs::dataManager->profilesRepo->BatchDeleteProfiles(ids, true);
    else if (row == kWarpPageBuiltinMasque) settings->warp_masque_private_key.clear();
    else settings->warp_private_key.clear();
    if (used) settings->warp_profile = -1;
    settings->Save();
    results.remove(row);
    if (wasOn) host.setEnabled(false);
    MW_dialog_message(MwMessage::ProfileChanged, {});
    refresh();
}

WarpAddDialog::WarpAddDialog(int serverId, QWidget *parent)
    : QDialog(parent), cancelled(std::make_shared<std::atomic<bool>>(false)),
      identities(std::make_shared<QHash<QString, std::shared_ptr<Configs_network::WarpIdentity>>>()) {
    setObjectName(QStringLiteral("warpAdd"));
    setWindowTitle(RuText("Добавить WARP"));
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowModality(Qt::WindowModal);
    // Every hint fits on one line: wrapped ones were cut in the squeezed window.
    setMinimumWidth(580);
    auto *layout = new QVBoxLayout(this);
    layout->addWidget(warpPageHint(RuText("Rawline зарегистрирует WARP в Cloudflare и откроет через него страницу. "
                                          "Если подключиться не получится, ничего не добавится."), this));

    fields = new QWidget(this);
    auto *fieldsLayout = new QVBoxLayout(fields);
    fieldsLayout->setContentsMargins(0, 0, 0, 0);
    auto *kinds = new QGroupBox(RuText("Вид"), fields);
    auto *kindsLayout = new QVBoxLayout(kinds);
    const auto addMode = [&](const QString &id, const QString &title, const QString &about) {
        auto *button = new QRadioButton(title, kinds);
        button->setProperty("warpMode", id);
        kindsLayout->addWidget(button);
        auto *hint = warpPageHint(about, kinds);
        hint->setIndent(24);
        kindsLayout->addWidget(hint);
        modes << button;
    };
    addMode(QStringLiteral("auto"), RuText("Подобрать автоматически"), RuText("Попробует все три вида и добавит первый, который подключился."));
    addMode(QStringLiteral("wireguard"), QStringLiteral("WireGuard"), RuText("Самый быстрый, но в некоторых сетях его блокируют."));
    addMode(QStringLiteral("amnezia"), QStringLiteral("AmneziaWG"), RuText("Тот же WireGuard с маскировкой: помогает, когда обычный блокируют."));
    addMode(QStringLiteral("masque"), QStringLiteral("MASQUE"), RuText("Похож на HTTPS. Только он меняет регион и пускает трафик напрямую."));
    modes.first()->setChecked(true);
    fieldsLayout->addWidget(kinds);

    auto *form = new QFormLayout();
    routeMode = new QComboBox(fields);
    routeMode->setObjectName(QStringLiteral("warpRouteMode"));
    routeMode->addItem(QStringLiteral("User → WARP"), QStringLiteral("direct"));
    routeMode->addItem(QStringLiteral("User → Psiphon → WARP"), QStringLiteral("direct_psiphon"));
    routeMode->addItem(QStringLiteral("User → Server → WARP"), QStringLiteral("server"));
    routeMode->setCurrentIndex(serverId >= 0 ? 2 : 0);
    form->addRow(RuText("Режим"), routeMode);

    serverLabel = new QLabel(RuText("Сервер"), fields);
    server = new QComboBox(fields);
    server->setObjectName(QStringLiteral("warpServer"));
    server->setEditable(true);
    server->setInsertPolicy(QComboBox::NoInsert);
    server->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    server->setMinimumContentsLength(24);
    for (const auto &[id, title] : Configs::dataManager->profilesRepo->GetAllProfileIDNameMapped()) server->addItem(title, id);
    server->completer()->setCompletionMode(QCompleter::PopupCompletion);
    server->completer()->setFilterMode(Qt::MatchContains);
    server->setCurrentIndex(std::max(0, server->findData(serverId)));
    form->addRow(serverLabel, server);
    usePsiphon = new QCheckBox(RuText("Использовать Psiphon для смены страны"), fields);
    form->addRow(QString(), usePsiphon);
    regionLabel = new QLabel(RuText("Страна Psiphon"), fields);
    region = new QComboBox(fields);
    region->setObjectName(QStringLiteral("warpPsiphonRegion"));
    region->setIconSize(QSize(20, 14));
    const QList<QPair<QString, QString>> psiphonRegions = {
        {QStringLiteral("DE"), RuText("Германия (DE)")},
        {QStringLiteral("NL"), RuText("Нидерланды (NL)")},
        {QStringLiteral("US"), RuText("США (US)")},
        {QStringLiteral("GB"), RuText("Великобритания (GB)")},
        {QStringLiteral("FR"), RuText("Франция (FR)")},
        {QStringLiteral("FI"), RuText("Финляндия (FI)")},
        {QStringLiteral("SE"), RuText("Швеция (SE)")},
        {QStringLiteral("CH"), RuText("Швейцария (CH)")},
        {QStringLiteral("PL"), RuText("Польша (PL)")},
        {QStringLiteral("AT"), RuText("Австрия (AT)")},
        {QStringLiteral("CA"), RuText("Канада (CA)")},
        {QStringLiteral("JP"), RuText("Япония (JP)")},
        {QStringLiteral("SG"), RuText("Сингапур (SG)")},
        {QStringLiteral("CZ"), RuText("Чехия (CZ)")},
        {QStringLiteral("ES"), RuText("Испания (ES)")},
        {QStringLiteral("IT"), RuText("Италия (IT)")},
        {QStringLiteral("NO"), RuText("Норвегия (NO)")},
        {QStringLiteral("RO"), RuText("Румыния (RO)")},
        {QStringLiteral("EE"), RuText("Эстония (EE)")},
        {QStringLiteral("LV"), RuText("Латвия (LV)")},
        {QStringLiteral("LT"), RuText("Литва (LT)")},
        {QStringLiteral("BG"), RuText("Болгария (BG)")},
        {QStringLiteral("IE"), RuText("Ирландия (IE)")},
        {QStringLiteral("AU"), RuText("Австралия (AU)")},
    };
    for (const auto &[code, label] : psiphonRegions) {
        region->addItem(QIcon(QStringLiteral(":/newstyle/flags/%1.png").arg(code.toLower())), label, code);
    }
    region->setCurrentIndex(0);
    form->addRow(regionLabel, region);
    handshakeOnly = new QCheckBox(RuText("Только смена региона (трафик напрямую)"), fields);
    handshakeOnly->setObjectName(QStringLiteral("warpRegion"));
    form->addRow(QString(), handshakeOnly);
    chain = new QCheckBox(RuText("Также создать готовую цепочку «Сервер → WARP»"), fields);
    chain->setChecked(false);
    form->addRow(QString(), chain);
    handshakeHint = warpPageHint(QString(), fields);
    form->addRow(QString(), handshakeHint);
    masqueSniLabel = new QLabel(RuText("SNI MASQUE"), fields);
    masqueSni = new QLineEdit(fields);
    masqueSni->setPlaceholderText(RuText("Пусто – без SNI"));
    form->addRow(masqueSniLabel, masqueSni);
    masquePortLabel = new QLabel(RuText("Порт MASQUE"), fields);
    masquePort = new QLineEdit(fields);
    masquePort->setPlaceholderText(QStringLiteral("443"));
    masquePort->setValidator(new QIntValidator(1, 65535, masquePort));
    form->addRow(masquePortLabel, masquePort);
    masqueHttpLabel = new QLabel(RuText("Версия HTTP"), fields);
    masqueHttp = new QComboBox(fields);
    masqueHttp->addItem(RuText("Авто (HTTP/3 → HTTP/2)"), 0);
    masqueHttp->addItem(QStringLiteral("HTTP/3 (UDP)"), 3);
    masqueHttp->addItem(QStringLiteral("HTTP/2 (TCP)"), 2);
    form->addRow(masqueHttpLabel, masqueHttp);
    name = new QLineEdit(warpPageFreeName(), fields);
    form->addRow(RuText("Название"), name);
    group = new QComboBox(fields);
    int warpGroup = -1;
    for (const int id : Configs::dataManager->groupsRepo->GetGroupsTabOrder()) {
        const auto candidate = Configs::dataManager->groupsRepo->GetGroup(id);
        if (candidate == nullptr || candidate->archive) continue;
        if (warpGroup < 0 && candidate->url.isEmpty() && candidate->name == QLatin1String("WARP")) warpGroup = id;
        group->addItem(candidate->name, id);
    }
    if (warpGroup < 0) group->insertItem(0, RuText("Новая группа WARP"), -1);
    group->setCurrentIndex(std::max(0, group->findData(warpGroup)));
    group->setToolTip(RuText("Можно выбрать и подписку: при её обновлении WARP останется в группе."));
    form->addRow(RuText("Группа"), group);
    fieldsLayout->addLayout(form);
    layout->addWidget(fields);

    status = new QLabel(this);
    status->setWordWrap(true);
    status->setTextFormat(Qt::PlainText);
    status->setTextInteractionFlags(Qt::TextSelectableByMouse);
    status->hide();
    layout->addWidget(status);
    progress = new QProgressBar(this);
    progress->setRange(0, 0);
    progress->setTextVisible(false);
    progress->hide();
    layout->addWidget(progress);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    findButton = buttons->addButton(RuText("Найти рабочий адрес"), QDialogButtonBox::ActionRole);
    findButton->hide();
    addButton = buttons->addButton(RuText("Проверить и добавить"), QDialogButtonBox::AcceptRole);
    addButton->setDefault(true);
    layout->addWidget(buttons);

    const auto syncChain = [this] {
        const QString modeNow = selectedMode();
        const bool allowPsiphon = modeNow == QLatin1String("auto") || modeNow == QLatin1String("masque");
        if (auto *model = qobject_cast<QStandardItemModel *>(routeMode->model())) {
            const int idx = routeMode->findData(QStringLiteral("direct_psiphon"));
            if (idx >= 0) {
                if (auto *item = model->item(idx)) item->setEnabled(allowPsiphon);
            }
        }
        QString routeNow = routeMode->currentData().toString();
        if (!allowPsiphon) {
            if (routeNow == QLatin1String("direct_psiphon")) {
                routeNow = QStringLiteral("direct");
                routeMode->setCurrentIndex(routeMode->findData(routeNow));
            }
            if (usePsiphon->isChecked()) usePsiphon->setChecked(false);
        }
        const bool usesServer = routeNow == QLatin1String("server");
        const bool usesPsiphon = routeNow == QLatin1String("direct_psiphon") || (usesServer && usePsiphon->isChecked() && allowPsiphon);
        if (usesPsiphon && modeNow == QLatin1String("auto")) {
            for (auto *button : modes) {
                if (button->property("warpMode").toString() == QLatin1String("masque")) {
                    button->setChecked(true);
                    break;
                }
            }
        }
        const bool isMasqueMode = usesPsiphon || selectedMode() == QLatin1String("masque");
        const bool canHandshakeOnly = usesServer && isMasqueMode;
        serverLabel->setVisible(usesServer);
        server->setVisible(usesServer);
        usePsiphon->setVisible(usesServer && allowPsiphon);
        regionLabel->setVisible(usesPsiphon);
        region->setVisible(usesPsiphon);
        chain->setVisible(usesServer);
        handshakeOnly->setVisible(canHandshakeOnly);
        const bool direct = canHandshakeOnly && handshakeOnly->isChecked();
        {
            const QSignalBlocker block(chain);
            chain->setChecked(direct ? true : userChainChoice);
        }
        chain->setEnabled(!direct);
        const bool willChain = direct || userChainChoice;
        masqueSniLabel->setVisible(isMasqueMode);
        masqueSni->setVisible(isMasqueMode);
        masquePortLabel->setVisible(isMasqueMode);
        masquePort->setVisible(isMasqueMode);
        masqueHttpLabel->setVisible(isMasqueMode);
        masqueHttp->setVisible(isMasqueMode);
        const bool requiresH3 = usesPsiphon || direct;
        if (auto *httpModel = qobject_cast<QStandardItemModel *>(masqueHttp->model())) {
            const int h2Idx = masqueHttp->findData(2);
            if (h2Idx >= 0) {
                if (auto *item = httpModel->item(h2Idx)) item->setEnabled(!requiresH3);
            }
        }
        if (requiresH3 && masqueHttp->currentData().toInt() == 2) masqueHttp->setCurrentIndex(0);
        const QString regCode = region->currentData().toString();
        const QString savedNote = (usesServer && !willChain)
            ? RuText("\nСохранится 1 профиль WARP (для цепочки или «Весь трафик через WARP»).")
            : QString();
        handshakeHint->setText(
            routeNow == QLatin1String("direct_psiphon") ? RuText("Рукопожатие: вы → Psiphon (%1) → Cloudflare WARP\nТрафик: вы → Cloudflare WARP (регион %1, напрямую на вашей скорости)").arg(regCode)
            : usesServer && usesPsiphon && direct ? RuText("Рукопожатие: вы → сервер → Psiphon (%1) → Cloudflare WARP\nТрафик: вы → Cloudflare WARP (регион %1, напрямую на вашей скорости)").arg(regCode)
            : usesServer && usesPsiphon ? RuText("Рукопожатие и трафик: вы → сервер → Psiphon (%1) → Cloudflare WARP\nМедленнее, но скрывает ваш IP даже от Cloudflare%2").arg(regCode, savedNote)
            : usesServer && direct ? RuText("Рукопожатие: вы → сервер → Cloudflare WARP\nТрафик: вы → Cloudflare WARP (регион как у сервера, напрямую).")
            : usesServer && isMasqueMode ? RuText("Рукопожатие и трафик: вы → сервер → Cloudflare WARP\nРегион как у сервера, весь трафик идёт через него.%1").arg(savedNote)
            : usesServer ? RuText("Рукопожатие и трафик: вы → сервер → Cloudflare WARP\nРегион как у сервера. Psiphon и режим «трафик напрямую» доступны только в MASQUE.%1").arg(savedNote)
            : allowPsiphon ? RuText("Рукопожатие и трафик: вы → Cloudflare WARP\nРегион останется вашим. Для смены страны выберите режим с Psiphon или сервером.")
                           : RuText("Рукопожатие и трафик: вы → Cloudflare WARP\nРегион останется вашим. Режимы с Psiphon доступны только для MASQUE."));
        // A form gives a wrapped label the height of its first text; a longer one lost its last line.
        QTimer::singleShot(0, this, [this] {
            handshakeHint->setMinimumHeight(handshakeHint->heightForWidth(handshakeHint->width()));
            this->layout()->activate();
            if (const int need = minimumSizeHint().height(); need > height()) resize(width(), need);
        });
    };
    connect(routeMode, &QComboBox::currentIndexChanged, this, syncChain);
    connect(usePsiphon, &QCheckBox::toggled, this, syncChain);
    connect(handshakeOnly, &QCheckBox::toggled, this, syncChain);
    connect(chain, &QCheckBox::toggled, this, [this, syncChain](bool checked) {
        userChainChoice = checked;
        syncChain();
    });
    connect(region, &QComboBox::currentIndexChanged, this, syncChain);
    for (auto *button : modes) connect(button, &QRadioButton::toggled, this, syncChain);
    connect(server, &QComboBox::currentTextChanged, this, syncChain);
    syncChain();
    connect(addButton, &QPushButton::clicked, this, &WarpAddDialog::start);
    connect(findButton, &QPushButton::clicked, this, &WarpAddDialog::findEndpoint);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

WarpAddDialog::~WarpAddDialog() {
    cancelled->store(true);
    if (progress->isVisibleTo(this)) Configs_network::CancelWarpCheck(checkSession);
}

QString WarpAddDialog::selectedMode() const {
    for (const auto *button : modes) if (button->isChecked()) return button->property("warpMode").toString();
    return QStringLiteral("auto");
}

void WarpAddDialog::setBusy(bool busy) {
    fields->setEnabled(!busy);
    addButton->setEnabled(!busy);
    progress->setVisible(busy);
    if (busy) findButton->hide();
}

void WarpAddDialog::showProblem(const QString &text, const QString &details) {
    status->setText(RuText("WARP не добавлен. %1").arg(text));
    status->setToolTip(details);
    status->show();
    if (!details.isEmpty()) MW_show_log(QStringLiteral("[WARP] ") + details);
    adjustSize();
}

void WarpAddDialog::start() {
    const QString routeNow = routeMode->currentData().toString();
    const bool usesServer = routeNow == QLatin1String("server");
    const bool usesPsiphon = routeNow == QLatin1String("direct_psiphon") || (usesServer && usePsiphon->isChecked());
    choice.serverId = -1;
    if (usesServer) {
        // A typed text that is no profile's name leaves the old index behind.
        const int index = server->itemText(server->currentIndex()) == server->currentText()
            ? server->currentIndex() : server->findText(server->currentText(), Qt::MatchExactly | Qt::MatchCaseSensitive);
        if (index < 0) {
            showProblem(RuText("Выберите существующий сервер в списке."));
            return;
        }
        choice.serverId = server->itemData(index).toInt();
        const auto ent = Configs::dataManager->profilesRepo->GetProfile(choice.serverId);
        if (ent == nullptr || ent->outbound == nullptr || ent->type == "chain" || ent->type == "autoselector") {
            showProblem(RuText("Для цепочки выберите обычный сервер, а не цепочку или автовыбор."));
            return;
        }
    }
    choice.mode = usesPsiphon ? QStringLiteral("masque") : selectedMode();
    choice.name = name->text().trimmed().isEmpty() ? warpPageFreeName() : name->text().trimmed();
    choice.groupId = group->currentData().toInt();
    choice.handshakeRegion = usesPsiphon ? region->currentData().toString().trimmed().toUpper() : QString();
    choice.handshakeOnly = usesServer && choice.mode == QLatin1String("masque") && handshakeOnly->isChecked();
    choice.chain = usesServer && (chain->isChecked() || choice.handshakeOnly);
    choice.masqueSni = choice.mode == QLatin1String("masque") ? masqueSni->text().trimmed() : QString();
    const int parsedPort = masquePort->text().trimmed().toInt();
    choice.masquePort = (choice.mode == QLatin1String("masque") && parsedPort >= 1 && parsedPort <= 65535) ? parsedPort : 0;
    const bool requiresH3 = !choice.handshakeRegion.isEmpty() || choice.handshakeOnly;
    const int pickedHttp = masqueHttp->currentData().toInt();
    choice.masqueHttpVersion = choice.mode == QLatin1String("masque") ? ((requiresH3 && pickedHttp == 2) ? 0 : pickedHttp) : 0;
    if (!Configs_network::ConfirmWarpTerms(this)) return;

    setBusy(true);
    status->setToolTip({});
    status->setText(RuText("Регистрирую WARP в Cloudflare…"));
    status->show();
    runOnNewThread([self = QPointer<WarpAddDialog>(this), choice = choice, identities = identities, cancelled = cancelled, session = checkSession] {
        const auto result = Configs_network::PrepareWarp(choice.mode, choice.name, choice.serverId, *identities,
            [self](const QString &text) { runOnUiThread([self, text] { if (self != nullptr) self->status->setText(text); }); },
            [cancelled] { return cancelled->load(); }, session, choice.handshakeOnly, choice.handshakeRegion,
            choice.masqueSni, choice.masquePort, choice.masqueHttpVersion);
        runOnUiThread([self, result, cancelled] { if (self != nullptr && !cancelled->load()) self->finished(result); });
    });
}

void WarpAddDialog::finished(const Configs_network::WarpDraft &result) {
    setBusy(false);
    draft = result;
    if (!draft.ready()) {
        showProblem(draft.reason, draft.details);
        // The address search dials directly, so it only helps a WARP used without a server.
        findButton->setVisible(draft.profile != nullptr && choice.serverId < 0);
        return;
    }
    if (draft.check.unsupported &&
        QMessageBox::question(this, windowTitle(), RuText("Этот сервер работает через отдельную программу, поэтому проверить WARP через него заранее нельзя. "
                                                          "Добавить без проверки?")) != QMessageBox::Yes) {
        showProblem(RuText("Выберите другой сервер."));
        return;
    }
    if (save(draft.profile)) accept();
}

void WarpAddDialog::findEndpoint() {
    if (draft.profile == nullptr) return;
    auto *finder = new DialogWarpFinder(draft.profile, {}, this);
    // Only addresses that already opened a page are offered, so the chosen one needs no second check.
    connect(finder, &DialogWarpFinder::endpointChosen, this, [this](const Configs::IpListEntry &entry, bool junk, bool http2) {
        if (Scanner::ApplyWarpEndpoint(*draft.profile, entry, junk, http2) && save(draft.profile)) accept();
    });
    finder->show();
}

bool WarpAddDialog::save(std::shared_ptr<Configs::Profile> profile) {
    const auto &repo = Configs::dataManager->profilesRepo;
    const auto target = warpPageGroup(choice.groupId);
    if (target == nullptr || !repo->AddProfile(profile, target->id)) {
        showProblem(RuText("Не удалось сохранить профиль."));
        return false;
    }
    Configs_network::KeepOnUpdate(profile->id);
    if (choice.chain) {
        const auto hop = repo->GetProfile(choice.serverId);
        auto both = Configs::ProfilesRepo::NewProfile("chain");
        if (hop != nullptr && both != nullptr && both->Chain() != nullptr) {
            both->outbound->name = hop->outbound->name + QStringLiteral(" + ") + choice.name;
            both->Chain()->list = {choice.serverId, profile->id};
            if (repo->AddProfile(both, target->id)) Configs_network::KeepOnUpdate(both->id);
        }
    }
    MW_dialog_message(MwMessage::ProfileChanged, {});
    emit added(profile->id);
    return true;
}
