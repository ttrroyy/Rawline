#include "include/ui/setting/DpiPage.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMessageBox>
#include <QMutex>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRadioButton>
#include <QTimer>
#include <QTreeWidget>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>

#include <atomic>
#include <climits>
#include <utility>

#include "include/configs/outbounds/dpi.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/engine/EngineEvents.h"
#include "include/global/Configs.hpp"
#include "include/global/RuText.h"
#include "include/global/Utils.hpp"
#include "include/ui/profile/dialog_edit_profile.h"
#include "include/ui/utils/GuiUtils.hpp"

namespace {
    // Choices of the strategy box that are not a name of a strategy.
    constexpr auto kDpiPageAuto = "auto";
    constexpr auto kDpiPageAll = "all";
    constexpr auto kDpiPageOwn = "own";
    // Each check runs a small core of its own.
    constexpr int kDpiPageParallel = 3;

    enum DpiPageColumn { kDpiPageName, kDpiPageEngine, kDpiPageStrategy, kDpiPageGroup, kDpiPageResult, kDpiPageColumns };

    Configs::dpiBypass *dpiPageBypass(const std::shared_ptr<Configs::Profile> &profile) {
        return profile != nullptr ? dynamic_cast<Configs::dpiBypass *>(profile->outbound.get()) : nullptr;
    }

    bool dpiPageTelegram(const std::shared_ptr<Configs::Profile> &profile) {
        const auto *bypass = dpiPageBypass(profile);
        return bypass != nullptr && bypass->engine == QLatin1String(Configs::dpiBypass::kTelegram);
    }

    std::shared_ptr<Configs::Group> dpiPageGroup(int groupId) {
        const auto &groups = Configs::dataManager->groupsRepo;
        if (auto group = groupId >= 0 ? groups->GetGroup(groupId) : nullptr; group != nullptr) return group;
        const auto title = RuText("Обход DPI");
        for (const int id : groups->GetGroupsTabOrder()) {
            const auto group = groups->GetGroup(id);
            if (group != nullptr && !group->archive && group->url.isEmpty() && group->name == title) return group;
        }
        auto group = Configs::GroupsRepo::NewGroup();
        group->name = title;
        if (!groups->AddGroup(group)) return nullptr;
        Engine::EngineEvents::GroupCreated(group->id);
        return group;
    }
}

DpiPage::DpiPage(QWidget *parent) : QScrollArea(parent) {
    setObjectName(QStringLiteral("dpiPage"));
    setFrameShape(QFrame::NoFrame);
    setWidgetResizable(true);
    auto *content = new QWidget(this);
    auto *layout = new QVBoxLayout(content);

    auto *mine = new QGroupBox(RuText("Мои обходы"), content);
    auto *mineLayout = new QVBoxLayout(mine);
    addButton = new QPushButton(RuText("Добавить обход"), mine);
    addButton->setObjectName(QStringLiteral("dpiCreate"));
    auto *first = new QHBoxLayout;
    first->addWidget(addButton);
    first->addStretch();
    mineLayout->addLayout(first);
    mineLayout->addWidget(DpiUi::Hint(RuText("Открывает заблокированные сайты без сервера: адрес у вас остаётся свой. Это обычные профили: к ним можно подключиться, "
                                             "поставить первыми в цепочку перед сервером или выбрать в правиле маршрутизации для нужных сайтов."), mine));
    empty = new QLabel(RuText("Пока ни одного. Нажмите «Добавить обход»: Rawline сам подберёт стратегию, которая работает в вашей сети."), mine);
    empty->setWordWrap(true);
    mineLayout->addWidget(empty);
    list = new QTreeWidget(mine);
    list->setObjectName(QStringLiteral("dpiList"));
    list->setColumnCount(kDpiPageColumns);
    list->setHeaderLabels({RuText("Название"), RuText("Способ"), RuText("Стратегия"), RuText("Группа"), RuText("Проверка")});
    list->setRootIsDecorated(false);
    list->setUniformRowHeights(true);
    list->setAllColumnsShowFocus(true);
    list->setMinimumHeight(170);
    list->header()->setStretchLastSection(true);
    list->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    mineLayout->addWidget(list, 1);
    checkButton = new QPushButton(RuText("Проверить"), mine);
    checkButton->setToolTip(RuText("Открывает через этот обход YouTube, Discord, Instagram, Facebook и X, а для Telegram – его сервер."));
    editButton = new QPushButton(RuText("Изменить"), mine);
    removeButton = new QPushButton(RuText("Удалить"), mine);
    telegramButton = new QPushButton(RuText("Открыть в Telegram"), mine);
    telegramButton->setToolTip(RuText("Предложит приложению Telegram на этом компьютере подключаться через Rawline. "
                                      "Работает, пока вы подключены к этому обходу или он выбран для Telegram в правилах маршрутизации."));
    auto *second = new QHBoxLayout;
    for (auto *button : {checkButton, editButton, removeButton, telegramButton}) second->addWidget(button);
    second->addStretch();
    mineLayout->addLayout(second);
    layout->addWidget(mine, 1);

    auto *extra = new QGroupBox(RuText("Стратегии и движок"), content);
    auto *extraLayout = new QVBoxLayout(extra);
    source = new QLabel(extra);
    source->setWordWrap(true);
    source->setTextFormat(Qt::PlainText);
    extraLayout->addWidget(source);
    engine = new QLabel(extra);
    engine->setWordWrap(true);
    engine->setTextFormat(Qt::PlainText);
    extraLayout->addWidget(engine);
    updateButton = new QPushButton(RuText("Обновить стратегии"), extra);
    updateButton->setToolTip(RuText("Загружает свежие стратегии и списки сайтов Flowseal. Профили с готовыми стратегиями обновятся вместе с ними."));
    engineButton = new QPushButton(RuText("Скачать движок снова"), extra);
    rightsButton = new QPushButton(RuText("Дать права"), extra);
    auto *row = new QHBoxLayout;
    for (auto *button : {updateButton, engineButton, rightsButton}) row->addWidget(button);
    row->addStretch();
    extraLayout->addLayout(row);
    layout->addWidget(extra);
    setWidget(content);
    for (auto *button : content->findChildren<QPushButton *>()) button->setAutoDefault(false);

    connect(list, &QTreeWidget::itemSelectionChanged, this, &DpiPage::updateButtons);
    connect(list, &QTreeWidget::itemDoubleClicked, this, [this] { edit(); });
    connect(addButton, &QPushButton::clicked, this, &DpiPage::add);
    connect(checkButton, &QPushButton::clicked, this, &DpiPage::check);
    connect(editButton, &QPushButton::clicked, this, &DpiPage::edit);
    connect(removeButton, &QPushButton::clicked, this, &DpiPage::remove);
    connect(telegramButton, &QPushButton::clicked, this, &DpiPage::openTelegram);
    connect(updateButton, &QPushButton::clicked, this, &DpiPage::update);
    connect(engineButton, &QPushButton::clicked, this, [this] { ensureEngine(true); });
    connect(rightsButton, &QPushButton::clicked, this, [this] {
        if (!DpiUi::RequestRights) return;
        DpiUi::RequestRights();
        QTimer::singleShot(3000, this, [this] { asked = false; refresh(); });
    });
}

DpiPage::~DpiPage() {
    if (checking >= 0) Configs_network::CancelWarpCheck(checkSession);
}

void DpiPage::showEvent(QShowEvent *event) {
    QScrollArea::showEvent(event);
    refresh();
}

int DpiPage::selectedId() const {
    const auto items = list->selectedItems();
    return items.isEmpty() ? -1 : items.first()->data(0, Qt::UserRole).toInt();
}

void DpiPage::refresh() {
    const int current = selectedId();
    list->clear();
    const auto &repo = Configs::dataManager->profilesRepo;
    for (const int id : repo->GetProfileIdsByType("dpi")) {
        const auto profile = repo->GetProfile(id);
        if (dpiPageBypass(profile) == nullptr) continue;
        const auto group = Configs::dataManager->groupsRepo->GetGroup(profile->gid);
        auto *item = new QTreeWidgetItem(list, {profile->outbound->name, profile->outbound->DisplayType(),
                                                dpiPageTelegram(profile) ? QString() : profile->outbound->DisplayAddress(),
                                                group != nullptr ? group->name : QString(), results.value(id)});
        item->setData(0, Qt::UserRole, id);
        item->setToolTip(kDpiPageResult, results.value(id));
        if (id == current) item->setSelected(true);
    }
    if (list->selectedItems().isEmpty() && list->topLevelItemCount() > 0) list->topLevelItem(0)->setSelected(true);
    const bool any = list->topLevelItemCount() > 0;
    empty->setVisible(!any);
    list->setVisible(any);
    for (auto *button : {checkButton, editButton, removeButton}) button->setVisible(any);
    updateButtons();
    if (asked) return;
    asked = true;
    DpiUi::Ask(this, {{"op", "catalog"}}, 15000, [this](const QJsonObject &answer) {
        if (answer.contains(QStringLiteral("tool"))) catalog = answer;
        else asked = false;
        updateButtons();
        // Ready before it is needed: a page with a zapret2 profile says that it will be.
        for (const int id : Configs::dataManager->profilesRepo->GetProfileIdsByType("dpi")) {
            const auto profile = Configs::dataManager->profilesRepo->GetProfile(id);
            const auto *bypass = dpiPageBypass(profile);
            if (bypass != nullptr && bypass->engine == QLatin1String(Configs::dpiBypass::kZapret)) {
                ensureEngine(false);
                break;
            }
        }
    });
}

void DpiPage::updateButtons() {
    const int id = selectedId();
    checkButton->setEnabled(id >= 0 && checking < 0);
    checkButton->setText(checking >= 0 ? RuText("Проверяю…") : RuText("Проверить"));
    editButton->setEnabled(id >= 0);
    removeButton->setEnabled(id >= 0);
    telegramButton->setVisible(id >= 0 && dpiPageTelegram(Configs::dataManager->profilesRepo->GetProfile(id)));
    const auto from = catalog["source"].toObject();
    const auto updated = static_cast<qint64>(from["updated"].toDouble());
    source->setVisible(!from.isEmpty());
    source->setText(updated == 0 ? RuText("Готовые стратегии: Flowseal %1, из комплекта Rawline.").arg(from["version"].toString())
                                 : RuText("Готовые стратегии: Flowseal %1, обновлены %2.")
                                       .arg(from["version"].toString(), QLocale().toString(QDateTime::fromSecsSinceEpoch(updated), QLocale::ShortFormat)));
    updateButton->setEnabled(!updating);
    updateButton->setText(updating ? RuText("Обновляю…") : RuText("Обновить стратегии"));
    const auto tool = catalog["tool"].toObject();
    engine->setText(installing ? RuText("Скачиваю движок zapret2 со страницы автора…") : DpiUi::EngineState(catalog));
    engine->setVisible(!engine->text().isEmpty());
    engineButton->setVisible(tool["supported"].toBool() && !tool["installed"].toBool() && !installing);
    rightsButton->setVisible(tool["installed"].toBool() && !tool["rights"].toBool() && DpiUi::RequestRights != nullptr);
}

void DpiPage::ensureEngine(bool again) {
    if (installing) return;
    installing = true;
    updateButtons();
    DpiUi::EnsureEngine(this, catalog, again, [this](const QJsonObject &answer) {
        installing = false;
        catalog = answer;
        updateButtons();
    });
}

void DpiPage::update() {
    if (updating) return;
    updating = true;
    updateButtons();
    DpiUi::Ask(this, {{"op", "update"}}, 360000, [this](const QJsonObject &answer) {
        updating = false;
        if (answer.contains(QStringLiteral("tool"))) catalog = answer;
        updateButtons();
        if (const auto error = answer["error"].toString(); !error.isEmpty())
            MessageBoxWarning(RuText("Обновить стратегии"), RuText("Не получилось, остаются прежние: %1").arg(error));
    });
}

void DpiPage::add() {
    auto *dialog = new DpiAddDialog(catalog, this);
    connect(dialog, &DpiAddDialog::added, this, [this](int id) {
        asked = false; // the engine may have come with it
        refresh();
        for (int i = 0; i < list->topLevelItemCount(); ++i)
            list->topLevelItem(i)->setSelected(list->topLevelItem(i)->data(0, Qt::UserRole).toInt() == id);
    });
    dialog->open();
}

void DpiPage::check() {
    const int id = selectedId();
    const auto profile = id >= 0 ? Configs::dataManager->profilesRepo->GetProfile(id) : nullptr;
    if (profile == nullptr || checking >= 0) return;
    checking = id;
    results[id] = RuText("Проверяю…");
    refresh();
    checkSession = Configs_network::NewWarpCheckSession();
    const auto targets = dpiPageTelegram(profile) ? QList{DpiUi::TelegramSite()} : DpiUi::Sites();
    runOnNewThread([self = QPointer<DpiPage>(this), profile, id, targets, session = checkSession] {
        QStringList open, closed;
        for (const auto &target : targets) {
            const auto check = Configs_network::CheckWarp(profile, -1, session, target.url);
            if (check.connected()) open << target.title + u' ' + RuText("%1 мс").arg(check.latencyMs);
            else {
                closed << target.title;
                MW_show_log(QStringLiteral("[DPI] %1: %2").arg(target.title, check.error));
            }
        }
        QStringList text;
        if (!open.isEmpty()) text << RuText("открываются: %1").arg(open.join(QStringLiteral(", ")));
        if (!closed.isEmpty()) text << RuText("не открываются: %1").arg(closed.join(QStringLiteral(", ")));
        runOnUiThread([self, id, text] {
            if (self == nullptr) return;
            self->checking = -1;
            self->results[id] = text.join(QStringLiteral(" · "));
            self->refresh();
        });
    });
}

void DpiPage::edit() {
    const int id = selectedId();
    if (id < 0) return;
    DialogEditProfile editor("", id, this);
    if (editor.exec() == QDialog::Accepted) results.remove(id);
    asked = false;
    refresh();
}

void DpiPage::remove() {
    const int id = selectedId();
    if (id < 0 || QMessageBox::question(this, RuText("Удалить"), RuText("Удалить этот обход? Цепочки и правила, где он используется, перестанут работать."))
                      != QMessageBox::Yes)
        return;
    QList<int> ids{id};
    Configs::dataManager->profilesRepo->BatchDeleteProfiles(ids, true);
    results.remove(id);
    MW_dialog_message(MwMessage::ProfileChanged, {});
    refresh();
}

void DpiPage::openTelegram() {
    const auto &settings = Configs::dataManager->settingsRepo;
    QUrlQuery query{{"server", "127.0.0.1"}, {"port", QString::number(settings->inbound_socks_port)}};
    if (settings->inbound_auth) {
        query.addQueryItem("user", QString::fromUtf8(QUrl::toPercentEncoding(settings->inbound_user)));
        query.addQueryItem("pass", QString::fromUtf8(QUrl::toPercentEncoding(settings->inbound_pass)));
    }
    QUrl url(QStringLiteral("tg://socks"));
    url.setQuery(query);
    if (!QDesktopServices::openUrl(url))
        MessageBoxWarning(QStringLiteral("Telegram"), RuText("Приложение Telegram не найдено. Впишите в нём прокси сами: SOCKS5, 127.0.0.1, порт %1.")
                                                         .arg(settings->inbound_socks_port));
}

// ---------------------------------------------------------------- adding

struct DpiAddDialog::Search {
    const QString session = Configs_network::NewWarpCheckSession();
    std::atomic<bool> cancelled = false;
    QMutex access;
    QStringList left;
    int total = 0, done = 0, workers = 0;
    Try best;
};

DpiAddDialog::DpiAddDialog(const QJsonObject &catalog_, QWidget *parent) : QDialog(parent), catalog(catalog_) {
    setObjectName(QStringLiteral("dpiAdd"));
    setWindowTitle(RuText("Добавить обход DPI"));
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowModality(Qt::WindowModal);
    setMinimumWidth(580);
    auto *layout = new QVBoxLayout(this);
    fields = new QWidget(this);
    auto *fieldsLayout = new QVBoxLayout(fields);
    fieldsLayout->setContentsMargins(0, 0, 0, 0);
    auto *kinds = new QGroupBox(RuText("Способ"), fields);
    auto *kindsLayout = new QVBoxLayout(kinds);
    const auto addEngine = [&](const char *id, const QString &title, const QString &about) {
        auto *button = new QRadioButton(title, kinds);
        button->setProperty("dpiEngine", QString::fromLatin1(id));
        kindsLayout->addWidget(button);
        auto *hint = DpiUi::Hint(about, kinds);
        hint->setIndent(24);
        kindsLayout->addWidget(hint);
        engines << button;
        connect(button, &QRadioButton::toggled, this, [this](bool on) { if (on) syncEngine(); });
    };
    if (Configs::dpiBypass::ZapretWorks())
        addEngine(Configs::dpiBypass::kZapret, QStringLiteral("zapret2"), RuText("Самый сильный: сайты, видео, голос Discord и игры. Нужны права администратора."));
    addEngine(Configs::dpiBypass::kByeDPI, QStringLiteral("ByeDPI"), RuText("Простой: только сайты, права администратора не нужны."));
    addEngine(Configs::dpiBypass::kTelegram, RuText("Telegram через WebSocket"), RuText("Только для Telegram: сообщения, фото и видео, но не звонки."));
    fieldsLayout->addWidget(kinds);

    auto *form = new QFormLayout;
    strategyLabel = new QLabel(RuText("Стратегия"), fields);
    strategy = new QComboBox(fields);
    strategy->setObjectName(QStringLiteral("dpiStrategyChoice"));
    strategy->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    strategy->setMinimumContentsLength(30);
    form->addRow(strategyLabel, strategy);
    sitesLabel = new QLabel(RuText("Должны открываться"), fields);
    sitesBox = new QWidget(fields);
    auto *sitesLayout = new QGridLayout(sitesBox);
    sitesLayout->setContentsMargins(0, 0, 0, 0);
    for (const auto &site : DpiUi::Sites()) {
        auto *box = new QCheckBox(site.title, sitesBox);
        box->setChecked(siteBoxes.size() < 2);
        sitesLayout->addWidget(box, static_cast<int>(siteBoxes.size()) / 3, static_cast<int>(siteBoxes.size()) % 3);
        siteBoxes << box;
    }
    ownSite = new QLineEdit(sitesBox);
    ownSite->setPlaceholderText(RuText("Ещё сайт, например %1").arg(QStringLiteral("example.com")));
    sitesLayout->addWidget(ownSite, 2, 0, 1, 3);
    form->addRow(sitesLabel, sitesBox);
    name = new QLineEdit(fields);
    form->addRow(RuText("Название"), name);
    connect(name, &QLineEdit::textEdited, this, [this](const QString &text) { namedByUser = !text.trimmed().isEmpty(); });
    group = new QComboBox(fields);
    int own = -1;
    for (const int id : Configs::dataManager->groupsRepo->GetGroupsTabOrder()) {
        const auto candidate = Configs::dataManager->groupsRepo->GetGroup(id);
        if (candidate == nullptr || candidate->archive) continue;
        if (own < 0 && candidate->url.isEmpty() && candidate->name == RuText("Обход DPI")) own = id;
        group->addItem(candidate->name, id);
    }
    if (own < 0) group->insertItem(0, RuText("Новая группа «Обход DPI»"), -1);
    group->setCurrentIndex(qMax(0, group->findData(own)));
    form->addRow(RuText("Группа"), group);
    fieldsLayout->addLayout(form);
    layout->addWidget(fields);

    status = new QLabel(this);
    status->setWordWrap(true);
    status->setTextFormat(Qt::PlainText);
    status->hide();
    layout->addWidget(status);
    progress = new QProgressBar(this);
    progress->setTextVisible(false);
    progress->hide();
    layout->addWidget(progress);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    addButton = buttons->addButton(RuText("Добавить"), QDialogButtonBox::AcceptRole);
    addButton->setObjectName(QStringLiteral("dpiAddGo"));
    addButton->setDefault(true);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(addButton, &QPushButton::clicked, this, &DpiAddDialog::start);
    const auto forget = [this] {
        found.clear();
        status->hide();
        const auto chosen = strategy->currentData().toString();
        const bool automatic = chosen == QLatin1String(kDpiPageAuto), telegram = engineNow() == QLatin1String(Configs::dpiBypass::kTelegram);
        sitesLabel->setVisible(automatic && !telegram);
        sitesBox->setVisible(automatic && !telegram);
        name->setEnabled(chosen != QLatin1String(kDpiPageAll) && chosen != QLatin1String(kDpiPageOwn));
        addButton->setText(telegram ? RuText("Добавить") : automatic ? RuText("Подобрать и добавить") : chosen == QLatin1String(kDpiPageOwn) ? RuText("Открыть редактор") : RuText("Добавить"));
        if (!namedByUser) name->setText(telegram ? QStringLiteral("Telegram") : automatic ? engineNow() == QLatin1String(Configs::dpiBypass::kZapret) ? QStringLiteral("zapret2") : QStringLiteral("ByeDPI")
                                                                                          : strategy->currentText());
        QTimer::singleShot(0, this, [this] { adjustSize(); });
    };
    connect(strategy, &QComboBox::currentIndexChanged, this, forget);
    for (auto *box : std::as_const(siteBoxes)) connect(box, &QCheckBox::toggled, this, forget);
    connect(ownSite, &QLineEdit::textEdited, this, forget);

    engines.first()->setChecked(true);
    if (catalog.isEmpty()) DpiUi::Ask(this, {{"op", "catalog"}}, 15000, [this](const QJsonObject &answer) {
        catalog = answer;
        syncEngine();
    });
}

DpiAddDialog::~DpiAddDialog() {
    if (running == nullptr) return;
    running->cancelled = true;
    Configs_network::CancelWarpCheck(running->session);
}

QString DpiAddDialog::engineNow() const {
    for (const auto *button : engines) if (button->isChecked()) return button->property("dpiEngine").toString();
    return {};
}

void DpiAddDialog::syncEngine() {
    const auto engine = engineNow();
    const bool telegram = engine == QLatin1String(Configs::dpiBypass::kTelegram);
    strategyLabel->setVisible(!telegram);
    strategy->setVisible(!telegram);
    strategy->clear();
    strategy->addItem(RuText("Подобрать автоматически (рекомендуется)"), QString::fromLatin1(kDpiPageAuto));
    for (const auto &entry : catalog["presets"].toArray()) {
        const auto preset = entry.toObject();
        if (preset["engine"].toString() == engine && preset["error"].toString().isEmpty()) strategy->addItem(preset["name"].toString(), preset["id"].toString());
    }
    strategy->addItem(RuText("Все готовые стратегии сразу"), QString::fromLatin1(kDpiPageAll));
    strategy->addItem(RuText("Собрать свою или вставить текст"), QString::fromLatin1(kDpiPageOwn));
}

QList<DpiUi::Site> DpiAddDialog::sites() const {
    QList<DpiUi::Site> out;
    const auto known = DpiUi::Sites();
    for (int i = 0; i < siteBoxes.size(); ++i) if (siteBoxes[i]->isChecked()) out << known[i];
    if (!ownSite->text().trimmed().isEmpty()) out << DpiUi::SiteOf(ownSite->text());
    return out;
}

std::shared_ptr<Configs::Profile> DpiAddDialog::make(const QString &preset) const {
    auto profile = Configs::ProfilesRepo::NewProfile(QStringLiteral("dpi"));
    auto *o = dpiPageBypass(profile);
    if (o == nullptr) return nullptr;
    o->engine = engineNow();
    o->name = name->text().trimmed().isEmpty() ? Configs::dpiBypass::PresetTitle(preset) : name->text().trimmed();
    if (o->name.isEmpty()) o->name = QStringLiteral("Telegram");
    o->preset = preset;
    for (const auto &entry : catalog["presets"].toArray())
        if (entry.toObject()["id"].toString() == preset) o->strategy = entry.toObject()["strategy"].toString();
    if (const auto own = DpiUi::SiteOf(ownSite->text()); o->engine == QLatin1String(Configs::dpiBypass::kZapret) && sitesBox->isVisibleTo(this) && !own.title.isEmpty())
        o->hosts << own.title.toLower();
    return profile;
}

void DpiAddDialog::setBusy(bool busy, const QString &text) {
    fields->setEnabled(!busy);
    addButton->setEnabled(!busy);
    progress->setVisible(busy);
    progress->setRange(0, 0);
    status->setVisible(!text.isEmpty());
    status->setText(text);
    QTimer::singleShot(0, this, [this] { adjustSize(); });
}

void DpiAddDialog::start() {
    const auto chosen = strategy->currentData().toString();
    if (engineNow() == QLatin1String(Configs::dpiBypass::kTelegram)) return save({QString()});
    if (chosen == QLatin1String(kDpiPageOwn)) {
        const auto target = dpiPageGroup(group->currentData().toInt());
        if (target == nullptr) return;
        auto *editor = new DialogEditProfile("dpi", target->id, parentWidget());
        editor->setAttribute(Qt::WA_DeleteOnClose);
        connect(editor, &QDialog::accepted, parentWidget(), [] { MW_dialog_message(MwMessage::ProfileChanged, {}); });
        accept();
        return;
    }
    if (!found.isEmpty()) return save({found});
    if (chosen == QLatin1String(kDpiPageAuto)) {
        const auto wanted = sites();
        if (wanted.isEmpty()) return setBusy(false, RuText("Отметьте хотя бы один сайт."));
        for (const auto &site : wanted) if (site.url.isEmpty()) return setBusy(false, RuText("Это не сайт: %1").arg(ownSite->text()));
    }
    const auto go = [this, chosen] {
        if (chosen == QLatin1String(kDpiPageAuto)) return search();
        QStringList presets{chosen};
        if (chosen == QLatin1String(kDpiPageAll)) {
            presets.clear();
            for (int i = 0; i < strategy->count(); ++i) if (const auto id = strategy->itemData(i).toString(); id.contains(u':')) presets << id;
        }
        save(presets);
    };
    if (engineNow() != QLatin1String(Configs::dpiBypass::kZapret)) return go();
    setBusy(true, RuText("Готовлю движок zapret2…"));
    // Asked anew: the core may have got its rights since the window was opened.
    DpiUi::Ask(this, {{"op", "catalog"}}, 15000, [this, go, chosen](const QJsonObject &now) {
        if (!now.contains(QStringLiteral("tool"))) return setBusy(false, now["error"].toString());
        DpiUi::EnsureEngine(this, now, false, [this, go, chosen](const QJsonObject &answer) {
            catalog = answer;
            setBusy(false);
            const auto tool = catalog["tool"].toObject();
            // The search runs the engine itself; a ready strategy may be saved without it.
            if (chosen != QLatin1String(kDpiPageAuto) || tool["installed"].toBool() && tool["rights"].toBool()) return go();
            setBusy(false, DpiUi::EngineState(catalog));
            if (tool["installed"].toBool() && DpiUi::RequestRights) DpiUi::RequestRights();
        });
    });
}

void DpiAddDialog::search() {
    running = std::make_shared<Search>();
    for (int i = 0; i < strategy->count(); ++i) if (const auto id = strategy->itemData(i).toString(); id.contains(u':')) running->left << id;
    running->total = static_cast<int>(running->left.size());
    if (running->total == 0) return setBusy(false, RuText("Список стратегий ещё не загрузился. Попробуйте ещё раз."));
    setBusy(true, RuText("Подбираю стратегию: %1 из %2").arg(0).arg(running->total));
    progress->setRange(0, running->total);
    progress->setValue(0);
    QHash<QString, std::shared_ptr<Configs::Profile>> profiles;
    for (const auto &id : std::as_const(running->left)) profiles[id] = make(id);
    running->workers = qMin(kDpiPageParallel, running->total);
    const int workers = running->workers;
    for (int i = 0; i < workers; ++i) {
        runOnNewThread([self = QPointer<DpiAddDialog>(this), search = running, profiles, wanted = sites()] {
            while (!search->cancelled) {
                Try now;
                {
                    QMutexLocker lock(&search->access);
                    // Nothing can be better than all of them.
                    if (search->left.isEmpty() || search->best.opened == wanted.size()) break;
                    now.preset = search->left.takeFirst();
                }
                for (const auto &site : wanted) {
                    if (search->cancelled) break;
                    const auto check = Configs_network::CheckWarp(profiles[now.preset], -1, search->session, site.url);
                    if (check.connected()) ++now.opened, now.latencyMs += check.latencyMs;
                    else now.closed << site.title;
                }
                MW_show_log(QStringLiteral("[DPI] %1: %2/%3").arg(now.preset).arg(now.opened).arg(wanted.size()));
                int done;
                {
                    QMutexLocker lock(&search->access);
                    auto &best = search->best;
                    if (now.opened > best.opened || now.opened == best.opened && now.opened > 0 && now.latencyMs < best.latencyMs) best = now;
                    done = ++search->done;
                }
                runOnUiThread([self, search, done] {
                    if (self == nullptr || self->running != search || done <= self->progress->value()) return;
                    self->progress->setValue(done);
                    self->status->setText(RuText("Подбираю стратегию: %1 из %2").arg(done).arg(search->total));
                });
            }
            QMutexLocker lock(&search->access);
            if (--search->workers > 0 || search->cancelled) return;
            runOnUiThread([self, search, best = search->best] {
                if (self != nullptr && self->running == search) self->searchFinished(best);
            });
        });
    }
}

void DpiAddDialog::searchFinished(const Try &best) {
    running.reset();
    if (best.opened == 0) {
        return setBusy(false, engineNow() == QLatin1String(Configs::dpiBypass::kZapret)
            ? RuText("Ни одна стратегия не открыла эти сайты. Обновите стратегии, попробуйте ByeDPI или подключитесь к серверу.")
            : Configs::dpiBypass::ZapretWorks() ? RuText("Ни одна стратегия не открыла эти сайты. Попробуйте zapret2 или подключитесь к серверу.")
                                                : RuText("Ни одна стратегия не открыла эти сайты. Обновите стратегии или подключитесь к серверу."));
    }
    if (best.closed.isEmpty()) return save({best.preset});
    found = best.preset;
    setBusy(false, RuText("Лучше всех «%1», но не открываются: %2. Нажмите «Добавить», если это подходит.")
                       .arg(Configs::dpiBypass::PresetTitle(best.preset), best.closed.join(QStringLiteral(", "))));
    addButton->setText(RuText("Добавить"));
}

void DpiAddDialog::save(const QStringList &presets) {
    const auto target = dpiPageGroup(group->currentData().toInt());
    int id = -1;
    if (target != nullptr) for (const auto &preset : presets) {
        auto profile = make(preset);
        if (profile == nullptr) continue;
        if (presets.size() > 1) profile->outbound->name = Configs::dpiBypass::PresetTitle(preset);
        if (!Configs::dataManager->profilesRepo->AddProfile(profile, target->id)) continue;
        // In a subscription's group it outlives the update.
        Configs_network::KeepOnUpdate(profile->id);
        id = profile->id;
    }
    if (id < 0) return setBusy(false, RuText("Не удалось сохранить профиль."));
    MW_dialog_message(MwMessage::ProfileChanged, {});
    emit added(id);
    accept();
}
