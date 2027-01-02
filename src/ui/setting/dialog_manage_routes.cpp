#include "include/configs/DnsRules.h"
#include "include/global/RuText.h"
#include "include/ui/setting/dialog_manage_routes.h"
#include "include/ui/group/dialog_provider_routing.h"
#include "include/configs/sub/ProviderRouting.h"
#include <QComboBox>
#include <QDialogButtonBox>
#include <QJsonArray>
#include <QLineEdit>
#include <QPushButton>
#include "include/database/GroupsRepo.h"
#include <QListWidget>
#include "include/database/ProfilesRepo.h"
#include "include/engine/EngineEvents.h"

#include <QClipboard>

#include "include/ui/utils/GuiUtils.hpp"

#include <QFile>
#include <QHostAddress>
#include <QMessageBox>
#include <QPointer>
#include <QShortcut>
#include <QTimer>
#include <QToolTip>
#include <QDialog>
#include <QTextEdit>
#include <QPlainTextEdit>
#include <QCheckBox>
#include <QScreen>
#include <QGridLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QLineEdit>
#include <QVBoxLayout>
#include <QLabel>
#include <QRegularExpression>
#include <QDialogButtonBox>

#include <algorithm>
#include <climits>
#include <srslist.h>

#include "include/configs/generate.h"
#include "include/configs/sub/RouteUpdater.hpp"

#include "include/database/GroupsRepo.h"
#include "include/database/RoutesRepo.h"
#include "include/engine/services/AssetUpdates.h"
#include "include/ui/setting/RawRouteItem.h"
#include "include/ui/setting/RouteDnsEditor.h"
#include "include/ui/widget/DnsServerListEdit.h"
#include <QScrollArea>
#include <QScrollBar>
#include "include/ui/utils/UiMode.h"

namespace {
    constexpr int manageRoutesDefaultCacheCapacity = 65536;

    // Names and notes from shared or fetched profiles must not render as rich text.
    void manageRoutesPlainBox(QWidget *parent, QMessageBox::Icon icon, const QString &title, const QString &text, const QString &details = {}) {
        QMessageBox box(icon, title, text, QMessageBox::Ok, parent);
        box.setTextFormat(Qt::PlainText);
        if (!details.isEmpty()) box.setDetailedText(details);
        box.exec();
    }

    // Shown before import: those servers would see every query made while the profile is in use.
    QString manageRoutesDnsNote(const Configs::RouteDns &dns) {
        return DialogManageRoutes::tr("It uses its own DNS servers: remote %1, direct %2.").arg(dns.remote_dns, dns.direct_dns);
    }

    // dns-local resolves the other servers' names, so it cannot depend on one itself.
    QString manageRoutesLocalDnsProblem(const QString &text) {
        if (text.isEmpty()) return {};
        Configs::DnsAddress parsed;
        QString why;
        if (!Configs::ParseDnsAddress(text, &parsed, &why)) return why;
        if (parsed.type == "local" || parsed.type == "dhcp" || Validation::Ip(parsed.server).isEmpty()) return {};
        return DialogManageRoutes::tr("Use an IP address, for example 223.5.5.5 or tls://1.1.1.1: this server resolves the names of the others.");
    }

    // ParsePredefinedDNS's grammar: it hands the core the address as QHostAddress normalises it, zone dropped.
    QString manageRoutesPredefinedError(const QString &rawLine) {
        QString line = rawLine;
        if (const auto hash = line.indexOf('#'); hash != -1) line = line.left(hash);
        const auto fields = line.simplified().split(' ', Qt::SkipEmptyParts);
        if (fields.isEmpty()) return {};
        if (QHostAddress address; !address.setAddress(fields[0])) {
            const auto problem = Validation::Ip(fields[0]);
            return problem.isEmpty() ? DialogManageRoutes::tr("\"%1\" is not an IP address.").arg(fields[0]) : problem;
        }
        if (fields.size() < 2) return DialogManageRoutes::tr("Add at least one host name after the address, for example 10.0.0.5 nas.lan.");
        for (qsizetype i = 1; i < fields.size(); i++) {
            auto domain = fields[i];
            while (domain.endsWith('.')) domain.chop(1);
            if (domain.isEmpty()) return DialogManageRoutes::tr("\"%1\" is not a host name.").arg(fields[i]);
        }
        return {};
    }

    QString manageRoutesPredefinedWarning(const QString &text) {
        const QStringList lines = text.split('\n');
        for (qsizetype n = 0; n < lines.size(); n++) {
            if (!manageRoutesPredefinedError(lines[n]).isEmpty()) continue;
            QString line = lines[n];
            if (const auto hash = line.indexOf('#'); hash != -1) line = line.left(hash);
            const auto fields = line.simplified().split(' ', Qt::SkipEmptyParts);
            for (qsizetype i = 1; i < fields.size(); i++) {
                auto domain = fields[i];
                while (domain.endsWith('.')) domain.chop(1);
                if (const auto problem = Validation::Host(domain); !problem.isEmpty()) {
                    return DialogManageRoutes::tr("Line %1: \"%2\" never matches: %3").arg(QString::number(n + 1), domain, problem);
                }
            }
        }
        return {};
    }

}

void DialogManageRoutes::reloadProfileItems() {
    if (chainList.empty()) {
        MessageBoxWarning(tr("Invalid state"), tr("The list of routing profiles is empty, this should be an unreachable state, crashes may occur now"));
        return;
    }

    QSignalBlocker blocker = QSignalBlocker(ui->route_prof); // currentIndexChanged during clear() crashes us
    ui->route_prof->clear();

    ui->route_profiles->clear();
    bool selectedChainGone = true;
    int i=0;
    for (const auto &item: chainList) {
        ui->route_prof->addItem(item->name);
        if (const auto owner = Configs::dataManager->groupsRepo->GetGroup(item->source_gid); owner != nullptr && owner->import_sub_route) {
            auto *row = new QListWidgetItem(tr("%1 (updated by subscription \"%2\")").arg(item->name, owner->name), ui->route_profiles);
            row->setToolTip(tr("Every update of the subscription \"%1\" overwrites its rules. Deleting it stops the import.").arg(owner->name));
        } else {
            ui->route_profiles->addItem(item->name);
        }
        if (item == currentRoute) {
            ui->route_prof->setCurrentIndex(i);
            selectedChainGone=false;
        }
        i++;
    }
    if (selectedChainGone) {
        currentRoute=chainList[0];
        ui->route_prof->setCurrentIndex(0);
    }
    blocker.unblock();
}

void DialogManageRoutes::show_dns_rules_editor() {
    auto rules = std::make_shared<QList<Configs::DnsRule>>(Configs::DecodeDnsRules(dns_rules_text));
    QDialog w(this);
    w.setWindowTitle(tr("DNS Rules"));
    auto *layout = new QVBoxLayout(&w);
    auto *note = new QLabel(tr("Sites of a rule resolve through its DNS server ahead of the other DNS rules."), &w);
    note->setWordWrap(true);
    layout->addWidget(note);
    auto *list = new QListWidget(&w);
    layout->addWidget(list, 1);
    const auto refresh = [=] {
        list->clear();
        for (const auto &rule : *rules) {
            QString title = rule.sites.mid(0, 2).join(", ");
            if (rule.sites.size() > 2) title = tr("%1 and %2 more").arg(title).arg(rule.sites.size() - 2);
            QStringList parts{title, rule.server, rule.direct ? tr("directly") : tr("through the proxy")};
            if (!rule.enabled) parts << tr("off");
            list->addItem(parts.join(QStringLiteral(" · ")));
        }
    };
    const auto edit = [=, &w](int index) {
        Configs::DnsRule rule = index >= 0 ? rules->at(index) : Configs::DnsRule{};
        QDialog e(&w);
        e.setWindowTitle(index >= 0 ? tr("Rule") : tr("New rule"));
        auto *form = new QFormLayout(&e);
        auto *sites = new QPlainTextEdit(&e);
        sites->setPlaceholderText(tr("One per line, domain: takes the subdomains too:") +
                                  QStringLiteral("\ndomain:example.com\nfull:only.example.com\nkeyword:openai\nregexp:^chat[0-9]+\\.example\\.org$\ngeosite:category-ai-chat-!cn"));
        sites->setPlainText(rule.sites.join("\n"));
        form->addRow(tr("Sites"), sites);
        auto *pickSets = new QPushButton(tr("Rule sets"), &e);
        form->addRow(pickSets);
        connect(pickSets, &QPushButton::clicked, &e, [&, sites] {
            QDialog picker(&e);
            picker.setWindowTitle(tr("Rule sets"));
            auto *layout = new QVBoxLayout(&picker);
            auto *search = new QLineEdit(&picker);
            layout->addWidget(search);
            auto *choices = new QListWidget(&picker);
            layout->addWidget(choices, 1);
            const auto selected = Configs::ParseDnsRuleSites(Configs::DnsRuleLines(sites->toPlainText())).ruleSets;
            QStringList entries = selected;
            for (const auto &item : ruleSetList) entries << QString::fromUtf8(item.first.data(), qsizetype(item.first.size()));
            entries.removeDuplicates();
            for (const auto &entry : entries) {
                auto *item = new QListWidgetItem(entry, choices);
                item->setCheckState(selected.contains(entry) ? Qt::Checked : Qt::Unchecked);
            }
            connect(search, &QLineEdit::textChanged, choices, [choices](const QString &query) {
                for (int i = 0; i < choices->count(); ++i) choices->item(i)->setHidden(!choices->item(i)->text().contains(query, Qt::CaseInsensitive));
            });
            auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &picker);
            layout->addWidget(buttons);
            connect(buttons, &QDialogButtonBox::accepted, &picker, &QDialog::accept);
            connect(buttons, &QDialogButtonBox::rejected, &picker, &QDialog::reject);
            picker.resize(500, 480);
            if (picker.exec() != QDialog::Accepted) return;
            auto lines = Configs::DnsRuleLines(sites->toPlainText());
            lines.removeIf([](const QString &line) { const auto kind = line.section(':', 0, 0).toLower(); return kind == "geosite" || kind == "rule-set"; });
            for (int i = 0; i < choices->count(); ++i) if (choices->item(i)->checkState() == Qt::Checked) lines << "rule-set:" + choices->item(i)->text();
            sites->setPlainText(lines.join('\n'));
        });
        auto *server = new QLineEdit(rule.server, &e);
        server->setPlaceholderText(QStringLiteral("https://dns.example/dns-query"));
        form->addRow(tr("DNS server"), server);
        auto *direct = new QCheckBox(tr("Directly, without the proxy"), &e);
        direct->setChecked(rule.direct);
        form->addRow(direct);
        auto *enabled = new QCheckBox(tr("Enabled"), &e);
        enabled->setChecked(rule.enabled);
        form->addRow(enabled);
        auto *error = new QLabel(&e);
        error->setWordWrap(true);
        error->setStyleSheet(QStringLiteral("color: #e87870;"));
        form->addRow(error);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &e);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::rejected, &e, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, &e, [&] {
            Configs::DnsRule next{enabled->isChecked(), Configs::DnsRuleLines(sites->toPlainText()), server->text().trimmed(), direct->isChecked()};
            auto checked = next;
            checked.enabled = true;
            if (const auto problem = checked.Problem(); !problem.isEmpty()) {
                error->setText(problem);
                return;
            }
            if (index >= 0) (*rules)[index] = next;
            else rules->append(next);
            e.accept();
        });
        e.resize(e.sizeHint().expandedTo(QSize(520, 380)));
        if (e.exec() == QDialog::Accepted) refresh();
    };
    auto *row = new QHBoxLayout;
    auto *add = new QPushButton(tr("Add"), &w);
    auto *change = new QPushButton(tr("Edit"), &w);
    auto *remove = new QPushButton(tr("Delete"), &w);
    row->addWidget(add);
    row->addWidget(change);
    row->addWidget(remove);
    row->addStretch();
    layout->addLayout(row);
    connect(add, &QPushButton::clicked, &w, [=] { edit(-1); });
    connect(change, &QPushButton::clicked, &w, [=] { if (list->currentRow() >= 0) edit(list->currentRow()); });
    connect(list, &QListWidget::itemDoubleClicked, &w, [=] { edit(list->currentRow()); });
    connect(remove, &QPushButton::clicked, &w, [=, &w] {
        const int index = list->currentRow();
        if (index < 0) return;
        if (QMessageBox::question(&w, tr("DNS Rules"), tr("Delete the rule?")) != QMessageBox::Yes) return;
        rules->removeAt(index);
        refresh();
    });
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &w);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &w, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &w, &QDialog::reject);
    refresh();
    w.resize(w.sizeHint().expandedTo(QSize(600, 400)));
    if (w.exec() == QDialog::Accepted) dns_rules_text = Configs::EncodeDnsRules(*rules);
}

void DialogManageRoutes::show_predefined_dns_editor() {
    auto w = new QDialog(this);
    w->setWindowTitle(tr("Predefined DNS Answers"));
    w->setWindowModality(Qt::ApplicationModal);

    auto layout = new QGridLayout(w);

    auto enable = new QCheckBox(tr("Enable predefined answers"), w);
    enable->setChecked(predefined_dns_enabled);
    layout->addWidget(enable, 0, 0);

    auto tEdit = new QPlainTextEdit(w);
    tEdit->setPlaceholderText(tr("One entry per line, hosts-file syntax:\n\n"
                                 "127.0.0.1 localhost\n"
                                 "10.0.0.5 nas.lan files.lan\n"
                                 "::1 localhost6\n\n"
                                 "A domain listed with only one address family is answered "
                                 "NXDOMAIN for the other, so the override cannot be bypassed."));
    tEdit->setPlainText(predefined_dns_text);
    tEdit->setEnabled(predefined_dns_enabled);
    layout->addWidget(tEdit, 1, 0);

    connect(enable, &QCheckBox::stateChanged, tEdit, [=](int state) {
        tEdit->setEnabled(state != Qt::Unchecked);
    });

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, w);
    layout->addWidget(buttons, 2, 0);

    auto popupForm = new Validation::Form(w);
    popupForm->attachStatus(buttons);
    popupForm->bindLines(tEdit, manageRoutesPredefinedError).label(w->windowTitle());
    popupForm->bind(tEdit, manageRoutesPredefinedWarning).label(w->windowTitle()).warning().raw();
    popupForm->markAll();

    connect(buttons, &QDialogButtonBox::accepted, w, [=, this] {
        if (!popupForm->validateAll()) return;
        predefined_dns_enabled = enable->isChecked();
        predefined_dns_text = tEdit->toPlainText();
        w->accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, w, &QDialog::reject);

    w->resize(w->sizeHint().expandedTo(QSize(520, 360)).boundedTo(screen()->availableGeometry().size()));
    w->exec();
    w->deleteLater();
}

void DialogManageRoutes::show_dns_advanced_editor() {
    auto w = new QDialog(this);
    w->setWindowTitle(tr("Advanced DNS Settings"));
    w->setWindowModality(Qt::ApplicationModal);

    auto layout = new QFormLayout(w);

    auto cacheCap = new QLineEdit(Int2String(dns_advanced.cache_capacity), w);
    cacheCap->setValidator(QRegExpValidator_Number);
    cacheCap->setPlaceholderText(tr("%1 (default)").arg(manageRoutesDefaultCacheCapacity));
    layout->addRow(tr("Cache Capacity"), cacheCap);

    auto queryTimeout = new QLineEdit(dns_advanced.query_timeout, w);
    queryTimeout->setPlaceholderText(tr("10s (default)"));
    layout->addRow(tr("Query Timeout"), queryTimeout);

    auto optimistic = new QCheckBox(tr("Optimistic Cache"), w);
    optimistic->setToolTip(tr("<html><head/><body><p>Keep serving an expired answer while it is "
                              "refreshed in the background. Cannot be combined with Disable Cache "
                              "or Disable Expire.</p></body></html>"));
    optimistic->setChecked(dns_advanced.optimistic);
    layout->addRow(optimistic);

    auto optimisticTimeout = new QLineEdit(dns_advanced.optimistic_timeout, w);
    optimisticTimeout->setPlaceholderText(tr("3d (default)"));
    layout->addRow(tr("Optimistic Timeout"), optimisticTimeout);

    auto disableCache = new QCheckBox(tr("Disable Cache"), w);
    disableCache->setChecked(dns_advanced.disable_cache);
    layout->addRow(disableCache);

    auto disableExpire = new QCheckBox(tr("Disable Expire"), w);
    disableExpire->setChecked(dns_advanced.disable_expire);
    layout->addRow(disableExpire);

    auto persistCache = new QCheckBox(tr("Save Cache To File"), w);
    persistCache->setToolTip(tr("<html><head/><body><p>Write cached DNS answers and FakeIP mappings to the core's cache "
                                "file so they survive a restart. Off by default: each entry costs a disk write.</p></body></html>"));
    persistCache->setChecked(dns_advanced.persist_cache);
    layout->addRow(persistCache);

    auto reverseMapping = new QCheckBox(tr("Reverse Mapping"), w);
    reverseMapping->setChecked(dns_advanced.reverse_mapping);
    layout->addRow(reverseMapping);

    // The core rejects optimistic alongside either cache switch, so the UI keeps them exclusive.
    auto syncConflicts = [=] {
        const bool cacheOff = disableCache->isChecked() || disableExpire->isChecked();
        if (cacheOff) optimistic->setChecked(false);
        optimistic->setEnabled(!cacheOff);
        optimisticTimeout->setEnabled(optimistic->isChecked());
        disableCache->setEnabled(!optimistic->isChecked());
        disableExpire->setEnabled(!optimistic->isChecked());
        // Disable Cache short-circuits the store path, so the file would never be written.
        persistCache->setEnabled(!disableCache->isChecked());
    };
    connect(optimistic, &QCheckBox::toggled, w, syncConflicts);
    connect(disableCache, &QCheckBox::toggled, w, syncConflicts);
    connect(disableExpire, &QCheckBox::toggled, w, syncConflicts);
    syncConflicts();

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, w);
    layout->addRow(buttons);

    // Empty and 0 mean the default.
    auto popupForm = new Validation::Form(w);
    popupForm->attachStatus(buttons);
    popupForm->bind(cacheCap, Validation::Rules::Int(0, INT_MAX));
    popupForm->bind(cacheCap, [](const QString &text) {
        const auto value = Validation::ToInt(text);
        return value && *value >= 1 && *value < 1024 ? tr("The core raises values below 1024 to 1024.") : QString();
    }).warning();
    popupForm->bind(queryTimeout, Validation::Rules::Duration());
    popupForm->bind(optimisticTimeout, Validation::Rules::Duration());
    popupForm->markAll();

    connect(buttons, &QDialogButtonBox::accepted, w, [=, this] {
        if (!popupForm->validateAll()) return;
        const auto capacity = cacheCap->text().trimmed();
        dns_advanced.cache_capacity = capacity.toInt() == 0 ? manageRoutesDefaultCacheCapacity : capacity.toInt();
        dns_advanced.query_timeout = queryTimeout->text().trimmed();
        dns_advanced.optimistic = optimistic->isChecked();
        dns_advanced.optimistic_timeout = optimisticTimeout->text().trimmed();
        dns_advanced.disable_cache = disableCache->isChecked();
        dns_advanced.disable_expire = disableExpire->isChecked();
        dns_advanced.persist_cache = persistCache->isChecked();
        dns_advanced.reverse_mapping = reverseMapping->isChecked();
        w->accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, w, &QDialog::reject);

    w->resize(w->sizeHint().boundedTo(screen()->availableGeometry().size()));
    w->exec();
    w->deleteLater();
}

void DialogManageRoutes::show_dns_object_editor() {
    auto w = new QDialog(this);
    w->setWindowTitle(tr("DNS Object"));
    w->setWindowModality(Qt::ApplicationModal);

    auto layout = new QGridLayout(w);

    auto tEdit = new QPlainTextEdit(w);
    tEdit->setPlaceholderText(DecodeB64IfValid("ewogICJzZXJ2ZXJzIjogW10sCiAgInJ1bGVzIjogW10sCiAgImZpbmFsIjogIiIsCiAgInN0cmF0ZWd5IjogIiIsCiAgImRpc2FibGVfY2FjaGUiOiBmYWxzZSwKICAiZGlzYWJsZV9leHBpcmUiOiBmYWxzZSwKICAiaW5kZXBlbmRlbnRfY2FjaGUiOiBmYWxzZSwKICAicmV2ZXJzZV9tYXBwaW5nIjogZmFsc2UsCiAgImZha2VpcCI6IHt9Cn0="));
    tEdit->setPlainText(dns_object_text);
    layout->addWidget(tEdit, 0, 0, 1, 2);

    auto format = new QPushButton(tr("Format"), w);
    layout->addWidget(format, 1, 0);
    connect(format, &QPushButton::clicked, w, [=] {
        auto obj = QString2QJsonObject(tEdit->toPlainText());
        if (obj.isEmpty()) {
            MessageBoxWarning(tr("Invalid input"), tr("The DNS object is not a valid JSON object"));
            return;
        }
        tEdit->setPlainText(QJsonObject2QString(obj, false));
    });

    auto document = new QPushButton(tr("Document"), w);
    layout->addWidget(document, 1, 1);
    connect(document, &QPushButton::clicked, w, [=] {
        MessageBoxInfo("DNS", "https://sing-box.sagernet.org/configuration/dns/");
    });

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, w);
    layout->addWidget(buttons, 2, 0, 1, 2);

    auto popupForm = new Validation::Form(w);
    popupForm->attachStatus(buttons);
    popupForm->bind(tEdit, Validation::Rules::JsonObject()).label(w->windowTitle()).raw();
    popupForm->markAll();

    connect(buttons, &QDialogButtonBox::accepted, w, [=, this] {
        if (!popupForm->validateAll()) return;
        dns_object_text = tEdit->toPlainText();
        w->accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, w, &QDialog::reject);

    w->resize(w->sizeHint().expandedTo(QSize(560, 420)).boundedTo(screen()->availableGeometry().size()));
    w->exec();
    w->deleteLater();
    form->revalidate(ui->use_dns_object);
}

DialogManageRoutes::DialogManageRoutes(QWidget *parent) : QDialog(parent), ui(new Ui::DialogManageRoutes) {
    ui->setupUi(this);
    auto subscriptions = new QWidget;
    auto subscriptionsLayout = new QVBoxLayout(subscriptions);
    auto subscriptionNote = new QLabel(tr("Маршрутизация Happ / Incy хранится отдельно для каждой подписки. Выберите подписку для изменения её профилей, DNS и Geo. "
                                            "Включённая маршрутизация подписки заменяет общую для серверов этой подписки и не объединяется с ней."));
    subscriptionNote->setWordWrap(true); subscriptionsLayout->addWidget(subscriptionNote);
    auto subscriptionList = new QListWidget; subscriptionsLayout->addWidget(subscriptionList);
    for (const int gid : Configs::dataManager->groupsRepo->GetGroupsTabOrder()) {
        const auto group = Configs::dataManager->groupsRepo->GetGroup(gid);
        if (!group || group->archive || (group->url.isEmpty() && group->sub_options.routing_provider.isEmpty())) continue;
        auto item = new QListWidgetItem(group->name, subscriptionList); item->setData(Qt::UserRole, gid);
    }
    auto subscriptionEdit = new QPushButton(tr("Редактировать")); subscriptionsLayout->addWidget(subscriptionEdit);
    const auto editSubscription = [this, subscriptionList] {
        if (!subscriptionList->currentItem()) return;
        const auto gid = subscriptionList->currentItem()->data(Qt::UserRole).toInt();
        const auto group = Configs::dataManager->groupsRepo->GetGroup(gid); if (!group) return;
        auto options = providerDrafts.value(gid, group->sub_options);
        if (EditProviderRouting(options, this)) providerDrafts[gid] = options;
    };
    connect(subscriptionEdit, &QPushButton::clicked, this, editSubscription);
    connect(subscriptionList, &QListWidget::itemDoubleClicked, this, [editSubscription](QListWidgetItem *) { editSubscription(); });
    ui->tabWidget->addTab(subscriptions, tr("Маршрутизация подписок"));
    form = new Validation::Form(this);
    form->attachStatus(ui->buttonBox);
    auto profiles =Configs::dataManager->routesRepo->GetAllRouteProfiles();
    for (const auto &item: profiles) {
        chainList << item;
    }
    if (chainList.empty()) {
        auto defaultChain = Configs::RouteProfile::GetDefaultChain();
        Configs::dataManager->routesRepo->AddRouteProfile(defaultChain);
        chainList.append(defaultChain);
    }
    currentRoute = Configs::dataManager->routesRepo->GetRouteProfile(Configs::dataManager->settingsRepo->current_route_id);
    if (currentRoute == nullptr) currentRoute = chainList[0];

    // Both strategy pickers must stay on one shared item order.
    ui->default_domain_strategy->addItems(Configs::DomainStrategy::DomainStrategy);
    ui->domainStrategyCombo->addItems(Configs::DomainStrategy::DomainStrategy);
    ui->local_override->setText(Configs::dataManager->settingsRepo->core_box_underlying_dns);
    ui->enable_fakeip->setChecked(Configs::dataManager->settingsRepo->fake_dns);
    ui->fakeip_disable_ipv6->setChecked(Configs::dataManager->settingsRepo->fakeip_disable_ipv6);
    ui->fakeip_disable_ipv6->setEnabled(Configs::dataManager->settingsRepo->fake_dns);
    connect(ui->enable_fakeip, &QCheckBox::toggled, ui->fakeip_disable_ipv6, &QCheckBox::setEnabled);

    dns_advanced = {
        Configs::dataManager->settingsRepo->dns_cache_capacity,
        Configs::dataManager->settingsRepo->dns_disable_cache,
        Configs::dataManager->settingsRepo->dns_disable_expire,
        Configs::dataManager->settingsRepo->dns_persist_cache,
        Configs::dataManager->settingsRepo->dns_reverse_mapping,
        Configs::dataManager->settingsRepo->dns_optimistic,
        Configs::dataManager->settingsRepo->dns_optimistic_timeout,
        Configs::dataManager->settingsRepo->dns_query_timeout,
    };
    connect(ui->dns_advanced, &QPushButton::clicked, this, &DialogManageRoutes::show_dns_advanced_editor);

    dns_object_text = Configs::dataManager->settingsRepo->dns_object;
    connect(ui->dns_object_edit, &QPushButton::clicked, this, &DialogManageRoutes::show_dns_object_editor);
    connect(ui->use_dns_object, &QCheckBox::stateChanged, this, [=,this](int state) {
        auto useDNSObject = state == Qt::Checked;
        ui->simple_dns_box->setDisabled(useDNSObject);
        ui->dns_advanced->setDisabled(useDNSObject);
        ui->dns_object_edit->setDisabled(!useDNSObject);
    });
    ui->use_dns_object->stateChanged(Qt::Unchecked);
    ui->ruleset_mirror->setCurrentIndex(Configs::dataManager->settingsRepo->ruleset_mirror);
    ui->default_domain_strategy->setCurrentText(Configs::dataManager->settingsRepo->default_domain_strategy);
    ui->domainStrategyCombo->setCurrentText(Configs::dataManager->settingsRepo->resolve_domain_strategy);
    ui->use_dns_object->setChecked(Configs::dataManager->settingsRepo->use_dns_object);
    auto upgradeDnsField = [this](QComboBox *legacyCombo, QCheckBox *ipv6Check, QHBoxLayout *rowLayout,
                                  const QStringList &presets, const QStringList &history, const QString &current, bool primaryNote) {
        legacyCombo->hide();
        auto *edit = new DnsServerListEdit(ui->simple_dns_box);
        edit->setPresets(presets);
        edit->setRecent(history);
        edit->setPrimaryNote(primaryNote);
        edit->setServers(current);
        rowLayout->removeWidget(legacyCombo);
        rowLayout->removeWidget(ipv6Check);
        auto *col = new QVBoxLayout();
        col->setContentsMargins(0, 0, 0, 0);
        col->setSpacing(4);
        col->addWidget(edit);
        col->addWidget(ipv6Check);
        rowLayout->addLayout(col, 1);
        return edit;
    };
    remoteDnsEdit = upgradeDnsField(ui->remote_dns, ui->remote_dns_disable_ipv6, ui->horizontalLayout_7,
                                    DnsServerHistory::RemotePresets(), Configs::dataManager->settingsRepo->remote_dns_history,
                                    Configs::dataManager->settingsRepo->remote_dns, false);
    ui->remote_dns_disable_ipv6->setChecked(Configs::dataManager->settingsRepo->remote_dns_disable_ipv6);
    directDnsEdit = upgradeDnsField(ui->direct_dns, ui->direct_dns_disable_ipv6, ui->horizontalLayout_8,
                                    DnsServerHistory::DirectPresets(), Configs::dataManager->settingsRepo->direct_dns_history,
                                    Configs::dataManager->settingsRepo->direct_dns, true);
    ui->direct_dns_disable_ipv6->setChecked(Configs::dataManager->settingsRepo->direct_dns_disable_ipv6);
    ui->dns_final_out->setCurrentText(Configs::dataManager->settingsRepo->dns_final_out);
    ui->enable_dns_routing->setChecked(Configs::dataManager->settingsRepo->enable_dns_routing);
    ui->respect_hosts->setChecked(Configs::dataManager->settingsRepo->dns_use_hosts);
    predefined_dns_enabled = Configs::dataManager->settingsRepo->dns_predefined_enable;
    predefined_dns_text = Configs::dataManager->settingsRepo->dns_predefined_rules.join("\n");
    connect(ui->predefined_dns, &QPushButton::clicked, this, &DialogManageRoutes::show_predefined_dns_editor);
    dns_rules_text = Configs::dataManager->settingsRepo->dns_rules;
    connect(ui->dns_rules, &QPushButton::clicked, this, &DialogManageRoutes::show_dns_rules_editor);
    reloadProfileItems();

    connect(ui->route_profiles, &QListWidget::itemDoubleClicked, this, [=,this](const QListWidgetItem* item){
        on_edit_route_clicked();
    });

    connect(ui->route_prof, &QComboBox::currentIndexChanged, this, &DialogManageRoutes::updateCurrentRouteProfile);

    deleteShortcut = new QShortcut(QKeySequence(Qt::Key_Delete), this);

    connect(deleteShortcut, &QShortcut::activated, this, [=,this]{
        on_delete_route_clicked();
    });

    // Scoped to the list, or these would hijack copy/paste in the dialog's text fields.
    auto exportShortcut = new QShortcut(QKeySequence::Copy, ui->route_profiles);
    exportShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(exportShortcut, &QShortcut::activated, this, [=,this]{
        on_export_route_clicked();
    });

    auto importShortcut = new QShortcut(QKeySequence::Paste, ui->route_profiles);
    importShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(importShortcut, &QShortcut::activated, this, [=,this]{
        on_import_route_clicked();
    });

    ui->enable_tor->setChecked(Configs::dataManager->settingsRepo->enable_tor);
    const auto showTorStatus = [this] {
        const bool installed = Engine::AssetUpdates::TorInstalled();
        ui->tor_status->setText(installed ? tr("Tor is installed.") : tr("Tor will be downloaded when you press OK."));
        ui->tor_status->setVisible(installed || ui->enable_tor->isChecked());
    };
    showTorStatus();
    connect(ui->enable_tor, &QCheckBox::toggled, this, showTorStatus);

    // A custom DNS object greys out the DNS fields, so Simple mode keeps its switch beside them while it is on.
    if (ui->use_dns_object->isChecked()) {
        UiMode::Unmark(ui->groupBox);
        UiMode::Unmark(ui->simple_dns_box);
    }
    UiMode::Apply(this);
    UiMode::Fold(this);

    remoteDnsEdit->bindTo(form, ui->label_9->text());
    directDnsEdit->bindTo(form, ui->label_8->text());
    form->bind(ui->local_override, manageRoutesLocalDnsProblem).label(ui->label_2->text());
    // buildDNSSection would emit an unparsable object as "dns": {}, silently dropping every DNS setting.
    form->addRule({ui->use_dns_object}, [this] {
        if (!ui->use_dns_object->isChecked()) return QString();
        if (dns_object_text.trimmed().isEmpty())
            return tr("It is on but empty: click Edit DNS Object to write one, or turn it off.");
        if (auto problem = Validation::JsonObject(dns_object_text); !problem.isEmpty()) return problem;
        if (QString2QJsonObject(dns_object_text).isEmpty()) return tr("The object is empty: add at least its \"servers\", or turn it off.");
        return QString();
    }, nullptr, Validation::Severity::Error, tr("DNS Object"));

    form->markAll();

    ADD_ASTERISK(this)
    // Wrap the DNS tab in a scroll area so adding many DNS servers never pushes OK/Cancel off-screen (Throne #2327).
    if (auto *dnsLayout = ui->tab_3->layout()) {
        auto *scroll = new QScrollArea(ui->tab_3);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setFocusPolicy(Qt::NoFocus);
        scroll->viewport()->setAutoFillBackground(false);
        auto *container = new QWidget(scroll);
        container->setAutoFillBackground(false);
        auto *inner = new QVBoxLayout(container);
        inner->setContentsMargins(0, 0, 4, 0);
        while (auto *item = dnsLayout->takeAt(0)) {
            if (auto *w = item->widget()) inner->addWidget(w);
            else if (auto *l = item->layout()) inner->addLayout(l);
            delete item;
        }
        inner->addStretch();
        scroll->setWidget(container);
        dnsLayout->addWidget(scroll);
    }
    // Frozen .ui geometry clips this dialog once a translation outgrows it.
    resize(sizeHint().expandedTo(size()).boundedTo(screen()->availableGeometry().size() * 0.92));
}

void DialogManageRoutes::updateCurrentRouteProfile(int idx) {
    currentRoute = chainList[idx];
}

void DialogManageRoutes::addWarpPage(QWidget *page) {
    ui->tabWidget->insertTab(1, page, QStringLiteral("WARP"));
}

void DialogManageRoutes::addDpiPage(QWidget *page) {
    ui->tabWidget->insertTab(2, page, RuText("Обход DPI"));
}

void DialogManageRoutes::showPage(QWidget *page) {
    ui->tabWidget->setCurrentWidget(page);
}

void DialogManageRoutes::dropTor() {
    ui->enable_tor->setChecked(false);
}

DialogManageRoutes::~DialogManageRoutes() {
    delete ui;
}

void DialogManageRoutes::accept() {
    if (!form->validateAll()) return;
    for (auto it = providerDrafts.begin(); it != providerDrafts.end(); ++it) {
        const auto group = Configs::dataManager->groupsRepo->GetGroup(it.key()); if (!group) continue;
        group->sub_options.routing_provider = it.value().routing_provider;
        group->sub_options.provider_routing = it.value().provider_routing;
        group->sub_options.provider_routing_profiles = it.value().provider_routing_profiles;
        group->sub_options.provider_routing_enabled = it.value().provider_routing_enabled;
        group->sub_options.provider_ignore_import = it.value().provider_ignore_import;
        Configs::dataManager->groupsRepo->Save(group);
    }
    if (chainList.empty()) {
        MessageBoxInfo(tr("Invalid settings"), tr("Routing profile cannot be empty"));
        return;
    }

    Configs::dataManager->settingsRepo->ruleset_mirror = ui->ruleset_mirror->currentIndex();
    Configs::dataManager->settingsRepo->resolve_domain_strategy = ui->domainStrategyCombo->currentText();
    Configs::dataManager->settingsRepo->default_domain_strategy = ui->default_domain_strategy->currentText();
    Configs::dataManager->settingsRepo->use_dns_object = ui->use_dns_object->isChecked();
    Configs::dataManager->settingsRepo->dns_object = dns_object_text;
    const auto remoteDns = Configs::NormalizeDnsAddressList(remoteDnsEdit->servers());
    const auto directDns = Configs::NormalizeDnsAddressList(directDnsEdit->servers());
    if (remoteDns != Configs::dataManager->settingsRepo->remote_dns)
        DnsServerHistory::Remember(Configs::dataManager->settingsRepo->remote_dns_history, DnsServerHistory::RemotePresets(), remoteDns);
    if (directDns != Configs::dataManager->settingsRepo->direct_dns)
        DnsServerHistory::Remember(Configs::dataManager->settingsRepo->direct_dns_history, DnsServerHistory::DirectPresets(), directDns);
    Configs::dataManager->settingsRepo->remote_dns = remoteDns;
    Configs::dataManager->settingsRepo->remote_dns_disable_ipv6 = ui->remote_dns_disable_ipv6->isChecked();
    Configs::dataManager->settingsRepo->dns_cache_capacity = dns_advanced.cache_capacity;
    Configs::dataManager->settingsRepo->dns_disable_cache = dns_advanced.disable_cache;
    Configs::dataManager->settingsRepo->dns_disable_expire = dns_advanced.disable_expire;
    Configs::dataManager->settingsRepo->dns_persist_cache = dns_advanced.persist_cache;
    Configs::dataManager->settingsRepo->dns_reverse_mapping = dns_advanced.reverse_mapping;
    Configs::dataManager->settingsRepo->dns_optimistic = dns_advanced.optimistic;
    Configs::dataManager->settingsRepo->dns_optimistic_timeout = dns_advanced.optimistic_timeout;
    Configs::dataManager->settingsRepo->dns_query_timeout = dns_advanced.query_timeout;
    Configs::dataManager->settingsRepo->direct_dns = directDns;
    Configs::dataManager->settingsRepo->direct_dns_disable_ipv6 = ui->direct_dns_disable_ipv6->isChecked();
    Configs::dataManager->settingsRepo->core_box_underlying_dns = ui->local_override->text().trimmed();
    Configs::dataManager->settingsRepo->dns_final_out = ui->dns_final_out->currentText();
    Configs::dataManager->settingsRepo->fake_dns = ui->enable_fakeip->isChecked();
    Configs::dataManager->settingsRepo->fakeip_disable_ipv6 = ui->fakeip_disable_ipv6->isChecked();
    Configs::dataManager->settingsRepo->enable_dns_routing = ui->enable_dns_routing->isChecked();
    Configs::dataManager->settingsRepo->dns_use_hosts = ui->respect_hosts->isChecked();
    Configs::dataManager->settingsRepo->dns_predefined_enable = predefined_dns_enabled;
    QStringList predefinedRules;
    for (const auto &line : predefined_dns_text.split("\n")) {
        if (!line.trimmed().isEmpty()) predefinedRules.append(line.trimmed());
    }
    Configs::dataManager->settingsRepo->dns_predefined_rules = predefinedRules;
    Configs::dataManager->settingsRepo->dns_rules = dns_rules_text;

    Configs::dataManager->routesRepo->UpdateRouteProfiles(chainList, removedIds);
    Configs::dataManager->settingsRepo->current_route_id = currentRoute->id;

    const bool torWanted = ui->enable_tor->isChecked();
    const bool torMissing = torWanted && !Engine::AssetUpdates::TorInstalled();
    // Switched on only once downloaded: a restart without the binary would drop the proxy the download runs through.
    Configs::dataManager->settingsRepo->enable_tor = torWanted && !torMissing;
    // WARP and Tor both wrap the exit; WARP has its own tab, which saves at once.
    if (Configs::dataManager->settingsRepo->enable_tor) Configs::dataManager->settingsRepo->enable_warp = false;

    MW_dialog_message(MwMessage::UpdateSettings, {MwArg::Route});

    if (torMissing) {
        const bool started = Engine::AssetUpdates::InstallTor([](const QString &error) {
            if (!error.isEmpty()) {
                MessageBoxWarning(tr("Tor download failed"), error);
                return;
            }
            Configs::dataManager->settingsRepo->enable_tor = true;
            Configs::dataManager->settingsRepo->enable_warp = false;
            MW_dialog_message(MwMessage::UpdateSettings, {MwArg::Route});
        });
        if (!started) MW_show_log(tr("[Tor] A download is already running; turn Tor on again once it finishes."));
    }

    QDialog::accept();
}

// A Happ / Incy profile of its own needs no subscription: it is made like the other routing profiles.
void DialogManageRoutes::newProviderProfile() {
    QDialog editor(this);
    editor.setWindowTitle(tr("Новый профиль Happ / Incy"));
    auto layout = new QFormLayout(&editor);
    auto name = new QLineEdit(&editor);
    auto provider = new QComboBox(&editor); provider->addItems({"Happ", "Incy"});
    auto global = new QCheckBox(tr("По умолчанию через прокси"), &editor); global->setChecked(true);
    layout->addRow(tr("Название"), name); layout->addRow(tr("Формат"), provider); layout->addRow(global);
    QList<QPair<QString, QPlainTextEdit *>> lists;
    for (const auto &[key, label] : QList<QPair<QString, QString>>{{"ProxySites", tr("Сайты через прокси")}, {"ProxyIp", tr("IP через прокси")}, {"DirectSites", tr("Сайты напрямую")},
                                                                 {"DirectIp", tr("IP напрямую")}, {"BlockSites", tr("Заблокированные сайты")}, {"BlockIp", tr("Заблокированные IP")}}) {
        auto input = new QPlainTextEdit(&editor);
        input->setPlaceholderText(tr("По одному в строке, например geosite:ru или domain:example.com"));
        layout->addRow(label, input);
        lists.append({key, input});
    }
    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &editor);
    layout->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &editor, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &editor, &QDialog::reject);
    if (editor.exec() != QDialog::Accepted) return;
    Subscription::ProviderRouting::Command command;
    command.provider = provider->currentText();
    command.document["Name"] = name->text().trimmed().isEmpty() ? command.provider + " Default" : name->text().trimmed();
    command.document["GlobalProxy"] = global->isChecked() ? "true" : "false";
    for (const auto &[key, input] : lists) {
        QJsonArray items;
        for (const auto &line : input->toPlainText().split('\n', Qt::SkipEmptyParts)) if (!line.trimmed().isEmpty()) items.append(line.trimmed());
        command.document[key] = items;
    }
    applyImportedProfile(Subscription::ProviderRouting::ImportedProfile(command), false);
}

void DialogManageRoutes::on_new_route_clicked() {
    if (newRouteEditor) {
        newRouteEditor->raise();
        newRouteEditor->activateWindow();
        return;
    }
    QMenu menu(this);
    menu.addAction(tr("Structured profile"));
    auto* rawAct = menu.addAction(tr("Raw profile"));
    auto* remoteAct = menu.addAction(tr("Remote profile"));
    auto* providerAct = menu.addAction(tr("Happ / Incy profile"));
    auto* chosen = menu.exec(ui->new_route->mapToGlobal(QPoint(0, ui->new_route->height())));
    if (chosen == nullptr) return;
    if (chosen == providerAct) { newProviderProfile(); return; }

    auto newProfile = Configs::dataManager->routesRepo->NewRouteProfile();
    auto onCreated = [=, this](const std::shared_ptr<Configs::RouteProfile>& chain) {
        if (chainList.contains(chain)) return;
        chainList << chain;
        reloadProfileItems();
    };
    if (chosen == rawAct) {
        newProfile->isRaw = true;
        auto* rawWidget = new RawRouteItem(this, newProfile);
        newRouteEditor = rawWidget;
        rawWidget->setAttribute(Qt::WA_DeleteOnClose);
        rawWidget->setWindowModality(Qt::ApplicationModal);
        rawWidget->show();
        connect(rawWidget, &RawRouteItem::settingsChanged, this, onCreated);
    } else {
        // Remote profiles are structured underneath; RouteItem grows a "Remote source" section when isRemote.
        if (chosen == remoteAct) newProfile->isRemote = true;
        routeChainWidget = new RouteItem(this, newProfile);
        newRouteEditor = routeChainWidget;
        routeChainWidget->setAttribute(Qt::WA_DeleteOnClose);
        routeChainWidget->setWindowModality(Qt::ApplicationModal);
        routeChainWidget->show();
        connect(routeChainWidget, &RouteItem::settingsChanged, this, onCreated);
    }
}

void DialogManageRoutes::on_export_route_clicked()
{
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;

    QString warnings;
    QApplication::clipboard()->setText(chainList[idx]->ToShareLink(&warnings));
    if (!warnings.isEmpty()) manageRoutesPlainBox(this, QMessageBox::Information, tr("Exported with warnings"), warnings.trimmed());

    QToolTip::showText(QCursor::pos(), tr("Copied!"), this);
    int r = ++tooltipID;
    QTimer::singleShot(1500, [=,this] {
        if (tooltipID != r) return;
        QToolTip::hideText();
    });
}

void DialogManageRoutes::applyImportedProfile(const std::shared_ptr<Configs::RouteProfile>& profile, bool wasOldArray)
{
    if (wasOldArray) {
        // A legacy rule array carries no name / default outbound, so it cannot be saved unedited.
        auto shell = Configs::dataManager->routesRepo->NewRouteProfile();
        shell->Rules = profile->Rules;
        routeChainWidget = new RouteItem(this, shell);
        routeChainWidget->setAttribute(Qt::WA_DeleteOnClose);
        routeChainWidget->setWindowModality(Qt::ApplicationModal);
        routeChainWidget->show();
        connect(routeChainWidget, &RouteItem::settingsChanged, this, [=, this](const std::shared_ptr<Configs::RouteProfile>& chain) {
            chainList << chain;
            reloadProfileItems();
        });
    } else {
        chainList << profile;
        currentRoute = profile;
        reloadProfileItems();
    }
}

bool DialogManageRoutes::tryImportRemoteRoutesLink(const QString& text)
{
    bool wasRemoteRouteLink = false;
    QString error;
    auto profiles = Configs::RouteProfile::FromRemoteRoutesLink(text, &wasRemoteRouteLink, &error);
    if (!wasRemoteRouteLink) return false;

    if (profiles.isEmpty()) {
        MessageBoxWarning(tr("Add remote routing profiles"),
                          error.isEmpty() ? tr("No valid remote routing profiles in the link.") : error);
        return true;
    }

    QString prompt = tr("Add these remote routing profiles?") + "\n";
    for (int i = 0; i < profiles.size(); ++i) {
        prompt += QString("\n%1. %2  (%3: %4)")
                      .arg(i + 1)
                      .arg(profiles[i]->remoteURL, tr("auto update"), profiles[i]->autoUpdate ? tr("On") : tr("Off"));
    }
    QMessageBox box(QMessageBox::Question, tr("Add remote routing profiles"), prompt, QMessageBox::Yes | QMessageBox::No, this);
    box.setTextFormat(Qt::PlainText);
    if (box.exec() != QMessageBox::Yes) {
        return true; // it was a remoteRoute link; the user declined
    }

    for (const auto& p : profiles) chainList << p;
    reloadProfileItems();
    updateRemoteProfiles(profiles);
    return true;
}

void DialogManageRoutes::on_import_route_clicked()
{
    const QString clip = QApplication::clipboard()->text().trimmed();
    if (tryImportRemoteRoutesLink(clip)) return;
    if (!clip.isEmpty()) {
        QString fatal, warnings;
        bool wasOldArray = false;
        if (auto profile = Configs::RouteProfile::FromShareInput(clip, &fatal, &warnings, &wasOldArray)) {
            const QString what = wasOldArray ? tr("a routing rule list")
                                             : tr("routing profile \"%1\"").arg(profile->name);
            QString prompt = tr("Import %1 from the clipboard?").arg(what);
            if (const auto dns = profile->ActiveDns()) prompt += "\n\n" + manageRoutesDnsNote(*dns);
            // endpoints are already created by the parse above, before this prompt
            if (!warnings.isEmpty()) prompt += "\n\n" + tr("Note:") + "\n" + warnings.trimmed();
            QMessageBox box(QMessageBox::Question, tr("Import from clipboard"), prompt,
                            QMessageBox::Yes | QMessageBox::No, this);
            box.setTextFormat(Qt::PlainText);
            if (box.exec() == QMessageBox::Yes) {
                applyImportedProfile(profile, wasOldArray);
                return;
            }
        }
    }

    auto w = new QDialog(this);
    w->setWindowTitle(tr("Import routing profile"));
    w->setWindowModality(Qt::ApplicationModal);

    auto layout = new QGridLayout(w);
    auto tEdit = new QTextEdit(w);
    tEdit->setPlaceholderText(tr("Paste a Rawline route link, a remoteRoute link, a base64 blob, or a JSON rule array"));
    layout->addWidget(tEdit, 0, 0);

    auto buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, Qt::Horizontal, w);
    layout->addWidget(buttons, 1, 0);

    connect(buttons, &QDialogButtonBox::accepted, w, [=, this] {
        if (tryImportRemoteRoutesLink(tEdit->toPlainText())) { w->accept(); return; }
        QString fatal, warnings;
        bool wasOldArray = false;
        auto profile = Configs::RouteProfile::FromShareInput(tEdit->toPlainText(), &fatal, &warnings, &wasOldArray);
        if (!profile) {
            MessageBoxWarning(tr("Invalid input"), tr("Could not import this routing profile:\n") + fatal);
            return;
        }
        if (const auto dns = profile->ActiveDns()) warnings.prepend(manageRoutesDnsNote(*dns) + "\n");
        if (!warnings.isEmpty()) manageRoutesPlainBox(w, QMessageBox::Information, tr("Imported with warnings"), warnings.trimmed());
        applyImportedProfile(profile, wasOldArray);
        w->accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, w, &QDialog::reject);

    w->exec();
    w->deleteLater();
}

void DialogManageRoutes::on_clone_route_clicked() {
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;

    auto chainCopy = std::make_shared<Configs::RouteProfile>(*chainList[idx]);
    chainCopy->name = chainCopy->name + " clone";
    chainCopy->id = -1;
    // The clone is the user's own: the subscription keeps updating only the original.
    chainCopy->source_gid = -1;
    chainList.append(chainCopy);
    reloadProfileItems();
}

void DialogManageRoutes::on_edit_route_clicked() {
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;

    auto onEdited = [=, this](const std::shared_ptr<Configs::RouteProfile>& chain) {
        if (currentRoute == chainList[idx]) currentRoute = chain;
        chainList[idx] = chain;
        reloadProfileItems();
    };

    if (chainList[idx]->isRaw) {
        auto* rawWidget = new RawRouteItem(this, chainList[idx]);
        rawWidget->setAttribute(Qt::WA_DeleteOnClose);
        rawWidget->setWindowModality(Qt::ApplicationModal);
        rawWidget->show();
        connect(rawWidget, &RawRouteItem::settingsChanged, this, onEdited);
    } else {
        routeChainWidget = new RouteItem(this, chainList[idx]);
        routeChainWidget->setAttribute(Qt::WA_DeleteOnClose);
        routeChainWidget->setWindowModality(Qt::ApplicationModal);
        routeChainWidget->show();
        connect(routeChainWidget, &RouteItem::settingsChanged, this, onEdited);
    }
}

void DialogManageRoutes::on_delete_route_clicked() {
    auto idx = ui->route_profiles->currentRow();
    if (idx < 0) return;
    if (chainList.size() == 1) {
        MessageBoxWarning(tr("Invalid operation"), tr("Routing Profiles cannot be empty, try adding another profile or editing this one"));
        return;
    }

    auto profileToDel = chainList[idx];
    chainList.removeAt(idx);
    if (profileToDel->id >= 0) removedIds << profileToDel->id;
    if (profileToDel == currentRoute) {
        currentRoute = chainList[0];
    }
    reloadProfileItems();
}

void DialogManageRoutes::on_update_route_clicked() {
    if (routeUpdateRunning) {
        QMenu menu(this);
        auto* cancelAct = menu.addAction(tr("Cancel"));
        auto* chosen = menu.exec(ui->update_route->mapToGlobal(QPoint(0, ui->update_route->height())));
        // Guard against the batch having finished while the menu was open.
        if (chosen == cancelAct && routeUpdateRunning) {
            routeUpdateCancel = true;
            ui->update_route->setText(tr("Cancelling..."));
        }
        return;
    }

    const int idx = ui->route_profiles->currentRow();
    const bool selIsRemote = idx >= 0 && chainList[idx]->isRemote;

    QMenu menu(this);
    QAction* updateSelAct = selIsRemote ? menu.addAction(tr("Update selected")) : nullptr;
    auto* updateAllAct = menu.addAction(tr("Update all"));
    auto* chosen = menu.exec(ui->update_route->mapToGlobal(QPoint(0, ui->update_route->height())));
    if (chosen == nullptr) return;

    if (chosen == updateSelAct) {
        updateRemoteProfiles({chainList[idx]});
        return;
    }

    if (chosen == updateAllAct) {
        QList<std::shared_ptr<Configs::RouteProfile>> remotes;
        for (const auto& p : chainList) {
            if (p->isRemote && !p->remoteURL.trimmed().isEmpty()) remotes << p;
        }
        if (remotes.isEmpty()) {
            MessageBoxInfo(tr("No remote profiles"), tr("There are no remote routing profiles to update."));
            return;
        }
        updateRemoteProfiles(remotes);
    }
}

void DialogManageRoutes::updateRemoteProfiles(const QList<std::shared_ptr<Configs::RouteProfile>>& profiles) {
    if (routeUpdateRunning || profiles.isEmpty()) return;
    routeUpdateRunning = true;
    routeUpdateCancel = false;
    const int total = profiles.size();

    // The button stays enabled during the run so its click can offer Cancel (see the slot above).
    auto progressText = [total](int current) {
        return total <= 1 ? tr("Updating...") : tr("Updating (%1 / %2)").arg(current).arg(total);
    };
    ui->update_route->setText(progressText(1));

    runOnNewThread([=, this] {
        QStringList failures;
        QStringList warned;
        int ok = 0;
        for (int i = 0; i < profiles.size(); ++i) {
            if (routeUpdateCancel.load()) break;
            const int current = i + 1;
            runOnUiThread([=, this] {
                if (routeUpdateRunning && !routeUpdateCancel.load())
                    ui->update_route->setText(progressText(current));
            });
            QString warnings;
            const QString err = RouteUpdate::UpdateProfile(profiles[i], &warnings);
            if (err.isEmpty()) ok++;
            else failures << (profiles[i]->name + ": " + err);
            if (err.isEmpty() && !warnings.trimmed().isEmpty()) warned << (profiles[i]->name + ":\n" + warnings.trimmed());
        }
        const bool cancelled = routeUpdateCancel.load();
        runOnUiThread([=, this] {
            routeUpdateRunning = false;
            ui->update_route->setText(tr("Update"));
            reloadProfileItems();
            const QString details = warned.join("\n\n");
            const QString note = warned.isEmpty() ? QString()
                                                  : "\n\n" + tr("%n profile(s) were updated with warnings; see the details.", "", static_cast<int>(warned.size()));
            if (cancelled) {
                manageRoutesPlainBox(this, QMessageBox::Information, tr("Update cancelled"),
                                     tr("Cancelled: updated %1 of %2, %3 failed.").arg(ok).arg(total).arg(failures.size()) + note, details);
            } else if (failures.isEmpty()) {
                manageRoutesPlainBox(this, QMessageBox::Information, tr("Update complete"),
                                     tr("Updated %1 remote routing profile(s).").arg(ok) + note, details);
            } else {
                manageRoutesPlainBox(this, QMessageBox::Warning, tr("Update finished with errors"),
                                     tr("Updated %1, failed %2:\n%3").arg(ok).arg(failures.size()).arg(failures.join("\n")) + note, details);
            }
        });
    });
}
