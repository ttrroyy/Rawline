#include "include/ui/utils/ServiceCheckHtml.h"
#include "include/ui/utils/ShareBlocks.h"
#include "include/global/LocalNetwork.hpp"
#include <QDateTime>
#include <QDialogButtonBox>
#include <QHostInfo>
#include <QPointer>
#include <QUrl>
#include <QUuid>

#include <algorithm>
#include <QAbstractTextDocumentLayout>
#include <QTextDocument>
#include <QtMath>
#include "include/ui/utils/TestResultDelegate.hpp"
#include "include/ui/mainwindow.h"
#include "include/global/RuText.h"
#include "NkrVersion.h"

#include "include/ui/mainWindow/MainWindowInternal.h"
#include "include/engine/EngineHost.h"
#include "include/engine/app/ExitController.h"
#include "include/api/RPC.h"
#include "include/api/remote/Router.hpp"
#include "include/api/remote/Server.hpp"
#include "include/engine/autoselector/AutoSelectorController.h"
#include "include/engine/services/GroupService.h"
#include "include/engine/tests/TestRunner.h"

#include <QMenu>
#include <QToolTip>
#include <QCursor>
#include <QMouseEvent>
#include <QScreen>
#include <QTimer>
#include <utility>
#include "include/configs/sub/warp.h"
#include "include/ui/scanner/dialog_warp_finder.h"
#include "include/ui/setting/dialog_basic_settings.h"

#include "include/configs/sub/GroupUpdater.hpp"
#include <QInputDialog>
#include <QLineEdit>
#include "include/configs/sub/RouteUpdater.hpp"
#include "include/engine/EngineEvents.h"
#include "include/engine/Lifecycle.h"
#include "include/engine/ThreadCheck.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/engine/services/AssetUpdates.h"
#include "include/engine/services/StatsService.h"
#include "include/engine/supervisor/CoreSupervisor.h"
#include "include/engine/vpn/VpnAuthController.h"
#include "include/global/PeriodicRunner.hpp"
#include "include/global/Logger.hpp"
#include "include/scanner/IpListUpdater.h"
#include "include/scanner/ScanManager.h"
#include "include/ui/stats/dialog_auto_selector.h"
#include "include/ui/setting/dialog_rule_tester.h"
#include "include/ui/setting/dialog_compound_test.h"
#include "include/sys/KillSwitch.hpp"
#include "include/sys/AutoRun.hpp"
#include "include/sys/UrlScheme.hpp"

#include "include/ui/app/dialog_about.h"
#include "include/ui/setting/Icon.hpp"
#include "include/ui/stats/dialog_traffic_stats.h"
#include "include/ui/stats/RuntimeStatsWidget.h"
#include "include/ui/widget/LiveChart.h"
#include "include/ui/widget/StartStopButton.hpp"
#include "include/ui/widget/NewHome.hpp"

#include "include/configs/generate.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/RoutesRepo.h"
#include "include/global/Common.h"

#include "include/ui/utils/ProfilesTableFilterHeader.h"
#include "include/ui/utils/ProfilesTableModel.h"
#include "include/ui/utils/ProfilesTableMotion.h"

namespace {
    // The tray's menu. Windows only: elsewhere the system draws it.
    class TrayMenu : public QMenu {
    public:
        using QMenu::QMenu;

#ifdef Q_OS_WIN
    protected:
        // After a click on a title bar button, Qt hands the missing release to the next window the pointer moves over, and a menu
        // runs the item under a release it saw no press for: closing to the tray and opening this menu could quit Rawline.
        void showEvent(QShowEvent *event) override {
            pressed_ = false;
            keepAboveTaskbar();
            QMenu::showEvent(event);
        }

        void mousePressEvent(QMouseEvent *event) override {
            pressed_ = true;
            QMenu::mousePressEvent(event);
        }

        void mouseReleaseEvent(QMouseEvent *event) override {
            if (std::exchange(pressed_, false)) QMenu::mouseReleaseEvent(event);
        }

    private:
        // Qt lays a menu out over the whole screen, so the taskbar can cover its last items.
        void keepAboveTaskbar() {
            const QRect area = screen()->availableGeometry();
            move(qMax(area.left(), qMin(x(), area.right() + 1 - width())), qMax(area.top(), qMin(y(), area.bottom() + 1 - height())));
            QTimer::singleShot(0, this, &QWidget::raise);
        }

        bool pressed_ = false;
#endif
    };
}
#include "include/ui/utils/UiMode.h"

#include "include/ui/group/dialog_edit_group.h"
#include "include/ui/utils/NativeFileDialog.h"

#ifdef Q_OS_LINUX
#include <QDBusInterface>
#include <QDBusReply>
#endif

#include <QClipboard>
#include <QLabel>
#include <QScrollArea>
#include <QScrollBar>
#include <QDesktopServices>
#include <QTimer>
#include <QMessageBox>
#include <QDir>
#include <QFileDialog>
#include <array>
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/utils/PaneMask.h"
#include <QStackedWidget>
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
#include <QStyleHints>
#endif
#include "include/ui/utils/ThemedIcon.hpp"
#include <QToolButton>
#include <QTextBrowser>
#include <include/global/HTTPRequestHelper.hpp>
#include "include/global/DeviceDetailsHelper.hpp"

MainWindow *UI_InitMainWindow() {
    auto *window = new MainWindow;
    mainwindow = window;
    return window;
}

static bool themeUsesDarkLog(const QString &theme) {
    if (NewStyle::isTheme(theme)) return !NewStyle::light();
    if (const auto *look = themeManager()->look()) return look->dark;
    const auto lower = ThemeManager::NormalizeTheme(theme).toLower();
    if (lower.contains("vista") || lower.contains("flatgray") || lower.contains("lightblue") || lower.contains("softpink")) {
        return false;
    }
    if (lower.contains("qdarkstyle") || lower.contains("blacksoft")) {
        return true;
    }
    return isDarkMode();
}

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent), ui(new Ui::MainWindow) {
    mainwindow = this;
    auto *host = Engine::host();
    connect(host->stats(), &Engine::StatsService::trafficLinesChanged, this, &MainWindow::set_traffic_lines);
    connect(host->stats(), &Engine::StatsService::trafficSampled, this, [this](const Stats::TrafficSample &s) {
        // An idle tick carries no status, and refresh_status("") would redo the whole status bar every second.
        if (s.coreRunning) refresh_status(s.status);
        add_traffic_point(s.monoMs, s.coreRunning, s.values, s.proxyDown, s.proxyUp, s.directDown, s.directUp);
        if (!s.creditedIds.isEmpty()) refresh_proxy_list(s.creditedIds);
    });
    connect(host->stats(), &Engine::StatsService::trafficStopped, this, [this] { refresh_status("STOP"); });
    connect(host->stats(), &Engine::StatsService::connectionsUpdated, this, &MainWindow::UpdateConnectionList);
    connect(host->connection(), &Engine::ConnectionManager::statusChanged, this, [this] { refresh_status(); });
    connect(host->connection(), &Engine::ConnectionManager::busyChanged, this, &MainWindow::refresh_startstop_button);
    connect(host->connection(), &Engine::ConnectionManager::busyChanged, this, [this] {
        profilesTableModel->setPendingProfileId(connection()->pendingProfileId());
    });
    connect(host->connection(), &Engine::ConnectionManager::startDispatching, this, [this](quint64, int profileId) {
        ui->profilesTableView->motion()->startDispatched(profileId);
    }, Qt::DirectConnection);
    connect(host->connection(), &Engine::ConnectionManager::profileRowsChanged, this, [this](const QList<int> &ids) { refresh_proxy_list(ids); });
    connect(host->connection(), &Engine::ConnectionManager::runMarker, this, &MainWindow::addRunMarker);
    connect(host->connection(), &Engine::ConnectionManager::restartReasonsChanged, this, &MainWindow::showRestartReasons);
    connect(host->vpnAuth(), &Engine::VpnAuthController::endpointStatusChanged, this, &MainWindow::showVpnEndpointStatus);
    connect(host->vpnAuth(), &Engine::VpnAuthController::exitStateChanged, this, [this] { refresh_status(); });
    connect(host, &Engine::EngineHost::statusChanged, this, [this] { refresh_status(); });
    connect(host, &Engine::EngineHost::testResultsCleared, this, [this](const QList<int> &groupIds) {
        for (const int gid : groupIds) {
            if (auto group = Configs::dataManager->groupsRepo->GetGroup(gid)) group->clearCalculatedColumnWidth();
        }
        refresh_proxy_list();
    });
    connect(host->exitController(), &Engine::ExitController::sessionPersisting, this, [this] {
        RegisterHiddenMenuShortcuts(true);
        RegisterHotkey(true);
        saveWindowState();
    });
    connect(host->exitController(), &Engine::ExitController::coreShutDown, this, [this] {
        HideWindow(this);
        tray->hide();
    });
    setAcceptDrops(true);
    SetDialogMessageSink([=,this](MwMessage cmd, const QStringList &args) {
        runOnUiThread([=,this]
        {
            dialog_message_impl(cmd, args);
        });
    });
    MW_handle_deeplink = [=,this](const QString &url) {
        runOnUiThread([=,this]
        {
            handle_deeplink_impl(url);
        });
    };
    MW_import_files = [=,this](const QStringList &paths) {
        runOnUiThread([=,this]
        {
            importFromFiles(paths);
        });
    };

    // Menu mirrors of settings that the API can change as well.
    const auto syncSettingsMirrors = [this] {
        const auto &settings = Configs::dataManager->settingsRepo;
        const QSignalBlocker rememberBlocker(ui->actionRemember_last_proxy);
        const QSignalBlocker lanBlocker(ui->actionAllow_LAN);
        ui->actionRemember_last_proxy->setChecked(settings->remember_enable);
        ui->actionAllow_LAN->setChecked(QStringList{"::", "0.0.0.0"}.contains(settings->inbound_address));
    };

    const auto shownTabOrder = [this] {
        const auto *tabBar = ui->tabWidget->tabBar();
        QList<int> order;
        for (int i = 0; i < tabBar->count(); i++) order << tabBar->tabData(i).toInt();
        return order;
    };

    // AutoConnection, like the old runOnUiThread hop: direct for emits on the main thread, queued from workers.
    auto *engineEvents = Engine::EngineEvents::instance();
    connect(engineEvents, &Engine::EngineEvents::groupCreated, this, [this](int gid) {
        refresh_groups(gid);
        profilesTableModel->invalidateAddresses();
    });
    connect(engineEvents, &Engine::EngineEvents::subscriptionFinished, this, [this](int, bool) { refresh_proxy_list({}, true); });
    connect(engineEvents, &Engine::EngineEvents::subscriptionDiff, this, [](const QString &title, const QString &body) {
        MessageBoxScrollable(title, body);
    });
    connect(engineEvents, &Engine::EngineEvents::groupOrderChanged, this, [this](const QList<int> &groupIds) {
        if (groupIds.contains(Configs::dataManager->settingsRepo->current_group)) refresh_proxy_list({}, true);
    });
    connect(engineEvents, &Engine::EngineEvents::groupsChanged, this, [this] {
        dialog_message_impl(MwMessage::GroupsChanged, {});
    });
    connect(engineEvents, &Engine::EngineEvents::groupTabOrderChanged, this, [this, shownTabOrder] {
        // Also emitted while a tab is being dragged, which a rebuild would interrupt.
        if (shownTabOrder() != Configs::dataManager->groupsRepo->GetGroupsTabOrder()) refresh_groups();
    });
    connect(engineEvents, &Engine::EngineEvents::profilesRemoved, this, [this](const QList<int> &) {
        refresh_proxy_list({}, true, RefreshAnchor::Removal);
    });
    connect(engineEvents, &Engine::EngineEvents::profilesChanged, this, [this](const QList<int> &) { refresh_proxy_list({}, true); });
    // The title and tray tooltip name the routing profile in effect.
    connect(engineEvents, &Engine::EngineEvents::routesChanged, this, [this] { refresh_status(); });
    connect(engineEvents, &Engine::EngineEvents::nativeStage, this, [this](const QString &text) {
        nativeStageText = text == "-" ? QString() : text;
        if (connection()->connectionState() == ConnectionState::Connecting && !nativeStageText.isEmpty()) ui->label_running->setText(nativeStageText);
    });
    connect(engineEvents, &Engine::EngineEvents::settingsChanged, this, [this, syncSettingsMirrors](const QStringList &) {
        refresh_status();
        syncSettingsMirrors();
    });

    AutoRun_FixTaskIfNeeded();
    AutoRun_MigrateIfNeeded();

    UrlScheme_RegisterIfNeeded();

    bool isNum;
    Configs::dataManager->settingsRepo->theme.toInt(&isNum);
    if (isNum) {
        Configs::dataManager->settingsRepo->theme = "System";
    }
    // The Pastel test themes of a dev build became one palette of the Rawline screen.
    if (Configs::dataManager->settingsRepo->theme.startsWith(QStringLiteral("Mikan"))) {
        Configs::dataManager->settingsRepo->theme = QString::fromLatin1(NewStyle::PastelTheme);
        Configs::dataManager->settingsRepo->Save();
    }
    themeManager()->ApplyTheme(Configs::dataManager->settingsRepo->theme);
    ui->setupUi(this);

    ui->stats_widget->setAutoFillBackground(false);
    for (auto *tabs : {ui->tabWidget, ui->stats_widget}) {
        auto *stack = tabs->findChild<QStackedWidget *>(QString(), Qt::FindDirectChildrenOnly);
        if (!stack) continue;
        auto *mask = new PaneMask(stack, themeManager()->paneCornerRadius());
        connect(themeManager(), &ThemeManager::themeChanged, mask, [mask] {
            mask->setRadius(themeManager()->paneCornerRadius());
        });
    }

    setupCommandPalette();
    setActionsData();
    loadShortcuts();

    if (!Configs::dataManager->settingsRepo->mainWindowGeometry.isEmpty()) {
        auto geo = DecodeB64IfValid(Configs::dataManager->settingsRepo->mainWindowGeometry);
        this->restoreGeometry(geo);
    }

    ui->splitter->restoreState(DecodeB64IfValid(Configs::dataManager->settingsRepo->splitter_state));
    setLogHighlighter(themeUsesDarkLog(Configs::dataManager->settingsRepo->theme));
    setupLogView();
    setupThemedIcons();
    updateLogFilterFields();
    runOnThread([=, this] {
        log_process_loop();
    }, LogThread);

#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    connect(qApp->styleHints(), &QStyleHints::colorSchemeChanged, this, [=,this](const Qt::ColorScheme& scheme) {
        // Windows re-sends its settings on many actions (system proxy, a new TUN adapter); a full restyle on each
        // made the whole interface blink. Only a real change, and only for a theme that follows the system, restyles.
        // Seeded with the scheme at startup, so the first repeated signal is already ignored.
        static Qt::ColorScheme last = qApp->styleHints()->colorScheme();
        if (scheme == last) return;
        last = scheme;
        const auto theme = Configs::dataManager->settingsRepo->theme;
        if (!themeManager()->FollowsSystemColorScheme(theme)) return;
        themeManager()->ApplyTheme(theme, true);
        setLogHighlighter(themeUsesDarkLog(theme));
    });
#endif

    connect(themeManager(), &ThemeManager::themeChanged, this, [=,this](const QString& theme){
        applyInterfaceStyle(true);
        setLogHighlighter(themeUsesDarkLog(theme));
        applyLogBrowserFont();
        scheduleProxyListRefresh();
    });
    SetUserLogSink([=,this](const QString &log) {
        append_log(log);
        Logging::WriteUserLog(log);
    });
    Configs_network::NetworkRequestHelper::SetDownloadProgressSink([this](const DownloadProgressReport &report, bool show) {
        setDownloadReport(report, show);
        // Progress updates are throttled; the final one must land.
        UpdateDataView(!show);
    });

    if (!Configs::dataManager->settingsRepo->font.isEmpty()) {
        auto font = qApp->font();
        font.setFamily(Configs::dataManager->settingsRepo->font);
        qApp->setFont(font);
    }
    if (Configs::dataManager->settingsRepo->font_size != 0) {
        auto font = qApp->font();
        font.setPointSize(Configs::dataManager->settingsRepo->font_size);
        qApp->setFont(font);
    }

    parallelCoreCallPool->setMaxThreadCount(10);
    ui->menu_start->setShortcuts({QKeySequence(Qt::Key_Return), QKeySequence(Qt::Key_Enter)});
    connect(ui->menu_start, &QAction::triggered, this, [=,this]() { profile_start(); });
    connect(ui->menu_stop, &QAction::triggered, this, [=,this]() { profile_stop(false, false, true); });
    connect(ui->toolButton_startstop, &QAbstractButton::clicked, this, [=,this]() {
        if (connection()->connectionState() == ConnectionState::Connecting || runningSnapshot() != nullptr) profile_stop(false, false, true);
        else profile_start();
    });
    ui->toolButton_startstop->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(ui->toolButton_startstop, &QWidget::customContextMenuRequested, this, [this] { show_startstop_menu(); });
    connect(ui->tabWidget->tabBar(), &QTabBar::tabMoved, this, [=,this](int from, int to) {
        Engine::GroupService::Reorder(shownTabOrder());
        on_tabWidget_currentChanged(ui->tabWidget->tabBar()->currentIndex());
    });
    // Carries profile names and the exit lookup service's answer; as AutoText a tag on the first line renders it all as HTML.
    ui->label_running->setTextFormat(Qt::PlainText);
    ui->label_running->installEventFilter(this);
    ui->label_inbound->installEventFilter(this);
    ui->splitter->installEventFilter(this);
    // Never from a mouse-press filter: off Windows Qt synthesizes the context-menu event after the press (#1642).
    ui->tabWidget->setContextMenuPolicy(Qt::CustomContextMenu);
    ui->tabWidget->tabBar()->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(ui->tabWidget->tabBar(), &QWidget::customContextMenuRequested, this,
            [this](const QPoint& pos) { show_group_tab_menu(pos); });
    auto btnFilter = new QToolButton(this);
    btnFilter->setIcon(ThemedIcon(QStringLiteral("funnel")));
    btnFilter->setToolTip(QString("%1\n%2").arg(tr("Enable Filter"), QKeySequence(QKeySequence::Find).toString(QKeySequence::NativeText)));
    btnFilter->setShortcut(QKeySequence::Find);
    btnFilter->setCheckable(true);
    // Sits inside the tab strip: an ignored right-click here would propagate to the group menu.
    btnFilter->setContextMenuPolicy(Qt::PreventContextMenu);
    connect(btnFilter, &QToolButton::toggled, static_cast<ProfilesTableFilterHeader*>(ui->profilesTableView->horizontalHeader()), &ProfilesTableFilterHeader::setFiltersVisible);
    connect(static_cast<ProfilesTableFilterHeader*>(ui->profilesTableView->horizontalHeader()), &ProfilesTableFilterHeader::closeRequested,
            btnFilter, [btnFilter] { btnFilter->setChecked(false); });
    profileFilterButton = btnFilter;
    ui->tabWidget->setCornerWidget(btnFilter, Qt::TopRightCorner);
    // A direct QSplitter child is automatically inserted as another splitter pane.
    // Keep this passive overlay outside the splitter's managed children.
    seasonalDecoration = installSeasonalDecoration(ui->centralwidget, ui->horizontalLayout_2, ui->tabWidget->tabBar(), btnFilter);
    seasonalDecoration->setDecoration(Configs::dataManager->settingsRepo->seasonal_decoration);
    RegisterHotkey(false);
    auto last_size = Configs::dataManager->settingsRepo->mw_size.split("x");
    if (last_size.length() == 2) {
        auto w = last_size[0].toInt();
        auto h = last_size[1].toInt();
        if (w > 0 && h > 0) {
            resize(w, h);
        }
    }

    if (auto iconsDir = QDir("icons"); !iconsDir.exists()) {
        QDir().mkdir("icons") ? qDebug("created icons dir") : qDebug("Failed to create icons dir");
    }

    ui->toolButton_program->setMenu(ui->menu_program);
    ui->toolButton_preferences->setMenu(ui->menu_preferences);
    ui->toolButton_routing->setMenu(ui->menuRouting_Menu);
    ui->menuRouting_Menu->installEventFilter(this);
    ui->toolButton_testing->setMenu(ui->menuTesting);
    ui->toolButton_tools->setMenu(ui->menuTools);
    ui->menuTools->addSeparator();
    auto restoreDefaults = ui->menuTools->addAction(tr("Восстановить настройки по умолчанию"));
    connect(restoreDefaults, &QAction::triggered, this, [this] {
        DialogBasicSettings::RestoreDefaultsWithConfirmation(this);
    });
    ui->toolButton_program->installEventFilter(this);

    ui->tabWidget->setMinimumHeight(100);
    ui->stats_widget->setMinimumHeight(100);
    setMinimumHeight(qMax(minimumHeight(), 360));
    designMinimumSize = minimumSize();
    ui->checkBox_VPN->setProperty("lookMode", static_cast<int>(ThroneLook::Mode::Tun));
    ui->checkBox_SystemProxy->setProperty("lookMode", static_cast<int>(ThroneLook::Mode::SystemProxy));
    for (int i = 0; i < 3; ++i) m_statusStretch[i] = ui->horizontalLayout->stretch(ui->horizontalLayout->indexOf(std::array<QWidget *, 3>{ui->label_running, ui->label_inbound, ui->label_speed}[i]));
    applyThemeLayout();
    applyTopBarMetrics();

    ui->menubar->setVisible(false);
    connect(ui->actionRuntime_Stats, &QAction::triggered, this, [=, this]() {
        ui->stats_widget->setCurrentWidget(ui->runtime_tab);
        if (ui->splitter->sizes().value(1) < ui->stats_widget->tabBar()->sizeHint().height()) {
            const auto height = ui->splitter->size().height();
            ui->splitter->setSizes({height / 2, height / 2});
        }
    });
    ui->actionTraffic_Stats->setVisible(!Configs::dataManager->settingsRepo->disable_traffic_aggregation);
    connect(ui->actionTraffic_Stats, &QAction::triggered, this, [=, this]() {
        USE_DIALOG(DialogTrafficStats)
    });
    ui->actionAuto_Selector->setVisible(false);
    connect(ui->actionAuto_Selector, &QAction::triggered, this, [=,this]() {
        if (m_autoSelectorDialog == nullptr) {
            m_autoSelectorDialog = new DialogAutoSelector();
            connect(this, &QObject::destroyed, m_autoSelectorDialog, &QObject::deleteLater);
            connect(m_autoSelectorDialog, &QDialog::finished, this, [this] {
                m_autoSelectorDialog->deleteLater();
                m_autoSelectorDialog = nullptr;
            });
        }
        m_autoSelectorDialog->refresh();
        m_autoSelectorDialog->show();
        m_autoSelectorDialog->raise();
        m_autoSelectorDialog->activateWindow();
    });
    connect(ui->actionCheck_For_Update, &QAction::triggered, this, [=,this] { runOnNewThread([=,this] { CheckUpdate(false); }); });
    QTimer::singleShot(4000, this, [this] { maybeCheckUpdateSilent(); });
    connect(ui->actionAbout, &QAction::triggered, this, [this] { ShowAboutBox(this); });
    connect(ui->actionUpdate_Rule_Sets, &QAction::triggered, this, [] {
        Engine::AssetUpdates::UpdateRuleSets([](const Engine::AssetUpdates::RuleSetResult &result) {
            if (!result.coreReachable) {
                MessageBoxWarning(tr("Update Rule-Sets"), result.error);
                return;
            }
            QStringList problems = result.failures;
            if (!result.error.isEmpty()) problems.prepend(result.error);
            const auto summary = tr("%n remote rule-set(s) refreshed", nullptr, result.updated);
            if (!problems.isEmpty()) {
                MessageBoxWarning(tr("Update Rule-Sets"), summary + "\n\n" + problems.join("\n"));
            } else {
                MessageBoxInfo(tr("Update Rule-Sets"), summary);
            }
        });
    });
    // Checking releases also supports manual installation (AppData/macOS),
    // so it must not depend on the presence or name of an updater executable.
    ui->actionCheck_For_Update->setEnabled(!QStringLiteral(RAWLINE_REPOSITORY).isEmpty());

    setupConnectionList();
    ui->stats_widget->tabBar()->setCurrentIndex(Configs::dataManager->settingsRepo->stats_tab);
    connect(ui->stats_widget->tabBar(), &QTabBar::currentChanged, this, [=,this](int index)
    {
        Configs::dataManager->settingsRepo->stats_tab = ui->stats_widget->tabBar()->currentIndex();
        syncConnectionViewState();
    });
    syncConnectionViewState();

    setupTrafficGraph();

    runtimeStatsWidget = new RuntimeStatsWidget(this);
    connect(runtimeStatsWidget, &RuntimeStatsWidget::runningProfileRequested, this, [this] { show_running_profile(); });
    auto* runtimeScroll = new QScrollArea(this);
    runtimeScroll->setFrameShape(QFrame::NoFrame);
    runtimeScroll->setWidgetResizable(true);
    runtimeScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    ui->runtime_tab->layout()->setContentsMargins(0, 0, 0, 6);
    for (auto *label : runtimeStatsWidget->findChildren<QLabel *>()) label->setWordWrap(true);
    runtimeScroll->setWidget(runtimeStatsWidget);
    runtimeStatsWidget->fitToViewport(runtimeScroll->viewport());
    ui->runtime_tab->layout()->addWidget(runtimeScroll);

    profilesTableModel = new ProfilesTableModel(this);
    // A profile fed by an IP list shows the list's first entry, which any list change can move.
    const auto refreshEffectiveAddresses = [this] {
        profilesTableModel->invalidateAddresses();
    };
    connect(Scanner::IpListUpdater::instance(), &Scanner::IpListUpdater::listsChanged, this, refreshEffectiveAddresses,
            Qt::QueuedConnection);
    connect(Scanner::IpListUpdater::instance(), &Scanner::IpListUpdater::listUpdated, this, refreshEffectiveAddresses,
            Qt::QueuedConnection);
    profilesFilterModel = new ProfilesFilterProxyModel(this);
    profilesFilterModel->setSourceModel(profilesTableModel);
    ui->profilesTableView->setModel(profilesFilterModel);
    auto *testResults = new TestResultDelegate(ui->profilesTableView);
    for (const int column : {ProfilesTableModel::ColLatency, ProfilesTableModel::ColExitIP, ProfilesTableModel::ColSpeed})
        ui->profilesTableView->setItemDelegateForColumn(column, testResults);
    connect(ui->profilesTableView->selectionModel(), &QItemSelectionModel::selectionChanged, this,
            [this] { refresh_startstop_button(); });
    ui->profilesTableView->rowsSwapped = [this](int row1, int row2)
    {
        // A drop position in a filtered list says nothing about the group's real order.
        if (profilesFilterModel->hasActiveFilter()) return;
        if (row1 == row2) return;
        auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        // A hand-placed row is a manual order, which a kept sort would undo.
        group->SetSort({});
        refresh_sort_indicator();
        group->EmplaceProfile(row1, row2);
        profilesTableModel->emplaceProfiles(row1, row2);
        Configs::dataManager->groupsRepo->Save(group);
    };
    connect(ui->profilesTableView->horizontalHeader(), &QHeaderView::sectionClicked, this, [this](int logicalIndex) {
        const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        const auto method = ProfilesTableModel::sortOfColumn(logicalIndex);
        if (group == nullptr || method == GroupSortMethod::Raw) return;
        // The fastest first; everything else starts ascending.
        GroupSortAction action{method, logicalIndex == ProfilesTableModel::ColSpeed};
        if (ProfilesTableModel::columnOfSort(*group) == logicalIndex) action.descending = !group->sort.descending;
        else if (logicalIndex == ProfilesTableModel::ColExitIP) group->test_sort_by = Configs::testBy::ipOut;
        else if (logicalIndex == ProfilesTableModel::ColSpeed) group->test_sort_by = Configs::testBy::dlSpeed;
        sortCurrentGroup(action);
    });
    connect(static_cast<ProfilesTableFilterHeader *>(ui->profilesTableView->horizontalHeader()),
            &ProfilesTableFilterHeader::widthsEdited, this, [this] {
        auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        auto *profileHeader = static_cast<ProfilesTableFilterHeader *>(ui->profilesTableView->horizontalHeader());
        if (m_adjustingColumns || profileHeader->adjustingWidths() || Configs::dataManager->settingsRepo->refreshing_group || group == nullptr) return;
        const auto savedWidths = group->column_width.isEmpty() ? group->calculated_column_width : group->column_width;
        group->column_width.clear();
        for (int i = 0; i < profileHeader->count(); i++) {
            // A hidden section reads 0; the width it gets back once shown is the one it would have had.
            group->column_width.push_back(profileHeader->isSectionHidden(i) ? savedWidths.value(i, 0) : profileHeader->sectionSize(i));
        }
        Configs::dataManager->groupsRepo->Save(Configs::dataManager->groupsRepo->CurrentGroup());
    });
    ui->profilesTableView->horizontalHeader()->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(ui->profilesTableView->horizontalHeader(), &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        auto* header = ui->profilesTableView->horizontalHeader();
        int columnIndex = header->logicalIndexAt(pos);
        auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        if (group == nullptr) return;
        // The column-widths action carries its shortcut id as data, so it must never be read as a sort key.
        auto execHeaderMenu = [&](QMenu& menu) -> QAction* {
            QAction *runTest = nullptr, *serviceCheck = nullptr;
            const bool testColumn = columnIndex == ProfilesTableModel::ColLatency || columnIndex == ProfilesTableModel::ColExitIP
                                    || columnIndex == ProfilesTableModel::ColSpeed;
            if (testColumn) {
                if (!menu.isEmpty()) menu.addSeparator();
                runTest = menu.addAction(columnIndex == ProfilesTableModel::ColLatency  ? tr("Test latency")
                                         : columnIndex == ProfilesTableModel::ColExitIP ? tr("Test exit IP")
                                                                                        : tr("Test speed"));
                runTest->setEnabled(!tests()->isRunning() && !group->Profiles().isEmpty());
                if (columnIndex == ProfilesTableModel::ColExitIP && group->show_services) {
                    serviceCheck = menu.addAction(tr("Service check"));
                    serviceCheck->setEnabled(runTest->isEnabled());
                }
            }
            if (!menu.isEmpty()) menu.addSeparator();
            QAction* stopSorting = group->KeepsSorted() ? menu.addAction(tr("Stop Sorting")) : nullptr;
            menu.addAction(ui->actionRefresh_Column_Widths);
            auto* reorderColumns = menu.addAction(tr("Reorder columns"));
            menu.addSeparator();
            menu.addAction(tr("Show:"))->setEnabled(false);
            std::array<QAction *, ProfilesTableModel::ColumnCount> visibilityActions{};
            for (int visual = 0; visual < ProfilesTableModel::ColumnCount; ++visual) {
                const int column = header->logicalIndex(visual);
                if (column < 0) continue;
                auto *action = menu.addAction(profilesTableModel->headerData(column, Qt::Horizontal).toString());
                action->setCheckable(true);
                action->setChecked(group->visible_columns & (1 << column));
                // With no name left there is nothing to tell the rows apart by, and no header to bring it back from.
                action->setEnabled(column != ProfilesTableModel::ColName);
                visibilityActions[column] = action;
            }
            auto* chosen = menu.exec(header->mapToGlobal(pos));
            if (chosen == nullptr) return nullptr;
            for (int column = 0; column < ProfilesTableModel::ColumnCount; ++column) {
                if (chosen != visibilityActions[column]) continue;
                if (chosen->isChecked()) group->visible_columns |= 1 << column;
                else group->visible_columns &= ~(1 << column);
                // The one-line result of the other interface leaves out the same parts.
                if (column == ProfilesTableModel::ColExitIP || column == ProfilesTableModel::ColSpeed) {
                    const bool ip = group->visible_columns & (1 << ProfilesTableModel::ColExitIP);
                    const bool speed = group->visible_columns & (1 << ProfilesTableModel::ColSpeed);
                    group->test_items_to_show = ip && speed ? Configs::testShowItems::all : ip ? Configs::testShowItems::ipOnly
                                                : speed ? Configs::testShowItems::speedOnly : Configs::testShowItems::none;
                }
                group->column_width.clear();
                group->clearCalculatedColumnWidth();
                Configs::dataManager->groupsRepo->Save(group);
                refresh_proxy_list_column_size();
                return nullptr;
            }
            if (chosen == runTest) {
                const auto profileIds = group->Profiles();
                if (columnIndex == ProfilesTableModel::ColLatency) tests()->runUrlTests(profileIds);
                else if (columnIndex == ProfilesTableModel::ColExitIP) tests()->runIpTests(profileIds);
                else tests()->runSpeedTests(profileIds);
                return nullptr;
            }
            if (chosen == serviceCheck) {
                ui->actionService_Check_Group->trigger();
                return nullptr;
            }
            if (chosen == stopSorting) {
                stopSortingCurrentGroup();
                return nullptr;
            }
            if (chosen == reorderColumns) {
                editProfileColumnOrder();
                return nullptr;
            }
            return chosen == ui->actionRefresh_Column_Widths ? nullptr : chosen;
        };
        // Picking a key keeps the direction of a sort already on this column.
        const int previousSortColumn = ProfilesTableModel::columnOfSort(*group);
        const auto sortColumn = [this, group, previousSortColumn](int column, bool descendingByDefault) {
            GroupSortAction action{ProfilesTableModel::sortOfColumn(column), descendingByDefault};
            if (previousSortColumn == column) action.descending = group->sort.descending;
            sortCurrentGroup(action);
        };
        if (columnIndex == ProfilesTableModel::ColType && Configs::dataManager->settingsRepo->show_config_security) {
            QMenu menu(this);
            auto* sortByLabel = menu.addAction(tr("Sort By:"));
            sortByLabel->setEnabled(false);

            struct TypeSortOption { Configs::typeBy value; QString label; };
            const QList<TypeSortOption> options = {
                { Configs::typeBy::byType, tr("Type") },
                { Configs::typeBy::bySecurity, tr("Security") },
            };
            for (const auto& opt : options) {
                auto* act = menu.addAction(opt.label);
                act->setData(static_cast<int>(opt.value));
                act->setCheckable(true);
                act->setChecked(group->type_sort_by == opt.value);
            }

            auto* chosen = execHeaderMenu(menu);
            if (chosen == nullptr || !chosen->data().isValid()) return;

            group->type_sort_by = static_cast<Configs::typeBy>(chosen->data().toInt());
            sortColumn(ProfilesTableModel::ColType, false);
            return;
        }
        if (columnIndex == ProfilesTableModel::ColExitIP) {
            QMenu menu(this);
            menu.addAction(tr("Include:"))->setEnabled(false);
            auto *actionShowServices = menu.addAction(tr("Services"));
            actionShowServices->setCheckable(true);
            actionShowServices->setChecked(group->show_services);
            if (execHeaderMenu(menu) != actionShowServices) return;
            group->show_services = actionShowServices->isChecked();
            Configs::dataManager->groupsRepo->Save(group);
            group->clearCalculatedColumnWidth();
            refresh_proxy_list();
            return;
        }
        if (columnIndex == ProfilesTableModel::ColSpeed) {
            QMenu menu(this);
            menu.addAction(tr("Sort By:"))->setEnabled(false);

            struct SortOption { int value; QString label; };
            QList<SortOption> options = {
                { static_cast<int>(Configs::testBy::dlSpeed), tr("Download Speed") },
                { static_cast<int>(Configs::testBy::ulSpeed), tr("Upload Speed") }
            };
            for (const auto& opt : options) {
                auto* act = menu.addAction(opt.label);
                act->setData(opt.value);
                act->setCheckable(true);
                act->setChecked(previousSortColumn == ProfilesTableModel::ColSpeed && static_cast<int>(group->test_sort_by) == opt.value);
            }

            auto* chosen = execHeaderMenu(menu);
            if (chosen == nullptr || !chosen->data().isValid()) return;

            group->test_sort_by = static_cast<Configs::testBy>(chosen->data().toInt());
            sortColumn(ProfilesTableModel::ColSpeed, true);
            return;
        }
        if (columnIndex == ProfilesTableModel::ColTraffic) {
            QMenu menu(this);
            auto* sortByLabel = menu.addAction(tr("Sort By:"));
            sortByLabel->setEnabled(false);

            struct TrafficSortOption { int value; QString label; };
            QList<TrafficSortOption> options = {
                { 0, tr("Total") },
                { 1, tr("Downloaded") },
                { 2, tr("Uploaded") }
            };

            for (const auto& opt : options) {
                auto* act = menu.addAction(opt.label);
                act->setData(opt.value);
                act->setCheckable(true);
                act->setChecked(static_cast<int>(group->traffic_sort_by) == opt.value);
            }

            auto* chosen = execHeaderMenu(menu);
            if (chosen == nullptr || !chosen->data().isValid()) return;

            group->traffic_sort_by = static_cast<Configs::trafficBy>(chosen->data().toInt());
            sortColumn(ProfilesTableModel::ColTraffic, false);
            return;
        }
        QMenu menu(this);
        execHeaderMenu(menu);
    });
    ui->profilesTableView->verticalHeader()->setStretchLastSection(false);
    ui->profilesTableView->verticalHeader()->setDefaultSectionSize(24);
    ui->profilesTableView->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    ui->profilesTableView->setTabKeyNavigation(false);
    ui->profilesTableView->horizontalHeader()->setResizeContentsPrecision(0);

    connect(ui->profilesTableView->verticalScrollBar(), &QScrollBar::valueChanged, ui->profilesTableView, [=, this] {
        if (!ui->profilesTableView->isVisible()) return;
        refresh_proxy_list_column_size();
    });
    ui->profilesTableView->viewport()->setMouseTracking(true);
    ui->profilesTableView->viewport()->installEventFilter(this);
    ui->masterLogBrowser->viewport()->installEventFilter(this);
    ui->data_view->viewport()->installEventFilter(this);
    ui->centralwidget->installEventFilter(this);
    if (auto *space = ui->centralwidget->findChild<QWidget *>("seasonalDecorationSpace")) space->installEventFilter(this);

    auto *filterHeader = static_cast<ProfilesTableFilterHeader*>(ui->profilesTableView->horizontalHeader());
    filterHeader->setLastFilterColumn(Configs::dataManager->settingsRepo->last_filter_column);
    connect(filterHeader, &ProfilesTableFilterHeader::lastFilterColumnChanged, this, [](int column)
    {
        Configs::dataManager->settingsRepo->last_filter_column = column;
        Configs::dataManager->settingsRepo->Save();
    });
    QList<int> columnOrder;
    for (const auto &column : Configs::dataManager->settingsRepo->profile_column_order) {
        bool ok = false;
        if (const int logical = column.toInt(&ok); ok) columnOrder << logical;
    }
    // Saved when the table had five columns: Traffic was the last of them, and Exit IP and Speed follow what was Test Result.
    if (columnOrder.size() == 5 && columnOrder.contains(4)) {
        columnOrder.replace(columnOrder.indexOf(4), ProfilesTableModel::ColTraffic);
        const int at = static_cast<int>(columnOrder.indexOf(ProfilesTableModel::ColLatency)) + 1;
        columnOrder.insert(at, ProfilesTableModel::ColExitIP);
        columnOrder.insert(at + 1, ProfilesTableModel::ColSpeed);
    }
    filterHeader->setColumnOrder(columnOrder);
    connect(filterHeader, &ProfilesTableFilterHeader::columnOrderChanged, this, [filterHeader] {
        QStringList order;
        for (const int column : filterHeader->columnOrder()) order << QString::number(column);
        Configs::dataManager->settingsRepo->profile_column_order = order;
        Configs::dataManager->settingsRepo->Save();
    });

    m_filterRefreshDebounce = new QTimer(this);
    m_filterRefreshDebounce->setSingleShot(true);
    m_filterRefreshDebounce->setInterval(50);
    connect(m_filterRefreshDebounce, &QTimer::timeout, this, [this] { applyProfileFilters(); });

    connect(filterHeader, &ProfilesTableFilterHeader::typeFilterChanged, this, [this](const QString& currentText)
    {
       typeFilterString = currentText;
       m_filterRefreshDebounce->start();
    });
    connect(filterHeader, &ProfilesTableFilterHeader::addressFilterChanged, this, [this](const QString& currentText)
    {
       addressFilterString = currentText;
       m_filterRefreshDebounce->start();
    });
    connect(filterHeader, &ProfilesTableFilterHeader::nameFilterChanged, this, [this](const QString& currentText)
    {
       nameFilterString = currentText;
       m_filterRefreshDebounce->start();
    });
    connect(filterHeader, &ProfilesTableFilterHeader::testFilterChanged, this, [this](const QString& currentText)
    {
       testFilterString = currentText;
       m_filterRefreshDebounce->start();
    });
    connect(filterHeader, &ProfilesTableFilterHeader::focusTableRequested, this,
            [this](bool selectFirst) { focusProfilesTable(selectFirst); });

    // SlipNet's encrypted bundles ask for the password their owner set; Cancel leaves them out.
    Subscription::updater()->bundlePassword = [this] {
        bool ok = false;
        const auto password = QInputDialog::getText(this, QStringLiteral("SlipNet"), tr("Password of the SlipNet bundle"), QLineEdit::Password, {}, &ok);
        return ok ? password : QString();
    };
    connect(Subscription::updater(), &Subscription::GroupUpdater::asyncUpdateCallback, this, [this](int gid) {
        if (gid >= 0) updateTabToolTip(gid);
    });

    this->refresh_groups();

    tray = new TrayIcon(this);
    tray->setIcon(Icon::GetTrayIcon(Icon::TrayIconStatus::None));
    QApplication::setWindowIcon(Icon::GetTaskbarIcon(Icon::TrayIconStatus::None));
    trayMenu = new TrayMenu();
    // See-through from birth: the tray makes this menu's window when it is handed over, and a window made opaque
    // keeps black squares behind the new style's round corners. A classic theme paints it whole, so it looks the same.
    trayMenu->setObjectName(QStringLiteral("trayMenu"));
    trayMenu->setAttribute(Qt::WA_TranslucentBackground);
    trayMenu->setWindowFlag(Qt::NoDropShadowWindowHint);
    trayMenu->addAction(ui->actionShow_window);
    trayMenu->addSeparator();

    trayConnectAction = new QAction(tr("Connect"), trayMenu);
    connect(trayConnectAction, &QAction::triggered, this, [this]() {
        if (runningSnapshot() != nullptr) profile_stop(false, false, true);
        else profile_start();
    });
    trayMenu->addAction(trayConnectAction);
    trayMenu->addSeparator();

    trayMenu->addAction(ui->actionStart_with_system);
    trayMenu->addAction(ui->actionRemember_last_proxy);
    trayMenu->addAction(ui->actionAllow_LAN);
    trayMenu->addSeparator();

    auto *actSelectServer = new QAction(tr("Select Profile"), trayMenu);
    connect(actSelectServer, &QAction::triggered, this, [this]() { openTraySelector(false); });
    trayMenu->addAction(actSelectServer);
    auto *actSelectRouting = new QAction(tr("Select Routing"), trayMenu);
    connect(actSelectRouting, &QAction::triggered, this, [this]() { openTraySelector(true); });
    trayMenu->addAction(actSelectRouting);
    auto *actOtpCodes = new QAction(tr("OTP Codes"), trayMenu);
    connect(actOtpCodes, &QAction::triggered, this, [this]() { openTrayOtpCodes(); });
    UiMode::MarkAdvanced(actOtpCodes);
    trayMenu->addAction(actOtpCodes);
    // MacOS cannot reuse menus across different parents properly
    if (getOS() == Darwin) {
        auto* traySpmodeMenu = new QMenu(ui->menu_spmode->title(), trayMenu);
        traySpmodeMenu->addAction(ui->menu_spmode_system_proxy);
        traySpmodeMenu->addAction(ui->menu_spmode_vpn);
        connect(traySpmodeMenu, &QMenu::aboutToShow, this, [=,this]() {
            ui->menu_spmode_disabled->setChecked(!(Configs::dataManager->settingsRepo->spmode_system_proxy || Configs::dataManager->settingsRepo->spmode_vpn));
            ui->menu_spmode_system_proxy->setChecked(Configs::dataManager->settingsRepo->spmode_system_proxy);
            ui->menu_spmode_vpn->setChecked(Configs::dataManager->settingsRepo->spmode_vpn);
        });
        trayMenu->addMenu(traySpmodeMenu);
    } else {
        trayMenu->addMenu(ui->menu_spmode);
    }
    trayMenu->addSeparator();

    trayMenu->addAction(ui->actionRestart_Proxy);
    trayMenu->addAction(ui->actionRestart_Program);
    trayMenu->addAction(ui->menu_exit);
    tray->setVisible(!Configs::dataManager->settingsRepo->disable_tray);
#ifdef Q_OS_WIN
    // Shown by Rawline itself: a menu handed to the Windows tray gets an opaque window, black behind round corners.
    connect(tray, &TrayIcon::activated, qApp, [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::Context) {
            trayMenu->popup(QCursor::pos());
            trayMenu->activateWindow();
        }
    });
#else
    // macOS and the Linux trays draw the menu themselves and need it handed over.
    tray->setContextMenu(trayMenu);
#endif
    connect(tray, &TrayIcon::activated, qApp, [=, this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::Trigger && getOS() != Darwin) {
            trayClickEvent();
        }
    });
    connect(tray, &TrayIcon::dockIconClicked, this, [=,this] { ActivateWindow(this); });

    syncSettingsMirrors();
    ui->actionStart_with_system->setChecked(AutoRun_IsEnabled());

    connect(ui->actionHide_window, &QAction::triggered, this, [=, this](){ HideWindow(this); });
    connect(ui->menu_open_config_folder, &QAction::triggered, this, [=,this] { QDesktopServices::openUrl(QUrl::fromLocalFile(QDir::currentPath())); });
    connect(ui->menu_open_dashboard, &QAction::triggered, this, [=,this] { OpenDashboard(); });
    connect(ui->actionRestart_Proxy, &QAction::triggered, this, [=,this] { connection()->restartCore(); });
    connect(ui->actionRestart_Program, &QAction::triggered, this, [=,this] { MW_dialog_message(MwMessage::RestartProgram, {}); });
    connect(ui->actionShow_window, &QAction::triggered, this, [=,this] { ActivateWindow(this); });
    connect(ui->actionRemember_last_proxy, &QAction::triggered, this, [=,this](bool checked) {
        Configs::dataManager->settingsRepo->remember_enable = checked;
        ui->actionRemember_last_proxy->setChecked(checked);
        Configs::dataManager->settingsRepo->Save();
    });
    connect(ui->actionStart_with_system, &QAction::triggered, this, [=,this](bool checked) {
        if (QString error; !AutoRun_SetEnabled(checked, &error)) {
            MessageBoxWarning(tr("Start with system"), tr("Could not update the autostart entry:") + "\n" + error);
        }
        ui->actionStart_with_system->setChecked(AutoRun_IsEnabled());
    });
    connect(ui->actionAllow_LAN, &QAction::triggered, this, [=,this](bool checked) {
        Configs::dataManager->settingsRepo->inbound_address = checked ? "::" : "127.0.0.1";
        ui->actionAllow_LAN->setChecked(checked);
        MW_dialog_message(MwMessage::UpdateSettings, {});
    });
    auto *actionShareVpnQr = new QAction(RuText("Раздать VPN на устройство (QR)"), this);
    ui->menu_program->insertAction(ui->actionCheck_For_Update, actionShareVpnQr);
    trayMenu->addAction(actionShareVpnQr);
    connect(actionShareVpnQr, &QAction::triggered, this, [this] {
        auto *settings = Configs::dataManager->settingsRepo.get();
        if (!LocalNetwork::LanInboundEnabled() || !LocalNetwork::LanInboundIsWildcard() || settings->random_inbound_port) {
            settings->inbound_address = "::";
            settings->disable_mixed_inbound = false;
            // The other device keeps the address it scanned.
            settings->random_inbound_port = false;
            if (!settings->inbound_auth && settings->inbound_user.trimmed().isEmpty() && settings->inbound_pass.isEmpty()) {
                const auto rnd = QUuid::createUuid().toString(QUuid::Id128);
                settings->inbound_user = "rawline-" + rnd.left(6);
                settings->inbound_pass = rnd.mid(6, 16);
                settings->inbound_auth = true;
            }
            ui->actionAllow_LAN->setChecked(true);
            settings->Save();
            MW_dialog_message(MwMessage::UpdateSettings, {});
            // The running server opens its port to the network only when it starts anew.
            if (const auto running = runningSnapshot()) connection()->start(StartRequest{running->id});
        }
        QString lan = LocalNetwork::LanAddress();
        if (lan.startsWith('[')) lan = lan.mid(1, lan.size() - 2);
        if (lan.isEmpty()) {
            MessageBoxWarning(RuText("Раздать VPN (QR)"), RuText("Не найден локальный IP-адрес в сети Wi-Fi или Ethernet."));
            return;
        }
        QString creds;
        if (settings->inbound_auth && (!settings->inbound_user.trimmed().isEmpty() || !settings->inbound_pass.isEmpty())) {
            creds = QString::fromLatin1(QUrl::toPercentEncoding(settings->inbound_user.trimmed())) + ":" +
                    QString::fromLatin1(QUrl::toPercentEncoding(settings->inbound_pass)) + "@";
        }
        const QString host = lan.contains(':') ? "[" + lan + "]" : lan;
        const QString label = QString::fromLatin1(QUrl::toPercentEncoding(QHostInfo::localHostName().isEmpty() ? QStringLiteral("Rawline") : QHostInfo::localHostName()));
        const QString link = QString("socks5://%1%2:%3#%4").arg(creds, host).arg(settings->inbound_socks_port).arg(label);
        QDialog dlg(this);
        dlg.setWindowTitle(RuText("Раздать VPN на устройство (QR)"));
        auto *lay = new QVBoxLayout(&dlg);
        auto *hint = new QLabel(RuText("Отсканируйте QR-код в Rawline на телефоне или другом ПК в этой же локальной сети."), &dlg);
        hint->setWordWrap(true);
        lay->addWidget(hint);
        if (runningSnapshot() == nullptr) {
            auto *stopped = new QLabel(RuText("Сейчас VPN выключен. Запустите сервер, иначе устройство не подключится."), &dlg);
            stopped->setWordWrap(true);
            lay->addWidget(stopped);
        }
        lay->addWidget(ShareBlocks::Qr(&dlg, QString("SOCKS5 · %1:%2").arg(lan).arg(settings->inbound_socks_port), link));
        lay->addWidget(ShareBlocks::Text(&dlg, RuText("Ссылка для подключения"), link, true));
#ifdef Q_OS_WIN
        auto *firewall = new QLabel(RuText("Если устройство не подключается, разрешите RawlineCore в брандмауэре Windows."), &dlg);
        firewall->setWordWrap(true);
        lay->addWidget(firewall);
#endif
        auto *autoOff = new QCheckBox(RuText("Выключать без устройств: через 10 минут, если никто не подключён"), &dlg);
        autoOff->setChecked(settings->lan_sharing_auto_off);
        connect(autoOff, &QCheckBox::toggled, &dlg, [settings](bool on) {
            settings->lan_sharing_auto_off = on;
            settings->Save();
        });
        lay->addWidget(autoOff);
        auto *btns = new QDialogButtonBox(QDialogButtonBox::Close, &dlg);
        connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
        lay->addWidget(btns);
        dlg.exec();
    });
    auto *lanIdleTimer = new QTimer(this);
    connect(lanIdleTimer, &QTimer::timeout, this, [this, lastUse = std::make_shared<qint64>(0), asking = std::make_shared<bool>(false)] {
        auto *settings = Configs::dataManager->settingsRepo.get();
        if (!settings->lan_sharing_auto_off || !LocalNetwork::LanInboundEnabled() || runningSnapshot() == nullptr) {
            *lastUse = 0;
            return;
        }
        if (*asking) return;
        *asking = true;
        QPointer<MainWindow> self(this);
        runOnNewThread([self, lastUse, asking] {
            const auto connections = API::defaultClient->QueryConnections();
            const qint64 now = QDateTime::currentMSecsSinceEpoch();
            qint64 seen = 0;
            const auto look = [&seen](const auto &list, qint64 at) {
                for (const auto &connection : list) {
                    QString host = QString::fromStdString(connection.source.value_or("")).section(':', 0, -2);
                    if (host.startsWith('[')) host = host.mid(1, host.size() - 2);
                    if (!host.isEmpty() && !LocalNetwork::IsOwnAddress(host)) seen = qMax(seen, at > 0 ? at : qint64(connection.closed_at.value_or(0)));
                }
            };
            look(connections.active, now);
            look(connections.closed, 0);
            runOnUiThread([self, lastUse, asking, now, seen] {
                *asking = false;
                if (self.isNull()) return;
                *lastUse = qMax(*lastUse == 0 ? now : *lastUse, seen);
                if (now - *lastUse < 10 * 60 * 1000) return;
                *lastUse = 0;
                auto *settings = Configs::dataManager->settingsRepo.get();
                settings->inbound_address = "127.0.0.1";
                self->ui->actionAllow_LAN->setChecked(false);
                settings->Save();
                MW_dialog_message(MwMessage::UpdateSettings, {});
                MW_show_log(RuText("Раздача VPN выключена: 10 минут никто не подключался."));
                if (const auto running = self->runningSnapshot()) self->connection()->start(StartRequest{running->id});
            });
        });
    });
    lanIdleTimer->start(60 * 1000);
    applyUiMode();
    connect(ui->checkBox_VPN, &QCheckBox::clicked, this, [=,this](bool checked) { connection()->setTun(checked); });
    connect(ui->checkBox_SystemProxy, &QCheckBox::clicked, this, [=,this](bool checked) { connection()->setSystemProxy(checked); });
    ui->checkBox_SystemProxy->installEventFilter(this);
    ui->checkBox_SystemProxy->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    const QString proxyLabel = tr("System Proxy");
    int longestProxyWord = 0;
    for (const auto &word : proxyLabel.split(' ')) longestProxyWord = qMax(longestProxyWord, ui->checkBox_SystemProxy->fontMetrics().horizontalAdvance(word));
    ui->checkBox_SystemProxy->setMinimumWidth(longestProxyWord + 28);
    connect(ui->menu_spmode, &QMenu::aboutToShow, this, [=,this]() {
        ui->menu_spmode_disabled->setChecked(!(Configs::dataManager->settingsRepo->spmode_system_proxy || Configs::dataManager->settingsRepo->spmode_vpn));
        ui->menu_spmode_system_proxy->setChecked(Configs::dataManager->settingsRepo->spmode_system_proxy);
        ui->menu_spmode_vpn->setChecked(Configs::dataManager->settingsRepo->spmode_vpn);
    });
    connect(ui->menu_spmode_system_proxy, &QAction::triggered, this, [=,this](bool checked) { connection()->setSystemProxy(checked); });
    connect(ui->menu_spmode_vpn, &QAction::triggered, this, [=,this](bool checked) { connection()->setTun(checked); });
    connect(ui->menu_spmode_disabled, &QAction::triggered, this, [=,this]() {
        connection()->setSystemProxy(false);
        connection()->setTun(false);
    });
    connect(ui->menu_qr, &QAction::triggered, this, [=,this]() { display_qr_link(false); });

    // Pinned servers lead their group in both themes; the ids live in the settings.
    auto *pinAction = new QAction(this);
    ui->menu_server->insertAction(ui->menu_server->actions().value(0), pinAction);
    connect(pinAction, &QAction::triggered, this, [=,this] {
        const auto selected = get_now_selected_list();
        auto ids = Configs::dataManager->settingsRepo->pinned_profiles.split(',', Qt::SkipEmptyParts);
        const bool pin = !std::all_of(selected.begin(), selected.end(), [&](int id) { return ids.contains(QString::number(id)); });
        for (const int id : selected) {
            ids.removeAll(QString::number(id));
            if (pin) ids.append(QString::number(id));
        }
        Configs::dataManager->settingsRepo->pinned_profiles = ids.join(',');
        Configs::dataManager->settingsRepo->Save();
        refresh_proxy_list({}, true);
    });
    ui->menu_server->setCursor(Qt::PointingHandCursor);
    connect(ui->menu_server, &QMenu::aboutToShow, this, [=,this](){
        const auto pinSelected = get_now_selected_list();
        const auto pinnedIds = Configs::dataManager->settingsRepo->pinned_profiles.split(',', Qt::SkipEmptyParts);
        pinAction->setEnabled(!pinSelected.empty());
        pinAction->setText(!pinSelected.empty() && std::all_of(pinSelected.begin(), pinSelected.end(), [&](int id) { return pinnedIds.contains(QString::number(id)); }) ? tr("Unpin") : tr("Pin"));
        if (auto selected = get_now_selected_list(); selected.empty())
        {
            ui->actionSpeedtest_Selected->setEnabled(false);
            ui->actionUrl_Test_Selected->setEnabled(false);
            ui->menu_resolve_selected->setEnabled(false);
            ui->actionResolve_Selected_Out_IP->setEnabled(false);
            ui->actionService_Check_Selected->setEnabled(false);
            ui->actionCompound_Test_Selected->setEnabled(false);
        } else
        {
            ui->actionSpeedtest_Selected->setEnabled(true);
            ui->actionUrl_Test_Selected->setEnabled(true);
            ui->menu_resolve_selected->setEnabled(true);
            ui->actionResolve_Selected_Out_IP->setEnabled(true);
            ui->actionService_Check_Selected->setEnabled(true);
            ui->actionCompound_Test_Selected->setEnabled(true);
        }
        const auto selected = get_now_selected_list();
        const auto single = selected.size() == 1 ? Configs::dataManager->profilesRepo->GetProfile(selected.first()) : nullptr;
        ui->menu_find_warp_endpoint->setVisible(single != nullptr && Configs_network::IsWarpProfile(*single));
        if (tests()->isRunning()) {
            ui->menu_server->addAction(ui->menu_stop_testing);
        } else {
            ui->menu_server->removeAction(ui->menu_stop_testing);
        }
    });

    connect(ui->menuTesting, &QMenu::aboutToShow, this, [=,this](){
        ui->actionDelete_Group->setEnabled(Configs::dataManager->groupsRepo->GetAllGroupIds().size() > 1);
        if (tests()->isRunning()) {
            ui->menuTesting->addAction(ui->menu_stop_testing);
        } else {
            ui->menuTesting->removeAction(ui->menu_stop_testing);
        }
    });

    connect(ui->menuTools, &QMenu::aboutToShow, this, [=,this](){
        ui->actionSpeedtest_Current->setEnabled(runningSnapshot() != nullptr);
    });

    connect(ui->actionAdd_New_Group, &QAction::triggered, this, [=,this]{
        auto ent = Configs::dataManager->groupsRepo->NewGroup();
        auto dialog = new DialogEditGroup(ent, this);
        int ret = dialog->exec();
        dialog->deleteLater();

        if (ret == QDialog::Accepted && Configs::dataManager->groupsRepo->AddGroup(ent)) {
            Engine::EngineEvents::GroupCreated(ent->id);
        }
    });

    connect(ui->actionEdit_Group, &QAction::triggered, this, [=,this]{
        auto ent = Configs::dataManager->groupsRepo->CurrentGroup();
        if (ent == nullptr) return;
        auto dialog = new DialogEditGroup(ent, this);
        connect(dialog, &QDialog::finished, this, [=,this] {
            if (dialog->result() == QDialog::Accepted) {
                if (Configs::dataManager->groupsRepo->Save(ent)) {
                    MW_dialog_message(MwMessage::GroupsChanged, dialog->RestartNeeded() ? QStringList{MwArg::RestartProxy} : QStringList{});
                    if (dialog->RefreshNeeded()) Subscription::updater()->RefreshGroup(ent->id, nullptr, true);
                } else {
                    MessageBoxWarning(tr("Edit current Group"), tr("This group was deleted while you were editing it."));
                }
            }
            dialog->deleteLater();
        });
        dialog->show();
    });

    connect(ui->actionDelete_Group, &QAction::triggered, this, [=,this]{
        if (Configs::dataManager->groupsRepo->GetAllGroupIds().size() <= 1) return;
        const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        if (group == nullptr) return;
        if (QMessageBox::question(this, tr("Confirmation"), tr("Remove %1?").arg(group->name)) ==
            QMessageBox::StandardButton::Yes) {
            delete_group(group->id, tr("Delete current Group"));
        }
    });

    connect(ui->actionUpdate_All_Subscriptions, &QAction::triggered, this, [=,this]{
        if (QMessageBox::question(this, tr("Confirmation"), tr("Update all subscriptions?")) == QMessageBox::StandardButton::Yes) {
            Subscription::updater()->RefreshAll();
        }
    });

    connect(ui->actionRefresh_Column_Widths, &QAction::triggered, this, [=, this] {
        auto ent = Configs::dataManager->groupsRepo->CurrentGroup();
        if (ent == nullptr) return;
        ent->column_width.clear();
        Configs::dataManager->groupsRepo->Save(ent);
        show_group(ent->id);
    });

    auto* actionAdblock = new QAction(ui->menuRouting_Menu);
    actionAdblock->setText(tr("Enable AdBlock"));
    actionAdblock->setCheckable(true);
    connect(actionAdblock, &QAction::triggered, this, [=,this](bool checked) {
        Configs::dataManager->settingsRepo->adblock_enable = checked;
        actionAdblock->setChecked(checked);
        Configs::dataManager->settingsRepo->Save();
        connection()->restartStartedProfile();
    });

    auto* actionWarp = new QAction(ui->menuRouting_Menu);
    actionWarp->setText(tr("Enable Warp"));
    actionWarp->setCheckable(true);
    actionWarp->setChecked(Configs::dataManager->settingsRepo->enable_warp);
    actionWarp->setIconText(QStringLiteral("WARP"));
    actionWarp->setObjectName("warpStatusAction");
    auto *warpStatus = new QToolButton(this);
    warpStatus->setObjectName("warpStatusButton");
    warpStatus->setDefaultAction(actionWarp);
    warpStatus->setToolButtonStyle(Qt::ToolButtonTextOnly);
    // A quick switch for the WARP exit (Routing > Enable Warp): the running profile's traffic leaves through
    // Cloudflare WARP. Without a generated WARP config it can only refuse, so it shows up once there is one.
    warpStatus->setToolTip(RuText("Весь трафик через WARP: сайты видят адрес Cloudflare. Настраивается в «Маршрутизация › WARP»."));
    warpStatus->setVisible(Configs::dataManager->settingsRepo->enable_warp || Configs::WarpReady());
    ui->horizontalLayout->insertWidget(2, warpStatus);
    ui->horizontalLayout->setStretch(0, 1);
    connect(actionWarp, &QAction::triggered, this, [=,this](bool checked) {
        if (checked && !Configs::WarpReady()) {
            actionWarp->setChecked(false);
            openWarpPage();
            MessageBoxInfo(QStringLiteral("WARP"), RuText("Сначала добавьте WARP: нажмите «Добавить WARP» на этой вкладке."));
            return;
        }
        setWarpEnabled(checked);
    });
    auto *actionWarpPage = new QAction(RuText("Настройки WARP"), ui->menuRouting_Menu);
    actionWarpPage->setObjectName(QStringLiteral("warpPageAction"));
    connect(actionWarpPage, &QAction::triggered, this, &MainWindow::openWarpPage);

    auto *actionDpiPage = new QAction(RuText("Обход DPI"), ui->menuRouting_Menu);
    actionDpiPage->setObjectName(QStringLiteral("dpiPageAction"));
    connect(actionDpiPage, &QAction::triggered, this, &MainWindow::openDpiPage);

    auto* profilesMenu = new QMenu(QObject::tr("Download Profiles"), ui->menuRouting_Menu);
    for (const QString &country : QStringList{"China", "Iran", "Russia"})
    {
        auto* action = new QAction(profilesMenu);
        action->setText(country);
        connect(action, &QAction::triggered, this, [=,this]()
        {
            runOnNewThread([=, this] {
                QString error;
                const auto list = RouteUpdate::Download("https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Profile_" + country, true, &error);
                runOnUiThread([=, this] {
                    if (!error.isEmpty()) MessageBoxWarning(QObject::tr("Download Profiles"), QObject::tr("Requesting profile error: %1").arg(error));
                    else handle_add_remote_routes(QString::fromUtf8(list));
                });
            });
        });
        profilesMenu->addAction(action);
    }

    ui->menuRouting_Menu->addAction(ui->menu_routing_settings);
    ui->menuRouting_Menu->addAction(actionAdblock);
    ui->menuRouting_Menu->addAction(actionWarp);
    ui->menuRouting_Menu->addAction(actionWarpPage);
    ui->menuRouting_Menu->addAction(actionDpiPage);
    ui->menuRouting_Menu->addMenu(profilesMenu);
    ui->menuRouting_Menu->addAction(ui->actionUpdate_Rule_Sets);
    auto* actionRuleTester = new QAction(tr("Route path lookup"), ui->menuRouting_Menu);
    connect(actionRuleTester, &QAction::triggered, this, [this] {
        const auto selected = get_now_selected_list();
        const int preferred = selected.size() == 1 ? selected.first() : -1;
        if (m_ruleTesterDialog == nullptr) {
            m_ruleTesterDialog = new DialogRuleTester(connection(), preferred, this);
            m_ruleTesterDialog->setAttribute(Qt::WA_DeleteOnClose);
        } else {
            m_ruleTesterDialog->setPreferredProfile(preferred);
        }
        ActivateWindow(m_ruleTesterDialog);
    });
    ui->menuRouting_Menu->addAction(actionRuleTester);
    ui->menuRouting_Menu->addSeparator();
    // The shown subscription's Happ / Incy routing stands above the client's profiles. Off: a click turns it back on.
    // On: it is the chosen one, a click opens its settings; a client profile picked below turns it off.
    auto* actionProviderRoute = new QAction(ui->menuRouting_Menu);
    actionProviderRoute->setCheckable(true);
    connect(actionProviderRoute, &QAction::triggered, this, [this] {
        const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        if (group == nullptr) return;
        bool fromProvider = false;
        NewHome::routeText(group, &fromProvider);
        if (fromProvider) editSubscriptionRouting(group->id);
        else chooseSubscriptionRouting(group->id);
    });
    ui->menuRouting_Menu->addAction(actionProviderRoute);

    connect(ui->menuRouting_Menu, &QMenu::aboutToShow, this, [=,this]()
    {
        actionAdblock->setChecked(Configs::dataManager->settingsRepo->adblock_enable);
        actionWarp->setChecked(Configs::dataManager->settingsRepo->enable_warp);
        ui->actionUpdate_Rule_Sets->setEnabled(runningSnapshot() != nullptr && !Engine::AssetUpdates::RuleSetUpdateRunning());

        // Kept across shows unless the profiles' ids or names changed: the command palette holds on to these actions.
        QList<QAction*> routeActions;
        for (auto* action : ui->menuRouting_Menu->actions()) {
            if (action->property("routeProfileId").isValid()) routeActions.append(action);
        }
        const auto routes = Configs::dataManager->routesRepo->GetAllRouteProfiles();
        bool changed = routes.size() != routeActions.size();
        for (int i = 0; !changed && i < routes.size(); ++i) {
            changed = routeActions[i]->data().toInt() != routes[i]->id || routeActions[i]->text() != routes[i]->name;
        }
        if (changed) {
            for (auto* action : routeActions) delete action;
            routeActions.clear();
            for (const auto& route : routes)
            {
                auto* action = new QAction(ui->menuRouting_Menu);
                action->setText(route->name);
                action->setData(route->id);
                action->setProperty("routeProfileId", route->id);
                action->setCheckable(true);
                connect(action, &QAction::triggered, this, [this, action] { chooseClientRouting(action->data().toInt()); });
                ui->menuRouting_Menu->addAction(action);
                routeActions.append(action);
            }
        }
        const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        bool fromProvider = false;
        if (group) NewHome::routeText(group, &fromProvider);
        const auto providerText = group ? NewHome::providerRouteText(group) : QString();
        actionProviderRoute->setVisible(!providerText.isEmpty());
        actionProviderRoute->setText(providerText);
        actionProviderRoute->setChecked(fromProvider);
        for (auto* action : routeActions)
            action->setChecked(!fromProvider && Configs::dataManager->settingsRepo->current_route_id == action->data().toInt());
    });
    connect(ui->actionClear_Test_Result, &QAction::triggered, this, [=, this]() { clear_test_results(get_now_selected_list()); });
    const auto stopTestsNow = [this] {
        ui->menu_stop_testing->setEnabled(false);
        tests()->stop();
        profilesTableModel->clearLatencyTestAnimations();
        dataViewHtmlGenerator_.markTestsStopping();
        UpdateDataView(true);
    };
    const auto startPing = [this](const QList<int> &ids) {
        if (profilesTableModel->hasLatencyTestAnimation(ids) || !tests()->isRunning() || !tests()->stopRequested())
            tests()->runUrlTests(ids);
    };
    connect(ui->actionUrl_Test_Selected, &QAction::triggered, this, [this, startPing]() {
        startPing(get_now_selected_list());
    });
    connect(ui->actionUrl_Test_Group, &QAction::triggered, this, [startPing]() {
        if (const auto group = Configs::dataManager->groupsRepo->CurrentGroup()) startPing(group->Profiles());
    });
    connect(ui->actionSpeedtest_Current, &QAction::triggered, this, [=,this]()
    {
        if (runningSnapshot() != nullptr)
        {
            tests()->runSpeedTests({}, true);
        }
    });
    connect(ui->actionSpeedtest_Selected, &QAction::triggered, this, [=,this]()
    {
        tests()->runSpeedTests(get_now_selected_list());
    });
    connect(ui->actionSpeedtest_Group, &QAction::triggered, this, [=,this]()
    {
        tests()->runSpeedTests(Configs::dataManager->groupsRepo->CurrentGroup()->Profiles());
    });
    connect(ui->actionResolve_Selected_Out_IP, &QAction::triggered, this, [=,this]() {
        tests()->runIpTests(get_now_selected_list());
    });
    connect(ui->actionResolve_Out_IP, &QAction::triggered, this, [=,this]() {
        tests()->runIpTests(Configs::dataManager->groupsRepo->CurrentGroup()->Profiles());
    });
    const auto startServiceChecks = [this](const QList<int>& ids) {
        if (ids.size() > Engine::TestRunner::kMaxServiceCheckProfiles) {
            MessageBoxWarning(tr("Service Check"), tr("A service check can test up to 100 profiles at a time. Select fewer profiles."));
            return;
        }
        if (ids.size() > 20
            && QMessageBox::question(this, tr("Service Check"),
                                     tr("This checks %1 profiles. Each one sends about 20 requests to the checked services. Continue?").arg(ids.size()))
                   != QMessageBox::StandardButton::Yes) {
            return;
        }
        const auto startedAt = QDateTime::currentSecsSinceEpoch();
        tests()->runServiceChecks(ids, [window = QPointer<MainWindow>(this), ids, startedAt] {
            runOnUiThread([window, ids, startedAt] {
                if (window) ServiceCheckHtml::showReport(window, ids, startedAt);
            });
        });
    };
    connect(ui->actionService_Check_Selected, &QAction::triggered, this, [this, startServiceChecks] {
        startServiceChecks(get_now_selected_list());
    });
    connect(ui->actionService_Check_Group, &QAction::triggered, this, [startServiceChecks] {
        if (const auto group = Configs::dataManager->groupsRepo->CurrentGroup()) startServiceChecks(group->Profiles());
    });
    const auto startCompoundTest = [this](const QList<int>& ids) {
        if (ids.isEmpty()) return;
        DialogCompoundTest dialog(this);
        if (dialog.exec() == QDialog::Accepted) tests()->runCompoundTests(ids, dialog.plan());
    };
    connect(ui->actionCompound_Test_Selected, &QAction::triggered, this, [this, startCompoundTest] { startCompoundTest(get_now_selected_list()); });
    connect(ui->actionCompound_Test_Group, &QAction::triggered, this, [startCompoundTest] {
        if (const auto group = Configs::dataManager->groupsRepo->CurrentGroup()) startCompoundTest(group->Profiles());
    });
    connect(ui->menu_find_warp_endpoint, &QAction::triggered, this, [this] {
        if (const auto ids = get_now_selected_list(); ids.size() == 1) DialogWarpFinder::Open(ids.first(), this);
    });
    ui->menu_stop_testing->setEnabled(false);
    connect(ui->menu_stop_testing, &QAction::triggered, this, stopTestsNow);
    auto set_selected_or_group = [=,this](int mode) {
        // 0=group 1=select 2=unknown(menu is hide)
        ui->menu_server->setProperty("selected_or_group", mode);
    };
    connect(ui->menu_server, &QMenu::aboutToHide, this, [=,this] {
        setTimeout([=,this] { set_selected_or_group(2); }, this, 200);
    });
    set_selected_or_group(2);
    connect(ui->menu_share_item, &QMenu::aboutToShow, this, [=,this] {
        QString name;
        auto selected = get_now_selected_list();

        UiMode::SetVisible(ui->menu_export_config, false);
        if (selected.isEmpty()) return;

        auto profile = Configs::dataManager->profilesRepo->GetProfile(selected.first());
        if (!profile) return;

        if (selected.count() == 1 && profile->DisplayTestResult().trimmed().isEmpty()) {
            ui->actionCopy_Test_Result->setVisible(false);
        } else {
            ui->actionCopy_Test_Result->setVisible(true);
        }

        UiMode::SetVisible(ui->menu_export_config, true);
    });
    connect(ui->actionCopy_Test_Result, &QAction::triggered, this, [=,this]() {
        auto ents = get_now_selected_list();
        if (ents.count() == 0 || ents.count() > 1000) return;
        auto entList = Configs::dataManager->profilesRepo->GetProfileBatch(ents);
        QString res;
        int counter = 0;
        for (auto ent : entList) {
            auto testRes = ent->DisplayTestResult();
            if (!testRes.trimmed().isEmpty()) {
                res += testRes.trimmed() + "\n";
                counter++;
            }
        }
        QApplication::clipboard()->setText(res);
        MW_show_log(QString::number(counter) + tr(" Test result(s) copied to clipboard!"));
    });
    connect(ui->actionAdd_profile_from_File, &QAction::triggered, this, [=,this]()
    {
        // QFileDialog defaults to the first filter; config files routinely carry no extension.
        const auto filters = QStringList{
            tr("All files (*)"),
            tr("Config files (*.json *.conf *.txt *.yaml *.yml *.ini *.ovpn *.xml *.toml)"),
            tr("QR code images (*.png *.jpg *.jpeg *.bmp *.gif *.webp)"),
        };
        const auto paths = NativeFileDialog::getOpenFileNames(this, tr("Select profile files"), QString(), filters.join(";;"));
        if (paths.isEmpty()) return;
        importFromFiles(paths);
    });

    connect(qApp, &QGuiApplication::commitDataRequest, this, &MainWindow::on_commitDataRequest);

    auto t = new QTimer;
    connect(t, &QTimer::timeout, this, [=,this]() { refresh_status(); });
    t->start(2000);

    m_proxyListRefreshDebounce = new QTimer(this);
    m_proxyListRefreshDebounce->setSingleShot(true);
    connect(m_proxyListRefreshDebounce, &QTimer::timeout, this, [this] { refresh_proxy_list({}, false); });

    connect(host->autoSelector(), &Engine::AutoSelectorController::statusChanged, this, [this] { refresh_auto_selector_view(); });

    auto* scanManager = Scanner::ScanManager::instance();
    connect(scanManager, &Scanner::ScanManager::progressChanged, this,
            [this](int) { refreshScannerDataView(); }, Qt::QueuedConnection);
    connect(scanManager, &Scanner::ScanManager::statusChanged, this,
            [this](int) { refreshScannerDataView(true); }, Qt::QueuedConnection);
    connect(scanManager, &Scanner::ScanManager::scansChanged, this, [this] {
        m_scannerNames.clear();
        refreshScannerDataView(true);
    }, Qt::QueuedConnection);

    applyInterfaceStyle(false);
    if (!Configs::dataManager->settingsRepo->flag_tray) show();
    else if (tray->isVisible()) HideWindow(this);

    ui->data_view->setStyleSheet("background: transparent; border: none;");
    ui->data_view->setWordWrapMode(QTextOption::WordWrap);

    // Wrapped notices must retain access to Restart/Dismiss even in a narrow window.
    ui->data_view->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    connect(ui->data_view->document()->documentLayout(), &QAbstractTextDocumentLayout::documentSizeChanged,
            this, [this](const QSizeF &size) {
                ui->data_view->setMinimumHeight(qBound(60, qCeil(size.height()) + 8, 150));
            });
    ui->data_view->setOpenLinks(false);
    ui->data_view->setOpenExternalLinks(false);
    connect(ui->data_view, &QTextBrowser::anchorClicked, this, [this](const QUrl& url) {
        const auto action = url.toString();
        if (action == QLatin1String(DataViewHtmlGenerator::RestartActionUrl)) {
            connection()->applyPendingRestart();
        } else if (action == QLatin1String(DataViewHtmlGenerator::DismissRestartActionUrl)) {
            connection()->clearRestartNeeded();
        } else if (action == QLatin1String(DataViewHtmlGenerator::StopTestsActionUrl)) {
            ui->menu_stop_testing->trigger();
        }
    });
}

MainWindow::~MainWindow() {
    if (auto *h = Engine::host()) h->detachFrontEnd();
    SetUserLogSink({});
    SetDialogMessageSink({});
    Configs_network::NetworkRequestHelper::SetDownloadProgressSink({});
    delete ui;
}

void MainWindow::setupTrafficGraph() {
    auto &settings = Configs::dataManager->settingsRepo;
    trafficChart = new LiveChart(LiveChartOptions::trafficGraph(), this);
    ui->graph_tab->layout()->addWidget(trafficChart);
    set_traffic_lines({
        {QStringLiteral("proxy"), tr("Proxy"), Stats::TrafficLineKind::Proxy},
        {QStringLiteral("direct"), tr("Direct"), Stats::TrafficLineKind::Direct},
    });

    QStringList hidden;
    for (const auto &key : settings->traffic_graph_hidden) {
        const auto parts = key.split(':');
        if (parts.size() == 2 && (parts[0] == QLatin1String("route") || parts[0] == QLatin1String("aux"))) {
            bool ok = false;
            const int id = parts[1].toInt(&ok);
            if (!ok || Configs::dataManager->profilesRepo->GetProfile(id) == nullptr) continue;
        }
        hidden << key;
    }
    settings->traffic_graph_hidden = hidden;

    LiveChartState state;
    state.hiddenRows = hidden;
    if (settings->traffic_graph_hidden_dirs & 1) state.hiddenColumns << QStringLiteral("d");
    if (settings->traffic_graph_hidden_dirs & 2) state.hiddenColumns << QStringLiteral("u");
    state.range = settings->traffic_graph_range;
    state.smooth = settings->traffic_graph_smooth;
    state.markers = settings->traffic_graph_markers;
    trafficChart->setState(state);

    m_trafficGraphSaveDebounce = new QTimer(this);
    m_trafficGraphSaveDebounce->setSingleShot(true);
    m_trafficGraphSaveDebounce->setInterval(500);
    connect(m_trafficGraphSaveDebounce, &QTimer::timeout, this, [] { Configs::dataManager->settingsRepo->Save(); });
    connect(trafficChart, &LiveChart::stateChanged, this, [this] {
        const auto chartState = trafficChart->state();
        auto &repo = Configs::dataManager->settingsRepo;
        repo->traffic_graph_hidden = chartState.hiddenRows;
        repo->traffic_graph_hidden_dirs = (chartState.hiddenColumns.contains(QStringLiteral("d")) ? 1 : 0) |
                                          (chartState.hiddenColumns.contains(QStringLiteral("u")) ? 2 : 0);
        repo->traffic_graph_range = chartState.range;
        repo->traffic_graph_smooth = chartState.smooth;
        repo->traffic_graph_markers = chartState.markers;
        m_trafficGraphSaveDebounce->start();
    });

    m_trafficStatsChartAction = new QAction(tr("Open Traffic Statistics…"), this);
    connect(m_trafficStatsChartAction, &QAction::triggered, this, [this] { ui->actionTraffic_Stats->trigger(); });
    trafficChart->addMenuAction(m_trafficStatsChartAction);
    refresh_traffic_graph_settings();
}

