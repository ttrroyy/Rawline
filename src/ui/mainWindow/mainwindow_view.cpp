#include "include/ui/mainwindow.h"
#include "include/ui/utils/ProfilesTableMotion.h"
#include "include/configs/generate.h"
#include "include/ui/setting/WarpPage.h"
#include "NkrVersion.h"
#include "include/ui/widget/SeasonalDecoration.hpp"
#include "include/ui/widget/NewHome.hpp"

#include <algorithm>

#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QListWidget>
#include <QMutex>
#include <QMutexLocker>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QScrollBar>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QAction>

#include "include/api/RPC.h"
#include "include/configs/outbounds/native.h"
#include "include/ui/utils/ProfilesTableModel.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/RoutesRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/engine/vpn/VpnAuthController.h"
#include "include/engine/vpn/VpnEndpoints.h"
#include "include/global/HTTPRequestHelper.hpp"
#include "include/global/LocalNetwork.hpp"
#include "include/global/RunningProfiles.hpp"
#include "include/stats/autoselector/AutoSelectorMonitor.hpp"
#include "include/sys/KillSwitch.hpp"
#include "include/ui/app/GuiStartup.h"
#include "include/ui/setting/Icon.hpp"
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/stats/dialog_auto_selector.h"
#include "include/ui/utils/ProfilesTableFilterHeader.h"
#include "include/ui/utils/ProfilesTableModel.h"
#include "include/ui/widget/LiveChart.h"
#include "include/ui/widget/StartStopButton.hpp"

bool MainWindow::usesTightLabels() const {
    const QString locale = GuiStartup::TranslationLocale();
    return locale.startsWith("zh") || locale.startsWith("ru");
}

void MainWindow::applyThemeLayout() {
    ui->profilesTableView->applyLook();
    const bool look = themeManager()->look() != nullptr;
    if (look == m_lookLayout) return;
    m_lookLayout = look;

    // The classic page itself: centralWidget() is the frame that holds both interfaces.
    auto *rows = static_cast<QBoxLayout *>(ui->centralwidget->layout());
    auto *top = ui->horizontalLayout_2;
    auto *status = ui->horizontalLayout;
    if (look) {
        m_toolButtonSheet = ui->toolButton_program->styleSheet();
        rows->setContentsMargins(10, 8, 10, 6);
        status->setContentsMargins(2, 0, 2, 0);
        const int start = top->indexOf(ui->toolButton_startstop);
        top->insertSpacing(start + 1, 6);
        top->insertSpacing(start, 8);
    } else {
        rows->unsetContentsMargins();
        status->unsetContentsMargins();
        const int start = top->indexOf(ui->toolButton_startstop);
        delete top->takeAt(start + 1);
        delete top->takeAt(start - 1);
    }
    rows->setSpacing(look ? 5 : -1);
    top->setSpacing(look ? 4 : -1);

    status->setStretchFactor(ui->label_running, look ? 8 : m_statusStretch[0]);
    status->setStretchFactor(ui->label_inbound, look ? 7 : m_statusStretch[1]);
    status->setStretchFactor(ui->label_speed, look ? 5 : m_statusStretch[2]);

    // The panes frame them.
    for (QFrame *view : std::initializer_list<QFrame *>{ui->masterLogBrowser, ui->connections}) view->setFrameShape(look ? QFrame::NoFrame : QFrame::StyledPanel);
    for (QToolButton *button : topBarButtons()) button->setStyleSheet(look ? QString() : m_toolButtonSheet);
}

QList<QToolButton *> MainWindow::topBarButtons() const {
    return {ui->toolButton_program, ui->toolButton_preferences, ui->toolButton_testing, ui->toolButton_routing, ui->toolButton_tools};
}

void MainWindow::applyTopBarMetrics() {
    const QList<QToolButton*> menuButtons = topBarButtons();
    // Drop the previous run's floor: a stale minimum gets baked into minimumSizeHint() below.
    for (auto* b : menuButtons) b->setMinimumWidth(0);

    int uniformButtonWidth = 0;
    int uniformButtonHeight = 0;
    for (auto* b : menuButtons) {
        b->ensurePolished();
        const QSize hint = b->sizeHint();
        uniformButtonWidth = qMax(uniformButtonWidth, hint.width());
        uniformButtonHeight = qMax(uniformButtonHeight, hint.height());
    }

    // CJK glyphs and long RU labels fill QToolButton's one-space slack and run into the chevron (#1665, #1829).
    if (usesTightLabels()) {
        uniformButtonWidth += 2 * fontMetrics().horizontalAdvance(' ');
    }
    for (auto* b : menuButtons) b->setMinimumWidth(uniformButtonWidth);
    if (m_lookLayout) ui->toolButton_startstop->setFixedSize(54, 54);
    else if (uniformButtonHeight > 0) ui->toolButton_startstop->setFixedSize(uniformButtonHeight, uniformButtonHeight);

    // Without room for long speeds, the row would shift with every digit.
    const QString speed = QStringLiteral("888.88 KiB↑ 888.88 KiB↓");
    ui->label_speed->setMinimumWidth(m_lookLayout ? ui->label_speed->fontMetrics().size(0, QObject::tr("Proxy: %1\nDirect: %2").arg(speed, speed)).width() : 0);

    auto* centralLayout = centralWidget()->layout();
    // Nested layouts keep stale minimums until the next layout pass.
    centralLayout->activate();
    const QMargins margins = centralLayout->contentsMargins();
    // Top bar only: the rows below show profile names, and an explicit minimum never shrinks back (#2081).
    const int topBarWidth = ui->horizontalLayout_2->minimumSize().width() + margins.left() + margins.right();
    // The new interface has no top bar and goes down to a phone's width.
    if (NewStyle::active() && newHome) {
        setMinimumSize(newHome->windowMinimum().expandedTo(QSize(360, 0)));
        return;
    }
    setMinimumSize(qMax(designMinimumSize.width(), topBarWidth),
                   qMax(designMinimumSize.height(), minimumSizeHint().height()));
}

#include "include/ui/widget/RestartNotice.hpp"

void MainWindow::UpdateDataView(bool force)
{
    const auto now = QDateTime::currentMSecsSinceEpoch();
    if (!force && now - lastUpdatedMs.load() < 100)
    {
        return;
    }
    auto content = dataViewHtmlGenerator_.build();
    runOnUiThread([=, this] {
        // Over whichever interface is shown: the classic page is hidden under the new one.
        auto *toast = centralWidget()->findChild<QTextBrowser *>("restartNotice");
        if (!toast) {
            toast = new RestartNotice(centralWidget());
            toast->setFont(ui->data_view->font());
            connect(toast, &QTextBrowser::anchorClicked, ui->data_view, &QTextBrowser::anchorClicked);
        }
        if (dataViewHtmlGenerator_.hasPendingRestart()) {
            ui->data_view->clear();
            ui->data_view->setToolTip({});
            static_cast<RestartNotice *>(toast)->present(content.html);
        } else {
            toast->hide();
            ui->data_view->setHtml(content.html);
            ui->data_view->setToolTip(content.toolTip);
        }
        if (seasonalDecoration) seasonalDecoration->setNoticePriority(dataViewHtmlGenerator_.hasPriorityNotice());
    }, true);
    lastUpdatedMs.store(QDateTime::currentMSecsSinceEpoch());
}

void MainWindow::testPanelSeeded(Engine::TestKind kind, int totalProfiles)
{
    switch (kind) {
        case Engine::TestKind::Latency:
            dataViewHtmlGenerator_.seedLatencyTest(DataViewHtmlGenerator::LatencyTestPanelState::Kind::Url, totalProfiles);
            break;
        case Engine::TestKind::Ip:
            dataViewHtmlGenerator_.seedLatencyTest(DataViewHtmlGenerator::LatencyTestPanelState::Kind::Ip, totalProfiles);
            break;
        case Engine::TestKind::Service:
            dataViewHtmlGenerator_.seedLatencyTest(DataViewHtmlGenerator::LatencyTestPanelState::Kind::Service, totalProfiles);
            break;
        case Engine::TestKind::Speed:
            dataViewHtmlGenerator_.seedSpeedTest(totalProfiles);
            break;
    }
    runOnUiThread([this] { ui->menu_stop_testing->setEnabled(true); });
}

void MainWindow::testProgressed()
{
    dataViewHtmlGenerator_.addTestProgress();
}

void MainWindow::testPanelsCleared()
{
    dataViewHtmlGenerator_.clearTestSections();
    runOnUiThread([this] { ui->menu_stop_testing->setEnabled(false); });
}

void MainWindow::testViewChanged(bool force)
{
    UpdateDataView(force);
}

void MainWindow::speedTestProgress(const QString &profileName, const libcore::SpeedTestResult &result)
{
    dataViewHtmlGenerator_.setSpeedtestProgress(profileName, result);
}

void MainWindow::testedProfilesChanged(const QList<int> &profileIds)
{
    refresh_proxy_list(profileIds);
}

QString MainWindow::restartReasonText(Engine::RestartReason reason)
{
    switch (reason) {
        case Engine::RestartReason::Settings: return tr("Settings");
        case Engine::RestartReason::Routing: return tr("Routing");
        case Engine::RestartReason::Profile: return tr("Profile");
        case Engine::RestartReason::Group: return tr("Group");
    }
    return QObject::tr("Settings");
}

void MainWindow::showRestartReasons()
{
    QStringList reasons;
    for (const auto reason : connection()->restartReasons()) reasons << restartReasonText(reason);
    dataViewHtmlGenerator_.setPendingRestartReasons(reasons);
    UpdateDataView(true);
}

void MainWindow::showVpnEndpointStatus(const QString &summary, const QString &detail, bool problem)
{
    dataViewHtmlGenerator_.setVpnEndpointStatus(summary, detail, problem);
    UpdateDataView(true);
}

void MainWindow::setDownloadReport(const DownloadProgressReport& report, bool show)
{
    dataViewHtmlGenerator_.setDownloadReport(report, show);
}

void MainWindow::showNotice(const QString &message, int durationMs) {
    runOnUiThread([this, message, durationMs] {
        if (auto *old = centralWidget()->findChild<QTextBrowser *>("transientNotice")) delete old;
        auto *notice = new RestartNotice(centralWidget());
        notice->setObjectName("transientNotice");
        notice->setFont(ui->data_view->font());
        notice->present(message.toHtmlEscaped());
        QTimer::singleShot(durationMs, notice, &QObject::deleteLater);
    });
}

void MainWindow::refresh_auto_selector_view()
{
    const auto view = Stats::autoSelectorMonitor->Snapshot();
    dataViewHtmlGenerator_.setAutoSelectorStatus(view.valid ? view.summary() : QString(),
                                                 view.valid ? view.detail() : QString());
    ui->actionAuto_Selector->setVisible(view.valid);
    UpdateDataView();
    if (m_autoSelectorDialog != nullptr) m_autoSelectorDialog->refresh();
}

void MainWindow::updateLogFilterFields() {
    QMutexLocker locker(&logMutex);
    includeKeywords.clear();
    excludeKeywords.clear();
    for (const auto& inKeyword : Configs::dataManager->settingsRepo->log_include_keyword) includeKeywords.append(inKeyword);
    for (const auto& exKeyword : Configs::dataManager->settingsRepo->log_exclude_keyword) excludeKeywords.append(exKeyword);
    includeCombined.setPattern(Configs::dataManager->settingsRepo->log_include_regex.join("|"));
    excludeCombined.setPattern(Configs::dataManager->settingsRepo->log_exclude_regex.join("|"));
    includeCombined.optimize();
    excludeCombined.optimize();
}

void MainWindow::applyProfileFilters()
{
    if (!profilesFilterModel) return;
    profilesFilterModel->setFilters(typeFilterString, addressFilterString, nameFilterString, testFilterString);
    refresh_proxy_list_column_size();
}

void MainWindow::refresh_status(const QString &traffic_update) {
    const auto* settings = Configs::dataManager->settingsRepo.get();

    auto refresh_speed_label = [=,this] {
        if (settings->disable_traffic_stats) {
            ui->label_speed->setText("");
        }
        else if (traffic_update_cache == "") {
            ui->label_speed->setText(QObject::tr("Proxy: %1\nDirect: %2").arg("", ""));
        } else {
            ui->label_speed->setText(traffic_update_cache);
        }
    };

    if (!traffic_update.isEmpty() && !settings->disable_traffic_stats) {
        traffic_update_cache = traffic_update;
        if (traffic_update == "STOP") {
            traffic_update_cache = "";
        } else {
            refresh_speed_label();
            return;
        }
    }

    refresh_speed_label();

    if (auto *warp = findChild<QAction *>("warpStatusAction"))
        warp->setChecked(settings->enable_warp);
    if (auto *warpButton = findChild<QToolButton *>("warpStatusButton"))
        warpButton->setVisible(settings->enable_warp || Configs::WarpReady());
    if (warpPage != nullptr && warpPage->isVisible()) warpPage->refresh();
    const auto running = runningSnapshot();
    QString group_name;
    if (running != nullptr) {
        auto group = Configs::dataManager->groupsRepo->GetGroup(running->gid);
        if (group != nullptr) group_name = group->name;
    }

    const QString vpnExitState = vpnAuth()->exitStateText();
    const QString runningDetail = vpnExitState.isEmpty()
                                      ? (running ? running->runningCountryInfo : QString())
                                      : vpnExitState;

    if (QDateTime::currentSecsSinceEpoch() - last_test_time > 2) {
        QString runningLabelText;
        if (connection()->connectionState() != ConnectionState::Connecting) nativeStageText.clear();
        if (!nativeStageText.isEmpty()) {
            runningLabelText = nativeStageText;
        } else if (running) {
            runningLabelText = QString("[%1] %2").arg(group_name, running->outbound->DisplayName());
            if (!runningDetail.isEmpty()) {
                runningLabelText += "\n" + runningDetail;
            }
        } else {
            runningLabelText = tr("Not Running");
        }
        ui->label_running->setText(runningLabelText);
    }
    const auto inbound_disabled = settings->disable_mixed_inbound;
    auto display_socks = DisplayAddress(settings->inbound_address, settings->inbound_socks_port);
    QString inbound_tip;
    if (!inbound_disabled && LocalNetwork::LanInboundIsWildcard()) {
        if (const auto lan = LocalNetwork::LanAddress(); !lan.isEmpty()) {
            inbound_tip = tr("Listening on all interfaces (%1)").arg(display_socks);
            display_socks = DisplayAddress(lan, settings->inbound_socks_port);
        }
    }
    ui->label_inbound->setText(QString("Mixed: %1").arg(inbound_disabled ? "Disabled" : display_socks));
    ui->label_inbound->setToolTip(inbound_tip);
    syncConnectionSourceColumn();
    ui->checkBox_VPN->setChecked(settings->spmode_vpn);
    ui->checkBox_SystemProxy->setChecked(settings->spmode_system_proxy);
    if (select_mode) {
        ui->label_running->setText(tr("Select") + " *");
        ui->label_running->setToolTip(tr("Select mode, double-click or press Enter to select a profile, press ESC to exit."));
    } else {
        ui->label_running->setToolTip(running ? tr("Left click to test, right click to show the running profile") : QString{});
    }

    const auto route = Configs::dataManager->routesRepo->GetRouteProfile(Configs::ActiveRouteId());
    const QString activeRouteName = (route && route->name != "Default") ? route->name : "";
    const auto killSwitchState = Sys::KillSwitch::instance()->state();
    const bool killSwitchBlocking = killSwitchState == Sys::KillSwitch::State::Failed && Sys::KillSwitch::instance()->failedForIdentity();

    auto make_title = [=,this](bool isTray) {
        QStringList tt;
        if (!isTray && Configs::KnownAdmin().value_or(false)) tt << "[Admin]";
        if (select_mode) tt << "[" + tr("Select") + "]";
        if (!title_error.isEmpty()) tt << "[" + title_error + "]";
        if (settings->spmode_vpn && !settings->spmode_system_proxy) tt << "[Tun]";
        if (!settings->spmode_vpn && settings->spmode_system_proxy) tt << "[" + tr("System Proxy") + "]";
        if (settings->spmode_vpn && settings->spmode_system_proxy) tt << "[Tun+" + tr("System Proxy") + "]";
        if (settings->kill_switch && killSwitchState == Sys::KillSwitch::State::Armed) tt << "[" + tr("Kill switch") + "]";
        if (settings->kill_switch && killSwitchState == Sys::KillSwitch::State::Failed) {
            tt << "[" + (killSwitchBlocking ? tr("Kill switch is blocking traffic") : tr("Kill switch: not active")) + "]";
        }
        tt << software_name;
        if (!isTray) tt << QString(NKR_VERSION);
        if (!activeRouteName.isEmpty()) {
            tt << "[" + activeRouteName + "]";
        }
        if (running != nullptr) {
            tt << running->outbound->DisplayTypeAndName() + "@" + group_name;
            if (!runningDetail.isEmpty()) {
                tt << runningDetail;
            }
        }
        return tt.join(isTray ? "\n" : " ");
    };

    setWindowTitle(make_title(false));
    if (tray != nullptr) tray->setToolTip(make_title(true));

    refresh_startstop_button();
}

void MainWindow::refresh_startstop_button() {
    auto *btn = ui->toolButton_startstop;
    if (btn == nullptr) return;

    const auto &settings = Configs::dataManager->settingsRepo;
    const auto running = runningSnapshot();
    const auto connState = connection()->connectionState();
    const bool connecting = connState == ConnectionState::Connecting;
    const bool disconnecting = connState == ConnectionState::Stopping;

    auto mode = StartStopButton::Mode::Off;
    if (running != nullptr) {
        if (settings->spmode_vpn) mode = StartStopButton::Mode::Tun;
        else if (settings->spmode_system_proxy) mode = StartStopButton::Mode::SystemProxy;
        else mode = StartStopButton::Mode::Core;
    }
    btn->setMode(mode);

    const int pending = connection()->pendingProfileId();
    ui->profilesTableView->motion()->sync(pending >= 0 ? pending : settings->started_id, connecting);
    StartStopButton::State state;
    if (connecting) state = StartStopButton::State::Connecting;
    else if (disconnecting) state = StartStopButton::State::Disconnecting;
    else if (running != nullptr) state = StartStopButton::State::Running;
    else if (get_profile_to_start() >= 0) state = StartStopButton::State::Idle;
    else state = StartStopButton::State::Disabled;
    btn->setState(state);

    auto lock = StartStopButton::Lock::Hidden;
    if (settings->kill_switch) {
        switch (Sys::KillSwitch::instance()->state()) {
            case Sys::KillSwitch::State::Disabled: break;
            case Sys::KillSwitch::State::Arming: lock = StartStopButton::Lock::Pending; break;
            case Sys::KillSwitch::State::Armed:
                lock = running != nullptr && settings->spmode_vpn ? StartStopButton::Lock::Passing : StartStopButton::Lock::Blocking;
                break;
            case Sys::KillSwitch::State::Failed: lock = StartStopButton::Lock::Fault; break;
        }
    }
    btn->setLock(lock);

    if (trayConnectAction != nullptr) {
        if (connecting) {
            trayConnectAction->setText(tr("Connecting"));
        } else if (disconnecting) {
            trayConnectAction->setText(tr("Disconnecting"));
        } else {
            trayConnectAction->setText(running != nullptr ? tr("Disconnect") : tr("Connect"));
        }
        trayConnectAction->setEnabled(!connecting && !disconnecting &&
                                      (running != nullptr || get_profile_to_start() >= 0));
    }

    // Here rather than in refresh_status(): the connecting/disconnecting flags only ever refresh this button.
    auto iconStatus = Icon::TrayIconStatus::None;
    if (connecting || disconnecting) iconStatus = Icon::TrayIconStatus::Connecting;
    else if (mode == StartStopButton::Mode::Tun) iconStatus = Icon::TrayIconStatus::Vpn;
    else if (mode == StartStopButton::Mode::SystemProxy) iconStatus = Icon::TrayIconStatus::SystemProxy;
    else if (mode == StartStopButton::Mode::Core) iconStatus = Icon::TrayIconStatus::Running;
    if (iconStatus != icon_status) {
        QApplication::setWindowIcon(GetTaskbarIcon(iconStatus));
        if (tray != nullptr) tray->setIcon(Icon::GetTrayIcon(iconStatus));
        icon_status = iconStatus;
    }
}

void MainWindow::set_traffic_lines(const QList<Stats::TrafficLine> &lines) {
    m_trafficLines = lines;
    if (trafficChart == nullptr) return;
    QList<LiveChartRow> rows;
    int nextSlot = 1;
    for (const auto &line : lines) {
        LiveChartRow row;
        row.key = line.key;
        switch (line.kind) {
            case Stats::TrafficLineKind::Proxy:
                row.label = tr("Proxy");
                row.paletteSlot = 0;
                row.wash = true;
                break;
            case Stats::TrafficLineKind::Route:
            case Stats::TrafficLineKind::Aux:
                row.label = line.name;
                row.kind = line.kind == Stats::TrafficLineKind::Route ? tr("route") : tr("aux");
                row.paletteSlot = std::min(nextSlot++, 4);
                break;
            case Stats::TrafficLineKind::Other:
                row.label = line.name;
                row.paletteSlot = std::min(nextSlot++, 4);
                break;
            case Stats::TrafficLineKind::Direct:
                row.label = tr("Direct");
                row.paletteSlot = -1;
                break;
        }
        rows << row;
    }
    trafficChart->setRows(rows);
}

void MainWindow::add_traffic_point(qint64 monoMs, bool coreRunning, const QVector<double> &values,
                                   double proxyDown, double proxyUp, double directDown, double directUp) {
    if (trafficChart == nullptr) return;
    if (coreRunning && values.size() != m_trafficLines.size() * 2) return;
    trafficChart->addPoint(monoMs, coreRunning, values);
}

void MainWindow::addRunMarker(qint64 monoMs, Engine::RunMarker kind, const QString &name) {
    if (trafficChart == nullptr) return;
    auto marker = LiveChart::Marker::Started;
    switch (kind) {
        case Engine::RunMarker::Started: marker = LiveChart::Marker::Started; break;
        case Engine::RunMarker::Switched: marker = LiveChart::Marker::Switched; break;
        case Engine::RunMarker::Stopped: marker = LiveChart::Marker::Stopped; break;
    }
    trafficChart->addMarker(monoMs, marker, name);
}

void MainWindow::refresh_traffic_graph_settings() {
    const auto &settings = Configs::dataManager->settingsRepo;
    if (m_trafficStatsChartAction != nullptr) m_trafficStatsChartAction->setVisible(!settings->disable_traffic_aggregation);
    if (trafficChart == nullptr) return;
    if (settings->disable_traffic_stats) {
        trafficChart->setBlocked(tr("Traffic statistics are disabled"),
                                 tr("Untick “Disable Traffic Stats” in Basic Settings → Miscellaneous to record speeds again."));
    } else {
        trafficChart->setBlocked({});
    }
}

void MainWindow::refresh_proxy_list_column_size() {
    if (m_adjustingColumns || m_columnRefreshPending || !ui->profilesTableView->isVisible()) return;
    m_columnRefreshPending = true;
    QTimer::singleShot(0, ui->profilesTableView, [this]() {
        m_columnRefreshPending = false;
        const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
        auto *hHeader = dynamic_cast<ProfilesTableFilterHeader*>(ui->profilesTableView->horizontalHeader());
        if (!group || !hHeader || hHeader->resizingByMouse() || !ui->profilesTableView->isVisible()) return;
        m_adjustingColumns = true;
        QScrollBar *vBar = ui->profilesTableView->verticalScrollBar();
        const bool vBarBlocked = vBar->blockSignals(true);
        // Header signals stay live: QTableView repaints its cells from sectionResized.
        constexpr int columnCount = ProfilesTableModel::ColumnCount;
        for (int column = 0; column < columnCount; ++column) {
            ui->profilesTableView->setColumnHidden(column, !(group->visible_columns & (1 << column)) && column != ProfilesTableModel::ColName);
        }
        if (!group->column_width.isEmpty() && group->column_width.size() != columnCount) {
            group->column_width.clear();
        }
        if (group->column_width.isEmpty() && group->calculated_column_width.size() != columnCount) {
            hHeader->setSectionResizeMode(ProfilesTableModel::ColType, QHeaderView::ResizeToContents);
            hHeader->setSectionResizeMode(ProfilesTableModel::ColAddress, QHeaderView::Stretch);
            hHeader->setSectionResizeMode(ProfilesTableModel::ColName, QHeaderView::Stretch);
            for (const int col : {ProfilesTableModel::ColLatency, ProfilesTableModel::ColExitIP, ProfilesTableModel::ColSpeed, ProfilesTableModel::ColTraffic})
                hHeader->setSectionResizeMode(col, QHeaderView::ResizeToContents);
            // ResizeToContents only measures on-screen rows, so pin these or they jitter while scrolling.
            for (int col : {ProfilesTableModel::ColType,
                            ProfilesTableModel::ColLatency, ProfilesTableModel::ColExitIP,
                            ProfilesTableModel::ColSpeed, ProfilesTableModel::ColTraffic}) {
                if (hHeader->isSectionHidden(col)) continue;
                if (group->calculated_column_width.size() > col &&
                    group->calculated_column_width[col] > hHeader->sectionSize(col)) {
                    hHeader->setSectionResizeMode(col, QHeaderView::Fixed);
                    hHeader->resizeSection(col, group->calculated_column_width[col]);
                }
            }
            ui->profilesTableView->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            group->clearCalculatedColumnWidth();
            for (int i = 0; i < columnCount; i++) {
                auto size = hHeader->sectionSize(i);
                hHeader->setSectionResizeMode(i, QHeaderView::Interactive);
                hHeader->resizeSection(i, size);
                group->calculated_column_width << size;
            }
        } else {
            const auto sizes = group->column_width.isEmpty() ? group->calculated_column_width : group->column_width;
            for (int i = 0; i < columnCount; i++) {
                hHeader->setSectionResizeMode(i, QHeaderView::Interactive);
                if (hHeader->isSectionHidden(i)) continue;
                if (sizes.at(i) > 0) hHeader->resizeSection(i, sizes.at(i));
                else ui->profilesTableView->resizeColumnToContents(i);
            }
            ui->profilesTableView->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        }
        // Stored sizes are proportions, not a fixed canvas wider than the
        // viewport. Fill the table on growth and keep every column on shrink.
        int typeMinimum = 0;
        if (group->column_width.isEmpty()) {
            const auto metrics = ui->profilesTableView->fontMetrics();
            const auto *model = ui->profilesTableView->model();
            const int first = qMax(0, ui->profilesTableView->rowAt(0));
            const int last = ui->profilesTableView->rowAt(ui->profilesTableView->viewport()->height() - 1);
            const int end = last < 0 ? model->rowCount() : last + 1;
            for (int row = first; row < end; ++row)
                typeMinimum = qMax(typeMinimum, metrics.horizontalAdvance(model->index(row, ProfilesTableModel::ColType).data().toString()) + 24);
        }
        hHeader->fitToWidth(ui->profilesTableView->viewport()->width(), typeMinimum);
        vBar->blockSignals(vBarBlocked);
        m_adjustingColumns = false;
    });
}

void MainWindow::editProfileColumnOrder() {
    auto *header = static_cast<ProfilesTableFilterHeader*>(ui->profilesTableView->horizontalHeader());
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Reorder columns"));
    auto *layout = new QVBoxLayout(&dialog);
    layout->addWidget(new QLabel(tr("Drag the columns into the order you want."), &dialog));
    auto *list = new QListWidget(&dialog);
    list->setDragDropMode(QAbstractItemView::InternalMove);
    list->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
    layout->addWidget(list);
    const auto fill = [this, list](const QList<int> &order) {
        list->clear();
        for (const int column : order) {
            auto *item = new QListWidgetItem(profilesTableModel->headerData(column, Qt::Horizontal).toString(), list);
            item->setData(Qt::UserRole, column);
        }
    };
    QList<int> order;
    for (int visual = 0; visual < header->count(); ++visual) order << header->logicalIndex(visual);
    fill(order);
    const auto listedOrder = [list] {
        QList<int> listed;
        for (int row = 0; row < list->count(); ++row) listed << list->item(row)->data(Qt::UserRole).toInt();
        return listed;
    };
    QList<int> defaults;
    for (int column = 0; column < header->count(); ++column) defaults << column;
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    auto *restoreDefault = buttons->addButton(tr("Restore default order"), QDialogButtonBox::ResetRole);
    const auto updateRestore = [restoreDefault, listedOrder, defaults] { restoreDefault->setEnabled(listedOrder() != defaults); };
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(restoreDefault, &QPushButton::clicked, &dialog, [fill, defaults] { fill(defaults); });
    // A drop that QListWidget cannot move falls back to remove + insert.
    connect(list->model(), &QAbstractItemModel::rowsMoved, &dialog, updateRestore);
    connect(list->model(), &QAbstractItemModel::rowsInserted, &dialog, updateRestore);
    updateRestore();
    layout->addWidget(buttons);
    if (dialog.exec() != QDialog::Accepted) return;
    header->setColumnOrder(listedOrder());
}

void MainWindow::refresh_proxy_list(const QList<int>& ids, bool mayNeedReset, RefreshAnchor anchor) {
    if (!Configs::dataManager->settingsRepo->refreshing_group) saveProfileFocusState();
    refresh_proxy_list_impl(ids, mayNeedReset);
    if (mayNeedReset) restoreProfileFocusState(anchor);
}

void MainWindow::refresh_proxy_list_impl(const QList<int>& ids, bool mayNeedReset) {
    const auto currentGroup = Configs::dataManager->groupsRepo->CurrentGroup();
    if (currentGroup == nullptr)
    {
        MW_show_log("Could not find current group!");
        return;
    }
    refresh_proxy_list_impl_refresh_data(ids, mayNeedReset);
    refresh_sort_indicator();
    refresh_proxy_list_column_size();
}

void MainWindow::refresh_sort_indicator() {
    const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
    const int column = group == nullptr ? -1 : ProfilesTableModel::columnOfSort(*group);
    auto *header = static_cast<ProfilesTableFilterHeader*>(ui->profilesTableView->horizontalHeader());
    if (header->setSortSection(column, group != nullptr && group->sort.descending)) refresh_proxy_list_column_size();
}

void MainWindow::sortCurrentGroup(GroupSortAction action) {
    const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
    if (group == nullptr) return;
    group->SetSort(action);
    Configs::dataManager->groupsRepo->Save(group);
    refresh_sort_indicator();
    Configs::ResortLater(group->id);
}

void MainWindow::stopSortingCurrentGroup() {
    const auto group = Configs::dataManager->groupsRepo->CurrentGroup();
    if (group == nullptr) return;
    group->SetSort({});
    Configs::dataManager->groupsRepo->Save(group);
    refresh_sort_indicator();
}

void MainWindow::refresh_proxy_list_impl_refresh_data(const QList<int>& ids, bool mayNeedReset) {
    const auto currentGroup = Configs::dataManager->groupsRepo->CurrentGroup();
    if (currentGroup == nullptr) return;
    if (!ids.isEmpty()) {
        for (auto id:ids) profilesTableModel->refreshProfileId(id);
    } else {
        auto order = currentGroup->profiles;
        profilesTableModel->pinned.clear();
        for (const auto &id : Configs::dataManager->settingsRepo->pinned_profiles.split(',', Qt::SkipEmptyParts)) profilesTableModel->pinned.insert(id.toInt());
        std::stable_partition(order.begin(), order.end(), [this](int id) { return profilesTableModel->pinned.contains(id); });
        profilesTableModel->refreshTable(order, mayNeedReset);
        // A pin can change without moving a row.
        ui->profilesTableView->updatePinnedIndicator();
    }
}

void MainWindow::url_test_current() {
    last_test_time = QDateTime::currentSecsSinceEpoch();
    ui->label_running->setText(tr("Testing"));

    runOnNewThread([=,this] {
        libcore::TestReq req;
        req.test_current = true;
        const auto &settings = Configs::dataManager->settingsRepo;
        const auto profile = runningSnapshot();
        const bool relay = profile && Configs::IsNativeTransport(profile->type);
        const auto relayTimeout = std::clamp(settings->relay_test_timeout_ms, 100, 60000);
        req.url = settings->test_latency_url.toStdString();
        req.test_timeout_ms = relay ? relayTimeout : settings->url_test_timeout_ms;

        bool rpcOK = false;
        auto result = API::defaultClient->Test(&rpcOK, req, nullptr, relay ? 3 * relayTimeout + 5000 : 0);
        if (!rpcOK || result.results.empty()) {
            runOnUiThread([this] { ui->label_running->setText(tr("Test Result") + ": " + tr("Unavailable")); });
            return;
        }

        auto latency = result.results[0].latency_ms.value();
        last_test_time = QDateTime::currentSecsSinceEpoch();
        // Blocking RPC, so it has to resolve here rather than on the UI thread.
        const auto vpnText = latency <= 0 ? Stats::LiveVpnStateText() : QString();
        QString exitIp;
        if (latency > 0) {
            static QMutex exitMu;
            static int cachedProfileId = -1;
            static qint64 cachedAt = 0;
            static QString cachedIp;
            const int pid = profile ? profile->id : -1;
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            {
                QMutexLocker lk(&exitMu);
                if (cachedProfileId == pid && (now - cachedAt) < 30 && !cachedIp.isEmpty()) {
                    exitIp = cachedIp;
                }
            }
            if (exitIp.isEmpty()) {
                for (const QString &ep : {QStringLiteral("https://ipwho.is/"), QStringLiteral("https://ipinfo.io/json")}) {
                    const auto resp = NetworkRequestHelper::HttpGet(ep, true);
                    if (!resp.error.isEmpty() || resp.data.isEmpty()) continue;
                    const auto obj = QJsonDocument::fromJson(resp.data).object();
                    const QString ip = obj.value(QStringLiteral("ip")).toString().trimmed();
                    if (!ip.isEmpty()) {
                        QString cc = obj.value(QStringLiteral("country_code")).toString().trimmed();
                        if (cc.isEmpty()) cc = obj.value(QStringLiteral("country")).toString().trimmed();
                        cc = cc.toUpper();
                        QString flag;
                        if (cc.size() == 2 && cc[0].isLetter() && cc[1].isLetter()) {
                            char32_t c1 = 0x1F1E6 + (cc[0].unicode() - 'A');
                            char32_t c2 = 0x1F1E6 + (cc[1].unicode() - 'A');
                            flag = QString::fromUcs4(&c1, 1) + QString::fromUcs4(&c2, 1);
                        }
                        exitIp = flag.isEmpty() ? ip : (flag + QStringLiteral(" ") + ip);
                        break;
                    }
                }
                if (!exitIp.isEmpty()) {
                    QMutexLocker lk(&exitMu);
                    cachedProfileId = pid;
                    cachedAt = now;
                    cachedIp = exitIp;
                }
            }
        }

        runOnUiThread([=,this] {
            if (!result.results[0].error.value().empty()) {
                MW_show_log(QString("UrlTest error: %1").arg(QString::fromStdString(result.results[0].error.value())));
            }
            if (latency <= 0) {
                ui->label_running->setText(tr("Test Result") + ": " + (vpnText.isEmpty() ? tr("Unavailable") : vpnText));
            } else if (latency > 0) {
                const QString detail = exitIp.isEmpty()
                    ? QString("%1 ms").arg(latency)
                    : QString("%1 ms · %2").arg(latency).arg(exitIp);
                ui->label_running->setText(tr("Test Result") + ": " + detail);
            }
        });
    });
}

void MainWindow::testStateChanged(const QList<int> &profileIds, int state, const QString &country, const QString &text)
{
    if (state > 0) showTestColumn(state == 1 ? ProfilesTableModel::ColLatency : state == 2 ? ProfilesTableModel::ColSpeed : ProfilesTableModel::ColExitIP,
                                  profileIds, state == 3);
    profilesTableModel->setTestState(profileIds, state, country, text);
}

void MainWindow::showTestColumn(int column, const QList<int> &profileIds, bool services)
{
    bool currentChanged = false;
    const auto &groups = Configs::dataManager->groupsRepo;
    for (const int gid : groups->GetAllGroupIds()) {
        const auto group = groups->GetGroup(gid);
        if (!group || (group->visible_columns & (1 << column))) continue;
        // Service icons show in the Exit IP column only while the group includes them.
        if (services && !group->show_services) continue;
        const auto members = group->Profiles();
        const QSet<int> own(members.cbegin(), members.cend());
        if (std::none_of(profileIds.cbegin(), profileIds.cend(), [&own](int id) { return own.contains(id); })) continue;
        group->visible_columns |= 1 << column;
        group->column_width.clear();
        group->clearCalculatedColumnWidth();
        groups->Save(group);
        currentChanged |= gid == Configs::dataManager->settingsRepo->current_group;
    }
    if (currentChanged) refresh_proxy_list_column_size();
}

void MainWindow::testRestarting(const QList<int> &profileIds)
{
    profilesTableModel->restartTestAnimation(profileIds);
}
