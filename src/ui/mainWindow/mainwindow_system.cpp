#include "include/global/Version.hpp"
#include "include/ui/mainwindow.h"
#include "include/ui/setting/DpiPage.h"
#include "include/ui/setting/WarpPage.h"
#include "include/ui/widget/NewHome.hpp"
#include "NkrVersion.h"

#include <QApplication>
#include <QDesktopServices>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QJsonArray>
#include <QJsonObject>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QRegularExpression>
#include <QThread>
#include <QCryptographicHash>
#include <QUrl>
#include <array>
#include <optional>

#include "include/api/RPC.h"
#include "include/api/remote/Server.hpp"
#include "include/configs/generate.h"
#include "include/engine/EditLocks.h"
#include "include/engine/EngineHost.h"
#include "include/engine/ThreadCheck.h"
#include "include/engine/app/Bootstrap.h"
#include "include/engine/app/ExitController.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/engine/services/Dashboard.h"
#include "include/engine/supervisor/CoreSupervisor.h"
#include "include/global/Configs.hpp"
#include "include/global/RuText.h"
#include "include/global/HTTPRequestHelper.hpp"
#include "include/global/LocalNetwork.hpp"
#include "include/global/Logger.hpp"
#include "include/global/RuText.h"
#include "include/global/RunningProfiles.hpp"
#include "include/scanner/ScanManager.h"
#include "include/sys/HostPresence.hpp"
#include "include/sys/KillSwitch.hpp"
#include "include/sys/SystemProxy.hpp"
#include "include/ui/mainWindow/MainWindowInternal.h"

#include "include/ui/app/dialog_update.h"
#include "include/ui/group/dialog_manage_groups.h"
#include "include/ui/setting/dialog_basic_settings.h"
#include "include/ui/setting/dialog_integration.h"
#include "include/ui/setting/dialog_manage_routes.h"
#include "include/ui/setting/dialog_otp_manager.h"
#include "include/ui/setting/dialog_preset_settings.h"
#include "include/ui/setting/dialog_vpn_settings.h"
#include "include/ui/setting/dialog_vk_relay.h"
#include "include/ui/setting/RawRouteItem.h"
#include "include/ui/setting/RouteItem.h"
#include "include/database/RoutesRepo.h"

#ifdef Q_OS_WIN
#include "3rdparty/WinCommander.hpp"
#include "include/sys/CoreElevation.hpp"
#include "include/sys/windows/guihelper.h"
#include "include/sys/windows/WinVersion.h"
#endif

void MainWindow::on_menu_basic_settings_triggered() {
    USE_DIALOG(DialogBasicSettings)
}

void MainWindow::on_menu_manage_groups_triggered() {
    USE_DIALOG(DialogManageGroups)
}

void MainWindow::setWarpEnabled(bool enabled) {
    auto &settings = Configs::dataManager->settingsRepo;
    settings->enable_warp = enabled && Configs::WarpReady();
    if (settings->enable_warp) settings->enable_tor = false;
    settings->Save();
    if (auto *action = findChild<QAction *>("warpStatusAction")) action->setChecked(settings->enable_warp);
    // The orange cloud beside the server and the routing line.
    ui->profilesTableView->viewport()->update();
    if (newHome) { newHome->refreshWarpMark(); }
    if (warpPage != nullptr) warpPage->refresh();
    connection()->restartStartedProfile();
}

void MainWindow::openWarpPage() {
    openRouteSettings(RouteTab::Warp);
}

void MainWindow::openDpiPage() {
    openRouteSettings(RouteTab::Dpi);
}

void MainWindow::on_menu_routing_settings_triggered() {
    openRouteSettings(RouteTab::Routing);
}

void MainWindow::openRouteSettings(RouteTab tab) {
    if (dialog_is_using) return;
    setDialogInUse(true);
    auto dialog = new DialogManageRoutes(this);
    warpPage = new WarpPage({
        .setEnabled = [this, dialog](bool on) {
            setWarpEnabled(on);
            if (on) dialog->dropTor();
        },
        .restart = [this] { connection()->restartStartedProfile(); },
        .currentServer = [this] {
            const auto running = runningSnapshot();
            return running != nullptr ? running->id : get_profile_to_start();
        },
    }, dialog);
    dialog->addWarpPage(warpPage);
    if (tab == RouteTab::Warp) dialog->showPage(warpPage);
    DpiUi::RequestRights = [this] { return connection()->ensureTunPrivileges(true); };
    dpiPage = new DpiPage(dialog);
    dialog->addDpiPage(dpiPage);
    if (tab == RouteTab::Dpi) dialog->showPage(dpiPage);
    connect(dialog, &QDialog::finished, this, [=,this] {
        warpPage = nullptr;
        dpiPage = nullptr;
        dialog->deleteLater();
        setDialogInUse(false);
    });
    dialog->show();
}

void MainWindow::openRouteProfileEditor(int routeId) {
    // Also keeps the routing dialog from saving its stale copy over this edit.
    if (dialog_is_using) return;
    const auto profile = Configs::dataManager->routesRepo->GetRouteProfile(routeId);
    if (profile == nullptr) return;
    setDialogInUse(true);

    const auto onSaved = [this](const std::shared_ptr<Configs::RouteProfile>& chain) {
        if (!Configs::dataManager->routesRepo->Save(chain)) return;
        if (chain->id == Configs::ActiveRouteId())
            connection()->noteRestartNeeded(Engine::RestartReason::Routing);
    };
    QDialog* editor;
    if (profile->isRaw) {
        auto* raw = new RawRouteItem(this, profile);
        connect(raw, &RawRouteItem::settingsChanged, this, onSaved);
        editor = raw;
    } else {
        auto* item = new RouteItem(this, profile);
        connect(item, &RouteItem::settingsChanged, this, onSaved);
        editor = item;
    }
    // The API must not edit what this editor saves back on OK.
    auto routeLock = std::make_shared<Engine::EditLock>(Engine::EditTarget::Routes, routeId);
    connect(editor, &QDialog::finished, this, [this, editor, routeLock]() mutable {
        routeLock.reset();
        editor->deleteLater();
        setDialogInUse(false);
    });
    editor->setWindowModality(Qt::ApplicationModal);
    editor->show();
}

void MainWindow::on_menu_vpn_settings_triggered() {
    USE_DIALOG(DialogVPNSettings)
}
void MainWindow::on_menu_account_lab_triggered() {
    USE_DIALOG(DialogAccountLab)
}
void MainWindow::on_menu_relay_modes_triggered() {
    USE_DIALOG(DialogRelayModes)
}
void MainWindow::on_menu_vk_relay_settings_triggered() {
    USE_DIALOG(DialogVKRelay)
}

void MainWindow::on_menu_preset_settings_triggered() {
    USE_DIALOG(DialogPresetSettings)
}

void MainWindow::on_menu_otp_manager_triggered() {
    USE_DIALOG(DialogOtpManager)
}

void MainWindow::on_menu_integration_settings_triggered() {
    if (dialog_is_using) return;
    setDialogInUse(true);
    auto dialog = new DialogIntegration(this, getActionsForShortcut());
    connect(dialog, &QDialog::finished, this, [=,this]
    {
        dialog->deleteLater();
        setDialogInUse(false);
    });
    dialog->show();
}

void MainWindow::saveWindowState() {
    auto* settings = Configs::dataManager->settingsRepo.get();

    settings->mainWindowGeometry = this->saveGeometry().toBase64(QByteArray::Base64Encoding);
    if (!isMaximized()) {
        auto news = QString("%1x%2").arg(size().width()).arg(size().height());
        if (settings->mw_size != news) settings->mw_size = news;
    }
    settings->splitter_state = ui->splitter->saveState().toBase64();
}

void MainWindow::on_commitDataRequest() {
    saveWindowState();
    exitController()->persistSessionState();
}

void MainWindow::on_menu_exit_triggered() {
    // A teardown already running quits on its own; a second request would cut its nested waits short.
    if (Configs::dataManager->settingsRepo->prepare_exit || exitController()->exitInProgress()) return;
    exitController()->setExitInProgress(true);
    // A request made during the teardown below may overwrite exit_reason.
    const auto reason = exit_reason;
    const bool unattended = m_exitUnattended;
    const bool restart = reason == ExitReason::Restart || reason == ExitReason::RestartWithTun ||
                         reason == ExitReason::RestartElevated;
    const auto program = QApplication::applicationFilePath();
    QStringList arguments;
    if (restart) {
        arguments = LaunchArgs_WithoutPayload(Configs::dataManager->settingsRepo->argv);
        if (arguments.length() > 0) {
            arguments.removeFirst();
            arguments.removeAll("-tray");
            arguments.removeAll("-flag_restart_tun_on");
        }
        if (reason == ExitReason::RestartWithTun) arguments << "-flag_restart_tun_on";
        if (unattended && m_exitKeepTray) arguments << "-tray";
    }

    bool relaunched = false;
#ifdef Q_OS_WIN
    if (reason == ExitReason::RestartWithTun || reason == ExitReason::RestartElevated) {
        // Asked before the teardown so a declined UAC prompt leaves this instance running; the new one waits for this pid to exit.
        const auto elevatedArguments = arguments + QStringList{QString("-wait_pid=%1").arg(QCoreApplication::applicationPid())};
        const bool launched = WinCommander::runProcessElevated(program, elevatedArguments, QApplication::applicationDirPath(), 1, false) == 0;
        if (!launched) {
            exitController()->setExitInProgress(false);
            exit_reason = ExitReason::None;
            MW_show_log(tr("Restart as administrator was cancelled, Rawline keeps running"));
            return;
        }
        Configs::dataManager->settingsRepo->windows_set_admin = true;
        Configs::dataManager->settingsRepo->Save();
        relaunched = true;
    }
    if (reason == ExitReason::RunUpdater && (Windows_IsInAdmin() ? Configs::dataManager->settingsRepo->flag_use_appdata
                                                                 : !Sys::CoreElevation::InstallDirWritable())) {
        // This Rawline cannot replace its own files, or its archive is in AppData, where the updater does not look: the elevated
        // helper copies the archive over and starts the updater once this process has exited.
        const int code = Sys::CoreElevation::RunUpdater(Configs::GetBasePath() + "/Rawline.zip", QCoreApplication::applicationPid());
        if (code != Sys::CoreElevation::HelperOk) {
            exitController()->setExitInProgress(false);
            exit_reason = ExitReason::None;
            if (code == -1) {
                MW_show_log(tr("The update was cancelled, Rawline keeps running"));
            } else {
                MessageBoxWarning(QObject::tr("Update"), Sys::CoreElevation::ResultText(code));
            }
            return;
        }
        relaunched = true;
    }
#endif

    Engine::host()->shutdown(!unattended);
    if (reason == ExitReason::RunUpdater && !relaunched) {
        QDir::setCurrent(QApplication::applicationDirPath());
#ifdef Q_OS_WIN
        QFile::remove("./RawlineUpdater.old");
        QFile::copy("./RawlineUpdater.exe", "./RawlineUpdater.old");
        QProcess::startDetached("./RawlineUpdater.old", QStringList{QString::number(QCoreApplication::applicationPid())});
#else
        QProcess::startDetached("./RawlineUpdater", QStringList{QString::number(QCoreApplication::applicationPid())});
#endif
    } else if (restart && !relaunched) {
        QDir::setCurrent(QApplication::applicationDirPath());
        // Until this process exits it holds the data dir lock and still answers on the instance socket.
        arguments << QString("-wait_pid=%1").arg(QCoreApplication::applicationPid());
        QProcess::startDetached(program, arguments);
    }
    QCoreApplication::quit();
}

void MainWindow::request_unattended_exit(ExitReason reason) {
    if (Configs::dataManager->settingsRepo->prepare_exit || exitController()->exitInProgress()) return;
    m_exitUnattended = true;
    m_exitKeepTray = isHidden();
    exit_reason = reason;
    on_menu_exit_triggered();
}

void MainWindow::toggle_system_proxy() {
    auto currentState = Configs::dataManager->settingsRepo->spmode_system_proxy;
    if (currentState) {
        connection()->setSystemProxy(false);
    } else {
        connection()->setSystemProxy(true);
    }
}

void MainWindow::toggle_tun() {
    const auto state = connection()->connectionState();
    if (state == ConnectionState::Connecting || state == ConnectionState::Stopping) return;
    connection()->setTun(!Configs::dataManager->settingsRepo->spmode_vpn);
}

bool MainWindow::StopVPNProcess() {
    supervisor()->killForPrivilegeChange();
    return true;
}

void MainWindow::show_startstop_menu() {
    if (!Configs::dataManager->settingsRepo->kill_switch) return;
    QMenu menu(this);
    connect(menu.addAction(tr("Disable Kill Switch")), &QAction::triggered, this, [this] { confirm_disable_kill_switch(); });
    auto *button = ui->toolButton_startstop;
    menu.exec(button->mapToGlobal(QPoint(0, button->height())));
}

void MainWindow::confirm_disable_kill_switch() {
    auto *box = new QMessageBox(QMessageBox::Warning, tr("Disable kill switch"),
                                tr("Turn off the kill switch? Traffic that does not go through Rawline will no longer be blocked."),
                                QMessageBox::NoButton, this);
    box->setAttribute(Qt::WA_DeleteOnClose);
    auto *disable = box->addButton(tr("Disable Kill Switch"), QMessageBox::DestructiveRole);
    auto *cancel = box->addButton(QMessageBox::Cancel);
    // Cancel is the default, so a stray Enter cannot complete the two-step disable.
    box->setDefaultButton(cancel);
    box->setEscapeButton(cancel);
    connect(box, &QMessageBox::finished, this, [this, box, disable] {
        if (box->clickedButton() == disable) connection()->disableKillSwitch();
    });
    box->open();
}

namespace {

bool isNewer(QString assetName) {
    return ReleaseVersion::IsNewer(ReleaseVersion::FromAsset(assetName), QString(NKR_VERSION));
}

constexpr auto dashboardDownloadURL = "https://github.com/SagerNet/sing-box-dashboard/archive/refs/heads/gh-pages.zip";

} // namespace

void MainWindow::OpenDashboard() {
    const auto &settings = *Configs::dataManager->settingsRepo;
    const auto port = settings.core_box_api_port;
    if (port <= 0) {
        MessageBoxWarning(software_name, tr("The sing-box API is disabled. Set a listen port in Preferences > Basic Settings > Core."));
        return;
    }
    if (settings.started_id < 0) {
        MessageBoxWarning(software_name, tr("Start a profile first; the dashboard is served by the running core."));
        return;
    }

    const auto show = [this, port] {
        Engine::Dashboard::SeedApi();
        // Fragment, not query: browsers never send it to the server.
        QUrl url(QString("http://127.0.0.1:%1/dashboard/rawline.html").arg(port));
        url.setFragment(QString("secret=%1&url=127.0.0.1:%2")
                            .arg(QString::fromUtf8(QUrl::toPercentEncoding(Configs::dataManager->settingsRepo->core_box_api_secret)))
                            .arg(port),
                        QUrl::StrictMode);
        QDesktopServices::openUrl(url);
    };

    Engine::Dashboard::SeedApi();
    if (QFile::exists(QDir(Configs::apiDashboardDir).filePath("index.html"))) {
        show();
        return;
    }

    if (QMessageBox::question(this, tr("Web dashboard"),
                              tr("The dashboard is not installed yet. Download it now?"))
        != QMessageBox::StandardButton::Yes) {
        return;
    }

    runOnNewThread([=, this] {
        if (!mu_download_dashboard.tryLock()) {
            runOnUiThread([=, this] {
                MessageBoxWarning(tr("Cannot start"), tr("A dashboard download is already running"));
            });
            return;
        }
        const auto archive = QString("rawline-dashboard.zip");
        auto error = NetworkRequestHelper::DownloadAsset(dashboardDownloadURL, archive, true);
        if (error.isEmpty()) {
            bool ok = false;
            error = API::defaultClient->InstallDashboard(&ok, Configs::GetBasePath() + "/" + archive,
                                                         QDir(Configs::apiDashboardDir).absolutePath());
            if (!ok && error.isEmpty()) error = tr("The core did not answer.");
        }
        QFile::remove(Configs::GetBasePath() + "/" + archive);
        mu_download_dashboard.unlock();

        runOnUiThread([=, this] {
            if (!error.isEmpty()) {
                MessageBoxWarning(tr("Failed to install the dashboard"), error);
                return;
            }
            show();
        });
    });
}

namespace {
    QString formatMarkdownInlineHtml(const QString &line) {
        QString s = line.trimmed();
        // Replace markdown links [label](url) with label.
        static const QRegularExpression linkRe(QStringLiteral(R"(\[([^\]]+)\]\([^)]+\))"));
        s.replace(linkRe, QStringLiteral(R"(\1)"));
        // Escape HTML first, then restore **bold** and `code`.
        s = s.toHtmlEscaped();
        static const QRegularExpression boldRe(QStringLiteral(R"(\*\*([^*]+)\*\*)"));
        s.replace(boldRe, QStringLiteral(R"(<b>\1</b>)"));
        static const QRegularExpression codeRe(QStringLiteral(R"(`([^`]+)`)"));
        s.replace(codeRe, QStringLiteral(R"(<code>\1</code>)"));
        return s;
    }

    QString formatReleaseNotesHtml(const QString &versionLabel, const QString &rawBody) {
        QString body = rawBody;
        body.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
        // Strip HTML comments (e.g. update metadata blocks).
        static const QRegularExpression commentRe(QStringLiteral(R"(<!--[\s\S]*?-->)"));
        body.remove(commentRe);

        const QStringList lines = body.split(QLatin1Char('\n'));
        static const QRegularExpression headingRe(QStringLiteral(R"(^\s*(#{1,4})\s+(.+?)\s*$)"));
        static const QRegularExpression bulletRe(QStringLiteral(R"(^\s*(?:[-*•]|\d+\.)\s+(.+?)\s*$)"));
        static const QRegularExpression hrRe(QStringLiteral(R"(^\s*[-*_]{3,}\s*$)"));

        auto isWhatsNewHeading = [](const QString &title) {
            const QString low = title.toLower();
            return low.contains(QStringLiteral("что нового")) ||
                   low.contains(QStringLiteral("what's new")) ||
                   low.contains(QStringLiteral("whats new")) ||
                   low.contains(QStringLiteral("изменени")) ||
                   low.contains(QStringLiteral("changelog"));
        };
        auto isStopHeading = [](const QString &title) {
            const QString low = title.toLower();
            return low.contains(QStringLiteral("sha256")) ||
                   low.contains(QStringLiteral("checksum")) ||
                   low.contains(QStringLiteral("контрольн")) ||
                   low.contains(QStringLiteral("установк")) ||
                   low.contains(QStringLiteral("скачать")) ||
                   low.contains(QStringLiteral("download"));
        };

        QString sectionTitle;
        QStringList items;
        int startIdx = -1;
        int startLevel = 0;

        for (int i = 0; i < lines.size(); ++i) {
            const auto m = headingRe.match(lines[i]);
            if (m.hasMatch() && isWhatsNewHeading(m.captured(2))) {
                startIdx = i + 1;
                startLevel = m.captured(1).size();
                sectionTitle = m.captured(2).trimmed();
                break;
            }
        }

        if (startIdx >= 0) {
            for (int i = startIdx; i < lines.size(); ++i) {
                const QString &line = lines[i];
                if (hrRe.match(line).hasMatch()) break;
                const auto hm = headingRe.match(line);
                if (hm.hasMatch()) {
                    const int lvl = hm.captured(1).size();
                    if (lvl <= startLevel || isStopHeading(hm.captured(2))) break;
                    continue;
                }
                const auto bm = bulletRe.match(line);
                if (bm.hasMatch()) {
                    items << bm.captured(1).trimmed();
                }
            }
        }

        if (items.isEmpty()) {
            // Fallback: collect bullet items from the release body, ignoring badges/tables/checksums.
            for (const QString &line : lines) {
                const auto hm = headingRe.match(line);
                if (hm.hasMatch() && isStopHeading(hm.captured(2))) break;
                const auto bm = bulletRe.match(line);
                if (bm.hasMatch()) {
                    items << bm.captured(1).trimmed();
                }
            }
        }

        if (sectionTitle.isEmpty()) {
            sectionTitle = versionLabel.isEmpty()
                               ? RuText("Что нового")
                               : RuText("Что нового в %1").arg(versionLabel);
        }

        QString html;
        html += QStringLiteral("<p style=\"margin:0 0 8px 0;\"><b>%1</b> %2</p>")
                    .arg(QObject::tr("Update found:").toHtmlEscaped(), versionLabel.toHtmlEscaped());
        if (!items.isEmpty()) {
            html += QStringLiteral("<p style=\"margin:0 0 6px 0;\"><b>%1</b></p>")
                        .arg(formatMarkdownInlineHtml(sectionTitle));
            html += QStringLiteral("<ul style=\"margin:0; padding-left:18px;\">");
            const int limit = qMin(items.size(), 25);
            for (int i = 0; i < limit; ++i) {
                html += QStringLiteral("<li style=\"margin-bottom:4px;\">%1</li>")
                            .arg(formatMarkdownInlineHtml(items[i]));
            }
            html += QStringLiteral("</ul>");
        }
        return html;
    }
}

void MainWindow::maybeCheckUpdateSilent() {
    if (!ui || !ui->actionCheck_For_Update || !ui->actionCheck_For_Update->isEnabled()) return;
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (m_lastSilentUpdateCheckMs > 0 && (now - m_lastSilentUpdateCheckMs) < 30 * 60 * 1000) return;
    if (m_silentUpdateChecking.exchange(true)) return;
    m_lastSilentUpdateCheckMs = now;
    runOnNewThread([this] {
        CheckUpdate(true);
        m_silentUpdateChecking.store(false);
    });
}

void MainWindow::setAvailableUpdate(const QString &version) {
    const bool hasUpdate = !version.trimmed().isEmpty();
    if (newHome) newHome->setUpdateAvailable(hasUpdate);
    if (!ui || !ui->actionCheck_For_Update) return;
    if (hasUpdate) {
        QString label = version.trimmed();
        if (label.startsWith(QStringLiteral("Rawline "), Qt::CaseInsensitive)) {
            label = label.mid(8).trimmed();
        }
        ui->actionCheck_For_Update->setText(RuText("Обновить до %1").arg(label));
        QPixmap pm(14, 14);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(NewStyle::light() ? NewStyle::accent() : Qt::white);
        p.drawEllipse(QPointF(10.0, 4.0), 3.5, 3.5);
        p.end();
        const QIcon dotIcon(pm);
        ui->actionCheck_For_Update->setIcon(dotIcon);
        if (ui->menu_program) ui->menu_program->setIcon(dotIcon);
    } else {
        ui->actionCheck_For_Update->setText(tr("Check Update"));
        ui->actionCheck_For_Update->setIcon(QIcon());
        if (ui->menu_program) ui->menu_program->setIcon(QIcon());
    }
}

void MainWindow::CheckUpdate(bool silent) {
    QString search;
#ifdef Q_OS_WIN
#  ifdef Q_PROCESSOR_ARM_64
    search = "windows-arm64";
#  else
#    ifdef Q_OS_WIN64
        if (WinVersion::IsBuildNumGreaterOrEqual(BuildNumber::Windows_10_1809))
            search = "windows64";
        else
	        search = "windowslegacy64";
#    else
	    search = "windows32";
#    endif
#  endif
#endif
#ifdef Q_OS_LINUX
#  ifdef Q_PROCESSOR_X86_64
    search = "linux-amd64";
#  else
    search = "linux-arm64";
#  endif
#endif
#ifdef Q_OS_MACOS
#  ifdef Q_PROCESSOR_X86_64
	search = "macos-amd64";
#  else
	search = "macos-arm64";
#  endif
#endif
    if (search.isEmpty()) {
        if (!silent) {
            runOnUiThread([=,this] {
                MessageBoxWarning(QObject::tr("Update"), QObject::tr("Not official support platform"));
            });
        }
        return;
    }

    // TLS vouches for the answer; the archive itself is checked against the SHA-256 GitHub reports for it.
    HttpGetOptions options;
    options.strictTls = true;
    const QString forkRepository = QStringLiteral(RAWLINE_REPOSITORY);
    if (forkRepository.isEmpty()) {
        if (!silent) {
            runOnUiThread([=,this] { MessageBoxInfo(tr("Update"), tr("This Rawline build has no update repository configured.")); });
        }
        return;
    }
    auto resp = NetworkRequestHelper::HttpGet("https://api.github.com/repos/" + forkRepository + "/releases", options);
    if (!resp.error.isEmpty()) {
        if (!silent) {
            runOnUiThread([=,this] {
                MessageBoxWarning(QObject::tr("Update"), QObject::tr("Requesting update error: %1").arg(resp.error + "\n" + resp.data));
            });
        }
        return;
    }

    QString assets_name, release_name, release_digest, release_download_url, release_url, release_note, note_pre_release;
    QJsonArray array = QString2QJsonArray(resp.data);
    for (const QJsonValue value : array) {
        QJsonObject release = value.toObject();
        if (release["prerelease"].toBool() && !Configs::dataManager->settingsRepo->allow_beta_update) continue;
        for (const QJsonValue asset : release["assets"].toArray()) {
            if (asset["name"].toString().contains(search) && asset["name"].toString().section('.', -1) == QString("zip")) {
                if (!release_download_url.isEmpty() && !ReleaseVersion::IsNewer(
                        ReleaseVersion::FromAsset(asset["name"].toString()), ReleaseVersion::FromAsset(assets_name))) continue;
                note_pre_release = release["prerelease"].toBool() ? " (Pre-release)" : "";
                release_name = release["name"].toString().trimmed();
                if (release_name.isEmpty()) release_name = release["tag_name"].toString().trimmed();
                release_url = release["html_url"].toString();
                release_note = release["body"].toString();
                assets_name = asset["name"].toString();
                release_download_url = asset["browser_download_url"].toString();
                release_digest = asset["digest"].toString();
                break;
            }
        }
    }

    if (release_download_url.isEmpty() || !isNewer(assets_name)) {
        runOnUiThread([=,this] {
            setAvailableUpdate(QString());
            if (!silent) MessageBoxInfo(QObject::tr("Update"), QObject::tr("No update"));
        });
        return;
    }

    const QString foundVersion = release_name.isEmpty() ? assets_name : release_name;
    runOnUiThread([this, foundVersion] { setAvailableUpdate(foundVersion); });
    if (silent) return;

    runOnUiThread([=,this] {
        const auto headless = Sys::HostPresence::OtherHeadless();
        const bool headlessSameInstall = headless && Sys::HostPresence::SameInstall(*headless, QCoreApplication::applicationDirPath());
        bool allow_updater = !Configs::dataManager->settingsRepo->flag_use_appdata;
#ifdef Q_OS_WIN
        if (Sys::CoreElevation::InstallDirWritable() ? Windows_IsInAdmin() && Engine::Bootstrap::PinnedToUserDataDir()
                                                     : Sys::CoreElevation::CanGrant()) {
            allow_updater = true;
        }
#endif
        allow_updater = allow_updater && !headlessSameInstall;
#ifdef Q_OS_MACOS
        allow_updater = false;
#endif
        const QString displayVersion = release_name.isEmpty() ? assets_name : release_name;
        QMessageBox box(QMessageBox::Question, QObject::tr("Update") + note_pre_release,
                        formatReleaseNotesHtml(displayVersion, release_note));
        box.setTextFormat(Qt::RichText);
        if (headlessSameInstall) {
            box.setInformativeText(tr("Update is unavailable while a background Rawline (PID %1) runs from this installation; stop it first.")
                                       .arg(headless->pid));
        }
        QAbstractButton *btn1 = nullptr;
        if (allow_updater) {
            btn1 = box.addButton(QObject::tr("Update"), QMessageBox::AcceptRole);
        }
        QAbstractButton *btn2 = box.addButton(QObject::tr("Open in browser"), QMessageBox::AcceptRole);
        box.addButton(QObject::tr("Close"), QMessageBox::RejectRole);
        box.exec();
        if (btn1 == box.clickedButton() && allow_updater) {
            runOnNewThread([=,this] {
                if (!mu_download_update.tryLock()) {
                    runOnUiThread([=,this](){
                        MessageBoxWarning(tr("Cannot start"), tr("Last download request has not finished yet"));
                    });
                    return;
                }
                QString errors;
                if (const QUrl url(release_download_url); url.scheme() != "https" || url.host() != "github.com") {
                    errors += RuText("Неожиданный адрес обновления: %1").arg(release_download_url);
                } else if (!release_digest.startsWith("sha256:")) {
                    errors += RuText("GitHub не сообщил контрольную сумму обновления, поэтому проверить файл нельзя. Повторите позже или скачайте его в браузере.");
                } else {
                    auto res = NetworkRequestHelper::DownloadAsset(release_download_url, "Rawline.zip", false, true, [release_digest](const QByteArray &body) {
                        return release_digest == "sha256:" + QString::fromLatin1(QCryptographicHash::hash(body, QCryptographicHash::Sha256).toHex());
                    });
                    if (!res.isEmpty()) {
                        errors += res;
                    }
                }
                mu_download_update.unlock();
                runOnUiThread([=,this] {
                    if (errors.isEmpty()) {
                        auto q = QMessageBox::question(nullptr, QObject::tr("Update"),
                                                       QObject::tr("Update is ready, restart to install?"));
                        if (q == QMessageBox::StandardButton::Yes) {
                            this->exit_reason = ExitReason::RunUpdater;
                            on_menu_exit_triggered();
                        }
                    } else {
                        MessageBoxWarning(tr("Failed to download update assets"), errors);
                    }
                });
            });
        } else if (btn2 == box.clickedButton()) {
            QDesktopServices::openUrl(QUrl(release_url));
        }
    });
}
