// --ui-tour <dir>: walks the new interface in each of its themes and saves what the screen shows, for CI.
// The whole screen is grabbed, so window corners, shadows and translucency come out as the user sees them.
#include "include/ui/setting/RouteItem.h"
#include "include/ui/widget/NewHome.hpp"

#include "include/ui/mainwindow.h"
#include "include/ui/setting/DpiPage.h"
#include "include/ui/setting/WarpPage.h"
#include "include/ui/group/dialog_edit_group.h"
#include "include/ui/profile/dialog_edit_profile.h"
#include "include/ui/profile/dialog_server_version.h"
#include "include/configs/outbounds/csqtt.h"
#include "include/ui/utils/ProfilesTableModel.h"
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/setting/dialog_basic_settings.h"
#include "include/ui/setting/dialog_servers.h"
#include "include/ui/widget/StartStopButton.hpp"
#include "include/configs/sub/GroupUpdater.hpp"
#include "include/configs/sub/warp.h"
#include "include/scanner/ScanManager.h"
#include "include/ui/scanner/dialog_warp_finder.h"
#include "include/ui/setting/dialog_compound_test.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/engine/EngineHost.h"
#include "include/engine/services/GroupService.h"

#include <QApplication>
#include <QBoxLayout>
#include <QCheckBox>
#include <QRadioButton>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QTextStream>
#include <QMenu>
#include <QMessageBox>
#include <QMouseEvent>
#include <QFontMetrics>
#include <QHeaderView>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include "include/database/GroupsRepo.h"
#include <QPointer>
#include <QListWidget>
#include <QPushButton>
#include <QStyleFactory>
#include <QRegularExpression>
#include <QScreen>
#include <QScrollBar>
#include <QTreeWidget>
#include <QToolButton>
#include <QScrollArea>
#include <QWheelEvent>
#include <QTabWidget>
#include <QTimer>
#include <QTreeView>

#include <algorithm>
#include <cstdlib>
#include <functional>
#include <tuple>
#include <memory>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <qt_windows.h>
#include "include/sys/windows/WinVersion.h"
#endif

namespace {
#ifdef Q_OS_WIN
    // The title strip as the window holds it now, without waiting for a composed frame.
    QByteArray captionPixels(HWND hwnd) {
        RECT bounds{};
        if (!GetWindowRect(hwnd, &bounds)) return {};
        const int width = bounds.right - bounds.left, height = 32;
        BITMAPINFO info{};
        info.bmiHeader = {sizeof(BITMAPINFOHEADER), width, -height, 1, 32, BI_RGB};
        void *bits = nullptr;
        const HDC source = GetWindowDC(hwnd), copy = CreateCompatibleDC(source);
        const HBITMAP bitmap = CreateDIBSection(copy, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
        QByteArray pixels;
        if (bitmap) {
            const auto previous = SelectObject(copy, bitmap);
            if (BitBlt(copy, 0, 0, width, height, source, 0, 0, SRCCOPY)) {
                GdiFlush();
                pixels = QByteArray(static_cast<const char *>(bits), qsizetype(width) * height * 4);
                for (qsizetype i = 3; i < pixels.size(); i += 4) pixels[i] = 0; // the unused byte
            }
            SelectObject(copy, previous);
            DeleteObject(bitmap);
        }
        DeleteDC(copy);
        ReleaseDC(hwnd, source);
        return pixels;
    }

    // Everything the application does to its window that makes Windows repaint a caption. The last action goes
    // past our handler, as in 1.2.5: it shows that the comparison notices a system caption.
    bool systemCaptionStaysHidden(HWND hwnd, const char *name) {
        bool hidden = true;
        const auto compare = [&](const char *action, const std::function<void()> &run, bool expected = true) {
            const auto before = captionPixels(hwnd);
            run();
            const auto after = captionPixels(hwnd);
            const bool same = !before.isEmpty() && before == after;
            QString folder;
            for (const auto &argument : QCoreApplication::arguments())
                if (argument.startsWith(QLatin1String("--ui-tour="))) folder = argument.mid(10);
            QFile report(folder + QStringLiteral("/caption-check.txt"));
            if (report.open(QIODevice::Append | QIODevice::Text))
                report.write(QByteArray(name) + ", " + action + ": " + (same ? "unchanged" : "REPAINTED") + "\n");
            if (!same && !before.isEmpty() && before.size() == after.size()) {
                const auto save = [&](const QByteArray &pixels, const QString &when) {
                    QImage(reinterpret_cast<const uchar *>(pixels.constData()), int(pixels.size() / 4 / 32), 32, QImage::Format_RGB32)
                        .save(folder + "/caption-" + QString::fromLatin1(name) + "-" + QString::fromLatin1(action).replace(' ', '-') + when);
                };
                save(before, QStringLiteral("-1before.png"));
                save(after, QStringLiteral("-2after.png"));
            }
            if (expected && !same) hidden = false;
            // The next action starts from our own title bar again.
            if (!same) RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW);
        };
        wchar_t title[512]{};
        GetWindowTextW(hwnd, title, 512);
        compare("title", [&] { SetWindowTextW(hwnd, L"Caption check"); });
        compare("title back", [&] { SetWindowTextW(hwnd, title); });
        for (const WPARAM kind : {WPARAM(ICON_SMALL), WPARAM(ICON_BIG)}) {
            const auto icon = SendMessageW(hwnd, WM_GETICON, kind, 0);
            compare(kind == ICON_BIG ? "big icon" : "small icon", [&] { SendMessageW(hwnd, WM_SETICON, kind, reinterpret_cast<LPARAM>(LoadIconW(nullptr, IDI_WARNING))); });
            compare(kind == ICON_BIG ? "big icon back" : "small icon back", [&] { SendMessageW(hwnd, WM_SETICON, kind, icon); });
        }
        compare("disabled", [&] { EnableWindow(hwnd, FALSE); });
        compare("enabled", [&] { EnableWindow(hwnd, TRUE); });
        compare("inactive", [&] { SendMessageW(hwnd, WM_NCACTIVATE, FALSE, 0); });
        compare("active", [&] { SendMessageW(hwnd, WM_NCACTIVATE, TRUE, 0); });
        if (const HMENU menu = GetSystemMenu(hwnd, FALSE)) {
            compare("menu item off", [&] { EnableMenuItem(menu, SC_CLOSE, MF_BYCOMMAND | MF_GRAYED); });
            compare("menu item on", [&] { EnableMenuItem(menu, SC_CLOSE, MF_BYCOMMAND | MF_ENABLED); });
        }
        compare("frame", [&] { RedrawWindow(hwnd, nullptr, nullptr, RDW_FRAME | RDW_INVALIDATE | RDW_ERASENOW | RDW_NOCHILDREN); });
        const auto icon = SendMessageW(hwnd, WM_GETICON, ICON_BIG, 0);
        compare("control", [&] { DefWindowProcW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(LoadIconW(nullptr, IDI_WARNING))); }, false);
        SendMessageW(hwnd, WM_SETICON, ICON_BIG, icon);
        RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
        return hidden;
    }
#endif
    // Sample servers on documentation addresses: rows to look at, nothing to connect to.
    const char *kSampleLinks =
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=reality&type=tcp&sni=example.com&pbk=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY&sid=01#%F0%9F%87%B8%F0%9F%87%AA%20se-tcp-reality\n"
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.11:443?security=tls&type=xhttp&sni=example.com#%F0%9F%87%B7%F0%9F%87%BA%20ru-xhttp-tls\n"
        "hysteria2://secret@203.0.113.12:443?sni=example.com#%F0%9F%87%A9%F0%9F%87%AA%20de-hy2\n"
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@203.0.113.13:8388#nl-ss%20%F0%9F%8F%B3%EF%B8%8F\n";

    struct Tour {
        MainWindow *mw;
        QDir dir;
        QList<std::pair<QString, std::function<void()>>> steps;
        int at = 0;
        QString theme;

        void shoot(const QString &name) {
            const QString file = dir.filePath(QStringLiteral("%1-%2-%3.png").arg(theme).arg(at, 3, 10, QLatin1Char('0')).arg(name));
            if (QScreen *screen = QGuiApplication::primaryScreen()) screen->grabWindow(0).save(file);
        }
        // Everything the step opened goes away before the next one: popups, menus and dialog windows.
        void clear() {
            for (int pass = 0; pass < 3; ++pass) {
                if (QWidget *popup = QApplication::activePopupWidget()) { popup->close(); continue; }
                bool closed = false;
                for (QWidget *w : QApplication::topLevelWidgets()) {
                    if (w == mw || !w->isVisible()) continue;
                    if (auto *dialog = qobject_cast<QDialog *>(w)) dialog->reject();
                    else w->close();
                    closed = true;
                }
                if (!closed) break;
            }
        }
    };

    void next(const std::shared_ptr<Tour> &tour);

    void run(const std::shared_ptr<Tour> &tour) {
        if (tour->at >= tour->steps.size()) {
            if (auto *host = Engine::host()) host->shutdown();
            QCoreApplication::exit(0);
            return;
        }
        const auto &[name, open] = tour->steps[tour->at];
        if (name == QLatin1String("theme-switch-regression")) {
            open();
            tour->shoot(name);
            tour->clear();
            next(tour);
            return;
        }
        // Armed first: a step that opens a modal dialog returns only once the dialog is closed.
        QTimer::singleShot(1400, qApp, [tour, name = name] {
            if (name == QLatin1String("edit-freeturn")) {
                DialogEditProfile *dialog = nullptr;
                for (auto *widget : QApplication::topLevelWidgets()) {
                    if (auto *editor = qobject_cast<DialogEditProfile *>(widget); editor && editor->isVisible()) {
                        dialog = editor;
                        break;
                    }
                }
                auto *box = dialog ? dialog->findChild<QDialogButtonBox *>() : nullptr;
                auto *ok = box ? box->button(QDialogButtonBox::Ok) : nullptr;
                if (!ok || !ok->isVisible() ||
                    !dialog->screen()->availableGeometry().contains(QRect(ok->mapToGlobal(QPoint()), ok->size())))
                    qFatal("The FreeTurn save button is outside the available screen");
            }
            if (!name.isEmpty()) tour->shoot(name);
            tour->clear();
            next(tour);
        });
        open();
    }

    void next(const std::shared_ptr<Tour> &tour) {
        ++tour->at;
        QTimer::singleShot(500, qApp, [tour] { run(tour); });
    }
}

void NewHome::runTour(MainWindow *mw, const QString &dir) {
    auto tour = std::make_shared<Tour>();
    tour->mw = mw;
    QDir().mkpath(dir);
    tour->dir = QDir(dir);
    auto &s = tour->steps;
    const auto action = [](QAction *a) { return [a] { a->trigger(); }; };
    const auto home = [mw] { return mw->newHome; };

    s << std::pair{QString(), std::function<void()>([tour] {
        tour->clear();
        auto name = QStringLiteral("Server \U0001F3F3\uFE0F Example \U0001F1E9\U0001F1EA");
        const auto white = NewStyle::takeProfileFlag(name);
        if (white != QStringLiteral("\U0001F3F3\uFE0F") || name != QStringLiteral("Server Example \U0001F1E9\U0001F1EA") ||
            NewStyle::flag(white, 28, 1).toImage().pixelColor(13, 10) != QColor(Qt::white))
            qFatal("The white flag did not move from the name into the badge");
        name = QStringLiteral("Pride \U0001F3F3\uFE0F\u200D\U0001F308Server");
        if (NewStyle::takeProfileFlag(name) != QStringLiteral("\U0001F3F3\uFE0F\u200D\U0001F308") || name != QStringLiteral("Pride Server"))
            qFatal("A joined flag swallowed part of the profile name");
        Subscription::updater()->ImportText(QString::fromUtf8(kSampleLinks));
        // Local sample data only: display the subscription routing row without fetching a subscription.
        if (const auto group = Configs::dataManager->groupsRepo->CurrentGroup()) group->url = QStringLiteral("https://subscription.example.invalid");
    })};
    for (const QString theme : {QString::fromLatin1(NewStyle::OledTheme), QString::fromLatin1(NewStyle::WhiteTheme),
                                QString::fromLatin1(NewStyle::PastelTheme), QString::fromLatin1(NewStyle::PastelLightTheme),
                                QString::fromLatin1(NewStyle::GreyTheme), QString::fromLatin1(NewStyle::WinterTheme)}) {
        s << std::pair{QString(), std::function<void()>([tour, mw, theme] {
            tour->theme = theme;
            Configs::dataManager->settingsRepo->theme = theme;
            Configs::dataManager->settingsRepo->new_layout_panel = QStringLiteral("left");
            themeManager()->ApplyTheme(theme);
            mw->showNormal();
            const auto area = mw->screen()->availableGeometry().adjusted(12, 12, -12, -12);
            mw->resize(QSize(1000, 700).boundedTo(area.size() - (mw->frameSize() - mw->size())));
            mw->move(area.topLeft());
            mw->raise();
            mw->activateWindow();
        })};
        s << std::pair{QStringLiteral("home"), std::function<void()>([home] {
            // One WARP profile with a made-up identity, for the cloud in the list.
            static bool added = false;
            if (!added) {
                added = true;
                Configs_network::WarpIdentity identity;
                identity.privateKey = QStringLiteral("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=");
                identity.peerPublicKey = QStringLiteral("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=");
                identity.endpoint = QStringLiteral("192.0.2.1:2408");
                identity.ipv4 = QStringLiteral("172.16.0.2");
                auto warp = Configs_network::MakeWarpProfile(QStringLiteral("wireguard"), QStringLiteral("WARP 1"), identity, {});
                if (!warp || !Configs::dataManager->profilesRepo->AddProfile(warp, Configs::dataManager->settingsRepo->current_group))
                    qFatal("The sample WARP profile was not saved");
                Configs_network::KeepOnUpdate(warp->id);
                MW_dialog_message(MwMessage::ProfileChanged, {});
            }
            if (auto *h = home(); h && h->m_list->model() && h->m_list->model()->rowCount() > 1) h->m_list->setCurrentIndex(h->m_list->model()->index(1, 0));
        })};
        s << std::pair{QStringLiteral("idle-profile-target"), std::function<void()>([home, mw] {
            auto *list = home()->m_list;
            auto *selection = list->selectionModel();
            const auto next = list->model()->index(1, list->modelColumn());
            if (!next.isValid()) qFatal("Idle profile test needs at least two profiles");
            selection->clearSelection();
            home()->refreshConnectionOrb();
            const int defaultId = mw->get_profile_to_start();
            if (defaultId < 0 || list->rowDelegate->idleTargetId != defaultId || list->rowDelegate->runningId >= 0)
                qFatal("The idle connection target is missing");
            selection->select(next, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
            if (list->rowDelegate->idleTargetId != next.data(ProfilesTableModel::ProfileIdRole).toInt())
                qFatal("The idle connection target did not follow the selection");
            selection->clearSelection();
        })};
#ifdef Q_OS_WIN
        s << std::pair{QString(), std::function<void()>([mw] {
            const auto *caption = mw->findChild<QWidget *>(QStringLiteral("rawlineMainCaption"));
            if (!caption || !caption->isVisible()) qFatal("The Rawline title bar is not visible");
            const auto buttons = caption->findChildren<QAbstractButton *>(QString(), Qt::FindDirectChildrenOnly);
            if (buttons.size() != 3) qFatal("The window caption is missing its controls");
            const auto hwnd = reinterpret_cast<HWND>(mw->winId());
            buttons[1]->click();
            if (!IsZoomed(hwnd)) qFatal("The caption maximize command did not maximize");
            buttons[1]->click();
            if (IsZoomed(hwnd)) qFatal("The caption restore command did not restore");
            buttons[0]->click();
            if (!IsIconic(hwnd)) qFatal("The caption minimize command did not minimize");
            SendMessageW(hwnd, WM_SYSCOMMAND, SC_RESTORE, 0);
            if (IsIconic(hwnd)) qFatal("The shell restore command did not restore");
        })};
#endif
        s << std::pair{QStringLiteral("switching-orb"), std::function<void()>([home, mw] {
            auto *button = mw->ui->toolButton_startstop;
            button->setState(StartStopButton::State::Disconnecting);
            if (home()->m_orb->isEnabled()) qFatal("Connection button did not react immediately to stopping");
            button->setState(StartStopButton::State::Connecting);
            if (!home()->m_orb->isEnabled()) qFatal("Connection button did not react immediately to switching");
        })};
        s << std::pair{QString(), std::function<void()>([mw] { mw->refresh_startstop_button(); })};
        s << std::pair{QStringLiteral("empty-space-selection"), std::function<void()>([home, mw] {
            auto *h = home();
            const auto check = [](bool ok, const char *message) { if (!ok) qFatal("Selection regression: %s", message); };
            auto *selection = h->m_list->selectionModel();
            const auto row = h->m_list->model()->index(1, 0);
            check(row.isValid(), "sample profile missing");
            const int running = mw->runningSnapshot() ? mw->runningSnapshot()->id : -1;
            const auto choose = [&] { selection->select(row, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows); };
            const auto click = [](QWidget *widget, QPoint point) {
                const QPointF global = widget->mapToGlobal(point);
                QMouseEvent press(QEvent::MouseButtonPress, QPointF(point), global, Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
                QApplication::sendEvent(widget, &press);
                QMouseEvent release(QEvent::MouseButtonRelease, QPointF(point), global, Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
                QApplication::sendEvent(widget, &release);
            };
            choose();
            click(h->m_more, h->m_more->rect().center());
            if (auto *popup = QApplication::activePopupWidget()) popup->close();
            check(selection->hasSelection(), "clicking a control cleared the selected profile");
            const QPoint blank(h->width() / 2, h->height() - 12);
            check(!h->childAt(blank), "sample background point is not empty");
            click(h, blank);
            check(!selection->hasSelection(), "empty home background kept selection");
            choose();
            const QPoint gap(1, h->m_list->visualRect(row).center().y());
            click(h->m_list->viewport(), gap);
            check(!selection->hasSelection(), "empty tile margin kept selection");
            choose();
            const QPoint below(h->m_list->viewport()->width() / 2, h->m_list->viewport()->height() - 1);
            check(!h->m_list->indexAt(below).isValid(), "sample list has no empty area");
            click(h->m_list->viewport(), below);
            check(!selection->hasSelection(), "empty list background kept selection");
            check((mw->runningSnapshot() ? mw->runningSnapshot()->id : -1) == running, "clearing view selection changed the running profile");
            check(h->m_routeBox->isVisible(), "subscription routing row missing");
            check(qobject_cast<QAbstractButton *>(h->m_routeBox) && h->m_routeBox->findChildren<QAbstractButton *>().isEmpty(),
                  "the routing icon and text must be one control");
            click(h->m_routeBox, h->m_routeBox->rect().center());
            check(QApplication::activePopupWidget(), "routing button did not open its menu");
            QApplication::activePopupWidget()->close();
            click(h->m_groupName, h->m_groupName->rect().center());
            check(!QApplication::activePopupWidget(), "subscription title opened the picker");
            click(h->m_chip, h->m_chip->rect().center());
            check(QApplication::activePopupWidget(), "subscription picker did not open from its button");
            QApplication::activePopupWidget()->close();
        })};
        s << std::pair{QStringLiteral("groups"), std::function<void()>([home] { home()->showGroupPicker(); })};
        s << std::pair{QStringLiteral("fixed-subscription-picker"), std::function<void()>([home] {
            auto *h = home();
            Configs::dataManager->settingsRepo->new_layout_chip = QStringLiteral("hidden");
            h->applyArrangement();
            QApplication::processEvents();
            if (!h->m_chipBox->isVisible() || !h->m_add->isVisible() || !h->m_chipBox->isAncestorOf(h->m_add))
                qFatal("The saved desktop layout hid the subscription picker");
            if (h->m_contentScroll->verticalScrollBar()->isVisible())
                qFatal("The outer scroll bar is visible");
        })};
        s << std::pair{QStringLiteral("joined-subscription-scroll"), std::function<void()>([home] {
            auto *h = home();
            auto &settings = *Configs::dataManager->settingsRepo;
            settings.new_layout_join_subscription = true;
            h->m_profileColumn->setFixedHeight(175);
            QApplication::processEvents();
            h->updateSubscriptionScroll();
            const int fullHeight = h->m_subscriptionClip->height();
            auto *viewport = h->m_list->viewport();
            const QPoint p = viewport->rect().center();
            QWheelEvent wheel(p, viewport->mapToGlobal(p), QPoint(0, -16), {}, Qt::NoButton,
                              Qt::NoModifier, Qt::ScrollUpdate, false);
            QApplication::sendEvent(viewport, &wheel);
            if (h->m_subscriptionClip->height() != fullHeight - 16 || h->m_list->verticalScrollBar()->value() != 0)
                qFatal("Joined scroll did not move the subscription first");
            h->m_subscriptionScroll->setValue(h->m_subscriptionScroll->maximum());
            if (h->m_subscriptionClip->isVisible() || h->m_list->verticalScrollBar()->value() <= 0)
                qFatal("Joined scroll did not continue through the profiles");
            settings.new_layout_join_subscription = false;
            h->m_profileColumn->setMinimumHeight(0);
            h->m_profileColumn->setMaximumHeight(QWIDGETSIZE_MAX);
            h->updateSubscriptionScroll();
            h->m_list->scrollToTop();
            if (!h->m_subscriptionClip->isVisible()) qFatal("Detached subscription did not return");
        })};
        s << std::pair{QStringLiteral("fixed-mode-switches"), std::function<void()>([home] {
            auto *h = home();
            h->applyArrangement();
            if (!h->m_tun->isVisible() || !h->m_proxy->isVisible() ||
                h->m_switches->indexOf(h->m_tun) != 0 || h->m_switches->indexOf(h->m_proxy) != 1)
                qFatal("Both mode switches must stay visible in their fixed order");
        })};
        s << std::pair{QStringLiteral("more-menu"), std::function<void()>([home] {
            home()->showMoreMenu();
            QApplication::processEvents();
            const auto *popup = QApplication::activePopupWidget();
            if (!popup || popup->mask().boundingRect() != popup->rect() || popup->mask().contains(QPoint(0, 0)))
                qFatal("The menu mask is clipped or has an uncovered square corner");
        })};
        s << std::pair{QStringLiteral("settings-menu"), std::function<void()>([mw] {
            mw->ui->menu_preferences->popup(mw->mapToGlobal(QPoint(380, 90)));
            QApplication::processEvents();
            const auto *popup = QApplication::activePopupWidget();
            if (!popup || popup->mask().boundingRect() != popup->rect() || popup->mask().contains(QPoint(0, 0)))
                qFatal("The settings menu mask does not match its visible size");
        })};
        s << std::pair{QStringLiteral("add-menu"), std::function<void()>([home] { home()->showAddMenu(); })};
        s << std::pair{QStringLiteral("group-menu"), std::function<void()>([home] { home()->showGroupMenu(); })};
        s << std::pair{QStringLiteral("server-menu"), std::function<void()>([mw] { mw->ui->menu_server->popup(QPoint(400, 300)); })};
        s << std::pair{QStringLiteral("tray-menu"), std::function<void()>([mw] { mw->trayMenu->popup(QPoint(600, 300)); })};
        for (int tab = 1; tab <= 4; ++tab) {
            s << std::pair{QStringLiteral("tab%1").arg(tab), std::function<void()>([home, tab] { home()->selectTab(tab, false); })};
        }
        s << std::pair{QStringLiteral("arrange"), std::function<void()>([home] { home()->selectTab(0, false); home()->setArranging(true); })};
        s << std::pair{QStringLiteral("arrange-plain"), std::function<void()>([home] {
            for (auto *w : home()->findChildren<QWidget *>(QStringLiteral("arrangeTutorial"))) w->close();
            Configs::dataManager->settingsRepo->new_layout_tutorial = QStringLiteral("seen");
        })};
        s << std::pair{QStringLiteral("narrow-center"), std::function<void()>([home, mw, dir] {
            home()->setArranging(false);
            for (const QString panel : {QStringLiteral("left"), QStringLiteral("right"), QStringLiteral("center")}) {
                Configs::dataManager->settingsRepo->new_layout_panel = panel;
                home()->applyArrangement();
                mw->resize(1000, 700);
                QApplication::processEvents();
                if (home()->m_tabsBar->width() >= home()->fullTabBarWidth() &&
                    std::any_of(home()->m_tabs.cbegin(), home()->m_tabs.cend(), [](const auto *tab) { return tab->compactTab(); }))
                    qFatal("The full tab titles did not return on widening");
                const int frameHeight = mw->frameSize().height() - mw->height();
                mw->resize(380, std::min(760, mw->screen()->availableGeometry().height() - 24 - frameHeight));
                QApplication::processEvents();
                mw->applyTopBarMetrics();
                QApplication::processEvents();
                auto *h = home();
                QFile trace(QDir(dir).filePath("layout-geometry.txt"));
                if (trace.open(QIODevice::WriteOnly | QIODevice::Append)) {
                    QTextStream out(&trace);
                    out << panel << " window=" << mw->width() << 'x' << mw->height()
                        << " homeHeight=" << h->height() << " minimumHeight=" << h->minimumHeight()
                        << " sideY=" << h->m_side->y() << " sideHeight=" << h->m_side->height()
                        << " bodyY=" << h->m_bodyLayout->geometry().top()
                        << " tabs=" << h->m_tabsBar->width() << '/' << h->fullTabBarWidth();
                    for (const auto *tab : h->m_tabs) out << ' ' << tab->x() << ':' << tab->width() << ':' << tab->compactTab();
                    out << '\n';
                }
                const auto bounds = [h](QWidget *widget) { return QRect(widget->mapTo(h, QPoint()), widget->size()); };
                const QRect orb = bounds(h->m_orb), tun = bounds(h->m_tun), proxy = bounds(h->m_proxy);
                auto body = h->m_bodyLayout->geometry();
                body.moveTopLeft(h->m_side->parentWidget()->mapTo(h, body.topLeft()));
                if (bounds(h->m_side).intersects(body))
                    qFatal("Side panel overlaps the body in %s: window=%dx%d side=%d bodyTop=%d minimumHeight=%d",
                           qPrintable(panel), mw->width(), mw->height(), h->m_side->height(),
                           h->m_bodyLayout->geometry().top(), h->windowMinimum().height());
                if (mw->height() > mw->screen()->availableGeometry().height())
                    qFatal("The main window exceeds the available screen height in %s", qPrintable(panel));
                if (orb.intersects(tun) || (h->m_proxy->isVisible() && (orb.intersects(proxy) || tun.intersects(proxy))) ||
                    bounds(h->m_controls).intersects(bounds(h->m_running)) || bounds(h->m_controls).intersects(bounds(h->m_inbound)))
                    qFatal("Connect controls overlap in %s", qPrintable(panel));
                const QFontMetrics metrics(NewStyle::font(14, QFont::Medium));
                const bool needsIcons = h->fullTabBarWidth() > h->m_tabsBar->width();
                h->selectTab(1, false);
                QApplication::processEvents();
                if (std::any_of(h->m_tabs.cbegin(), h->m_tabs.cend(),
                                [needsIcons](const auto *tab) { return tab->compactTab() != needsIcons; }))
                    qFatal("Opening Logs changed the tab presentation");
                h->selectTab(0, false);
                QApplication::processEvents();
                for (const auto *tab : h->m_tabs) {
                    if (tab->compactTab() != needsIcons || tab->toolTip() != tab->text() ||
                        (!needsIcons && tab->width() < metrics.horizontalAdvance(tab->text()) + 20))
                        qFatal("Tab labels or icons do not fit in %s", qPrintable(panel));
                }
                if (needsIcons && h->m_sendLogs->isHidden()) {
                    const auto *first = h->m_tabs.first();
                    const auto *last = h->m_tabs.last();
                    if (first->geometry().left() != 0 || last->geometry().right() != h->m_tabsBar->width() - 1 ||
                        std::any_of(h->m_tabs.cbegin(), h->m_tabs.cend(),
                                    [first](const auto *tab) { return std::abs(tab->width() - first->width()) > 1; }))
                        qFatal("Compact tabs do not fill the row evenly in %s", qPrintable(panel));
                }
                const auto viewportBounds = bounds(h->m_contentScroll->viewport());
                const auto checkWidth = [&](QWidget *widget) {
                    const auto r = bounds(widget);
                    if (r.left() < viewportBounds.left() || r.right() > viewportBounds.right()) {
                        const auto *button = qobject_cast<QAbstractButton *>(widget);
                        const auto label = button ? button->text() : widget->objectName();
                        qFatal("Control '%s' is clipped in %s: x=%d..%d viewport=%d..%d", qPrintable(label),
                               qPrintable(panel), r.left(), r.right(), viewportBounds.left(), viewportBounds.right());
                    }
                };
                for (auto *widget : QList<QWidget *>{h->m_chip, h->m_add, h->m_tun, h->m_proxy, h->m_groupMore}) checkWidth(widget);
                for (auto *tab : h->m_tabs) checkWidth(tab);
                h->selectTab(1, false);
                QApplication::processEvents();
                if (h->m_sendLogs->isVisible()) checkWidth(h->m_sendLogs);
                h->selectTab(0, false);
                QApplication::processEvents();
                h->setArranging(true);
                QApplication::processEvents();
                const auto buttons = h->m_arrange->findChildren<QAbstractButton *>(QStringLiteral("arrangeBlockButton"));
                if (buttons.size() != 2) qFatal("Layout editor is missing its block controls");
                const QList<QWidget *> anchors{h->m_orb, h->m_subscriptionClip};
                auto *outerScroll = h->m_contentScroll->verticalScrollBar();
                bool reached[2] = {};
                for (const int offset : {0, outerScroll->maximum() / 2, outerScroll->maximum()}) {
                    outerScroll->setValue(offset);
                    QApplication::processEvents();
                    for (int i = 0; i < 2; ++i) {
                        if (!buttons[i]->isVisible()) continue;
                        reached[i] = true;
                        const auto allowed = bounds(anchors[i]) & bounds(h->m_contentScroll->viewport()) & h->rect();
                        if (!allowed.contains(bounds(buttons[i]))) qFatal("A layout control escaped its block");
                    }
                    if (buttons[0]->isVisible() && buttons[1]->isVisible() && buttons[0]->geometry().intersects(buttons[1]->geometry()))
                        qFatal("Layout controls overlap");
                }
                if (!reached[0] || !reached[1]) qFatal("A layout control cannot be reached after scrolling");
                outerScroll->setValue(0);
                h->setArranging(false);
            }
        })};
        s << std::pair{QStringLiteral("narrow-runtime-stats"), std::function<void()>([home, mw] {
            Configs::dataManager->settingsRepo->new_layout_panel = QStringLiteral("right");
            home()->applyArrangement();
            mw->resize(600, std::min(650, mw->screen()->availableGeometry().height() - 30));
            home()->selectTab(mw->ui->stats_widget->indexOf(mw->ui->runtime_tab) + 1, false);
            QApplication::processEvents();
            const auto *scroll = mw->ui->runtime_tab->findChild<QScrollArea *>();
            const auto *cpu = mw->ui->runtime_tab->findChild<QWidget *>(QStringLiteral("runtimeCpuChart"));
            const auto *ram = mw->ui->runtime_tab->findChild<QWidget *>(QStringLiteral("runtimeRamChart"));
            if (!scroll || !cpu || !ram || cpu->geometry().bottom() >= ram->geometry().top() ||
                scroll->horizontalScrollBar()->maximum() != 0)
                qFatal("Runtime statistics did not stack its charts inside the narrow viewport");
        })};
        s << std::pair{QStringLiteral("narrow-connections"), std::function<void()>([home, mw] {
            home()->selectTab(mw->ui->stats_widget->indexOf(mw->ui->connections_tab) + 1, false);
            QApplication::processEvents();
            if (mw->ui->connections->header()->sectionSize(0) < 180 ||
                mw->ui->connections->horizontalScrollBarPolicy() == Qt::ScrollBarAlwaysOff)
                qFatal("The narrow connections table loses its process column or scrolling");
        })};
        s << std::pair{QStringLiteral("narrow-connections-right"), std::function<void()>([mw] {
            auto *scrollbar = mw->ui->connections->horizontalScrollBar();
            scrollbar->setValue(scrollbar->maximum());
            QApplication::processEvents();
            auto *header = mw->ui->connections->header();
            const int last = header->logicalIndex(header->count() - 1);
            if (header->sectionViewportPosition(last) < 0 ||
                header->sectionViewportPosition(last) + header->sectionSize(last) > header->viewport()->width())
                qFatal("The final connection column cannot be fully shown");
        })};
        s << std::pair{QStringLiteral("narrow-runtime-stats-bottom"), std::function<void()>([home, mw] {
            home()->selectTab(mw->ui->stats_widget->indexOf(mw->ui->runtime_tab) + 1, false);
            QApplication::processEvents();
            auto *scroll = mw->ui->runtime_tab->findChild<QScrollArea *>();
            auto *system = scroll->findChild<QWidget *>(QStringLiteral("groupSystem"));
            if (!system) qFatal("The system statistics section is missing");
            scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->maximum());
            QApplication::processEvents();
            const QPoint position = system->mapTo(scroll->viewport(), QPoint());
            if (position.y() < 0 || position.y() + system->height() > scroll->viewport()->height())
                qFatal("The full system statistics section cannot be reached");
            mw->ui->connections->horizontalScrollBar()->setValue(0);
        })};
        s << std::pair{QStringLiteral("narrow-traffic-graph"), std::function<void()>([home, mw] {
            home()->selectTab(mw->ui->stats_widget->indexOf(mw->ui->graph_tab) + 1, false);
        })};
        s << std::pair{QString(), std::function<void()>([home, mw] {
            home()->selectTab(0, false);
            Configs::dataManager->settingsRepo->new_layout_panel = QStringLiteral("left");
            home()->applyArrangement();
            const auto area = mw->screen()->availableGeometry().adjusted(12, 12, -12, -12);
            mw->resize(QSize(1000, 700).boundedTo(area.size() - (mw->frameSize() - mw->size())));
        })};
        for (const auto &[name, a] : {std::pair{"add-input", mw->ui->menu_add_from_input}, std::pair{"manage-groups", mw->ui->menu_manage_groups},
                 std::pair{"new-group", mw->ui->actionAdd_New_Group}, std::pair{"edit-group", mw->ui->actionEdit_Group},
                 std::pair{"routing", mw->ui->menu_routing_settings}, std::pair{"vpn", mw->ui->menu_vpn_settings},
                 std::pair{"account-lab", mw->ui->menu_account_lab}, std::pair{"relay-modes", mw->ui->menu_relay_modes},
                 std::pair{"vk-relay", mw->ui->menu_vk_relay_settings}, std::pair{"presets", mw->ui->menu_preset_settings},
                 std::pair{"integration", mw->ui->menu_integration_settings}, std::pair{"otp", mw->ui->menu_otp_manager},
                 std::pair{"scanner", mw->ui->menu_scanner}, std::pair{"traffic", mw->ui->actionTraffic_Stats},
                 std::pair{"about", mw->ui->actionAbout}}) {
            s << std::pair{QString::fromLatin1(name), std::function<void()>(action(a))};
        }
        s << std::pair{QStringLiteral("routing-menu"), std::function<void()>([mw] {
            mw->ui->menuRouting_Menu->popup(mw->mapToGlobal(QPoint(300, 180)));
        })};
        s << std::pair{QStringLiteral("message-box"), std::function<void()>([mw] {
            auto *box = new QMessageBox(QMessageBox::Question, QStringLiteral("Confirmation"), QStringLiteral("Remove one profile?"),
                                        QMessageBox::Yes | QMessageBox::No, mw);
            box->setAttribute(Qt::WA_DeleteOnClose);
            box->open();
        })};
        s << std::pair{QStringLiteral("compound-test"), std::function<void()>([mw] {
            auto *dialog = new DialogCompoundTest(mw);
            dialog->setAttribute(Qt::WA_DeleteOnClose);
            dialog->open();
        })};
        s << std::pair{QStringLiteral("route-rules"), std::function<void()>([mw] {
            auto route = std::make_shared<Configs::RouteProfile>();
            route->name = QStringLiteral("Sample");
            for (const auto &[name, suffix] : {std::pair{"Work", "example.com"}, std::pair{"Media", "example.org"}}) {
                auto rule = std::make_shared<Configs::RouteRule>();
                rule->name = QString::fromLatin1(name);
                rule->domain_suffix = {QString::fromLatin1(suffix)};
                route->Rules << rule;
            }
            auto *editor = new RouteItem(mw, route);
            editor->setAttribute(Qt::WA_DeleteOnClose);
            editor->open();
            if (auto *tabs = editor->findChild<QTabWidget *>("tabWidget")) tabs->setCurrentWidget(editor->findChild<QWidget *>("tab"));
            if (auto *rows = editor->findChild<QListWidget *>("route_items")) rows->setCurrentRow(0);
            if (auto *duplicate = editor->findChild<QPushButton *>("duplicate_route_item")) duplicate->click();
        })};
        s << std::pair{QStringLiteral("mrtt-monitoring"), std::function<void()>([mw] { OpenMrttMonitoringSample(mw); })};
        s << std::pair{QStringLiteral("warp-finder"), std::function<void()>([mw] {
            const auto &repo = Configs::dataManager->profilesRepo;
            const auto ids = repo->GetProfileIdsByType("wireguard");
            if (ids.isEmpty()) qFatal("The WARP finder photo has no WARP profile");
            auto *finder = new DialogWarpFinder(repo->GetProfile(ids.last()), {}, mw);
            finder->open();
            // Made-up endpoints: the tour has no network.
            QList<Scanner::WarpHit> hits;
            for (const auto &[address, node, latency, loss] : {std::tuple{"192.0.2.10", "FRA", 41, 0}, std::tuple{"192.0.2.77", "AMS", 48, 0},
                                                               std::tuple{"198.51.100.23", "WAW", 63, 33}}) {
                Scanner::WarpHit hit;
                hit.entry.cidr = QString::fromLatin1(address);
                hit.entry.port = 2408;
                hit.entry.latencyMs = latency;
                hit.entry.lossPct = loss;
                hit.node = QString::fromLatin1(node);
                hits << hit;
            }
            QTimer::singleShot(400, finder, [finder, hits] {
                finder->forgetRun();
                finder->startError.clear();
                finder->showHits(hits);
                finder->statusLabel->setText(DialogWarpFinder::tr("Found %n endpoint(s) in %1 s", nullptr, 3).arg(12));
            });
        })};
        for (const auto &shot : {QStringLiteral("warp-window"), QStringLiteral("warp-create"), QStringLiteral("warp-region")}) {
            s << std::pair{shot, std::function<void()>([mw, shot] {
                mw->openWarpPage();
                QApplication::processEvents();
                auto *button = mw->warpPage->findChild<QPushButton *>(QStringLiteral("warpProfileCreate"));
                if (!button || !button->isVisible()) qFatal("The WARP tab has no button for a new WARP");
                if (mw->warpPage->horizontalScrollBar()->maximum() != 0) qFatal("The WARP tab does not fit the routing settings");
                if (shot == QLatin1String("warp-window")) return;
                if (shot == QLatin1String("warp-region")) QTimer::singleShot(200, mw, [] {
                    for (auto *window : QApplication::topLevelWidgets()) {
                        auto *region = window->findChild<QCheckBox *>(QStringLiteral("warpRegion"));
                        if (region == nullptr || !window->isVisible()) continue;
                        for (auto *kind : window->findChildren<QRadioButton *>())
                            if (kind->property("warpMode").toString() == QLatin1String("masque")) kind->setChecked(true);
                        window->findChild<QComboBox *>(QStringLiteral("warpServer"))->setCurrentIndex(1);
                        region->setChecked(true);
                    }
                });
                button->click();
            })};
        }
        for (const auto &shot : {QStringLiteral("dpi-window"), QStringLiteral("dpi-create")}) {
            s << std::pair{shot, std::function<void()>([mw, shot] {
                mw->openDpiPage();
                QApplication::processEvents();
                if (mw->dpiPage->horizontalScrollBar()->maximum() != 0) qFatal("The DPI tab does not fit the routing settings");
                if (shot == QLatin1String("dpi-create")) mw->dpiPage->findChild<QPushButton *>(QStringLiteral("dpiCreate"))->click();
            })};
        }
        for (const auto &shot : {QStringLiteral("edit-dpi"), QStringLiteral("edit-dpi-text"), QStringLiteral("edit-dpi-trick")}) {
            s << std::pair{shot, std::function<void()>([mw, shot] {
                auto *editor = new DialogEditProfile("dpi", Configs::dataManager->groupsRepo->CurrentGroup()->id, mw);
                editor->setAttribute(Qt::WA_DeleteOnClose);
                QTimer::singleShot(1500, editor, [editor, shot] {
                    if (shot == QLatin1String("edit-dpi-text")) editor->findChild<QToolButton *>(QStringLiteral("dpiTextToggle"))->setChecked(true);
                    auto *parts = editor->findChild<QTreeWidget *>(QStringLiteral("dpiParts"));
                    if (shot != QLatin1String("edit-dpi-trick") || parts->topLevelItemCount() == 0 || parts->topLevelItem(0)->childCount() == 0) return;
                    parts->setCurrentItem(parts->topLevelItem(0)->child(0));
                    emit parts->itemDoubleClicked(parts->currentItem(), 0);
                });
            })};
        }
        // A long window on a low screen: the fields scroll, the buttons stay in sight.
        s << std::pair{QStringLiteral("edit-advanced-low"), std::function<void()>([mw] {
            auto *editor = new DialogEditProfile("vless", Configs::dataManager->groupsRepo->CurrentGroup()->id, mw);
            editor->setAttribute(Qt::WA_DeleteOnClose);
            QTimer::singleShot(600, editor, [editor] {
                QTimer::singleShot(600, editor, [editor] {
                    auto *window = editor->findChild<QDialog *>(QStringLiteral("EditAdvanced"));
                    if (window == nullptr) qFatal("The advanced window did not open");
                    window->resize(window->width(), 420);
                    QApplication::processEvents();
                    auto *buttons = window->findChild<QDialogButtonBox *>();
                    auto *fields = window->findChild<QScrollArea *>();
                    if (buttons->mapTo(window, QPoint(0, buttons->height())).y() > window->height()) qFatal("The buttons are cut off");
                    if (fields->verticalScrollBar()->maximum() == 0) qFatal("The fields do not scroll");
                });
                editor->findChild<QPushButton *>(QStringLiteral("advanced_button"))->click();
            });
        })};
        s << std::pair{QStringLiteral("group-menu"), std::function<void()>([home, mw] {
            home()->selectTab(0, false);
            QApplication::processEvents();
            auto *name = home()->m_groupName;
            const QPoint middle = name->rect().center();
            QContextMenuEvent event(QContextMenuEvent::Mouse, middle, name->mapToGlobal(middle));
            QApplication::sendEvent(name, &event);
            QTimer::singleShot(300, mw, [] {
                auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget());
                if (!menu || menu->actions().size() < 5) qFatal("The subscription heading opens no menu");
            });
        })};
        s << std::pair{QStringLiteral("profile-edge-fades"), std::function<void()>([home] {
            auto *list = home()->m_list;
            list->setFixedHeight(145);
            QApplication::processEvents();
            auto *bar = list->verticalScrollBar();
            if (bar->maximum() <= bar->minimum()) qFatal("Profile fade test has no scrollable rows");
            bar->setValue((bar->minimum() + bar->maximum()) / 2);
        })};
        s << std::pair{QStringLiteral("edit-profile"), std::function<void()>([home, mw] {
            auto *list = home()->m_list;
            list->setMinimumHeight(0);
            list->setMaximumHeight(QWIDGETSIZE_MAX);
            list->scrollToTop();
            QApplication::processEvents();
            const auto index = list->model()->index(0, ProfilesTableModel::ColName);
            if (!index.isValid()) qFatal("Profile double-click test has no profile");
            const QPointF pos = list->visualRect(index).center();
            const QPointF global = list->viewport()->mapToGlobal(pos.toPoint());
            const auto send = [&](QEvent::Type type, Qt::MouseButtons buttons) {
                QMouseEvent event(type, pos, global, Qt::LeftButton, buttons, Qt::NoModifier);
                QApplication::sendEvent(list->viewport(), &event);
            };
            const auto originalActivation = list->activateRequested;
            int activations = 0;
            list->activateRequested = [&](const QModelIndex &) { ++activations; };
            send(QEvent::MouseButtonPress, Qt::LeftButton);
            send(QEvent::MouseButtonRelease, Qt::NoButton);
            send(QEvent::MouseButtonDblClick, Qt::LeftButton);
            send(QEvent::MouseButtonRelease, Qt::NoButton);
            QEventLoop settle;
            QTimer::singleShot(QApplication::doubleClickInterval() + 50, &settle, &QEventLoop::quit);
            settle.exec();
            list->activateRequested = originalActivation;
            if (activations != 0) qFatal("Double-click started the profile");
            const auto dialogs = mw->findChildren<DialogEditProfile *>();
            const auto editor = std::find_if(dialogs.cbegin(), dialogs.cend(), [](const auto *dialog) { return dialog->isVisible(); });
            if (editor == dialogs.cend() ||
                std::count_if(dialogs.cbegin(), dialogs.cend(), [](const auto *dialog) { return dialog->isVisible(); }) != 1)
                qFatal("Double-click did not open exactly one profile editor");
            const auto frame = (*editor)->frameGeometry();
            const auto owner = mw->frameGeometry();
            const auto screen = mw->screen()->availableGeometry();
            if (!screen.contains(frame) || !owner.contains(frame.center()) || qAbs(frame.center().x() - owner.center().x()) > 24)
                qFatal("Editor %dx%d at (%d,%d), owner %dx%d at (%d,%d), screen %dx%d at (%d,%d)",
                       frame.width(), frame.height(), frame.x(), frame.y(), owner.width(), owner.height(), owner.x(), owner.y(),
                       screen.width(), screen.height(), screen.x(), screen.y());
        })};
        s << std::pair{QStringLiteral("edit-freeturn"), std::function<void()>([mw] {
            auto *editor = new DialogEditProfile("freeturn", Configs::dataManager->settingsRepo->current_group, mw);
            editor->setAttribute(Qt::WA_DeleteOnClose);
        })};
        s << std::pair{QStringLiteral("edit-openflux-key"), std::function<void()>([mw] {
            auto *editor = new DialogEditProfile("openfluxkey", Configs::dataManager->settingsRepo->current_group, mw);
            editor->setAttribute(Qt::WA_DeleteOnClose);
        })};
        s << std::pair{QStringLiteral("server-version"), std::function<void()>([mw] {
            Configs::csqtt relay;
            relay.version.clear();
            auto *dialog = new DialogServerVersion(QStringLiteral("CSQTT · Амстердам"), relay.UnknownVersion(), mw);
            dialog->setAttribute(Qt::WA_DeleteOnClose);
            dialog->open();
        })};
        // The settings dialog page by page: it holds most of the program's fields.
        s << std::pair{QStringLiteral("settings"), std::function<void()>(action(mw->ui->menu_basic_settings))};
        for (int page = 1; page < 10; ++page) {
            s << std::pair{QStringLiteral("settings-page%1").arg(page), std::function<void()>([tour, page] {
                QTimer::singleShot(0, qApp, [tour, page] {
                    tour->mw->ui->menu_basic_settings->trigger();
                    QTimer::singleShot(600, qApp, [page] {
                        for (QWidget *w : QApplication::topLevelWidgets()) {
                            if (!w->isVisible() || !qobject_cast<QDialog *>(w)) continue;
                            if (auto *tabs = w->findChild<QTabWidget *>(); tabs && page < tabs->count()) tabs->setCurrentIndex(page);
                        }
                    });
                });
            })};
        }
        s << std::pair{QStringLiteral("theme-switch-regression"), std::function<void()>([theme, mw, tour] {
            const auto check = [](bool ok, const char *message) { if (!ok) qFatal("Theme regression: %s", message); };
            check(!NewStyle::styleSheet().contains(QRegularExpression("%[0-9]+")), "unresolved palette placeholder");
            QDialog dialog(mw);
            const auto flags = dialog.windowFlags();
            const QMargins margins(7, 9, 11, 13);
            dialog.setContentsMargins(margins);
            QPointer<QPushButton> child = new QPushButton(QStringLiteral("Regression"), &dialog);
            dialog.show();
            QApplication::processEvents();
#ifdef Q_OS_WIN
            const auto mainId = mw->winId();
            const auto dialogId = dialog.winId();
             const bool classicUsesCustomMainCaption = WinVersion::IsBuildNumGreaterOrEqual(BuildNumber::Windows_11_21H2);
            const auto hasCaption = [](WId id) {
                const auto style = GetWindowLongPtrW(reinterpret_cast<HWND>(id), GWL_STYLE);
                return (style & WS_CAPTION) == WS_CAPTION;
            };
            const auto hasRoundedRegion = [](WId id) {
                const HRGN region = CreateRectRgn(0, 0, 0, 0);
                if (!region) return false;
                const bool rounded = GetWindowRgn(reinterpret_cast<HWND>(id), region) == COMPLEXREGION;
                DeleteObject(region);
                return rounded;
            };
            const auto checkClientFrame = [&](WId id, bool custom) {
                const auto hwnd = reinterpret_cast<HWND>(id);
                RECT window{};
                POINT client{};
                check(GetWindowRect(hwnd, &window) && ClientToScreen(hwnd, &client) &&
                      ((client.x == window.left && client.y == window.top) == custom),
                      "the Windows frame did not follow the selected theme");
            };
            const auto checkMainCaption = [&](bool custom) {
                const auto *caption = mw->findChild<QWidget *>(QStringLiteral("rawlineMainCaption"));
                check(caption && caption->isVisible() == custom && caption->findChildren<QAbstractButton *>().size() == 3,
                      "the wrong caption is visible");
                if (custom) {
                    const auto *icon = caption->findChild<QWidget *>(QStringLiteral("rawlineCaptionIcon"), Qt::FindDirectChildrenOnly);
                    check(icon && icon->size() == QSize(20, 20) &&
                          caption->contentsRect().contains(icon->geometry()) &&
                          qAbs(icon->geometry().center().y() - caption->contentsRect().center().y()) <= 1,
                          "the title icon is clipped or off center");
                    const auto *title = caption->findChild<QLabel *>(QStringLiteral("rawlineCaptionTitle"));
                    const auto expectedFont = NewStyle::active() ? NewStyle::font(12) : qApp->font();
                    check(title && title->font().family() == expectedFont.family(), "caption font did not follow the theme");
                }
                check(hasCaption(mainId) == (classicUsesCustomMainCaption || !custom), "the native main-window caption has the wrong state");
                checkClientFrame(mainId, custom);
            };
            const auto checkDialogCaption = [&](bool custom) {
                const auto *caption = dialog.findChild<QWidget *>(QStringLiteral("newDialogBar"));
                check(bool(caption && caption->isVisible()) == custom, "the dialog has the wrong title bar");
                check(hasCaption(dialogId) != custom, "the native dialog caption has the wrong state");
                checkClientFrame(dialogId, custom);
            };
            checkMainCaption(true);
            checkDialogCaption(true);
            // Windows 11 uses DWM corners; a region would disable them.
            check(hasRoundedRegion(mainId) != classicUsesCustomMainCaption, "wrong main window clipping region");
            check(hasRoundedRegion(dialogId) != classicUsesCustomMainCaption, "wrong dialog clipping region");
            {
                QMessageBox confirmation(QMessageBox::Question, QStringLiteral("Confirmation"),
                    QStringLiteral("Remove one profile?"), QMessageBox::Yes | QMessageBox::No, mw);
                confirmation.show();
                QApplication::processEvents();
                check(confirmation.windowFlags() & Qt::FramelessWindowHint, "confirmation kept the system frame");
                check(hasRoundedRegion(confirmation.winId()), "confirmation has square corners");
                for (auto *button : confirmation.buttons()) {
                    check(button->isVisible() &&
                          confirmation.rect().contains(QRect(button->mapTo(&confirmation, QPoint()), button->size())),
                          "confirmation does not fit its buttons");
                }
            }
            // No event runs between the action and the picture: the user sees whatever the system painted until our next paint.
            for (const auto &[name, id] : {std::pair{"main", mainId}, std::pair{"dialog", dialogId}})
                check(systemCaptionStaysHidden(reinterpret_cast<HWND>(id), name), "the system caption was painted over ours");
            const auto previousTitle = mw->windowTitle();
            mw->setWindowTitle(QStringLiteral("Rawline caption regression"));
            dialog.setWindowTitle(QStringLiteral("Dialog caption regression"));
            for (const auto id : {mainId, dialogId}) {
                const auto hwnd = reinterpret_cast<HWND>(id);
                SetWindowLongPtrW(hwnd, GWL_STYLE, GetWindowLongPtrW(hwnd, GWL_STYLE) | WS_CAPTION);
            }
            QApplication::processEvents();
            checkMainCaption(true);
            checkDialogCaption(true);
            mw->setWindowTitle(previousTitle);
#else
            check(dialog.testAttribute(Qt::WA_TranslucentBackground), "new dialog must have a translucent surface");
#endif
            const QStringList classicThemes = ThemeManager::ClassicThemeNames();
            for (const auto &classic : classicThemes) {
                themeManager()->ApplyTheme(classic);
                QApplication::processEvents();
                check(mw->ui->menuTools->actions().count(mw->ui->actionCheck_For_Update) == 1 &&
                      mw->ui->actionCheck_For_Update->isVisible(), "classic Tools menu lost Check For Update");
                check(child && dialog.windowFlags() == flags, "classic dialog flags or children changed");
                check(child->cursor().shape() == Qt::PointingHandCursor, "classic theme lost the pointing cursor");
                QPushButton classicButton;
                classicButton.ensurePolished();
                check(classicButton.cursor().shape() == Qt::PointingHandCursor, "new classic control has the wrong cursor");
#ifdef Q_OS_WIN
                const bool customMain = classicUsesCustomMainCaption;
                check(mw->winId() == mainId && dialog.winId() == dialogId && hasCaption(dialogId),
                      "switching with settings open changed the Windows frame");
                checkMainCaption(customMain);
                checkDialogCaption(false);
                check(hasRoundedRegion(mainId) == (customMain && !classicUsesCustomMainCaption) && !hasRoundedRegion(dialogId),
                      "window rounding did not follow the selected caption");
#endif
                check(dialog.contentsMargins() == margins, "title bar space leaked into classic layout");
                check(!dialog.testAttribute(Qt::WA_TranslucentBackground) && !dialog.testAttribute(Qt::WA_NoSystemBackground), "classic dialog still transparent");
                themeManager()->ApplyTheme(theme);
                QApplication::processEvents();
#ifdef Q_OS_WIN
                check(mw->winId() == mainId && dialog.winId() == dialogId,
                      "switching back changed the Windows frame");
                check(hasRoundedRegion(mainId) != classicUsesCustomMainCaption && hasRoundedRegion(dialogId) != classicUsesCustomMainCaption,
                      "Rawline frame clipping did not return");
                checkMainCaption(true);
                checkDialogCaption(true);
#else
                check(dialog.property("newFrame").toBool(), "existing dialog did not recover the new frame");
#endif
            }
            dialog.close();
#ifdef Q_OS_WIN
            {
                DialogBasicSettings settings(mw);
                settings.show();
                auto *picker = settings.findChild<QComboBox *>(QStringLiteral("theme"));
                check(picker && picker->findText(QStringLiteral("Throne")) >= 0, "settings theme selector missing");
                picker->setCurrentIndex(picker->findText(QStringLiteral("Throne")));
                QEventLoop settle;
                QTimer::singleShot(1200, &settle, &QEventLoop::quit);
                settle.exec();
                check(settings.isVisible() && hasCaption(settings.winId()) && mw->winId() == mainId,
                      "switching to System hid settings or recreated the main window");
                check(mw->centralWidget()->autoFillBackground() && mw->mask().isEmpty(), "classic background is not opaque");
                check(mw->centralWidget()->palette().color(QPalette::Window) == qApp->palette().color(QPalette::Window),
                      "Rawline background survived the switch to System");
                checkMainCaption(classicUsesCustomMainCaption);
                tour->shoot(QStringLiteral("system-with-settings-open"));
            }
            themeManager()->ApplyTheme(theme);
#endif
            const auto captionButtons = Qt::WindowTitleHint | Qt::WindowMinimizeButtonHint |
                                        Qt::WindowMaximizeButtonHint | Qt::WindowCloseButtonHint;
            for (const auto &classic : classicThemes) {
                themeManager()->ApplyTheme(classic);
                QEventLoop settle;
                QTimer::singleShot(300, &settle, &QEventLoop::quit);
                settle.exec();
                const auto classicFlags = mw->windowFlags();
                check(mw->isVisible() && !(classicFlags & Qt::FramelessWindowHint), "main window did not regain its system frame");
                check((classicFlags & captionButtons) == captionButtons, "system title bar buttons are missing");
                check(mw->mask().isEmpty(), "new theme corner mask survived the switch");
#ifdef Q_OS_WIN
                checkMainCaption(classicUsesCustomMainCaption);
                if (classicUsesCustomMainCaption) {
                    // White window buttons once stood on the light sheets' title bar.
                    auto *caption = mw->findChild<QWidget *>(QStringLiteral("rawlineMainCaption"));
                    for (const auto *button : caption->findChildren<QAbstractButton *>()) {
                        const QImage shot = caption->grab(QRect(button->mapTo(caption, QPoint()), button->size())).toImage();
                        const int ground = shot.pixelColor(1, 1).lightness();
                        int contrast = 0;
                        for (int y = 0; y < shot.height(); ++y) {
                            for (int x = 0; x < shot.width(); ++x) contrast = qMax(contrast, qAbs(shot.pixelColor(x, y).lightness() - ground));
                        }
                        check(contrast > 90, "the window buttons are lost on the title bar");
                    }
                }
#endif
                tour->shoot(QStringLiteral("theme-to-") + classic);
                if (classic == QLatin1String("Throne")) {
                    // The current row without a selection used to get a white frame.
                    auto *table = mw->ui->profilesTableView;
                    table->setFocus();
                    table->setCurrentIndex(table->model()->index(1, ProfilesTableModel::ColName));
                    table->clearSelection();
                    auto *menu = mw->ui->menuRouting_Menu;
                    menu->popup(mw->mapToGlobal(QPoint(300, 180)));
                    QTimer::singleShot(500, &settle, &QEventLoop::quit);
                    settle.exec();
                    tour->shoot(QStringLiteral("oled-routing-menu"));
                    menu->close();
                }
            }
            themeManager()->ApplyTheme(theme);
#ifdef Q_OS_WIN
            check(mw->winId() == mainId, "switching back recreated the main window");
            checkMainCaption(true);
#else
            check(mw->windowFlags() & Qt::FramelessWindowHint, "main window did not recover the Rawline frame");
#endif
        })};
    }
    s << std::pair{QStringLiteral("new-group-selected"), std::function<void()>([mw] {
        auto *groups = Configs::dataManager->groupsRepo.get();
        const auto existing = groups->GetGroupsTabOrder();
        const int previous = Configs::dataManager->settingsRepo->current_group;
        bool closed = false;
        QTimer::singleShot(0, mw, [&closed] {
            auto *dialog = qobject_cast<DialogEditGroup *>(QApplication::activeModalWidget());
            if (!dialog) qFatal("New group dialog did not open");
            closed = true;
            dialog->reject();
        });
        mw->ui->actionAdd_New_Group->trigger();
        if (!closed || groups->GetGroupsTabOrder() != existing ||
            Configs::dataManager->settingsRepo->current_group != previous) qFatal("Cancel changed the current group");
        QTimer::singleShot(0, mw, [] {
            auto *dialog = qobject_cast<DialogEditGroup *>(QApplication::activeModalWidget());
            if (!dialog) qFatal("New group dialog did not reopen");
            auto *name = dialog->findChild<QLineEdit *>(QStringLiteral("name"));
            auto *buttons = dialog->findChild<QDialogButtonBox *>();
            if (!name || !buttons || !buttons->button(QDialogButtonBox::Ok)) qFatal("New group form is incomplete");
            name->setText(QStringLiteral("UI tour group"));
            buttons->button(QDialogButtonBox::Ok)->click();
            if (dialog->result() != QDialog::Accepted) qFatal("New group was not accepted");
        });
        mw->ui->actionAdd_New_Group->trigger();
        const auto current = groups->CurrentGroup();
        if (!current || existing.contains(current->id) || current->name != QStringLiteral("UI tour group") ||
            mw->ui->tabWidget->tabText(mw->ui->tabWidget->currentIndex()) != current->name)
            qFatal("New group was not selected after saving");
        if (Engine::GroupService::Delete(current->id)) qFatal("Could not delete the UI tour group");
    })};
    QTimer::singleShot(4000, qApp, [tour] { run(tour); });
}
