#include "include/ui/setting/Icon.hpp"

#include "include/global/Configs.hpp"

#include <QHash>
#include <QPixmap>
#include <QPainter>

#include <optional>

namespace {
    QHash<Icon::TrayIconStatus, QIcon> g_trayIcons;
    std::optional<bool> g_trayIconsCustom;
    std::optional<bool> g_trayIconsMonochrome;

    QString statusName(Icon::TrayIconStatus status) {
        switch (status) {
            case Icon::TrayIconStatus::None: return QStringLiteral("Off");
            case Icon::TrayIconStatus::Connecting: return QStringLiteral("Connecting");
            case Icon::TrayIconStatus::Running: return QStringLiteral("Rawline");
            case Icon::TrayIconStatus::SystemProxy: return QStringLiteral("Proxy");
            case Icon::TrayIconStatus::Vpn: return QStringLiteral("Tun");
        }
        MW_show_log("Icon::GetTrayIcon: Unknown status");
        return QStringLiteral("Off");
    }

    QIcon loadNamedIcon(const QString &name, bool useCustom, const QString &customFallback = {}) {
        if (useCustom) {
            for (const auto &candidate : {name, customFallback}) {
                if (candidate.isEmpty()) continue;
                // QIcon(path).isNull() is not a decode check: a PNG with a valid signature and a corrupt body passes it.
                if (const auto custom = QPixmap(QStringLiteral("icons/") + candidate + QStringLiteral(".png")); !custom.isNull()) return QIcon(custom);
            }
        }
        // Without the user's own file the app's square stands for every status, never a bare letter.
        return {};
    }

#ifdef Q_OS_MACOS
    // A template image: macOS paints its alpha black or white to suit the menu bar. The letter comes from the app's own icon.
    QIcon monochromeIcon(Icon::TrayIconStatus status) {
        const QImage source = QImage(QStringLiteral(":/Rawline/Rawline.png")).convertToFormat(QImage::Format_ARGB32);
        if (source.isNull()) return {};
        const int side = source.width();
        // The letter without the plate around it; the room on the right holds the status dot.
        QImage letter = source.copy(QRect(qRound(side * .31), qRound(side * .235), qRound(side * .53), qRound(side * .53)));
        const int strength = status == Icon::TrayIconStatus::None ? 130 : 255;
        for (int y = 0; y < letter.height(); ++y) {
            for (int x = 0; x < letter.width(); ++x) {
                const QRgb pixel = letter.pixel(x, y);
                const int light = qBound(0, (qGray(pixel) - 60) * 255 / 90, 255) * qAlpha(pixel) / 255;
                letter.setPixel(x, y, qRgba(0, 0, 0, light * strength / 255));
            }
        }
        QIcon icon;
        for (const int scale : {1, 2}) {
            constexpr int points = 18;
            const int size = points * scale;
            QPixmap pixmap(size, size);
            pixmap.fill(Qt::transparent);
            QPainter painter(&pixmap);
            painter.setRenderHints(QPainter::Antialiasing | QPainter::SmoothPixmapTransform);
            painter.drawImage(QRectF(size * .06, size * .06, size * .88, size * .88), letter.scaled(size, size, Qt::IgnoreAspectRatio, Qt::SmoothTransformation));
            if (status != Icon::TrayIconStatus::None) {
                const QPointF center(size * .82, size * .8);
                painter.setPen(Qt::NoPen);
                painter.setBrush(Qt::black);
                painter.setCompositionMode(QPainter::CompositionMode_Clear);
                painter.drawEllipse(center, size * .22, size * .22);
                painter.setCompositionMode(QPainter::CompositionMode_SourceOver);
                painter.drawEllipse(center, size * .15, size * .15);
                if (status == Icon::TrayIconStatus::Connecting) {
                    painter.setCompositionMode(QPainter::CompositionMode_Clear);
                    painter.drawEllipse(center, size * .08, size * .08);
                }
            }
            painter.end();
            pixmap.setDevicePixelRatio(scale);
            icon.addPixmap(pixmap);
        }
        icon.setIsMask(true);
        return icon;
    }
#endif
} // namespace

void Icon::InvalidateTrayIconCache() {
    g_trayIcons.clear();
}

QIcon Icon::GetTrayIcon(TrayIconStatus status) {
    const bool useCustom = Configs::dataManager->settingsRepo->use_custom_icons;
#ifdef Q_OS_MACOS
    const bool monochrome = !useCustom && Configs::dataManager->settingsRepo->monochrome_tray_icon;
#else
    constexpr bool monochrome = false;
#endif
    if (g_trayIconsCustom != useCustom || g_trayIconsMonochrome != monochrome) {
        g_trayIcons.clear();
        g_trayIconsCustom = useCustom;
        g_trayIconsMonochrome = monochrome;
    }
    if (const auto it = g_trayIcons.constFind(status); it != g_trayIcons.cend()) return it.value();
#ifdef Q_OS_MACOS
    if (monochrome) {
        if (const QIcon icon = monochromeIcon(status); !icon.isNull()) {
            g_trayIcons.insert(status, icon);
            return icon;
        }
    }
#endif

    // A custom set without Connecting.png keeps its own Off icon rather than mixing in the bundled one.
    const QString customFallback = status == TrayIconStatus::Connecting ? statusName(TrayIconStatus::None) : QString();
    // The bundled icon is the app's own square for every status: tinting it painted the whole square one colour.
    QIcon icon = useCustom ? loadNamedIcon(statusName(status), true, customFallback) : QIcon();
    const bool own = !icon.isNull();
    if (!own) icon = QIcon(QStringLiteral(":/Rawline/Rawline.png"));
    if (own && status == TrayIconStatus::Vpn) {
        // Preserve the original silhouette, transparency and antialiased edges.
        const QColor color = status == TrayIconStatus::Vpn ? QColor(Qt::white)
            : status == TrayIconStatus::SystemProxy ? QColor("#C4A7F5") : QColor("#A7DFFF");
        QIcon tinted;
        auto sizes = icon.availableSizes();
        if (sizes.isEmpty()) sizes = {QSize(16,16), QSize(32,32), QSize(64,64)};
        for (const auto &size : sizes) {
            auto pixmap = icon.pixmap(size);
            if (status == TrayIconStatus::Vpn || (!useCustom && status == TrayIconStatus::SystemProxy)) {
                auto image = pixmap.toImage().convertToFormat(QImage::Format_ARGB32);
                int darkest = 255, lightest = 0;
                for (int y = 0; y < image.height(); ++y)
                    for (int x = 0; x < image.width(); ++x) {
                        const auto pixel = image.pixel(x, y);
                        if (qAlpha(pixel) < 128) continue;
                        darkest = qMin(darkest, qGray(pixel));
                        lightest = qMax(lightest, qGray(pixel));
                    }
                for (int y = 0; y < image.height(); ++y)
                    for (int x = 0; x < image.width(); ++x) {
                        const auto pixel = image.pixel(x, y);
                        const int shade = lightest > darkest
                            ? qBound(194, 194 + 61 * (qGray(pixel) - darkest) / (lightest - darkest), 255) : 255;
                        if (status == TrayIconStatus::SystemProxy) {
                            const int r = 134 + 62 * (shade - 194) / 61;
                            const int g = 94 + 73 * (shade - 194) / 61;
                            const int b = 194 + 51 * (shade - 194) / 61;
                            image.setPixel(x, y, qRgba(r, g, b, qAlpha(pixel)));
                        } else {
                            image.setPixel(x, y, qRgba(shade, shade, shade, qAlpha(pixel)));
                        }
                    }
                tinted.addPixmap(QPixmap::fromImage(image));
                continue;
            }
            QPainter painter(&pixmap);
            painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
            painter.fillRect(pixmap.rect(), color);
            painter.end();
            tinted.addPixmap(pixmap);
        }
        icon = tinted;
    }
    if (!own && status != TrayIconStatus::None) {
        const QColor dot = status == TrayIconStatus::Connecting ? QColor("#F5B942") : QColor(Qt::white);
        QIcon marked;
        for (const int size : {16, 24, 32, 48, 64, 128}) {
            auto pixmap = icon.pixmap(size, size);
            QPainter painter(&pixmap);
            painter.setRenderHint(QPainter::Antialiasing);
            const qreal side = pixmap.width();
            painter.setPen(QPen(QColor("#17171C"), side * .08));
            painter.setBrush(dot);
            painter.drawEllipse(QRectF(side * .59, side * .59, side * .34, side * .34));
            painter.end();
            marked.addPixmap(pixmap);
        }
        icon = marked;
    }
    g_trayIcons.insert(status, icon);
    return icon;
}

QIcon Icon::GetTaskbarIcon(TrayIconStatus status) {
    const auto &settings = Configs::dataManager->settingsRepo;
    // The bundled icon only: a custom PNG has no room for the padding macOS adds in the dock.
    if (settings->use_custom_icons && !settings->follow_status_in_taskbar) {
        return QIcon(QStringLiteral(":/Rawline/Rawline.png"));
    }
#ifdef Q_OS_MACOS
    // The template image is for the menu bar only: the Dock keeps the full-colour icon.
    if (!settings->use_custom_icons && settings->monochrome_tray_icon) return QIcon(QStringLiteral(":/Rawline/Rawline.png"));
#endif
    return GetTrayIcon(status);
}
