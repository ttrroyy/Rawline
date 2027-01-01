#include "include/ui/utils/ServiceCheckHtml.h"

#include <QCache>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QScreen>
#include <QTextBrowser>
#include <QTextOption>
#include <QVBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QRegularExpression>
#include <QSet>

#include "include/database/entities/Profile.h"
#include "include/database/DatabaseManager.h"
#include "include/database/ProfilesRepo.h"
#include "include/ui/setting/ThemeManager.hpp"

namespace {
    // Unknown and failed checks count for none.
    QColor serviceCategoryColor(int available, int partial, int refused) {
        const auto &tokens = themeManager()->tokens;
        if (available + partial + refused == 0) return tokens.muted;
        if (refused == 0 && partial == 0) return tokens.success;
        if (available + partial == 0) return tokens.danger;
        return tokens.warning;
    }

    QColor serviceStatusColor(const QString &status) {
        const auto &tokens = themeManager()->tokens;
        if (status == "available") return tokens.success;
        if (status == "partial" || status == "short_body" || status == "interrupted" || status == "filter_pattern") return tokens.warning;
        if (status == "restricted" || status == "blocked" || status == "dns_failure" || status == "tls_failure") return tokens.danger;
        return tokens.muted;
    }

    QString serviceColored(const QString &text, const QColor &color) {
        return QStringLiteral("<span style=\"color:%1; font-weight:600; white-space:nowrap\">%2</span>").arg(color.name(), text.toHtmlEscaped());
    }

    // Every provider's answer merged: the network kind, then the anonymizing or abuse flags any of them saw.
    QString serviceIpKind(const QJsonArray &entries) {
        static const QStringList riskFlags{"vpn", "proxy", "tor", "abuser", "anonymous"};
        QSet<QString> traits;
        for (const auto &value : entries) {
            const auto entry = value.toObject();
            traits.insert(entry["type"].toString().toLower());
            for (const auto &flag : entry["flags"].toArray()) traits.insert(flag.toString().toLower());
        }
        QString kind;
        if (traits.contains("hosting") || traits.contains("datacenter")) kind = QObject::tr("Datacenter IP");
        else if (traits.contains("mobile")) kind = QObject::tr("Mobile IP");
        else if (traits.contains("business")) kind = QObject::tr("Business IP");
        else if (traits.contains("isp")) kind = QObject::tr("Residential IP");
        QStringList flagged;
        for (const auto &flag : riskFlags) {
            if (traits.contains(flag)) flagged << flag;
        }
        QString html = kind.toHtmlEscaped();
        if (!flagged.isEmpty()) {
            html += (html.isEmpty() ? QString() : QStringLiteral(", "))
                    + serviceColored(QObject::tr("listed as %1").arg(flagged.join(QStringLiteral(", "))), themeManager()->tokens.danger);
        }
        return html;
    }

    QString serviceStatusText(const QString &status) {
        if (status == "available") return QCoreApplication::translate("ServiceCheck", "Available");
        if (status == "partial") return QCoreApplication::translate("ServiceCheck", "Partially available");
        if (status == "restricted") return QCoreApplication::translate("ServiceCheck", "Access restricted");
        if (status == "blocked") return QCoreApplication::translate("ServiceCheck", "Access denied");
        if (status == "failed") return QCoreApplication::translate("ServiceCheck", "Check error");
        if (status == "dns_failure") return QCoreApplication::translate("ServiceCheck", "DNS resolution failed");
        if (status == "tls_failure") return QCoreApplication::translate("ServiceCheck", "TLS handshake failed");
        if (status == "interrupted") return QCoreApplication::translate("ServiceCheck", "Connection interrupted");
        if (status == "short_body") return QCoreApplication::translate("ServiceCheck", "Transfer interrupted after 16–20 KiB");
        if (status == "filter_pattern") return QCoreApplication::translate("ServiceCheck", "Signs of traffic filtering (DPI)");
        return QCoreApplication::translate("ServiceCheck", "Inconclusive result");
    }

    QString serviceDiagnosticNote(const QString &note) {
        static const QRegularExpression repeated(QStringLiteral(R"(^1024-byte control passed; long replies stopped at (\d+) and (\d+) bytes$)"));
        static const QRegularExpression interrupted(QStringLiteral(R"(^(\d+) of (\d+) bytes received$)"));
        if (const auto match = repeated.match(note); match.hasMatch()) {
            return QObject::tr("1 KiB control passed. Two larger replies stopped after %1 and %2 bytes.")
                .arg(match.captured(1), match.captured(2));
        }
        if (const auto match = interrupted.match(note); match.hasMatch()) {
            return QObject::tr("Received %1 of %2 bytes.").arg(match.captured(1), match.captured(2));
        }
        return note;
    }

    QString serviceIpLine(const QJsonObject &entry) {
        const auto provider = entry["provider"].toString();
        if (const auto error = entry["error"].toString(); !error.isEmpty()) return provider + ": " + error;
        const auto joined = [](const QStringList &parts, const QString &separator) {
            QStringList kept;
            for (const auto &part : parts) {
                if (!part.isEmpty()) kept << part;
            }
            return kept.join(separator);
        };
        QStringList flags;
        for (const auto &flag : entry["flags"].toArray()) flags << flag.toString();
        const int risk = entry["risk"].toInt(-1);
        const QString details = joined({
            joined({entry["ip"].toString(), entry["cc"].toString()}, " "),
            joined({entry["asn"].toString(), entry["org"].toString()}, " "),
            entry["type"].toString(),
            risk >= 0 ? QObject::tr("risk %1").arg(risk) : QString(),
            joined(flags, ", "),
        }, " · ");
        return details.isEmpty() ? provider : provider + ": " + details;
    }

    QList<ServiceIcons::Item> serviceHtmlParseItems(const QString &serviceChecks) {
        const auto root = QJsonDocument::fromJson(serviceChecks.toUtf8()).object();
        if (root.isEmpty() || !root["error"].toString().isEmpty()) return {};
        QList<ServiceIcons::Item> items;
        for (const auto &value : root["checks"].toArray()) {
            const auto check = value.toObject();
            const auto status = check["status"].toString();
            ServiceIcons::Item item;
            item.id = check["id"].toString();
            item.name = check["name"].toString();
            item.state = ServiceIcons::StateOf(status);
            QString tip = QStringLiteral("%1: %2").arg(item.name, serviceStatusText(status));
            QStringList extra;
            if (const auto region = check["region"].toString(); !region.isEmpty()) extra << region;
            if (const auto note = check["note"].toString(); !note.isEmpty()) extra << serviceDiagnosticNote(note);
            if (!extra.isEmpty()) tip += QStringLiteral(" — ") + extra.join(QStringLiteral(" — "));
            // Names come from downloaded definitions; a tooltip would read a tag in one as HTML.
            item.toolTip = QStringLiteral("<qt>") + tip.toHtmlEscaped() + QStringLiteral("</qt>");
            items << item;
        }
        return items;
    }
} // namespace

namespace ServiceCheckHtml {
    QList<ServiceIcons::Item> items(const Configs::Profile &profile) {
        if (profile.service_checks.isEmpty()) return {};
        static QCache<QString, QList<ServiceIcons::Item>> parsed(200);
        // The words in the tooltips follow the interface language.
        static QString language;
        if (const auto now = serviceStatusText(QStringLiteral("available")); now != language) {
            language = now;
            parsed.clear();
        }
        if (const auto *cached = parsed.object(profile.service_checks)) return *cached;
        const auto shown = serviceHtmlParseItems(profile.service_checks);
        parsed.insert(profile.service_checks, new QList<ServiceIcons::Item>(shown));
        return shown;
    }

    // Names, notes and lookup answers come from downloaded definitions and third parties: every one is escaped.
    QString summary(const Configs::Profile &profile) {
        if (profile.service_checks.isEmpty()) return {};
        const auto root = QJsonDocument::fromJson(profile.service_checks.toUtf8()).object();
        if (root.isEmpty()) return {};
        if (!root["error"].toString().isEmpty()) return serviceColored(QObject::tr("Failed"), themeManager()->tokens.danger);
        const auto checks = root["checks"].toArray();
        QStringList parts;
        for (const auto &categoryValue : root["cats"].toArray()) {
            const auto category = categoryValue.toObject();
            const auto id = category["id"].toString();
            int available = 0, partial = 0, refused = 0;
            for (const auto &checkValue : checks) {
                const auto check = checkValue.toObject();
                if (check["cat"].toString() != id) continue;
                const auto status = check["status"].toString();
                if (status == "available") ++available;
                else if (status == "partial") ++partial;
                else if (status == "restricted" || status == "blocked") ++refused;
            }
            parts << serviceColored(category["name"].toString(), serviceCategoryColor(available, partial, refused));
        }
        if (const auto ipKind = serviceIpKind(root["ip"].toArray()); !ipKind.isEmpty()) {
            parts << QStringLiteral("<span style=\"white-space:nowrap\">· %1</span>").arg(ipKind);
        }
        // Breaks only between parts, never inside a name.
        return parts.join(QStringLiteral("&nbsp;&nbsp; "));
    }

    QString details(const Configs::Profile &profile) {
        if (profile.service_checks.isEmpty()) return {};
        const auto root = QJsonDocument::fromJson(profile.service_checks.toUtf8()).object();
        if (root.isEmpty()) return {};
        const auto checkedAt = QDateTime::fromSecsSinceEpoch(root["at"].toInteger());
        QString html = QStringLiteral("<qt><p>%1</p>")
                           .arg(QObject::tr("Service check, %1").arg(QLocale().toString(checkedAt, QLocale::ShortFormat)).toHtmlEscaped());
        if (const auto error = root["error"].toString(); !error.isEmpty()) {
            return html + QStringLiteral("<p style=\"color:%1\">%2</p></qt>").arg(themeManager()->tokens.danger.name(), error.toHtmlEscaped());
        }
        const auto heading = [](const QString &text) {
            return QStringLiteral("<h4>%1</h4>").arg(text.toHtmlEscaped());
        };
        const auto checks = root["checks"].toArray();
        const auto muted = themeManager()->tokens.muted.name();
        for (const auto &categoryValue : root["cats"].toArray()) {
            const auto category = categoryValue.toObject();
            const auto id = category["id"].toString();
            html += heading(category["name"].toString());
            for (const auto &checkValue : checks) {
                const auto check = checkValue.toObject();
                if (check["cat"].toString() != id) continue;
                const auto status = check["status"].toString();
                const auto color = serviceStatusColor(status);
                auto label = serviceStatusText(status);
                if (const auto region = check["region"].toString(); !region.isEmpty()) label += QStringLiteral(" · ") + region;
                html += QStringLiteral("<p style=\"margin-top:4px; margin-bottom:4px\"><b>%1</b> "
                                       "<span style=\"color:%2\">%3</span>")
                            .arg(check["name"].toString().toHtmlEscaped(), color.name(), label.toHtmlEscaped());
                if (const auto note = check["note"].toString(); !note.isEmpty()) {
                    html += QStringLiteral("<br><span style=\"color:%1\">%2</span>")
                                .arg(muted, serviceDiagnosticNote(note).toHtmlEscaped());
                }
                html += QStringLiteral("</p>");
            }
        }
        if (const auto ip = root["ip"].toArray(); !ip.isEmpty()) {
            html += heading(QObject::tr("IP"));
            if (const auto kind = serviceIpKind(ip); !kind.isEmpty()) html += QStringLiteral("<p>%1</p>").arg(kind);
            for (const auto &entry : ip) {
                html += QStringLiteral("<p>%1</p>").arg(serviceIpLine(entry.toObject()).toHtmlEscaped());
            }
        }
        return html + QStringLiteral("</qt>");
    }

    void showReport(QWidget *parent, const QList<int> &ids, qint64 startedAt) {
        QStringList sections;
        for (int id : ids) {
            const auto profile = Configs::dataManager->profilesRepo->GetProfile(id);
            if (!profile || !profile->outbound || profile->ServiceCheckedAt() < startedAt) continue;
            const auto report = details(*profile);
            if (report.isEmpty()) continue;
            sections << QStringLiteral("<h3>%1</h3>%2")
                            .arg(profile->outbound->name.toHtmlEscaped(), report.mid(4, report.size() - 9));
        }

        if (sections.isEmpty()) return;
        auto *window = new QDialog(parent);
        window->setAttribute(Qt::WA_DeleteOnClose);
        window->setWindowTitle(QObject::tr("Service Check"));
        auto *layout = new QVBoxLayout(window);
        auto *text = new QTextBrowser(window);
        text->setLineWrapMode(QTextEdit::WidgetWidth);
        text->setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
        text->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        text->setHtml(sections.join(QStringLiteral("<hr>")));
        layout->addWidget(text);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, window);
        QObject::connect(buttons, &QDialogButtonBox::rejected, window, &QDialog::reject);
        layout->addWidget(buttons);
        const auto *screen = parent->screen();
        window->resize(QSize(620, 540).boundedTo(screen->availableGeometry().size() - QSize(24, 48)));
        window->show();
    }
}
