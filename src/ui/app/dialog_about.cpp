#include "include/ui/app/dialog_about.h"

#include <QCoreApplication>
#include <QHash>
#include <QIcon>
#include <QMessageBox>
#include <QProcess>
#include <QTimer>

#include "NkrVersion.h"
#include "include/global/Configs.hpp"

namespace {
    struct About {
        Q_DECLARE_TR_FUNCTIONS(DialogAbout)
    };

    QString aboutText(const QString &singBox, const QString &xray, const QString &go) {
        const auto link = [](const QString &url, const QString &text) {
            return QStringLiteral("<a href=\"%1\">%2</a>").arg(url, text);
        };
        const auto row = [](const QString &name, const QString &value) {
            return QStringLiteral("<tr><td>%1&nbsp;&nbsp;&nbsp;</td><td>%2</td></tr>").arg(name, value.toHtmlEscaped());
        };
        // GPL-3.0 asks an interactive program to show its license and warranty notice.
        return QStringLiteral("<b>Rawline %1</b><br><br>").arg(QStringLiteral(NKR_VERSION))
            + About::tr("Free software under the GNU General Public License v3.0, provided without any warranty.")
            + QStringLiteral("<br><br>") + link(QStringLiteral("https://github.com/ttrroyy/Rawline"), QStringLiteral("github.com/ttrroyy/Rawline"))
            + QStringLiteral("<br>") + link(QStringLiteral("https://t.me/raw_comm"), QStringLiteral("t.me/raw_comm"))
            + QStringLiteral("<br>") + About::tr("Based on %1").arg(link(QStringLiteral("https://github.com/throneproj/Throne"), QStringLiteral("Throne")))
            + QStringLiteral("<br><br><table cellspacing=\"0\" cellpadding=\"0\">")
            + row(QStringLiteral("sing-box"), singBox) + row(QStringLiteral("Xray-core"), xray)
            + row(QStringLiteral("Qt"), QString::fromLatin1(qVersion())) + row(QStringLiteral("Go"), go)
            + QStringLiteral("</table>");
    }
}

void ShowAboutBox(QWidget *parent) {
    const auto wait = QStringLiteral("…");
    auto *box = new QMessageBox(parent);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowTitle(About::tr("About Rawline"));
    box->setIconPixmap(QIcon(QStringLiteral(":/Rawline/Rawline.png")).pixmap(64));
    box->setTextFormat(Qt::RichText);
    box->setTextInteractionFlags(Qt::TextBrowserInteraction);
    box->setText(aboutText(wait, wait, wait));

    // A core predating --version still prints its sing-box and Xray lines before failing for want of a GUI socket.
    auto *core = new QProcess(box);
    core->setStandardInputFile(QProcess::nullDevice());
    const auto showCoreVersions = [box](const QByteArray &output) {
        QHash<QString, QString> found;
        for (const auto &line : QString::fromUtf8(output).split(QLatin1Char('\n'))) {
            const auto colon = line.indexOf(QLatin1String(": "));
            if (colon > 0) found.insert(line.left(colon), line.mid(colon + 2).trimmed());
        }
        const auto unknown = About::tr("Unknown");
        box->setText(aboutText(found.value(QStringLiteral("sing-box"), unknown), found.value(QStringLiteral("Xray-core"), unknown),
                               found.value(QStringLiteral("Go"), unknown)));
    };
    QObject::connect(core, &QProcess::finished, box, [=] { showCoreVersions(core->readAllStandardOutput()); });
    QObject::connect(core, &QProcess::errorOccurred, box, [=](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) showCoreVersions({});
    });
    QTimer::singleShot(3000, core, [core] { core->kill(); });
    core->start(Configs::FindCoreRealPath(), {QStringLiteral("--version")});
    box->open();
}
