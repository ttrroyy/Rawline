#include "include/sys/AutoRun.hpp"

#include <QApplication>
#include <QDir>
#include "include/global/Configs.hpp"
#include <QProcess>
#include <QRegularExpression>
#include <QSettings>


#include <QStandardPaths>
#include <QProcessEnvironment>
#include <QTextStream>

#define NEWLINE "\n"

//  launchatlogin.cpp
//  ShadowClash
//
//  Created by TheWanderingCoel on 2018/6/12.
//  Copyright © 2019 Coel Wu. All rights reserved.
//
QString getUserAutostartDir_private() {
    QString config = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation);
    config += QLatin1String("/autostart/");
    return config;
}

// The Desktop Entry spec: a quoted argument escapes " ` $ and \, the file escapes \ once more, and % starts a field code.
static QString autoRunExecLine(const QStringList &command) {
    static const QRegularExpression reserved(QStringLiteral("[\\s\"'\\\\><~|&;$*?#()`]"));
    QStringList quoted;
    for (QString part : command) {
        part.replace('%', QLatin1String("%%"));
        if (part.contains(reserved)) {
            QString escaped;
            for (const QChar c : std::as_const(part)) {
                if (c == '"' || c == '`' || c == '$' || c == '\\') escaped += '\\';
                escaped += c;
            }
            part = '"' + escaped.replace('\\', QLatin1String("\\\\")) + '"';
        }
        quoted << part;
    }
    return quoted.join(' ');
}

bool AutoRun_SetEnabled(bool enable, QString *error) {
    // From https://github.com/nextcloud/desktop/blob/master/src/common/utility_unix.cpp
    QString appName = QCoreApplication::applicationName();
    QString userAutoStartPath = getUserAutostartDir_private();
    QString desktopFileLocation = userAutoStartPath + appName + QLatin1String(".desktop");
    QStringList appCmdList;

#ifdef NKR_DESKTOP_EXEC
    // The packager's command line, arguments included.
    appCmdList << QProcess::splitCommand(QStringLiteral(NKR_DESKTOP_EXEC));
#else
    if (QProcessEnvironment::systemEnvironment().contains("APPIMAGE")) {
        appCmdList << QProcessEnvironment::systemEnvironment().value("APPIMAGE");
    } else {
        appCmdList << QApplication::applicationFilePath();
    }
#endif

    appCmdList << "-tray";

    if (Configs::dataManager->settingsRepo->flag_use_appdata) {
        appCmdList << "-appdata";
    }

    if (enable) {
        if (!QDir().exists(userAutoStartPath) && !QDir().mkpath(userAutoStartPath)) {
            if (error) *error = QString("Could not create %1").arg(userAutoStartPath);
            return false;
        }

        QFile iniFile(desktopFileLocation);

        if (!iniFile.open(QIODevice::WriteOnly)) {
            if (error) *error = iniFile.errorString();
            return false;
        }

        QTextStream ts(&iniFile);
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
        ts.setCodec("UTF-8");
#endif
        ts << QLatin1String("[Desktop Entry]") << NEWLINE
           << QLatin1String("Name=") << appName << NEWLINE
           << QLatin1String("Exec=") << autoRunExecLine(appCmdList) << NEWLINE
           << QLatin1String("Terminal=") << "false" << NEWLINE
           << QLatin1String("Categories=") << "Network" << NEWLINE
           << QLatin1String("Type=") << "Application" << NEWLINE
           << QLatin1String("StartupNotify=") << "false" << NEWLINE
           << QLatin1String("X-GNOME-Autostart-enabled=") << "true" << NEWLINE;
        ts.flush();
        iniFile.close();
    } else {
        QFile desktopFile(desktopFileLocation);
        if (desktopFile.exists() && !desktopFile.remove()) {
            if (error) *error = desktopFile.errorString();
            return false;
        }
    }
    return true;
}

bool AutoRun_IsEnabled() {
    QString appName = QCoreApplication::applicationName();
    QString desktopFileLocation = getUserAutostartDir_private() + appName + QLatin1String(".desktop");
    return QFile::exists(desktopFileLocation);
}

void AutoRun_FixTaskIfNeeded() {}

void AutoRun_MigrateIfNeeded() {}