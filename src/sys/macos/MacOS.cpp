#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QString>
#include <include/global/Utils.hpp>

int Mac_Run_Command(QString command) {
    // An AppleScript string; the shell quoting inside it is the caller's.
    command.replace('\\', QLatin1String("\\\\")).replace('"', QLatin1String("\\\""));
    return QProcess::execute(QStringLiteral("/usr/bin/osascript"),
                             {"-e", "tell application \"Terminal\" to activate",
                              "-e", "tell application \"Terminal\" to do script \"" + command + "\""});
}
