#pragma once

#include <QDir>
#include <QString>

namespace Configs::NodeState {
    inline constexpr auto kNetBirdRoot = "netbird";
    inline constexpr auto kTailscaleRoot = "tailscale";

    inline QString Folder(const char* root, int profileId) {
        return QDir::current().absoluteFilePath(QStringLiteral("config/%1/%2").arg(QLatin1String(root)).arg(profileId));
    }
}
