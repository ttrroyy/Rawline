#pragma once

#include "include/configs/common/Outbound.h"
#include <QJsonArray>

namespace Configs {
// Goes straight to the site and hides from the provider's filter on the way: no server, no change of address.
// The core's side is core/internal/dpi.
class dpiBypass : public outbound {
public:
    static constexpr auto kZapret = "zapret2";
    static constexpr auto kByeDPI = "byedpi";
    static constexpr auto kTelegram = "tgws";

    QString engine = kZapret;
    // A ready strategy by its name follows the updates of its source. strategy is the user's own text, or the ready one as
    // it was, for a client that does not have it.
    QString preset, strategy;
    QStringList disabled;
    QString fakeSni;
    // zapret2. Its packet engine needs administrator rights; without them the profile does not connect.
    bool gameFilter = false;
    QString ipset, youtube;
    QStringList hosts, excludeHosts;
    // Telegram
    bool cloudflare = true;
    QStringList cloudflareDomains;

    QString DisplayType() override;
    QString DisplayAddress() override;
    bool HasServerEndpoint() override { return false; }
    // Not a tunnel, so a security verdict would only mislead.
    SecurityInfo GetSecurity() override { return {}; }
    void Validate(Validation::Issues &issues) override;
    bool ParseFromJson(const QJsonObject &o) override;
    QJsonObject ExportToJson() override;
    BuildResult Build() override;

    // "general (ALT11)" of "flowseal:general (ALT11)".
    static QString PresetTitle(const QString &preset);
    // Why a list of sites cannot be used, empty when it can.
    // zapret2 has no engine for macOS, and on Windows only the one for x64 (core/internal/dpi/native.go).
    static constexpr bool ZapretWorks() {
#if defined(Q_OS_MACOS) || defined(Q_OS_WIN) && !defined(Q_PROCESSOR_X86_64)
        return false;
#else
        return true;
#endif
    }
    static QString HostsError(const QStringList &hosts);
};
}
