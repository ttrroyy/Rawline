#include "include/configs/outbounds/native.h"
#include "include/configs/outbounds/qwdtt.h"
#include "include/configs/outbounds/csqtt.h"
#include "include/configs/outbounds/wdttplus.h"
#include "include/configs/outbounds/openflux.h"
#include "include/configs/outbounds/olcrtc.h"
#include "include/configs/outbounds/dnstunnel.h"
#include "include/configs/outbounds/s3bypass.h"
#include "include/configs/outbounds/aivpn.h"
#include "include/configs/outbounds/openfluxkey.h"
#include "include/configs/outbounds/freeturn.h"
#include "include/configs/outbounds/sstp.h"
#include "include/configs/outbounds/freeturn.h"
#include "include/configs/outbounds/mrtt.h"
#include <QCoreApplication>
#include <QSet>
#ifdef Q_OS_WIN
#include "include/sys/windows/WinVersion.h"
#endif

namespace Configs {
bool IsNativeTransport(const QString &type) {
    static const QSet<QString> types{"qwdtt", "csqtt", "mrtt", "wdttplus", "freeturn", "openflux", "openfluxkey", "olcrtc", "dnstt", "vaydns", "slipstream", "masterdns", "cottendns", "soar", "s3bypass", "aivpn", "sstp"};
    return types.contains(type);
}

bool IsTcpOnlyTransport(const QString &type, const outbound *profile) {
    if (const auto *rtc = dynamic_cast<const olcrtc *>(profile)) return !rtc->SupportsUDP();
    // FreeTurn in TCP mode sets "network": "tcp" on its outbound (freeturn.cpp), as CarrierKind.FREETURN_TCP on Android.
    if (const auto *turn = dynamic_cast<const freeturn *>(profile)) return turn->tunnelMode == "tcp";
    static const QSet<QString> types{"dnstt", "vaydns", "slipstream", "masterdns", "cottendns", "soar"};
    return types.contains(type);
}

bool HasOwnServerFields(const QString &type) {
    static const QSet<QString> types{"olcrtc", "dnstt", "vaydns", "slipstream", "masterdns", "cottendns", "soar", "s3bypass", "aivpn", "openfluxkey"};
    return types.contains(type);
}

// The Rust clients (CSQTT, AIVPN, Slipstream) and FreeTurn 5 (Go 1.27) take randomness from ProcessPrng, which
// Windows 7 and 8 lack: they would stop with a system "entry point not found" box. The legacy build names it instead.
static QString WindowsTenOnly(extracore *outbound) {
#ifdef Q_OS_WIN
    if (WinVersion::IsBuildNumGreaterOrEqual(BuildNumber::Windows_10_1507)) return {};
    QString name;
    if (dynamic_cast<csqtt *>(outbound)) name = QStringLiteral("CSQTT");
    else if (dynamic_cast<aivpn *>(outbound)) name = QStringLiteral("AIVPN");
    else if (dynamic_cast<freeturn *>(outbound)) name = QStringLiteral("FreeTurn");
    else if (auto *dns = dynamic_cast<dnstunnel *>(outbound); dns != nullptr && dns->kind == "slipstream") name = QStringLiteral("Slipstream");
    if (!name.isEmpty()) return QStringLiteral("%1: клиент протокола требует Windows 10 или новее").arg(name);
#else
    Q_UNUSED(outbound)
#endif
    return {};
}

QString NativeStageText(const QString &line) {
    const auto text = [](const char *source) { return QCoreApplication::translate("NativeStage", source); };
    if (line.contains("[READY]") || line.contains("diagnostic] READY")) return QStringLiteral("-");
    if (line.contains("Решаю VK Smart Captcha") || line.startsWith("CAPTCHA_SOLVE|")) return text("Solving Smart Captcha");
    if (line.contains("DTLS ОК") || line.contains("[DTLS] Соединение установлено") || line.contains("[ПРЯМОЙ]")) return text("Activating workers");
    if (line.contains("Relay:") || line.contains("[DTLS] Рукопожатие")) return text("Handshake with the server");
    if (line.contains("Креды OK") || line.contains("Первые креды") || line.contains("[WRAP]") || line.contains("[TURN]")) return text("Connecting via TURN");
    if (line.contains("Запрос кредов", Qt::CaseInsensitive) || line.contains("VK Auth") || line.contains("Smart Captcha решена")) return text("Getting TURN credentials");
    return {};
}

QString PrepareNativeTransport(extracore *outbound) {
    if (const auto error = WindowsTenOnly(outbound); !error.isEmpty()) return error;
    if (auto *o = dynamic_cast<csqtt *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<wdttplus *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<qwdtt *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<openflux *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<olcrtc *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<dnstunnel *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<s3bypass *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<aivpn *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<openfluxkey *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<sstp *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<freeturn *>(outbound)) return o->Prepare();
    if (auto *o = dynamic_cast<mrtt *>(outbound)) return o->Prepare();
    return {};
}
}
