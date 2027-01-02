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
#include "include/configs/outbounds/chain.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/global/Configs.hpp"
#include "include/global/RuText.h"
#include <QCoreApplication>
#include <QSet>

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

QString VersionNotChosen(const QString &protocol) {
    return RuText("%1: не выбрана версия сервера. Подключите этот профиль кнопкой и выберите её в окне или укажите в его настройках.").arg(protocol);
}

QList<std::shared_ptr<Profile>> ProfilesWithoutVersion(int profileId) {
    QList<std::shared_ptr<Profile>> missing;
    const auto add = [&missing](int id) {
        const auto ent = dataManager->profilesRepo->GetProfile(id);
        if (ent && ent->outbound && !ent->outbound->UnknownVersion().isEmpty()) missing.append(ent);
        return ent;
    };
    const auto ent = add(profileId);
    if (!ent) return missing;
    if (const auto *chain = ent->type == "chain" ? ent->Chain() : nullptr)
        for (const int id : chain->list) add(id);
    if (const auto group = dataManager->groupsRepo->GetGroup(ent->gid))
        for (const int id : {group->front_proxy_id, group->landing_proxy_id})
            if (id >= 0 && id != profileId) add(id);
    return missing;
}

QString PrepareNativeTransport(extracore *outbound) {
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
