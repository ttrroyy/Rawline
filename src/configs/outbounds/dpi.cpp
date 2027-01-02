#include "include/global/VpnCredentialOverride.hpp"
#include "include/configs/outbounds/dpi.h"
#include "include/configs/common/utils.h"
#include "include/global/RuText.h"

#include <QRegularExpression>

namespace Configs {
namespace {
    QStringList dpiList(const QJsonValue &value) {
        QStringList out;
        if (value.isString()) out << value.toString();
        for (const auto &item : value.toArray()) out << item.toString();
        out.removeAll(QString());
        return out;
    }

    void dpiPut(QJsonObject &o, const char *key, const QString &value) { if (!value.isEmpty()) o[key] = value; }
    void dpiPut(QJsonObject &o, const char *key, bool value) { if (value) o[key] = true; }
    void dpiPut(QJsonObject &o, const char *key, const QStringList &value) { if (!value.isEmpty()) o[key] = QJsonArray::fromStringList(value); }
}

QString dpiBypass::DisplayType() {
    if (engine == QLatin1String(kTelegram)) return QStringLiteral("Telegram WS");
    return engine == QLatin1String(kByeDPI) ? QStringLiteral("ByeDPI") : QStringLiteral("zapret2");
}

QString dpiBypass::PresetTitle(const QString &preset) { return preset.section(u':', 1); }

QString dpiBypass::DisplayAddress() {
    if (engine == QLatin1String(kTelegram)) return QStringLiteral("web.telegram.org");
    return preset.isEmpty() ? RuText("Своя стратегия") : PresetTitle(preset);
}

QString dpiBypass::HostsError(const QStringList &hosts) {
    static const QRegularExpression host(QStringLiteral("^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\\.)*[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$"));
    for (const auto &name : hosts) if (!host.match(name).hasMatch()) return RuText("Это не имя сайта: %1").arg(name);
    return {};
}

void dpiBypass::Validate(Validation::Issues &issues) {
    const auto add = [&issues](const QString &field, const QString &message, const QString &value = {}) {
        if (!message.isEmpty()) issues.append({Validation::Severity::Error, field, message, value});
    };
    if (engine != QLatin1String(kZapret) && engine != QLatin1String(kByeDPI) && engine != QLatin1String(kTelegram))
        add("engine", RuText("Неизвестный способ обхода: %1").arg(engine), engine);
    else if (engine != QLatin1String(kTelegram) && preset.isEmpty() && strategy.trimmed().isEmpty())
        add("strategy", RuText("Выберите готовую стратегию или впишите свою."));
    add("hosts", HostsError(hosts));
    add("exclude_hosts", HostsError(excludeHosts));
    add("cloudflare_domains", HostsError(cloudflareDomains));
    add("fake_sni", fakeSni.isEmpty() ? QString() : HostsError({fakeSni}), fakeSni);
    dialFields->Validate(issues);
}

bool dpiBypass::ParseFromJson(const QJsonObject &o) {
    if (o["type"].toString() != QLatin1String("dpi")) return false;
    if (o.contains("tag")) name = o["tag"].toString();
    dialFields->ParseFromJson(o);
    engine = o["engine"].toString();
    preset = o["preset"].toString();
    strategy = o["strategy"].toString();
    disabled = dpiList(o["disabled"]);
    fakeSni = o["fake_sni"].toString();
    gameFilter = o["game_filter"].toBool();
    ipset = o["ipset"].toString();
    youtube = o["youtube"].toString();
    hosts = dpiList(o["hosts"]);
    excludeHosts = dpiList(o["exclude_hosts"]);
    cloudflare = o["cloudflare"].toBool();
    cloudflareDomains = dpiList(o["cloudflare_domains"]);
    return true;
}

QJsonObject dpiBypass::ExportToJson() {
    QJsonObject o{{"type", "dpi"}, {"engine", engine}};
    if (!name.isEmpty()) o["tag"] = name;
    mergeJsonObjects(o, dialFields->ExportToJson());
    if (engine == QLatin1String(kTelegram)) {
        dpiPut(o, "cloudflare", cloudflare);
        dpiPut(o, "cloudflare_domains", cloudflareDomains);
        return o;
    }
    dpiPut(o, "preset", preset);
    dpiPut(o, "strategy", strategy);
    dpiPut(o, "disabled", disabled);
    dpiPut(o, "fake_sni", fakeSni);
    if (engine == QLatin1String(kZapret)) {
        dpiPut(o, "game_filter", gameFilter);
        dpiPut(o, "ipset", ipset);
        dpiPut(o, "youtube", youtube);
        dpiPut(o, "hosts", hosts);
        dpiPut(o, "exclude_hosts", excludeHosts);
    }
    return o;
}

BuildResult dpiBypass::Build() {
    auto o = ExportToJson();
    for (const auto &key : dialFields->ExportToJson().keys()) o.remove(key);
    mergeJsonObjects(o, dialFields->Build().object);
    o.remove("tag");
    // Many profiles share one core while they are tested: the one that cannot run must not stop the rest.
    if (BuildingTestConfig()) o["probe"] = true;
    return {o, {}};
}
}
