#include "include/configs/common/XrayBalancers.h"

#include "include/configs/common/xrayStreamSetting.h"

#include <QJsonArray>
#include <QSet>
#include <algorithm>

namespace Configs::XrayBalancers {
    namespace {
        constexpr auto kProbeUrl = "https://www.gstatic.com/generate_204";

        QList<QJsonObject> objects(const QJsonValue &array) {
            QList<QJsonObject> out;
            for (const auto &item : array.toArray()) if (item.isObject()) out << item.toObject();
            return out;
        }

        QJsonArray arrayOf(const QList<QJsonObject> &items) {
            QJsonArray out;
            for (const auto &item : items) out << item;
            return out;
        }

        QStringList strings(const QJsonValue &value) {
            if (value.isString()) return {value.toString()};
            QStringList out;
            for (const auto &item : value.toArray()) out << item.toString();
            return out;
        }

        QList<QJsonObject> balancers(const QJsonObject &config) { return objects(config["routing"].toObject()["balancers"]); }

        QString strategy(const QJsonObject &balancer) { return balancer["strategy"].toObject()["type"].toString().toLower(); }

        bool isInfra(const QJsonObject &outbound) {
            static const QSet<QString> infra{"freedom", "direct", "blackhole", "block", "dns", "loopback"};
            return infra.contains(outbound["protocol"].toString().toLower());
        }

        QString dialer(const QJsonObject &outbound) {
            const auto tag = outbound["streamSettings"].toObject()["sockopt"].toObject()["dialerProxy"].toString();
            return tag.isEmpty() ? outbound["proxySettings"].toObject()["tag"].toString() : tag;
        }

        QSet<QString> dialedTags(const QList<QJsonObject> &outbounds) {
            QSet<QString> out;
            for (const auto &outbound : outbounds) if (const auto tag = dialer(outbound); !tag.isEmpty()) out << tag;
            return out;
        }

        bool catchAll(const QJsonObject &rule) {
            static const QSet<QString> keys{"type", "outboundTag", "balancerTag", "ruleTag", "network", "inboundTag"};
            const auto own = rule.keys();
            return std::all_of(own.begin(), own.end(), [](const QString &key) { return keys.contains(key); });
        }

        // The provider's inbounds are replaced by the bridge. When its last word ("everything else to the balancer")
        // names those inbounds, nothing would reach the balancer any more: the bridge joins them.
        void adoptInbounds(QJsonObject &config) {
            auto routing = config["routing"].toObject();
            auto rules = objects(routing["rules"]);
            for (const auto &rule : rules)
                if (catchAll(rule) && (!rule.contains("inboundTag") || strings(rule["inboundTag"]).contains(kBridgeTag))) return;
            const auto outbounds = objects(config["outbounds"]);
            QSet<QString> targets, internal{config["dns"].toObject()["tag"].toString(), config["api"].toObject()["tag"].toString()};
            for (const auto &balancer : balancers(config)) targets << "b:" + balancer["tag"].toString();
            for (const auto &outbound : outbounds) {
                if (!isInfra(outbound)) targets << "o:" + outbound["tag"].toString();
                if (outbound["protocol"].toString() == "loopback") internal << outbound["settings"].toObject()["inboundTag"].toString();
            }
            for (const auto &bridge : objects(config["reverse"].toObject()["bridges"])) internal << bridge["tag"].toString();
            const auto foreign = [&](const QJsonObject &rule) {
                QStringList out;
                for (const auto &tag : strings(rule["inboundTag"])) if (!internal.contains(tag)) out << tag;
                return out;
            };
            QStringList own;
            for (const auto &rule : rules)
                if (catchAll(rule) && (targets.contains("b:" + rule["balancerTag"].toString()) || targets.contains("o:" + rule["outboundTag"].toString())))
                    if (const auto tags = foreign(rule); !tags.isEmpty()) own = tags;
            if (own.isEmpty()) return;
            for (auto &rule : rules) {
                auto tags = strings(rule["inboundTag"]);
                if (!std::any_of(tags.begin(), tags.end(), [&](const QString &tag) { return own.contains(tag); })) continue;
                tags << kBridgeTag;
                rule["inboundTag"] = QJsonArray::fromStringList(tags);
            }
            routing["rules"] = arrayOf(rules);
            config["routing"] = routing;
        }
    }

    void Prepare(QJsonObject &config) {
        adoptInbounds(config);
        auto list = balancers(config);
        const auto observes = [](const QJsonObject &balancer) { return strategy(balancer) == "leastping" || strategy(balancer) == "leastload"; };
        if (!std::any_of(list.begin(), list.end(), observes)) return;
        // Without an observatory these strategies have nothing to choose by, and Xray refuses to start.
        if (!config.contains("observatory") && !config.contains("burstObservatory")) {
            QStringList selectors;
            bool load = false;
            for (const auto &balancer : list) if (observes(balancer)) {
                selectors << strings(balancer["selector"]);
                load = load || strategy(balancer) == "leastload";
            }
            selectors.removeDuplicates();
            const auto subjects = QJsonArray::fromStringList(selectors);
            if (load) config["burstObservatory"] = QJsonObject{{"subjectSelector", subjects},
                {"pingConfig", QJsonObject{{"destination", kProbeUrl}, {"interval", "1m"}, {"sampling", 3}, {"timeout", "5s"}}}};
            else config["observatory"] = QJsonObject{{"subjectSelector", subjects}, {"probeURL", kProbeUrl}, {"probeInterval", "1m"}, {"enableConcurrency", true}};
        }
        // Before the first check, or with every server down, such a balancer names nothing and Xray takes the config's
        // first outbound (or a blackhole fallbackTag like "block"), breaking URL tests and initial traffic.
        const auto outbounds = objects(config["outbounds"]);
        auto isBlackholeTag = [&](const QString &tag) {
            if (tag.isEmpty()) return true;
            for (const auto &o : outbounds) {
                if (o["tag"].toString() == tag) {
                    const auto proto = o["protocol"].toString().toLower();
                    return proto == "blackhole" || proto == "block";
                }
            }
            return false;
        };
        for (auto &balancer : list) {
            if (!observes(balancer) || !isBlackholeTag(balancer["fallbackTag"].toString())) continue;
            const auto selectors = strings(balancer["selector"]);
            for (const auto &outbound : outbounds) {
                const auto tag = outbound["tag"].toString();
                if (tag.isEmpty() || isInfra(outbound) || !std::any_of(selectors.begin(), selectors.end(), [&](const QString &s) { return tag.startsWith(s); })) continue;
                balancer["fallbackTag"] = tag;
                break;
            }
        }
        auto routing = config["routing"].toObject();
        routing["balancers"] = arrayOf(list);
        config["routing"] = routing;
    }

    QList<Server> Split(const QJsonObject &config) {
        QList<Server> out;
        if (balancers(config).isEmpty()) return out;
        const auto outbounds = objects(config["outbounds"]);
        const auto dialed = dialedTags(outbounds);
        QList<QJsonObject> servers;
        for (const auto &outbound : outbounds) if (!isInfra(outbound) && !dialed.contains(outbound["tag"].toString())) servers << outbound;
        const auto remarks = config["remarks"].toString();
        for (qsizetype i = 0; i < servers.size(); ++i) {
            auto server = servers[i];
            const auto tag = server["tag"].toString();
            const auto label = tag.isEmpty() ? QString::number(i + 1) : tag;
            const auto name = remarks.isEmpty() ? label : servers.size() == 1 ? remarks : remarks + QStringLiteral(" · ") + label;
            if (dialer(server).isEmpty() || tag.isEmpty()) {
                server["tag"] = name;
                out << Server{name, server, false};
                continue;
            }
            auto own = config;
            for (const auto *key : {"inbounds", "observatory", "burstObservatory"}) own.remove(key);
            own["remarks"] = name;
            auto routing = own["routing"].toObject();
            routing.remove("balancers");
            auto rules = objects(routing["rules"]);
            for (auto &rule : rules) if (rule.contains("balancerTag")) {
                rule.remove("balancerTag");
                rule["outboundTag"] = tag;
            }
            routing["rules"] = arrayOf(rules);
            own["routing"] = routing;
            auto ordered = outbounds;
            std::stable_partition(ordered.begin(), ordered.end(), [&](const QJsonObject &o) { return o["tag"].toString() == tag; });
            own["outbounds"] = arrayOf(ordered);
            out << Server{name, own, true};
        }
        return out;
    }

    QList<QJsonObject> Pool(const QJsonObject &config) {
        const auto list = balancers(config);
        if (list.isEmpty()) return {};
        const auto outbounds = objects(config["outbounds"]);
        QSet<QString> internal{config["dns"].toObject()["tag"].toString(), config["api"].toObject()["tag"].toString()};
        for (const auto &outbound : outbounds) {
            if (outbound["protocol"].toString() == "loopback") internal << outbound["settings"].toObject()["inboundTag"].toString();
        }
        for (const auto &bridge : objects(config["reverse"].toObject()["bridges"])) internal << bridge["tag"].toString();
        internal.remove(QString());
        for (const auto &rule : objects(config["routing"].toObject()["rules"])) {
            if (!catchAll(rule)) continue;
            if (rule.contains("inboundTag")) {
                const auto inTags = strings(rule["inboundTag"]);
                if (!inTags.isEmpty() && std::none_of(inTags.begin(), inTags.end(), [&](const QString &t) { return !internal.contains(t); })) {
                    continue;
                }
            }
            for (const auto &balancer : list) {
                if (balancer["tag"].toString().isEmpty() || balancer["tag"] != rule["balancerTag"]) continue;
                const auto selectors = strings(balancer["selector"]);
                QList<QJsonObject> out;
                for (const auto &outbound : outbounds)
                    if (!isInfra(outbound) && std::any_of(selectors.begin(), selectors.end(), [&](const QString &s) { return outbound["tag"].toString().startsWith(s); })) out << outbound;
                return out;
            }
            // Without an inbound condition this rule already takes everything, so a later balancer gets nothing.
            if (!rule.contains("inboundTag")) return {};
        }
        return {};
    }

    QJsonObject Chain(const QJsonObject &generated, const QJsonObject &user, const QString &nextTag) {
        auto config = user;
        auto provided = objects(config["outbounds"]);
        auto hops = objects(generated["outbounds"]);
        QSet<QString> chainTags;
        for (const auto &hop : hops) chainTags << hop["tag"].toString();
        const auto renamed = [](const QString &tag) { return QString(kChainTagPrefix) + tag; };

        // A selector is a prefix, so an empty or short one would take the chain's own hops too: it becomes the exact
        // servers of the provider it names.
        const auto narrow = [&](QJsonObject &owner, const QString &key) {
            const auto selectors = strings(owner[key]);
            const auto takes = [&](const QString &tag) { return std::any_of(selectors.begin(), selectors.end(), [&](const QString &s) { return tag.startsWith(s); }); };
            if (std::none_of(selectors.begin(), selectors.end(), [](const QString &s) { return QString(kChainTagPrefix).startsWith(s); })) return;
            QJsonArray servers;
            for (const auto &outbound : provided)
                if (const auto tag = outbound["tag"].toString(); !isInfra(outbound) && !tag.isEmpty() && takes(tag)) servers << tag;
            owner[key] = servers;
        };
        auto routing = config["routing"].toObject();
        if (routing.contains("balancers")) {
            auto list = objects(routing["balancers"]);
            for (auto &balancer : list) narrow(balancer, "selector");
            routing["balancers"] = arrayOf(list);
        }
        for (const QString key : {"observatory", "burstObservatory"}) if (config.contains(key)) {
            auto observatory = config[key].toObject();
            narrow(observatory, "subjectSelector");
            config[key] = observatory;
        }

        if (!nextTag.isEmpty()) {
            const auto dialed = dialedTags(provided);
            // The end of each server's own dial path: the server, or the fragmenting outbound it dials through.
            for (auto &outbound : provided)
                if (dialer(outbound).isEmpty() && (!isInfra(outbound) || dialed.contains(outbound["tag"].toString()))) SetXrayDialerProxy(outbound, renamed(nextTag));
        }
        for (auto &hop : hops) {
            if (const auto next = dialer(hop); chainTags.contains(next)) SetXrayDialerProxy(hop, renamed(next));
            hop["tag"] = renamed(hop["tag"].toString());
        }
        // The provider's outbounds stay first: Xray's default is the first one.
        config["outbounds"] = arrayOf(provided + hops);
        QJsonArray rules;
        for (auto rule : objects(generated["routing"].toObject()["rules"])) {
            rule["outboundTag"] = renamed(rule["outboundTag"].toString());
            rules << rule;
        }
        for (const auto &rule : routing["rules"].toArray()) rules << rule;
        routing["rules"] = rules;
        config["routing"] = routing;
        config["inbounds"] = generated["inbounds"];
        config["log"] = generated["log"];
        return config;
    }

    QJsonObject Sniffing(const QJsonObject &config, bool routeOnly) {
        bool names = !routeOnly;
        for (const auto &value : config["routing"].toObject()["rules"].toArray()) {
            const auto rule = value.toObject();
            names = names || rule.contains("domain") || rule.contains("domains") || rule.contains("protocol") || rule.contains("attrs");
        }
        return {{"enabled", names}, {"destOverride", QJsonArray{"http", "tls", "quic"}}, {"routeOnly", routeOnly}};
    }

    QJsonObject Hop(bool routeOnly) {
        return {{"protocol", "loopback"}, {"settings", QJsonObject{{"inboundTag", kBridgeTag}, {"sniffing", QJsonObject{
            {"enabled", true}, {"destOverride", QJsonArray{"http", "tls", "quic"}}, {"routeOnly", routeOnly}}}}}};
    }
}
