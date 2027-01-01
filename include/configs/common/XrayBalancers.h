#pragma once
#include <QJsonObject>
#include <QList>
#include <QString>

// Full Xray configs with balancers ("auto" servers of a subscription): kept working, split into servers, put into chains.
namespace Configs::XrayBalancers {
    // The inbound of a full config's bridge.
    constexpr auto kBridgeTag = "rawline-bridge";
    // Prefix of the app's own outbounds inside a chained full config, so they never clash with the provider's tags.
    constexpr auto kChainTagPrefix = "rawline-chain-";

    // One server of a split config: a plain outbound, or (whole) a config of its own when it dials through others.
    struct Server {
        QString name;
        QJsonObject config;
        bool whole = false;
    };

    // What the app's changed inbounds and a provider's omissions break in a balancer config; the rest runs as written.
    void Prepare(QJsonObject &config);

    // The servers of a config with balancers, one by one; empty when it has none.
    QList<Server> Split(const QJsonObject &config);

    // The servers the balancer of the main traffic chooses from; empty when that traffic goes to one outbound.
    QList<QJsonObject> Pool(const QJsonObject &config);

    // Joins the app's chain (generated: its bridges and hops) and a full config that is one of its hops into one Xray
    // config. The hop itself is a loopback outbound of generated (Hop) that enters the provider's routing through the
    // bridge tag; its servers dial through the hop nextTag when there is one.
    QJsonObject Chain(const QJsonObject &generated, const QJsonObject &user, const QString &nextTag);

    // The outbound a full config takes the place of in the chain.
    QJsonObject Hop(bool routeOnly);

    // What Xray reads out of a connection that Rawline hands to a full config. Rawline has read it once already: the
    // second look is taken only for the config's own rules by name, and the address goes on unchanged unless the setting
    // asks for the name.
    QJsonObject Sniffing(const QJsonObject &config, bool routeOnly);
}
