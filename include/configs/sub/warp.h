#pragma once
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>
#include <memory>

#include "include/database/entities/Profile.h"

class QWidget;

namespace Configs_network {
    struct WarpIdentity {
        QString deviceId, token, privateKey, peerPublicKey, endpoint, ipv4, ipv6;
        QList<int> reserved;
    };

    // Fresh offline QUIC flight from the core. Blocking RPC; never call on the UI thread.
    QStringList GenerateWarpCamouflage(QString &error);

    // Blocking (RPC); never call on the UI thread. tunnelType: "wireguard" | "masque".
    std::shared_ptr<WarpIdentity> RegisterWarp(const QString &tunnelType, QString *error);
    // The AmneziaWG settings Cloudflare accepts: junk and QUIC packets, standard headers.
    void ApplyWarpCamouflage(Configs::wireguard &outbound, const QStringList &packets);
    // An ordinary WireGuard, AmneziaWG or MASQUE profile with an identity of its own; not saved yet. mode is a warp_mode.
    std::shared_ptr<Configs::Profile> MakeWarpProfile(const QString &mode, const QString &name, const WarpIdentity &identity,
                                                      const QStringList &packets);
    // Whether the profile is a WARP one, wherever it came from.
    bool IsWarpProfile(const Configs::Profile &profile);
    // Whether a connection to this profile passes WARP: the profile itself, a hop of its chain or its group's front or exit server.
    bool UsesWarp(const Configs::Profile &profile);
    // Whether the running connection uses WARP whatever the server: "Enable Warp" or a rule of the active routing that names a WARP profile.
    bool ConnectionUsesWarp();
    // Profiles made in the WARP window stay in a subscription group when the subscription updates.
    void KeepOnUpdate(int profileId);
    QSet<int> KeptOnUpdate();
    // Asks once (persisted in settings warp_tos_accepted) whether the user accepts Cloudflare's WARP terms; UI thread only. Without a QApplication it returns the stored answer.
    bool ConfirmWarpTerms(QWidget *parent);
}
