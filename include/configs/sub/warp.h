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
    // serverId: a saved server carries the request, -1 sends it directly past the VPN, WarpAsApp goes as the app's other
    // requests do. The chosen way is the only one: a failure is returned, never retried another way.
    constexpr int WarpAsApp = -2;
    std::shared_ptr<WarpIdentity> RegisterWarp(const QString &tunnelType, QString *error, int serverId = WarpAsApp);
    // The AmneziaWG settings Cloudflare accepts: junk and QUIC packets, standard headers.
    void ApplyWarpCamouflage(Configs::wireguard &outbound, const QStringList &packets);
    // An ordinary WireGuard, AmneziaWG or MASQUE profile with an identity of its own; not saved yet. mode is a warp_mode.
    std::shared_ptr<Configs::Profile> MakeWarpProfile(const QString &mode, const QString &name, const WarpIdentity &identity,
                                                      const QStringList &packets);
    struct WarpCheck {
        // The server runs in a program of its own: a test box cannot start it.
        bool unsupported = false;
        int latencyMs = -1;
        // Cloudflare's data center, e.g. "FRA"; empty when unknown.
        QString node;
        QString error;
        [[nodiscard]] bool connected() const { return latencyMs >= 0 && error.isEmpty(); }
    };
    // Opens a real page through the WARP, directly (serverId -1) or behind the saved server. Blocking; never call on the UI thread.
    // url: the page to open instead of the one from the settings; then nothing of Cloudflare is asked, so any profile will do.
    // sessionId names the check for CancelWarpCheck; a name that was cancelled once answers no more.
    WarpCheck CheckWarp(const std::shared_ptr<Configs::Profile> &profile, int serverId, const QString &sessionId, const QString &url = {});
    QString NewWarpCheckSession();
    // The running connection's own inbound as a proxy address for the core's requests; empty when nothing runs.
    QString RunningInboundProxy();
    // Ends the checks of the session, running or still to come. Returns at once.
    void CancelWarpCheck(const QString &sessionId);

    struct WarpDraft {
        // What was built last; null when Cloudflare registered nothing. Not saved.
        std::shared_ptr<Configs::Profile> profile;
        WarpCheck check;
        // Why it cannot be added, in plain words, and what the core said about it.
        QString reason;
        QString details;
        [[nodiscard]] bool ready() const { return profile != nullptr && reason.isEmpty(); }
    };
    // Registers a WARP and connects through it before anything is saved. mode is a warp_mode, or "auto": the first of
    // WireGuard, AmneziaWG and MASQUE that connects. identities keeps registrations (by tunnel type) between tries.
    // handshakeOnly: the server opens a MASQUE tunnel and its traffic then goes directly (masque::detour_handshake_only).
    // Blocking; never call on the UI thread. progress runs on the calling thread.
    WarpDraft PrepareWarp(const QString &mode, const QString &name, int serverId, QHash<QString, std::shared_ptr<WarpIdentity>> &identities,
                          const std::function<void(const QString &)> &progress, const std::function<bool()> &cancelled,
                          const QString &sessionId, bool handshakeOnly = false, const QString &handshakeRegion = {},
                          const QString &masqueSni = {}, int masquePort = 0, int masqueHttpVersion = 0);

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
