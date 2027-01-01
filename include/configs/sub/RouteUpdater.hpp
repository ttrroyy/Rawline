#pragma once

#include <QString>
#include <memory>

#include "include/database/entities/RouteProfile.h"

namespace RouteUpdate {
    // Blocks on the network (worker thread only); returns an error string, empty on success.
    QString UpdateProfile(const std::shared_ptr<Configs::RouteProfile>& profile, QString* warnings = nullptr);

    // The app's own copy of a ready-made profile (throneproj/routeprofiles), or of a list of them; empty for another address.
    QByteArray BuiltinProfile(const QString& url);

    // An address through the chosen mirror, then the others; `builtin` falls back to the app's own copy. Worker thread only.
    QByteArray Download(const QString& url, bool builtin, QString* error);

    // A subscription's routing profile (Happ "happ://routing/add/<base64>", its bare JSON, or throne://route/...),
    // cut down to proxy/direct/block rules with no DNS or endpoints. Null with *error empty when nothing is provided ("off").
    std::shared_ptr<Configs::RouteProfile> ParseSubscriptionRoute(const QString& value, int* imported, int* dropped, QString* error);

    // Parses on the calling thread, then creates or refreshes group gid's own routing profile on the UI thread.
    void ImportSubscriptionRoute(int gid, const QString& value);
}

// Runs the whole batch on a worker thread and saves each result; the active route is not reloaded.
void UI_update_all_remote_routes(bool onlyAllowed = false);
