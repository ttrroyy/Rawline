#include <QThread>
#include <QDateTime>
#include <QObject>
#include <QHostAddress>
#include <core/gen/libcore.pb.h>
#include <include/api/RPC.h>
#include "include/database/DatabaseManager.h"
#include "include/global/Utils.hpp"
#include "include/stats/StatsSink.hpp"
#include <include/stats/connections/connectionLister.hpp>
#include "include/stats/traffic/TrafficStatsManager.hpp"
#include "include/global/LocalNetwork.hpp"

#include <algorithm>



namespace Stats
{
    // Guards out-of-band ForceUpdate() polls: a tiny byte delta over a tiny interval reads as a spike.
    static constexpr qint64 kSpeedSampleMinMs = 500;

    // Off-view polls still run: they keep the per-app traffic stats sampled.
    static constexpr unsigned long kActivePollMs = 1000;
    static constexpr unsigned long kRelaxedPollMs = 5000;

    ConnectionLister* connection_lister = new ConnectionLister();

    void ConnectionLister::ForceUpdate()
    {
        QMutexLocker wlk(&waitMu_);
        forced_ = true;
        waitCond_.wakeAll();
    }


    void ConnectionLister::Loop()
    {
        while (true)
        {
            if (stop) return;

            bool forced = false;
            {
                QMutexLocker wlk(&waitMu_);
                if (!forced_) waitCond_.wait(&waitMu_, inView_.load() || apiWatch_.load() ? kActivePollMs : kRelaxedPollMs);
                forced = forced_;
                forced_ = false;
            }

            if (stop) return;
            // A forced poll is a user action on the table, so it runs even while stats are off.
            if (!forced && (suspend || !Configs::dataManager->settingsRepo->enable_stats)) continue;

            mu.lock();
            update(forced || inView_.load(), apiWatch_.load());
            mu.unlock();
        }
    }

    void ConnectionLister::SetInView(bool inView)
    {
        const bool was = inView_.exchange(inView);
        if (inView && !was)
        {
            QMutexLocker wlk(&waitMu_);
            waitCond_.wakeAll();
        }
    }

    void ConnectionLister::SetApiWatch(bool watch)
    {
        const bool was = apiWatch_.exchange(watch);
        if (watch && !was)
        {
            QMutexLocker wlk(&waitMu_);
            waitCond_.wakeAll();
        }
    }

    void ConnectionLister::SetApiSink(ApiSink sink)
    {
        apiSink_ = std::move(sink);
    }

    QString EndpointHost(const QString& endpoint)
    {
        if (endpoint.startsWith('['))
        {
            const auto close = endpoint.indexOf(']');
            return close > 0 ? endpoint.mid(1, close - 1) : endpoint.mid(1);
        }
        const auto colon = endpoint.lastIndexOf(':');
        return colon < 0 ? endpoint : endpoint.left(colon);
    }

    void ConnectionLister::SetOutboundNames(const QHash<QString, QString>& names)
    {
        QMutexLocker lk(&namesMu_);
        outboundNames_ = names;
    }

    void ConnectionLister::ForgetClosed()
    {
        closedSinceMs_ = QDateTime::currentMSecsSinceEpoch();
    }

    // How long the connections tab keeps a closed connection, dimmed.
    static constexpr qint64 kUiClosedKeepMs = 10000;

    static ConnectionMetadata metaFromProto(const libcore::ConnectionMetaData& conn, const QString& localLabel,
                                            const QHash<QString, QString>& outboundNames)
    {
        ConnectionMetadata c;
        c.id = QString::fromStdString(conn.id.value());
        c.createdAtMs = conn.created_at.value();
        c.dest = QString::fromStdString(conn.dest.value());
        c.upload = conn.upload.value();
        c.download = conn.download.value();
        c.domain = QString::fromStdString(conn.domain.value());
        c.network = QString::fromStdString(conn.network.value());
        c.outbound = QString::fromStdString(conn.outbound.value());
        c.outboundName = outboundNames.value(c.outbound);
        if (c.outboundName.isEmpty()) c.outboundName = c.outbound;
        c.process = QString::fromStdString(conn.process.value());
        c.processPath = QString::fromStdString(conn.process_path.value());
        c.protocol = QString::fromStdString(conn.protocol.value());
        c.closedAtMs = conn.closed_at.value();
        c.rule = QString::fromStdString(conn.rule.value());
        c.ruleItem = QString::fromStdString(conn.rule_item.value());
        c.source = QString::fromStdString(conn.source.value());
        // In tun mode our own traffic enters with the tun's (or this machine's LAN) address, so a loopback-only test would label it a LAN client.
        const QString host = EndpointHost(c.source);
        c.sourceLocal = host.isEmpty() || LocalNetwork::IsOwnAddress(host);
        c.sourceDisplay = c.sourceLocal ? localLabel : host;
        return c;
    }

    namespace
    {
        // The core iterates a map, so orderings must be total or equal keys reshuffle every poll.
        template <typename Key>
        void sortLargestFirst(QList<ConnectionMetadata>& list, bool asc, Key key)
        {
            std::sort(list.begin(), list.end(), [&](const ConnectionMetadata& a, const ConnectionMetadata& b)
            {
                const auto& ka = key(a);
                const auto& kb = key(b);
                if (ka == kb) return asc ? a.id > b.id : a.id < b.id;
                return asc ? ka < kb : ka > kb;
            });
        }

        // Text columns read the other way round: unflipped means A→Z, not Z→A.
        template <typename Key>
        void sortSmallestFirst(QList<ConnectionMetadata>& list, bool asc, Key key)
        {
            std::sort(list.begin(), list.end(), [&](const ConnectionMetadata& a, const ConnectionMetadata& b)
            {
                const auto& ka = key(a);
                const auto& kb = key(b);
                if (ka == kb) return asc ? a.id > b.id : a.id < b.id;
                return asc ? ka > kb : ka < kb;
            });
        }

        // Family tag + big-endian bytes, so 192.168.1.56 sorts before 192.168.1.219; the Local label stays after every address.
        QByteArray sourceSortKey(const ConnectionMetadata& c)
        {
            if (c.sourceLocal) return QByteArray(1, char(0xff));
            const QHostAddress address(c.sourceDisplay);
            QByteArray key;
            if (address.protocol() == QAbstractSocket::IPv4Protocol)
            {
                key.append(char(4));
                const quint32 ip = address.toIPv4Address();
                for (int shift = 24; shift >= 0; shift -= 8) key.append(char((ip >> shift) & 0xff));
            }
            else if (address.protocol() == QAbstractSocket::IPv6Protocol)
            {
                key.append(char(6));
                const Q_IPV6ADDR ip = address.toIPv6Address();
                key.append(reinterpret_cast<const char*>(ip.c), sizeof(ip.c));
            }
            else
            {
                key.append(char(0xfe));
                key.append(c.sourceDisplay.toUtf8());
            }
            return key;
        }

        void sortApiSnapshot(QList<ConnectionMetadata>& list)
        {
            std::sort(list.begin(), list.end(), [](const ConnectionMetadata& a, const ConnectionMetadata& b)
            {
                if ((a.closedAtMs == 0) != (b.closedAtMs == 0)) return a.closedAtMs == 0;
                if (a.createdAtMs != b.createdAtMs) return a.createdAtMs > b.createdAtMs;
                return a.id < b.id;
            });
        }
    }

    bool SortIsDescending(const ConnectionSort sort, const bool ascending)
    {
        switch (sort)
        {
        case Default:
            return false;
        case ByProcess:
        case ByOutbound:
        case ByProtocol:
        case BySource:
            return ascending;
        default:
            return !ascending;
        }
    }

    void ConnectionLister::update(const bool pushToUi, const bool pushToApi)
    {
        libcore::QueryConnectionsResp resp = API::defaultClient->QueryConnections();
        const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
        const QString localLabel = QObject::tr("Local");
        QHash<QString, QString> outboundNames;
        {
            QMutexLocker lk(&namesMu_);
            outboundNames = outboundNames_;
        }

        QList<ConnectionMetadata> rows;
        rows.reserve(static_cast<qsizetype>(resp.active.size()));
        QHash<QString, SpeedSample> newSamples;
        newSamples.reserve(static_cast<qsizetype>(resp.active.size()));

        for (const auto& conn : resp.active)
        {
            auto c = metaFromProto(conn, localLabel, outboundNames);

            SpeedSample s;
            if (const auto it = speedSamples_.constFind(c.id); it != speedSamples_.constEnd())
            {
                const qint64 dt = nowMs - it->sampledAtMs;
                if (dt >= kSpeedSampleMinMs)
                {
                    qint64 dUp = c.upload - it->upload;
                    qint64 dDown = c.download - it->download;
                    if (dUp < 0) dUp = 0; // counters only grow; guard against any reset
                    if (dDown < 0) dDown = 0;
                    s.upload = c.upload;
                    s.download = c.download;
                    s.sampledAtMs = nowMs;
                    s.upSpeed = dUp * 1000 / dt;
                    s.downSpeed = dDown * 1000 / dt;
                }
                else
                {
                    s = *it; // window too short: keep last rate and baseline
                }
            }
            else
            {
                s.upload = c.upload; // first sighting: seed baseline, no rate yet
                s.download = c.download;
                s.sampledAtMs = nowMs;
            }
            newSamples.insert(c.id, s);
            c.uploadSpeed = s.upSpeed;
            c.downloadSpeed = s.downSpeed;

            rows.append(std::move(c));
        }
        speedSamples_ = newSamples; // drop ids for connections that have closed

        // Credits the live set plus the recently-closed ring (deduped by id), so a connection that opened and closed between polls still counts.
        if (!Configs::dataManager->settingsRepo->disable_traffic_stats)
        {
            QHash<QString, QPair<qint64, qint64>> newLast;
            QSet<QString> currentClosed;

            auto credit = [&](const libcore::ConnectionMetaData& cm, qint64 curUp, qint64 curDown)
            {
                const QString id = QString::fromStdString(cm.id.value());
                qint64 baseUp = 0, baseDown = 0;
                if (const auto it = lastBytes_.constFind(id); it != lastBytes_.constEnd())
                {
                    baseUp = it->first;
                    baseDown = it->second;
                }
                qint64 dUp = curUp - baseUp;
                qint64 dDown = curDown - baseDown;
                if (dUp < 0) dUp = 0;
                if (dDown < 0) dDown = 0;
                if (dUp == 0 && dDown == 0) return;
                QString name = QString::fromStdString(cm.process.value());
                if (name.isEmpty()) name = "Unknown";
                const auto& outbound = cm.outbound.value();
                trafficStatsManager->AddAppDelta(name, QString::fromStdString(cm.process_path.value()), dUp, dDown,
                                                 outbound == "direct" || outbound == "l3-direct");
            };

            for (const auto& cm : resp.active)
            {
                const qint64 up = cm.upload.value();
                const qint64 down = cm.download.value();
                credit(cm, up, down);
                newLast.insert(QString::fromStdString(cm.id.value()), {up, down});
            }
            for (const auto& cm : resp.closed)
            {
                const QString id = QString::fromStdString(cm.id.value());
                currentClosed.insert(id);
                if (accountedClosed_.contains(id)) continue;
                credit(cm, cm.upload.value(), cm.download.value());
            }
            lastBytes_ = newLast;             // drop evicted / now-closed live ids
            accountedClosed_ = currentClosed; // everything in the ring is accounted
        }

        if (pushToApi)
        {
            QList<ConnectionMetadata> apiRows = rows;
            QSet<QString> openIds;
            openIds.reserve(rows.size());
            for (const auto& row : rows) openIds.insert(row.id);
            for (const auto& conn : resp.closed)
            {
                auto c = metaFromProto(conn, localLabel, outboundNames);
                // A connection that closed while the core listed it shows up in both lists.
                if (!openIds.contains(c.id)) apiRows.append(std::move(c));
            }
            sortApiSnapshot(apiRows);
            if (apiRows.size() > kSnapshotMaxRows) apiRows.resize(kSnapshotMaxRows);
            runOnUiThread([this, apiRows = std::move(apiRows), nowMs] {
                if (apiSink_) apiSink_(apiRows, nowMs);
            });
        }

        if (!pushToUi) return;

        if (Configs::dataManager->settingsRepo->connection_show_closed)
        {
            QSet<QString> openIds;
            openIds.reserve(rows.size());
            for (const auto& row : rows) openIds.insert(row.id);
            const qint64 since = std::max(nowMs - kUiClosedKeepMs, closedSinceMs_.load());
            for (const auto& conn : resp.closed)
            {
                // The ring is reported whole on every poll, so nothing has to be remembered between them.
                if (conn.closed_at.value() < since) continue;
                auto c = metaFromProto(conn, localLabel, outboundNames);
                if (!openIds.contains(c.id)) rows.append(std::move(c));
            }
        }

        switch (sort)
        {
        // Oldest first, matching how rows used to accumulate. `asc` is ignored: this means "unsorted".
        case Default:
            sortSmallestFirst(rows, false, [](const ConnectionMetadata& c) { return c.createdAtMs; });
            break;
        case ByDownload:
            sortLargestFirst(rows, asc, [](const ConnectionMetadata& c) { return c.download; });
            break;
        case ByUpload:
            sortLargestFirst(rows, asc, [](const ConnectionMetadata& c) { return c.upload; });
            break;
        case ByTraffic:
            sortLargestFirst(rows, asc, [](const ConnectionMetadata& c) { return c.upload + c.download; });
            break;
        case ByDownloadSpeed:
            sortLargestFirst(rows, asc, [](const ConnectionMetadata& c) { return c.downloadSpeed; });
            break;
        case ByUploadSpeed:
            sortLargestFirst(rows, asc, [](const ConnectionMetadata& c) { return c.uploadSpeed; });
            break;
        case BySpeed:
            sortLargestFirst(rows, asc, [](const ConnectionMetadata& c) { return c.uploadSpeed + c.downloadSpeed; });
            break;
        case ByProcess:
            sortSmallestFirst(rows, asc, [](const ConnectionMetadata& c) -> const QString& { return c.process; });
            break;
        case ByOutbound:
            sortSmallestFirst(rows, asc, [](const ConnectionMetadata& c) -> const QString& { return c.outboundName; });
            break;
        case ByProtocol:
            sortSmallestFirst(rows, asc, [](const ConnectionMetadata& c) -> const QString& { return c.protocol; });
            break;
        case BySource:
        {
            QHash<QString, QByteArray> keys;
            for (const auto& c : rows)
                if (!keys.contains(c.sourceDisplay)) keys.insert(c.sourceDisplay, sourceSortKey(c));
            sortSmallestFirst(rows, asc, [&keys](const ConnectionMetadata& c) -> const QByteArray& { return *keys.constFind(c.sourceDisplay); });
            break;
        }
        }

        runOnUiThread([rows = std::move(rows)] {
            if (auto* sink = CurrentStatsSink()) sink->onConnections(rows);
        });
    }

    void ConnectionLister::stopLoop()
    {
        stop = true;
        QMutexLocker wlk(&waitMu_);
        waitCond_.wakeAll();
    }

    void ConnectionLister::setSort(const ConnectionSort newSort)
    {
        if (sort == newSort) asc = !asc;
        else
        {
            sort = newSort;
            asc = false;
        }
    }

    void ConnectionLister::restoreSort(const ConnectionSort newSort, const bool ascending)
    {
        sort = newSort;
        asc = ascending;
    }

}
