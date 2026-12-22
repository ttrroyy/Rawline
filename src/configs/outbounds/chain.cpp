#include "include/configs/outbounds/chain.h"

#include <QHash>
#include <QJsonDocument>
#include <QMutex>
#include <memory>

#include "include/configs/common/OutboundFactory.h"

namespace Configs
{
    namespace
    {
        // Far below the negative values used as markers (-1, INVALID_ID).
        constexpr int embeddedHopBase = -1000000000;

        struct EmbeddedHops {
            QMutex mutex;
            QHash<QByteArray, int> ids;
            QHash<int, QJsonObject> hops;
        };

        EmbeddedHops &embeddedHops()
        {
            static EmbeddedHops hops;
            return hops;
        }
    }

    int EmbedHop(const QString &type, const QJsonObject &outbound)
    {
        const QJsonObject hop{{"type", type}, {"outbound", outbound}};
        const auto key = QJsonDocument(hop).toJson(QJsonDocument::Compact);
        auto &all = embeddedHops();
        QMutexLocker locker(&all.mutex);
        if (const auto it = all.ids.constFind(key); it != all.ids.constEnd()) return it.value();
        const int id = embeddedHopBase - static_cast<int>(all.ids.size());
        all.ids.insert(key, id);
        all.hops.insert(id, hop);
        return id;
    }

    bool IsEmbeddedHop(int id) { return id <= embeddedHopBase; }

    QJsonObject EmbeddedHop(int id)
    {
        auto &all = embeddedHops();
        QMutexLocker locker(&all.mutex);
        return all.hops.value(id);
    }

    QList<int> chain::ParseHops(const QJsonArray &array)
    {
        QList<int> hops;
        for (const auto &item : array) {
            if (item.isObject()) {
                const auto hop = item.toObject();
                hops << EmbedHop(hop["type"].toString(), hop["outbound"].toObject());
                continue;
            }
            // An embedded id means nothing outside the process that gave it.
            const int id = item.toInt();
            hops << (IsEmbeddedHop(id) ? -1 : id);
        }
        return hops;
    }

    QJsonArray chain::ExportHops() const
    {
        QJsonArray array;
        for (const int id : list) {
            if (IsEmbeddedHop(id)) array << EmbeddedHop(id);
            else array << id;
        }
        return array;
    }

    QJsonObject chain::ExportIdentity()
    {
        if (list.isEmpty() || !IsEmbeddedHop(list.last())) return ExportToJson();
        const auto hop = EmbeddedHop(list.last());
        const std::shared_ptr<outbound> ob(NewOutboundByType(hop["type"].toString()));
        if (!ob || ob->invalid) return ExportToJson();
        ob->ParseFromJson(hop["outbound"].toObject());
        return QJsonObject{{"exit", hop["type"]}, {"identity", ob->ExportIdentity()}};
    }

    void chain::StripForeignState(Validation::Issues &issues)
    {
        for (int &id : list) {
            if (!IsEmbeddedHop(id)) continue;
            const auto hop = EmbeddedHop(id);
            const auto type = hop["type"].toString();
            auto refusal = RefusedForeignType(type);
            const std::shared_ptr<outbound> ob(NewOutboundByType(type));
            if (refusal.isEmpty() && (!ob || ob->invalid || !ob->ParseFromJson(hop["outbound"].toObject())))
                refusal = QCoreApplication::translate("Validation", "Could not be parsed.");
            if (!refusal.isEmpty()) {
                issues << Validation::Issue{Validation::Severity::Error, "list", refusal, {}};
                continue;
            }
            ob->StripForeignState(issues);
            id = EmbedHop(type, ob->ExportToJson());
        }
    }
}
