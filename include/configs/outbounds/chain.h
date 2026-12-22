#pragma once
#include <QCoreApplication>
#include "include/configs/common/Outbound.h"
#include "QJsonArray"

namespace Configs
{
    // A chain an import builds carries its hops inside ({"type", "outbound"} objects in "list"), so no other profile
    // has to exist. In memory each is an id below every stored one, which ProfilesRepo resolves like the rest.
    int EmbedHop(const QString &type, const QJsonObject &outbound);
    bool IsEmbeddedHop(int id);
    // {"type", "outbound"}, or empty when this process never saw the id.
    QJsonObject EmbeddedHop(int id);

    class chain : public outbound
    {
        public:
        QList<int> list; // from in to out

        QString DisplayType() override { return QObject::tr("Chain Proxy"); };

        QString DisplayAddress() override { return ""; };

        bool HasServerEndpoint() override { return false; }

        // No security of its own; it inherits whatever its hops use.
        SecurityInfo GetSecurity() override { return {}; }

        // Holds no secret itself; every hop is checked separately.
        bool SupportsCredentialStrip() const override { return true; }

        // The hop rules need the local profiles; EditChain checks them at save.
        void Validate(Validation::Issues &issues) override
        {
            outbound::Validate(issues);
            if (list.isEmpty()) {
                issues << Validation::Issue{Validation::Severity::Error, "list",
                                            QCoreApplication::translate("Validation", "Add at least one profile to the chain."), {}};
            }
        }

        bool ParseFromJson(const QJsonObject &object) override {
            if (object.isEmpty()) return false;
            if (object.contains("name")) name = object["name"].toString();
            if (object.contains("list")) list = ParseHops(object["list"].toArray());
            return true;
        }

        QJsonObject ExportToJson() override {
            QJsonObject object;
            object["name"] = name;
            object["type"] = "chain";
            object["list"] = ExportHops();
            return object;
        }

        // A changed way to the same server is still that server.
        QJsonObject ExportIdentity() override;

        // Refuses or cleans the embedded hops as an import of each would.
        void StripForeignState(Validation::Issues &issues) override;

        BuildResult Build() override
        {
            return {{}, "Cannot call Build on chain config"};
        }

        private:
        static QList<int> ParseHops(const QJsonArray &array);
        QJsonArray ExportHops() const;
    };
}
