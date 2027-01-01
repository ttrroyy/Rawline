#pragma once

#include <QAbstractTableModel>
#include <QList>
#include <QHash>
#include <QSet>
#include <QColor>
#include <memory>

#include "include/database/entities/GroupSort.h"

namespace Configs {
    class Group;
    class Profile;
}

class ProfilesTableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    // GeoCountryRole: the stored ISO code of the egress country from the last IP or speed test.
    enum { ProfileIdRole = Qt::UserRole, TestStateRole, TestCountryRole, TestSinceRole, GeoCountryRole, PinnedRole, WarpRole,
           // ForegroundRole as the row would show it stopped or running, for the fade between the two.
           IdleForegroundRole, RunningForegroundRole,
           // ServiceItemsRole: the Exit IP column's QList<ServiceIcons::Item>. TestSummaryRole: every result in one line, for the one-column list.
           ServiceItemsRole, TestSummaryRole };
    void setTestState(const QList<int> &ids, int state, const QString &country = {}, const QString &text = {});
    void clearLatencyTestAnimations();
    bool hasLatencyTestAnimation(const QList<int> &ids) const;
    void setPendingProfileId(int id);
    // A repeated latency test starts the rows' spinners over.
    void restartTestAnimation(const QList<int> &ids);

    // Persisted as bits in Group::visible_columns; append new columns without renumbering these.
    enum Column {
        ColType = 0,
        ColAddress,
        ColName,
        ColLatency,
        ColExitIP,
        ColSpeed,
        ColTraffic,
        ColumnCount,
    };

    // One service check result; names and words are lowercase.
    struct ServiceFilterKey {
        QStringList names;  // check id and name, category id and name
        QStringList words;
        int state = 0;      // 1 available or partial, -1 restricted or blocked, 0 inconclusive
    };

    struct FilterKey {
        QString type;
        QString address;
        // The host an endpoint source makes the profile dial; empty when it keeps its own.
        QString effectiveAddress;
        QString name;
        QString country;
        QList<ServiceFilterKey> services;
        int port = 0;
        bool reachable = false;
    };

    explicit ProfilesTableModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    Qt::ItemFlags flags(const QModelIndex &index) const override;
    Qt::DropActions supportedDropActions() const override;
    QStringList mimeTypes() const override;
    QMimeData *mimeData(const QModelIndexList &indexes) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;

    void refreshTable(const QList<int> &ids = {}, bool mayNeedReset = false);

    void refreshProfileId(int profileId);

    // Re-resolves the Address column after IP lists or group endpoints change.
    void invalidateAddresses();

    void emplaceProfiles(int row1, int row2);

    int indexOfProfile(int id);

    bool isStartedRow(int sourceRow) const;

    int profileIdAt(int sourceRow) const { return sourceRow >= 0 && sourceRow < m_profileIds.size() ? m_profileIds[sourceRow] : -1; }
    const QList<int> &profileIds() const { return m_profileIds; }
    // The row the table marks: the profile a start is under way for, or the running one.
    int shownRunningId() const;
    // Pinned servers stand first in every group.
    bool isPinnedRow(int sourceRow) const { return pinned.contains(profileIdAt(sourceRow)); }
    int pinnedCount() const;
    // A pinned row followed by an unpinned one in `index`'s model (this one or a proxy over it): the divider goes under it.
    static bool endsPinnedBlock(const QModelIndex &index);

    QString rowLabel(int sourceRow, int displayRow) const;

    // Null if the profile could not be loaded; valid until the next model change.
    const FilterKey *filterKeyAt(int row) const;

    // -1 for a method no column shows.
    static int columnOfSort(const Configs::Group &group);

    // Raw for a column that does not sort.
    static GroupSortMethod::GroupSortMethod sortOfColumn(int column);

signals:
    // Around a change that only reorders the same profiles.
    void aboutToReorder();
    void reordered();

private:
    QHash<int, QPair<int, QString>> testStates;
    int m_pendingProfileId = -1;
    QHash<int, QString> testProgressText;
    QHash<int, qint64> testSince;
    void ensureCached(int profileId) const;
    void evictOne() const;
    void setProfileIds(const QList<int> &ids);
public:
    QSet<int> pinned;
private:
    void ensureFilterIndex() const;

    QList<int> m_profileIds;
    mutable QHash<int, int> id2row;
    mutable QHash<int, std::shared_ptr<Configs::Profile>> m_cache;
    mutable QList<int> m_lruOrder;
    int m_cacheSize = 100;
    // Resolving an endpoint source can query the IP lists, so it runs once per row, not per paint.
    mutable QHash<int, QString> m_addressCache;

    mutable QHash<int, FilterKey> m_filterKeys;
    mutable bool m_filterIndexBuilt = false;
};
