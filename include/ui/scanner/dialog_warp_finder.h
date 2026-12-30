#pragma once

#include <QDialog>
#include <QElapsedTimer>
#include <QList>
#include <QString>
#include <functional>
#include <memory>

#include "include/database/entities/IpList.h"
#include "include/scanner/ScanManager.h"

namespace Configs {
    class Profile;
}

class NewHome;
class QCheckBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QTimer;
class QTreeWidget;

// Searches for WARP endpoints that pass data on this network; the search starts with the dialog.
class DialogWarpFinder : public QDialog {
    Q_OBJECT
    friend class ::NewHome;

public:
    // overrideOrigin: the endpoint source the profile dials instead of its own address, empty when there is none.
    DialogWarpFinder(std::shared_ptr<Configs::Profile> base, const QString &overrideOrigin, QWidget *parent);

    ~DialogWarpFinder() override;

    // Searches for the saved WARP profile and, once an endpoint is chosen, writes it there; applied runs after that.
    static void Open(int profileId, QWidget *parent, std::function<void()> applied = {});

    // E.g. IP list "Foo"; empty when the profile dials its own address.
    [[nodiscard]] static QString OverrideOrigin(const std::shared_ptr<Configs::Profile> &profile);

    void done(int result) override;

signals:
    void endpointChosen(const Configs::IpListEntry &entry, bool junk, bool http2);

private:
    const std::shared_ptr<Configs::Profile> base;
    const QString overrideOrigin;
    int runId = 0;
    QString startError;
    QElapsedTimer clock;
    // In row order: hits outside the node filter last.
    QList<Scanner::WarpHit> shownHits;
    Scanner::NodeFilter nodeFilter;
    Scanner::NodeFilter shownFilter;
    bool selectionByUser = false;
    bool populating = false;

    QLabel *statusLabel;
    QLabel *detailLabel;
    QWidget *progressRow;
    QProgressBar *progressBar;
    QLabel *foundLabel;
    QLabel *noticeLabel;
    QLineEdit *filterEdit;
    QCheckBox *extendedPortsCheck;
    QTreeWidget *resultsView;
    QLabel *placeholderLabel;
    QPushButton *runButton;
    QPushButton *useButton;
    QTimer *refreshTimer;

    void start();

    void forgetRun();

    void scheduleRefresh();

    void refresh();

    void showHits(const QList<Scanner::WarpHit> &hits);

    void filterChanged();

    void runClicked();

    void useSelected();
};
