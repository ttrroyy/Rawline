#pragma once

#include <QTableView>
#include <functional>

class ProfilesTableMotion;

class ProfilesTableView : public QTableView {
    Q_OBJECT
public:
    explicit ProfilesTableView(QWidget *parent = nullptr);
    ~ProfilesTableView() override;

    // Drop-to-reorder: (from, to) as source-model rows, not view rows.
    std::function<void(int row1, int row2)> rowsSwapped;

    void setModel(QAbstractItemModel *model) override;

    int firstVisibleRow();

    ProfilesTableMotion *motion() const { return m_motion; }

    // Rereads the theme and the Animations setting.
    void applyLook();

    // Shows the number column's room for pins while the list has pinned rows.
    void updatePinnedIndicator();

    // For every column's delegate: what the row's band shows leaves the cell, and the line under the last pinned row.
    static void prepareCell(QPainter *painter, QStyleOptionViewItem *option);
    static void paintPinnedEnd(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index);

protected:
    void paintEvent(QPaintEvent *event) override;
    void currentChanged(const QModelIndex &current, const QModelIndex &previous) override;
    void selectionChanged(const QItemSelection &selected, const QItemSelection &deselected) override;
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dragMoveEvent(QDragMoveEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    ProfilesTableMotion *m_motion = nullptr;
    class ProfilesTableVerticalHeader *m_verticalHeader = nullptr;
    class ProfilesTableFilterHeader *m_filterHeader = nullptr;
    class ProfilesFilterProxyModel *m_filterProxy = nullptr;
};
