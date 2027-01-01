#include "include/ui/utils/ProfilesTableView.h"
#include "include/ui/utils/ProfilesTableMotion.h"
#include "include/ui/utils/ProfilesTableVerticalHeader.h"
#include "include/ui/utils/ProfilesTableFilterHeader.h"
#include "include/ui/utils/ProfilesFilterProxyModel.h"
#include "include/ui/utils/ProfilesTableModel.h"
#include <QApplication>
#include <QDragMoveEvent>
#include <QElapsedTimer>
#include <QHeaderView>
#include <QKeyEvent>
#include <QMimeData>
#include <QPaintEvent>
#include <QPainter>
#include <QStyledItemDelegate>
#include <algorithm>
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/widget/NewHome.hpp"

namespace {
    // QStyleSheetStyle drops Qt::BackgroundRole once a sheet's ::item rule draws, as the feiyang themes' does.
    class RowBackgroundDelegate : public QStyledItemDelegate {
    public:
        RowBackgroundDelegate(const ProfilesTableMotion *motion, QObject *parent) : QStyledItemDelegate(parent), m_motion(motion) {}

        void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override {
            auto plain = option;
            ProfilesTableView::prepareCell(painter, &plain);
            const int id = index.data(ProfilesTableModel::ProfileIdRole).toInt();
            const auto state = m_motion->paintsCells() ? m_motion->cellState(id, index.column()) : ProfilesTableMotion::CellState();
            const ThemeTokens &tokens = themeManager()->tokens;
            if (state.look >= 0 && tokens.runningRow.isValid()) {
                // On a stylesheet theme the running fill fades over the row's own.
                if (index.data(ProfilesTableModel::PinnedRole).toBool()) painter->fillRect(option.rect, tokens.pinnedRow);
                if (state.look > 0) {
                    painter->fillRect(option.rect, ProfilesTableMotion::withAlpha(tokens.runningRow, tokens.runningRow.alphaF() * state.look));
                }
            } else if (const QVariant fill = index.data(Qt::BackgroundRole); fill.canConvert<QBrush>()) {
                painter->fillRect(option.rect, qvariant_cast<QBrush>(fill));
            }
            const bool warp = index.column() == ProfilesTableModel::ColName && index.data(ProfilesTableModel::WarpRole).toBool();
            QStyledItemDelegate::paint(painter, plain, index);
            ProfilesTableView::paintPinnedEnd(painter, option, index);
            if (!warp) return;
            const int side = cloudSide(option.rect);
            painter->save();
            painter->setRenderHint(QPainter::Antialiasing);
            NewStyle::paintIcon(*painter, QStringLiteral("cloud"),
                                QRectF(option.rect.right() - side - 5, option.rect.center().y() - side / 2., side, side), NewStyle::warpColor());
            painter->restore();
        }

    protected:
        // Room for the cloud at the cell's right edge.
        void initStyleOption(QStyleOptionViewItem *option, const QModelIndex &index) const override {
            // Read before the base copies ForegroundRole into Text.
            const QColor viewText = option->palette.color(QPalette::Text);
            QStyledItemDelegate::initStyleOption(option, index);
            if (m_motion->looksFading()) {
                if (const qreal look = m_motion->fadingLook(index.data(ProfilesTableModel::ProfileIdRole).toInt()); look >= 0) {
                    const QVariant idle = index.data(ProfilesTableModel::IdleForegroundRole);
                    const QVariant running = index.data(ProfilesTableModel::RunningForegroundRole);
                    option->palette.setColor(QPalette::Text, ProfilesTableMotion::mixed(idle.isValid() ? idle.value<QColor>() : viewText,
                                                                                        running.isValid() ? running.value<QColor>() : viewText, look));
                }
            }
            if (index.column() != ProfilesTableModel::ColName || !index.data(ProfilesTableModel::WarpRole).toBool()) return;
            const int icon = option->icon.isNull() ? 0 : option->decorationSize.width() + 6;
            option->text = option->fontMetrics.elidedText(option->text, Qt::ElideRight, option->rect.width() - icon - cloudSide(option->rect) - 16);
        }

    private:
        static int cloudSide(const QRect &cell) { return std::clamp(cell.height() - 6, 10, 16); }

        const ProfilesTableMotion *m_motion;
    };
}

ProfilesTableView::ProfilesTableView(QWidget *parent)
    : QTableView(parent) {
    setDragDropMode(InternalMove);
    setDropIndicatorShown(true);
    setSelectionBehavior(SelectRows);
    setDragEnabled(true);
    setAcceptDrops(true);
    setDefaultDropAction(Qt::MoveAction);
    m_motion = new ProfilesTableMotion(this);
    setItemDelegate(new RowBackgroundDelegate(m_motion, this));

    m_verticalHeader = new ProfilesTableVerticalHeader(this);
    m_verticalHeader->setMotion(m_motion);
    setVerticalHeader(m_verticalHeader);
    m_filterHeader = new ProfilesTableFilterHeader(this);
    setHorizontalHeader(m_filterHeader);
}

ProfilesTableView::~ProfilesTableView() {
    // It calls back into the view and its headers, so it goes before they do.
    m_verticalHeader->setMotion(nullptr);
    delete m_motion;
    m_motion = nullptr;
}

void ProfilesTableView::prepareCell(QPainter *painter, QStyleOptionViewItem *option) {
    // The row's own selection marks the current server; the style's frame around one cell only looked like a glitch.
    option->state &= ~QStyle::State_HasFocus;
    const auto *look = themeManager()->look();
    if (look == nullptr) return;
    option->state &= ~(QStyle::State_Selected | QStyle::State_MouseOver);
    // The row's band shows these, except in the picture of a dragged row, which has none behind it.
    if (const auto *view = qobject_cast<const QTableView *>(option->widget); view && !view->viewport()->testAttribute(Qt::WA_WState_InPaintEvent))
        painter->fillRect(option->rect, ThronePaint::over(look->wash(look->selected), look->sheet));
}

void ProfilesTableView::paintPinnedEnd(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) {
    if (themeManager()->look() != nullptr || !ProfilesTableModel::endsPinnedBlock(index)) return;
    painter->fillRect(QRect(option.rect.left(), option.rect.bottom() - 1, option.rect.width(), 2), themeManager()->tokens.muted);
}

void ProfilesTableView::setModel(QAbstractItemModel *model) {
    QTableView::setModel(model);
    m_filterProxy = qobject_cast<ProfilesFilterProxyModel*>(model);
    auto *pm = m_filterProxy ? m_filterProxy->profilesModel()
                             : qobject_cast<ProfilesTableModel*>(model);
    m_verticalHeader->setProfilesModel(pm, m_filterProxy);
    m_motion->setModels(pm, m_filterProxy);
    m_motion->snap();
    if (pm) connect(pm, &QAbstractItemModel::modelReset, this, &ProfilesTableView::updatePinnedIndicator);
    updatePinnedIndicator();
}

void ProfilesTableView::updatePinnedIndicator() {
    auto *source = m_filterProxy ? m_filterProxy->profilesModel()
                                 : qobject_cast<ProfilesTableModel *>(model());
    if (m_verticalHeader->setPinnedVisible(source && source->pinnedCount() > 0)) {
        updateGeometries();
        horizontalHeader()->updateGeometry();
        viewport()->update();
    }
}

void ProfilesTableView::applyLook() {
    const bool bands = themeManager()->look() != nullptr;
    setShowGrid(!bands);
    setAlternatingRowColors(!bands);
    setFrameShape(bands ? NoFrame : StyledPanel);
    setMouseTracking(bands);
    m_verticalHeader->updateWidthFromRowCount();
    updateGeometries();
    m_motion->snap();
}

void ProfilesTableView::currentChanged(const QModelIndex &current, const QModelIndex &previous) {
    QTableView::currentChanged(current, previous);
    if (themeManager()->look() == nullptr) return;
    // Its outline spans the row, Qt repaints one cell.
    for (const QModelIndex &index : {current, previous}) {
        if (index.isValid()) viewport()->update(0, rowViewportPosition(index.row()), viewport()->width(), rowHeight(index.row()));
    }
}

void ProfilesTableView::selectionChanged(const QItemSelection &selected, const QItemSelection &deselected) {
    QTableView::selectionChanged(selected, deselected);
    if (m_motion) m_motion->selectionMoved(selected, deselected);
}

void ProfilesTableView::paintEvent(QPaintEvent *event) {
    QElapsedTimer timer;
    timer.start();
    if (themeManager()->look() != nullptr && m_motion && model()) {
        QPainter painter(viewport());
        const int last = rowAt(event->rect().bottom());
        for (int row = rowAt(event->rect().top()); row >= 0 && row <= (last < 0 ? model()->rowCount() - 1 : last); ++row)
            m_motion->paintBand(&painter, row, QRect(0, rowViewportPosition(row), viewport()->width(), rowHeight(row)), false);
    }
    QTableView::paintEvent(event);
    if (m_motion) m_motion->notePaint(event->region(), timer.nsecsElapsed());
    if (m_motion && m_motion->locating()) {
        QPainter painter(viewport());
        m_motion->paintLocate(&painter);
    }
}

int ProfilesTableView::firstVisibleRow() {
    QRect rect = this->viewport()->rect();

    QModelIndex topIndex = indexAt(rect.topLeft());

    if (!topIndex.isValid()) return 0;

    int startRow = topIndex.row();
    return startRow;
}


void ProfilesTableView::keyPressEvent(QKeyEvent *event) {
    if (event->key() == Qt::Key_Escape && selectionModel() && selectionModel()->hasSelection()) {
        clearSelection();
        selectionModel()->clearCurrentIndex();
        event->accept();
        return;
    }
    if (event->key() == Qt::Key_Up && m_filterHeader->filtersVisible()
        && currentIndex().isValid() && currentIndex().row() == 0) {
        m_filterHeader->focusLastFilterField();
        event->accept();
        return;
    }
    QTableView::keyPressEvent(event);
}

void ProfilesTableView::dragEnterEvent(QDragEnterEvent *event) {
    if (event->mimeData()->hasFormat("application/profile-row-number")) {

        event->accept();
        QTableView::dragEnterEvent(event);
    } else {
        event->ignore();
    }
}

void ProfilesTableView::dragMoveEvent(QDragMoveEvent *event) {
    if (event->mimeData()->hasFormat("application/profile-row-number")) {
        QPoint pos = event->position().toPoint();
        QModelIndex targetIndex = indexAt(pos);
        if (!targetIndex.isValid()) {
            QModelIndex lastRowIndex = model()->index(model()->rowCount() - 1, 0);
            QRect rect = visualRect(lastRowIndex);
            if (event->pos().y() > rect.bottom()) {
                QPoint fakePos(rect.center().x(), rect.bottom() - 5);

                QDragMoveEvent fakeEvent(
                    fakePos,
                    event->possibleActions(),
                    event->mimeData(),
                    event->mouseButtons(),
                    event->keyboardModifiers()
                );
                QTableView::dragMoveEvent(&fakeEvent);
                event->accept();
                return;
            }
        }
        event->accept();
        QTableView::dragMoveEvent(event);
    } else {
        event->ignore();
    }
}

void ProfilesTableView::dropEvent(QDropEvent *event) {
    if (event->source() == this && event->mimeData()->hasFormat("application/profile-row-number")) {
        QByteArray encodedData = event->mimeData()->data("application/profile-row-number");
        QDataStream stream(&encodedData, QIODevice::ReadOnly);
        // The proxy maps drag indices to the source, so this is a source row.
        int rowNum;
        stream >> rowNum;

        QPoint pos = event->position().toPoint();
        QModelIndex targetIndex = indexAt(pos);

        int newRow;
        if (!targetIndex.isValid()) {
            newRow = model()->rowCount() - 1;
        } else {
            DropIndicatorPosition indicatorPos = dropIndicatorPosition();
            newRow = targetIndex.row();
            if (indicatorPos == AboveItem) {
                newRow--;
            }
        }
        if (m_filterProxy && newRow >= 0) {
            newRow = m_filterProxy->toSourceRow(newRow);
            if (newRow < 0) return;
        }
        rowsSwapped(rowNum, newRow);
        event->accept();
    } else {
        QTableView::dropEvent(event);
    }
}