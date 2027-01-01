#pragma once
#include "include/ui/utils/ItemViewFit.h"
#include "include/ui/utils/ProfilesTableModel.h"
#include "include/ui/utils/ProfilesTableView.h"
#include "include/ui/utils/ServiceIcons.h"
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/widget/NewHome.hpp"
#include <QAbstractItemView>
#include <QStyledItemDelegate>
#include <QStyleOptionViewItem>
#include <QStyle>
#include <QTableView>
#include <QTimer>
#include <QElapsedTimer>
#include <QHelpEvent>
#include <QPainter>
#include <QApplication>
#include <QDateTime>
#include <QToolTip>
#include <cmath>

// The Latency, Exit IP and Speed cells: the result in Throne's colours with its service icons, and our marks while a test runs.
class TestResultDelegate final : public QStyledItemDelegate {
public:
    explicit TestResultDelegate(QTableView *table) : QStyledItemDelegate(table) {
        clock.start();
        auto *timer = new QTimer(this);
        timer->setInterval(50);
        connect(timer, &QTimer::timeout, table->viewport(), [this, table] {
            if (!active || !table->isVisible()) return;
            active = false; table->viewport()->update();
        });
        timer->start();
    }
    void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override {
        auto plain = option;
        ProfilesTableView::prepareCell(painter, &plain);
        if (const QVariant fill = index.data(Qt::BackgroundRole); fill.canConvert<QBrush>()) painter->fillRect(option.rect, qvariant_cast<QBrush>(fill));
        const int state = shownState(index);
        if (const auto items = state ? QList<ServiceIcons::Item>() : serviceItems(index); !items.isEmpty()) paintWithServices(painter, plain, index, items);
        else if (!paintSpeed(painter, plain, index)) QStyledItemDelegate::paint(painter, plain, index);
        ProfilesTableView::paintPinnedEnd(painter, option, index);
        if (!state || (state == 2 && !index.data(ProfilesTableModel::TestCountryRole).toString().isEmpty())) return;
        active = true;
        const QString text = index.data().toString();
        const int side = qMax(8, qMin(option.fontMetrics.height(), option.rect.height()-4));
        const int left = option.rect.left()+4+(text.isEmpty() ? 0 : option.fontMetrics.horizontalAdvance(text)+6);
        const QRectF box(left, option.rect.center().y()-side/2., side, side);
        painter->save(); painter->setClipRect(option.rect); painter->setRenderHint(QPainter::Antialiasing);
        const auto color = option.palette.color(inkRole(plain));
        painter->setPen(QPen(color, qBound(1., side / 11., 1.5), Qt::SolidLine, Qt::RoundCap));
        if (state == 1 || state == 4) {
            const qint64 since = index.data(ProfilesTableModel::TestSinceRole).toLongLong();
            const qint64 spun = since > 0 ? QDateTime::currentMSecsSinceEpoch() - since : clock.elapsed();
            painter->drawArc(box.adjusted(1,1,-1,-1), -int(spun%1000)*5760/1000, 250*16);
        } else if (state == 3) {
            const auto started = index.data(ProfilesTableModel::TestSinceRole).toLongLong();
            NewStyle::paintServiceCheck(*painter, box, color, qMax<qint64>(0, QDateTime::currentMSecsSinceEpoch() - started));
        } else {
            painter->drawArc(box.adjusted(1,1,-1,-1), -45*16, 270*16);
            const QPointF center=box.center();
            const double a=(-90+55*std::sin(clock.elapsed()*6.283185307179586/1600.))*3.141592653589793/180.;
            painter->drawLine(center,center+QPointF(std::cos(a)*side*.28,std::sin(a)*side*.28));
            painter->drawPoint(center);
        }
        painter->restore();
    }
    QSize sizeHint(const QStyleOptionViewItem &option,const QModelIndex &index) const override {
        const auto items = serviceItems(index);
        QStyleOptionViewItem cell(option);
        initStyleOption(&cell, index);
        // A full set would leave no room for the names; a wider column shows the rest.
        if (!items.isEmpty()) addStrip(&cell, ServiceIcons::StripWidth(qMin<qsizetype>(items.size(), kHintedIcons), kIconSize));
        auto size = ItemViewFit::SizeHint(cell);
        if (shownState(index)) size.rwidth()+=22;
        return size;
    }
    bool helpEvent(QHelpEvent *event, QAbstractItemView *view, const QStyleOptionViewItem &option, const QModelIndex &index) override {
        if (event != nullptr && view != nullptr && event->type() == QEvent::ToolTip && !shownState(index)) {
            const auto items = serviceItems(index);
            if (!items.isEmpty()) {
                const auto cell = serviceCell(option, index, items.size());
                const QRect area = stripArea(cell);
                const auto icons = ServiceIcons::StripRects(area, ServiceIcons::FittedCount(area.width(), items.size(), kIconSize), kIconSize);
                for (qsizetype i = 0; i < icons.size(); ++i) {
                    if (!icons[i].contains(event->pos())) continue;
                    // The viewport gets the mouse moves that hide the tip once the pointer leaves the icon.
                    QToolTip::showText(event->globalPos(), items[i].toolTip, view->viewport(), icons[i]);
                    return true;
                }
            }
        }
        return QStyledItemDelegate::helpEvent(event, view, option, index);
    }
private:
    static constexpr int kIconSize = 16;
    static constexpr qsizetype kHintedIcons = 12;

    // What this column animates; a model without these columns (a test's) shows every state.
    static int shownState(const QModelIndex &index) {
        const int state = index.data(ProfilesTableModel::TestStateRole).toInt();
        switch (index.column()) {
            case ProfilesTableModel::ColLatency: return state == 1 ? state : 0;
            case ProfilesTableModel::ColSpeed:   return state == 2 ? state : 0;
            case ProfilesTableModel::ColExitIP:  return state == 3 || state == 4 ? state : 0;
            default:                             return state;
        }
    }
    static QList<ServiceIcons::Item> serviceItems(const QModelIndex &index) {
        if (index.column() != ProfilesTableModel::ColExitIP) return {};
        return index.data(ProfilesTableModel::ServiceItemsRole).value<QList<ServiceIcons::Item>>();
    }
    static QStyle *styleOf(const QStyleOptionViewItem &option) { return option.widget ? option.widget->style() : QApplication::style(); }
    static QPalette::ColorRole inkRole(const QStyleOptionViewItem &cell) {
        return cell.state & QStyle::State_Selected && !themeManager()->softTableSelection() ? QPalette::HighlightedText : QPalette::Text;
    }
    // The strip rides as an empty trailing decoration, so the style lays out, aligns and elides the text in what is left.
    static void addStrip(QStyleOptionViewItem *cell, int width) {
        cell->features |= QStyleOptionViewItem::HasDecoration;
        cell->icon = QIcon();
        cell->decorationPosition = QStyleOptionViewItem::Right;
        cell->decorationAlignment = Qt::AlignCenter;
        cell->decorationSize = QSize(width, kIconSize);
    }
    QStyleOptionViewItem serviceCell(const QStyleOptionViewItem &option, const QModelIndex &index, qsizetype count) const {
        QStyleOptionViewItem cell(option);
        initStyleOption(&cell, index);
        const int text = cell.text.isEmpty() ? 0 : cell.fontMetrics.horizontalAdvance(cell.text) + 12;
        addStrip(&cell, qBound(0, cell.rect.width() - text - 10, ServiceIcons::StripWidth(count, kIconSize)));
        return cell;
    }
    static QRect stripArea(const QStyleOptionViewItem &cell) {
        return styleOf(cell)->subElementRect(QStyle::SE_ItemViewItemDecoration, &cell, cell.widget);
    }
    // The selection and hover panel still spans the whole cell: only the text gives way to the icons.
    void paintWithServices(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index, const QList<ServiceIcons::Item> &items) const {
        const auto cell = serviceCell(option, index, items.size());
        styleOf(option)->drawControl(QStyle::CE_ItemViewItem, &cell, painter, option.widget);
        const auto group = !(option.state & QStyle::State_Enabled) ? QPalette::Disabled
                           : option.state & QStyle::State_Active   ? QPalette::Active
                                                                   : QPalette::Inactive;
        painter->save();
        painter->setClipRect(option.rect, Qt::IntersectClip);
        painter->setFont(cell.font);
        ServiceIcons::PaintFitted(painter, stripArea(cell), items, kIconSize, option.palette.color(group, inkRole(option)));
        painter->restore();
    }
    // Download and upload in two colours; a selected row keeps the style's text colour, as Latency does.
    bool paintSpeed(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const {
        if (index.column() != ProfilesTableModel::ColSpeed || option.state & QStyle::State_Selected) return false;
        QStyleOptionViewItem cell(option);
        initStyleOption(&cell, index);
        const QString text = cell.text;
        if (text.isEmpty()) return false;
        QStyle *style = styleOf(option);
        const int textMargin = style->pixelMetric(QStyle::PM_FocusFrameHMargin, nullptr, option.widget) + 1;
        const QRect textRect = style->subElementRect(QStyle::SE_ItemViewItemText, &cell, option.widget).adjusted(textMargin, 0, -textMargin, 0);
        const QFontMetrics metrics = cell.fontMetrics;
        const QString shown = metrics.elidedText(text, cell.textElideMode, qMax(0, textRect.width()));
        cell.text.clear();
        style->drawControl(QStyle::CE_ItemViewItem, &cell, painter, option.widget);

        const ThemeTokens &tokens = themeManager()->tokens;
        const QVariant fill = index.data(Qt::BackgroundRole);
        const QColor backdrop = fill.canConvert<QBrush>() ? qvariant_cast<QBrush>(fill).color() : QColor();
        const auto runColor = [&](const QString &run, const QColor &color) {
            const QColor base = run.mid(1).trimmed() == QLatin1String("N/A") ? tokens.muted : color;
            return backdrop.isValid() && backdrop.alpha() == 255 ? ContrastSeparated(base, backdrop, 4.0) : base;
        };
        constexpr QChar up(u'↑');
        const qsizetype upAt = text.indexOf(up);
        const QColor downColor = runColor(upAt < 0 ? text : text.left(upAt), tokens.info);
        const QColor upColor = runColor(upAt < 0 ? QString() : text.mid(upAt), tokens.success);
        qsizetype split = shown.indexOf(up);
        if (split < 0) split = upAt == 0 ? 0 : shown.size();
        const QRect area = QStyle::alignedRect(cell.direction, cell.displayAlignment, QSize(metrics.horizontalAdvance(shown), metrics.height()), textRect);
        painter->save();
        painter->setClipRect(option.rect, Qt::IntersectClip);
        painter->setFont(cell.font);
        painter->setLayoutDirection(Qt::LeftToRight);
        int x = area.left();
        for (const auto &[run, color] : {std::pair{shown.left(split), downColor}, std::pair{shown.mid(split), upColor}}) {
            painter->setPen(color);
            painter->drawText(QPoint(x, area.top() + metrics.ascent()), run);
            x += metrics.horizontalAdvance(run);
        }
        painter->restore();
        return true;
    }

    QElapsedTimer clock;
    mutable bool active = false;
};
