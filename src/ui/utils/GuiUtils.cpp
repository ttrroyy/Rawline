#include "include/ui/utils/GuiUtils.hpp"

#include <QDialog>
#include <QGuiApplication>
#include <QLayout>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QVBoxLayout>

void ScrollDialog(QDialog *dialog, QWidget *buttons) {
    auto *fields = dialog->layout();
    if (fields == nullptr || buttons == nullptr) return;
    // The buttons may share their row with the form's status line.
    while (buttons->parentWidget() != nullptr && buttons->parentWidget() != dialog) buttons = buttons->parentWidget();
    fields->removeWidget(buttons);

    auto *scroll = new QScrollArea(dialog);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    auto *content = new QWidget(scroll);
    const auto margins = fields->contentsMargins();
    content->setLayout(fields);
    fields->setContentsMargins(0, 0, 0, 0);
    scroll->setWidget(content);
    auto *outer = new QVBoxLayout(dialog);
    outer->setContentsMargins(margins);
    outer->addWidget(scroll, 1);
    outer->addWidget(buttons);

    // QScrollArea::sizeHint() caps at 36x24 font cells, and nested layouts stay inert until activated.
    for (auto *nested : content->findChildren<QLayout *>()) nested->activate();
    fields->activate();
    const auto inner = content->sizeHint();
    QSize wanted(qMax(inner.width() + scroll->verticalScrollBar()->sizeHint().width(), buttons->sizeHint().width()) + margins.left() + margins.right(),
                 inner.height() + outer->spacing() + buttons->sizeHint().height() + margins.top() + margins.bottom());
    const auto *screen = dialog->screen() != nullptr ? dialog->screen() : QGuiApplication::primaryScreen();
    // Leaves room for the title bar.
    if (screen != nullptr) wanted = wanted.boundedTo(screen->availableGeometry().size() - QSize(24, 72));
    dialog->resize(wanted);
}
