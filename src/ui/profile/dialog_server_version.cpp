#include "include/ui/profile/dialog_server_version.h"
#include "include/global/RuText.h"
#include <QButtonGroup>
#include <QDialogButtonBox>
#include <QLabel>
#include <QPushButton>
#include <QRadioButton>
#include <QVBoxLayout>

DialogServerVersion::DialogServerVersion(const QString &name, const QList<Configs::outbound::ServerVersion> &versions, QWidget *parent) : QDialog(parent) {
    setObjectName("serverVersion");
    setWindowTitle(RuText("Версия сервера"));
    auto *layout = new QVBoxLayout(this);
    auto *title = new QLabel(name, this);
    title->setTextFormat(Qt::PlainText);
    title->setWordWrap(true);
    auto bold = title->font();
    bold.setBold(true);
    title->setFont(bold);
    title->setVisible(!name.isEmpty());
    layout->addWidget(title);
    auto *note = new QLabel(RuText("По ссылке не видно, с какой версией работает сервер, а между собой они несовместимы. Выберите версию: она сохранится в профиле и останется после обновления подписки."), this);
    note->setWordWrap(true);
    layout->addWidget(note);
    choice = new QButtonGroup(this);
    for (const auto &known : versions) {
        auto *option = new QRadioButton(known.label, this);
        option->setProperty("version", known.value);
        choice->addButton(option);
        layout->addWidget(option);
    }
    auto *hint = new QLabel(RuText("Если подключение не пойдёт, смените версию в настройках профиля."), this);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    auto *buttons = new QDialogButtonBox(this);
    auto *connectButton = buttons->addButton(RuText("Подключить"), QDialogButtonBox::AcceptRole);
    buttons->addButton(RuText("Отмена"), QDialogButtonBox::RejectRole);
    connectButton->setEnabled(false);
    connect(choice, &QButtonGroup::buttonClicked, connectButton, [connectButton] { connectButton->setEnabled(true); });
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
    setMinimumWidth(420);
}

QString DialogServerVersion::version() const {
    const auto *chosen = choice->checkedButton();
    return chosen ? chosen->property("version").toString() : QString();
}
