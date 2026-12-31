#include "include/ui/profile/edit_wireguard_amnezia.h"

#include <QGuiApplication>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLayout>
#include <QMenu>
#include <QPointer>
#include <QScreen>
#include <QScrollBar>
#include <QSettings>

#include <limits>
#include <optional>

#include "include/api/RPC.h"
#include "include/configs/sub/warp.h"
#include "include/global/RuText.h"
#include "include/ui/utils/GuiUtils.hpp"
#include "include/global/Utils.hpp"
#include "include/ui/utils/ValidationForm.h"

namespace {
    QString lastSignatureDomain;

    // Text the field's own rule rejects yields nothing, so cross rules stay quiet about it.
    std::optional<qint64> amneziaEditorNumber(const QLineEdit *edit, qint64 max) {
        const QString text = edit->text().trimmed();
        if (text.isEmpty()) return 0;
        const auto value = Validation::ToInt(text);
        if (!value || *value < 0 || *value > max) return std::nullopt;
        return value;
    }
}

EditWireguardAmnezia::EditWireguardAmnezia(QWidget *parent, const std::shared_ptr<Configs::Profile> &_ent)
    : QDialog(parent)
    , ui(new Ui::EditWireguardAmnezia)
{
    ui->setupUi(this);
    form = new Validation::Form(this);
    form->attachStatus(ui->buttonBox);
    bindValidation();
    ent = _ent;
    auto outbound = ent->Wireguard();

    ui->jc->setText(Int2String(outbound->jc));
    ui->jmin->setText(Int2String(outbound->jmin));
    ui->jmax->setText(Int2String(outbound->jmax));
    ui->s1->setText(Int2String(outbound->s1));
    ui->s2->setText(Int2String(outbound->s2));
    ui->s3->setText(Int2String(outbound->s3));
    ui->s4->setText(Int2String(outbound->s4));
    ui->h1->setText(outbound->h1);
    ui->h2->setText(outbound->h2);
    ui->h3->setText(outbound->h3);
    ui->h4->setText(outbound->h4);
    ui->i1->setText(outbound->i1);
    ui->i2->setText(outbound->i2);
    ui->i3->setText(outbound->i3);
    ui->i4->setText(outbound->i4);
    ui->i5->setText(outbound->i5);
    ui->header_protection_key->setText(outbound->header_protection_key);
    ui->content_padding_addition->setText(outbound->content_padding_addition);
    ui->rekey_after_time->setText(outbound->rekey_after_time);
    ui->rekey_timeout->setText(outbound->rekey_timeout);
    ui->reject_after_time->setText(outbound->reject_after_time);
    ui->keepalive_timeout->setText(outbound->keepalive_timeout);
    ui->max_handshake_attempts->setText(outbound->max_handshake_attempts);
    ui->random_trailers->setChecked(outbound->random_trailers);
    ui->disable_cookies->setChecked(outbound->disable_cookies);

    connect(ui->buttonBox, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(ui->buttonBox, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(ui->generate_signature, &QPushButton::clicked, this, [this] { generateSignature(); });
    connect(ui->auto_tune_masking, &QPushButton::clicked, this, [this] { autoTuneMasking(); });
    ui->auto_tune_masking->setText(RuText("Подобрать маскировку AWG"));
    connect(ui->templates_button, &QPushButton::clicked, this, [this] { manageTemplates(); });
    ui->templates_button->setText(RuText("Шаблоны AWG"));

    ADD_ASTERISK(this)
    form->markAll();

    // QScrollArea::sizeHint() caps at 36x24 font cells, so size the window off the content instead.
    for (auto *nested: ui->scroll_content->findChildren<QLayout *>()) nested->activate();
    const auto margins = layout()->contentsMargins();
    const auto frame = 2 * ui->scroll->frameWidth();
    const auto wanted = ui->scroll->widget()->sizeHint() +
                        QSize(frame + ui->scroll->verticalScrollBar()->sizeHint().width() +
                              margins.left() + margins.right(),
                              frame + margins.top() + margins.bottom() +
                              ui->buttonBox->sizeHint().height() + layout()->spacing());

    const auto *scr = screen() != nullptr ? screen() : QGuiApplication::primaryScreen();
    resize(scr != nullptr ? wanted.boundedTo(scr->availableGeometry().size()) : wanted);
}

EditWireguardAmnezia::~EditWireguardAmnezia()
{
    delete ui;
}

void EditWireguardAmnezia::generateSignature() {
    bool ok = false;
    const auto domain = QInputDialog::getText(this, tr("QUIC Signature"), tr("Domain to imitate:"), QLineEdit::Normal,
                                              lastSignatureDomain, &ok).trimmed();
    if (!ok || domain.isEmpty()) return;
    lastSignatureDomain = domain;

    const auto originalText = ui->generate_signature->text();
    ui->generate_signature->setEnabled(false);
    ui->generate_signature->setText(tr("Generating..."));

    QPointer<EditWireguardAmnezia> self(this);
    runOnNewThread([self, domain, originalText] {
        bool rpcOK = false;
        const auto reply = API::defaultClient->GenQuicSignature(&rpcOK, domain);
        runOnUiThread([self, originalText, rpcOK, reply] {
            if (self == nullptr) return;
            self->ui->generate_signature->setText(originalText);
            self->ui->generate_signature->setEnabled(true);
            const auto error = rpcOK ? QString::fromStdString(reply.error.value_or("")) : tr("Failed to reach the core.");
            if (!error.isEmpty() || reply.packets.empty()) {
                MessageBoxWarning(tr("Failed to generate QUIC signature"), error);
                return;
            }
            const QList<QLineEdit *> fields = {self->ui->i1, self->ui->i2, self->ui->i3, self->ui->i4, self->ui->i5};
            for (qsizetype i = 0; i < fields.size(); ++i) {
                fields[i]->setText(i < static_cast<qsizetype>(reply.packets.size())
                                       ? QString::fromStdString(reply.packets[i])
                                       : QString());
            }
        });
    });
}

void EditWireguardAmnezia::autoTuneMasking() {
    if (ent == nullptr || ent->Wireguard() == nullptr) return;
    if (!form->validateAll()) return;
    const auto base = ent->Wireguard();
    if (base->private_key.trimmed().isEmpty() || base->peer == nullptr || base->peer->public_key.trimmed().isEmpty() ||
        base->peer->address.trimmed().isEmpty() || base->peer->port <= 0) {
        MessageBoxWarning(RuText("Подбор маскировки AWG"), RuText("Сначала заполните ключи и адрес сервера в основных настройках WireGuard."));
        return;
    }

    // Snapshot current profile + dialog's server-matched fields (S1-S4, H1-H4 stay untouched).
    auto snapshot = std::make_shared<Configs::Profile>();
    snapshot->type = ent->type;
    auto snapWg = std::make_shared<Configs::wireguard>();
    *snapWg = *base;
    snapWg->peer = std::make_shared<Configs::Peer>(*base->peer);
    snapWg->enable_amnezia = true;
    snapWg->s1 = ui->s1->text().trimmed().toInt();
    snapWg->s2 = ui->s2->text().trimmed().toInt();
    snapWg->s3 = ui->s3->text().trimmed().toInt();
    snapWg->s4 = ui->s4->text().trimmed().toInt();
    snapWg->h1 = ui->h1->text().trimmed();
    snapWg->h2 = ui->h2->text().trimmed();
    snapWg->h3 = ui->h3->text().trimmed();
    snapWg->h4 = ui->h4->text().trimmed();
    snapWg->header_protection_key = ui->header_protection_key->text().trimmed();
    snapWg->content_padding_addition = ui->content_padding_addition->text().trimmed();
    snapWg->rekey_after_time = ui->rekey_after_time->text().trimmed();
    snapWg->rekey_timeout = ui->rekey_timeout->text().trimmed();
    snapWg->reject_after_time = ui->reject_after_time->text().trimmed();
    snapWg->keepalive_timeout = ui->keepalive_timeout->text().trimmed();
    snapWg->max_handshake_attempts = ui->max_handshake_attempts->text().trimmed();
    snapWg->random_trailers = ui->random_trailers->isChecked();
    snapWg->disable_cookies = ui->disable_cookies->isChecked();
    snapshot->outbound = snapWg;

    const QString originalText = ui->auto_tune_masking->text();
    ui->auto_tune_masking->setEnabled(false);
    ui->generate_signature->setEnabled(false);

    struct Preset { QString name; int jc; int jmin; int jmax; QStringList packets; };
    QPointer<EditWireguardAmnezia> self(this);
    runOnNewThread([self, snapshot, originalText] {
        QString sigError;
        const QStringList quicPackets = Configs_network::GenerateWarpCamouflage(sigError);
        QList<Preset> presets;
        if (!quicPackets.isEmpty()) {
            presets << Preset{QStringLiteral("QUIC"), 4, 40, 70, quicPackets};
            presets << Preset{QStringLiteral("QUIC+"), 6, 50, 150, quicPackets};
        }
        presets << Preset{QStringLiteral("DNS"), 4, 40, 80, {QStringLiteral("<r 2><b 0x01000001000000000000037777770a636c6f7564666c61726503636f6d0000010001>")}};
        presets << Preset{QStringLiteral("STUN"), 5, 40, 100, {QStringLiteral("<b 0x000100002112a442><r 12>")}};
        presets << Preset{QStringLiteral("Random"), 8, 64, 256, {}};

        const QString sessionId = Configs_network::NewWarpCheckSession();
        for (const auto &preset : presets) {
            if (self == nullptr) return;
            runOnUiThread([self, name = preset.name] {
                if (self != nullptr) self->ui->auto_tune_masking->setText(RuText("Проверяю %1…").arg(name));
            });
            auto *wg = snapshot->Wireguard();
            wg->jc = preset.jc;
            wg->jmin = preset.jmin;
            wg->jmax = preset.jmax;
            wg->i1 = preset.packets.value(0);
            wg->i2 = preset.packets.value(1);
            wg->i3 = preset.packets.value(2);
            wg->i4 = preset.packets.value(3);
            wg->i5 = preset.packets.value(4);

            const auto check = Configs_network::CheckWarp(snapshot, -1, sessionId);
            if (check.connected()) {
                runOnUiThread([self, originalText, preset, ms = check.latencyMs] {
                    if (self == nullptr) return;
                    self->ui->jc->setText(Int2String(preset.jc));
                    self->ui->jmin->setText(Int2String(preset.jmin));
                    self->ui->jmax->setText(Int2String(preset.jmax));
                    const QList<QLineEdit *> fields = {self->ui->i1, self->ui->i2, self->ui->i3, self->ui->i4, self->ui->i5};
                    for (qsizetype i = 0; i < fields.size(); ++i) fields[i]->setText(preset.packets.value(i));
                    self->ui->auto_tune_masking->setText(originalText);
                    self->ui->auto_tune_masking->setEnabled(true);
                    self->ui->generate_signature->setEnabled(true);
                    MessageBoxInfo(RuText("Подбор маскировки AWG"),
                                   RuText("Подошёл вариант %1 (%2 мс). Параметры Jc/Jmin/Jmax и I1–I5 заполнены.").arg(preset.name).arg(ms));
                });
                return;
            }
        }
        runOnUiThread([self, originalText] {
            if (self == nullptr) return;
            self->ui->auto_tune_masking->setText(originalText);
            self->ui->auto_tune_masking->setEnabled(true);
            self->ui->generate_signature->setEnabled(true);
            MessageBoxWarning(RuText("Подбор маскировки AWG"),
                              RuText("Ни один клиентский пресет (QUIC, QUIC+, DNS, STUN, Random) не подключился. Возможно, в сети полностью закрыт UDP – попробуйте WARP MASQUE или другой адрес."));
        });
    });
}

void EditWireguardAmnezia::manageTemplates() {
    QSettings store;
    auto readList = [&]() -> QJsonArray {
        const auto doc = QJsonDocument::fromJson(store.value(QStringLiteral("awg_templates")).toByteArray());
        return doc.isArray() ? doc.array() : QJsonArray{};
    };
    auto writeList = [&](const QJsonArray &arr) {
        store.setValue(QStringLiteral("awg_templates"), QJsonDocument(arr).toJson(QJsonDocument::Compact));
    };

    QMenu menu(this);
    auto *saveAct = menu.addAction(RuText("Сохранить текущие как шаблон…"));
    connect(saveAct, &QAction::triggered, this, [&] {
        bool ok = false;
        const QString title = QInputDialog::getText(this, RuText("Сохранить шаблон AWG"), RuText("Название шаблона:"), QLineEdit::Normal, {}, &ok).trimmed();
        if (!ok || title.isEmpty()) return;
        QJsonArray next;
        for (const auto &v : readList()) {
            if (v.toObject().value(QLatin1String("name")).toString() != title) next.append(v);
        }
        QJsonArray packets;
        for (auto *edit : {ui->i1, ui->i2, ui->i3, ui->i4, ui->i5}) packets.append(edit->text().trimmed());
        QJsonObject obj{
            {QStringLiteral("name"), title},
            {QStringLiteral("jc"), ui->jc->text().trimmed().toInt()},
            {QStringLiteral("jmin"), ui->jmin->text().trimmed().toInt()},
            {QStringLiteral("jmax"), ui->jmax->text().trimmed().toInt()},
            {QStringLiteral("packets"), packets},
        };
        next.append(obj);
        writeList(next);
    });

    const QJsonArray templates = readList();
    if (!templates.isEmpty()) {
        menu.addSeparator();
        for (const auto &v : templates) {
            const QJsonObject obj = v.toObject();
            const QString title = obj.value(QLatin1String("name")).toString();
            const QString label = QStringLiteral("%1 (Jc=%2, %3–%4)")
                .arg(title)
                .arg(obj.value(QLatin1String("jc")).toInt())
                .arg(obj.value(QLatin1String("jmin")).toInt())
                .arg(obj.value(QLatin1String("jmax")).toInt());
            auto *applyAct = menu.addAction(label);
            connect(applyAct, &QAction::triggered, this, [this, obj] {
                ui->jc->setText(QString::number(obj.value(QLatin1String("jc")).toInt()));
                ui->jmin->setText(QString::number(obj.value(QLatin1String("jmin")).toInt()));
                ui->jmax->setText(QString::number(obj.value(QLatin1String("jmax")).toInt()));
                const QJsonArray pkts = obj.value(QLatin1String("packets")).toArray();
                const QList<QLineEdit *> fields = {ui->i1, ui->i2, ui->i3, ui->i4, ui->i5};
                for (int i = 0; i < fields.size(); ++i) {
                    fields[i]->setText(i < pkts.size() ? pkts[i].toString() : QString());
                }
            });
        }
        menu.addSeparator();
        auto *delMenu = menu.addMenu(RuText("Удалить шаблон"));
        for (int i = 0; i < templates.size(); ++i) {
            const QString title = templates[i].toObject().value(QLatin1String("name")).toString();
            auto *delAct = delMenu->addAction(title);
            connect(delAct, &QAction::triggered, this, [&, title] {
                QJsonArray next;
                for (const auto &v : readList()) {
                    if (v.toObject().value(QLatin1String("name")).toString() != title) next.append(v);
                }
                writeList(next);
            });
        }
    }
    menu.exec(ui->templates_button->mapToGlobal(QPoint(0, ui->templates_button->height())));
}

void EditWireguardAmnezia::bindValidation() {
    using namespace Validation;
    constexpr qint64 kIntMax = std::numeric_limits<int>::max();

    for (auto *edit: {ui->jc, ui->jmin, ui->jmax}) form->bind(edit, Rules::Int(0, kIntMax));
    for (auto *edit: {ui->s1, ui->s2, ui->s3, ui->s4}) form->bind(edit, Rules::Int(0, 65535));
    for (auto *edit: {ui->h1, ui->h2, ui->h3, ui->h4, ui->content_padding_addition, ui->rekey_after_time, ui->rekey_timeout,
                      ui->reject_after_time, ui->keepalive_timeout, ui->max_handshake_attempts}) {
        form->bind(edit, Configs::Checks::AmneziaRange);
    }
    for (auto *edit: {ui->i1, ui->i2, ui->i3, ui->i4, ui->i5}) form->bind(edit, Configs::Checks::AmneziaSignature);
    form->bind(ui->header_protection_key, Rules::Base64Key(32, false, true, Empty::Allowed));

    form->addRule({ui->h1, ui->h2, ui->h3, ui->h4}, [this] {
        return Configs::Checks::AmneziaHeaders({ui->h1->text(), ui->h2->text(), ui->h3->text(), ui->h4->text()});
    });
    form->addRule({ui->header_protection_key, ui->s1, ui->s2, ui->s3, ui->s4}, [this] {
        QList<qint64> paddings;
        for (const auto *edit: {ui->s1, ui->s2, ui->s3, ui->s4}) {
            const auto value = amneziaEditorNumber(edit, 65535);
            if (!value) return QString();
            paddings << *value;
        }
        return Configs::Checks::AmneziaHeaderProtection(ui->header_protection_key->text(), paddings);
    });
    form->addRule({ui->jmin, ui->jmax}, [this, kIntMax] {
        const auto jmin = amneziaEditorNumber(ui->jmin, kIntMax), jmax = amneziaEditorNumber(ui->jmax, kIntMax);
        if (!jmin || !jmax) return QString();
        return Configs::Checks::AmneziaJunkSizes(*jmin, *jmax);
    }, nullptr, Severity::Warning);
}

void EditWireguardAmnezia::accept() {
    if (!form->validateAll()) return;
    auto outbound = ent->Wireguard();

    outbound->jc = ui->jc->text().trimmed().toInt();
    outbound->jmin = ui->jmin->text().trimmed().toInt();
    outbound->jmax = ui->jmax->text().trimmed().toInt();
    outbound->s1 = ui->s1->text().trimmed().toInt();
    outbound->s2 = ui->s2->text().trimmed().toInt();
    outbound->s3 = ui->s3->text().trimmed().toInt();
    outbound->s4 = ui->s4->text().trimmed().toInt();
    outbound->h1 = ui->h1->text().trimmed();
    outbound->h2 = ui->h2->text().trimmed();
    outbound->h3 = ui->h3->text().trimmed();
    outbound->h4 = ui->h4->text().trimmed();
    outbound->i1 = ui->i1->text().trimmed();
    outbound->i2 = ui->i2->text().trimmed();
    outbound->i3 = ui->i3->text().trimmed();
    outbound->i4 = ui->i4->text().trimmed();
    outbound->i5 = ui->i5->text().trimmed();
    outbound->header_protection_key = ui->header_protection_key->text().trimmed();
    outbound->content_padding_addition = ui->content_padding_addition->text().trimmed();
    outbound->rekey_after_time = ui->rekey_after_time->text().trimmed();
    outbound->rekey_timeout = ui->rekey_timeout->text().trimmed();
    outbound->reject_after_time = ui->reject_after_time->text().trimmed();
    outbound->keepalive_timeout = ui->keepalive_timeout->text().trimmed();
    outbound->max_handshake_attempts = ui->max_handshake_attempts->text().trimmed();
    outbound->random_trailers = ui->random_trailers->isChecked();
    outbound->disable_cookies = ui->disable_cookies->isChecked();

    QDialog::accept();
}
