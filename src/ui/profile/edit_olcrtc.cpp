#include "include/global/RuText.h"
#include "include/ui/profile/edit_olcrtc.h"
#include "include/configs/outbounds/olcrtc.h"
#include <QFormLayout>
#include <QLabel>
EditOLCRTC::EditOLCRTC(QWidget *parent) : QWidget(parent) {
    auto *form = new QFormLayout(this);
    provider = new QComboBox(this); provider->addItem("Jitsi", "jitsi"); provider->addItem(RuText("Телемост"), "telemost"); provider->addItem("WB Stream", "wbstream");
    provider->addItem("VK Calls", "vkcalls"); provider->addItem("VK Teams", "vkteams"); provider->addItem("MTS Link", "mtslink");
    provider->addItem("DION", "dion"); provider->addItem("SaluteJazz", "salutejazz"); provider->addItem("MAX", "max"); provider->addItem("Kontur Talk", "ktalk"); provider->addItem("Bitrix24", "bitrix24");
    transport = new QComboBox(this); for (const auto *t : {"datachannel","vp8channel","seichannel","videochannel"}) transport->addItem(t,t);
    room = new QLineEdit(this); room->setPlaceholderText("https://meet.example.org/room");
    key = new QLineEdit(this); key->setEchoMode(QLineEdit::Normal);
    token = new QLineEdit(this); token->setEchoMode(QLineEdit::Normal);
    dns = new QLineEdit("8.8.8.8:53",this); channel = new QLineEdit(this); device = new QLineEdit(this);
    form->addRow(RuText("Сервис"),provider); form->addRow(RuText("Транспорт"),transport);
    form->addRow(RuText("Комната / ссылка"),room); form->addRow(RuText("Ключ (64 HEX)"),key);
    form->addRow(RuText("Токен сервиса"),token); form->addRow(RuText("Канал комнаты"),channel);
    form->addRow("DNS",dns); form->addRow(RuText("Идентификатор устройства"),device);
    const auto add = [&](const QString &id, const QString &label, int min, int max, int value) {
        auto *spin = new QSpinBox(this); spin->setRange(min,max); spin->setValue(value); numbers[id]=spin;
        auto *text = new QLabel(label,this); form->addRow(text,spin); fields[id]=text;
    };
    add("vp8-fps",RuText("VP8: кадров/с"),1,120,60); add("vp8-batch",RuText("VP8: кадров в пакете"),1,64,64);
    add("fps",RuText("SEI: кадров/с"),1,120,30); add("batch",RuText("SEI: кадров в пакете"),1,64,64);
    add("frag",RuText("SEI: размер фрагмента"),1,65535,900); add("ack-ms",RuText("SEI: ожидание ACK, мс"),1,60000,2000);
    add("video-w",RuText("Видео: ширина"),1,4096,1080); add("video-h",RuText("Видео: высота"),1,4096,1080);
    add("video-fps",RuText("Видео: кадров/с"),1,120,30); add("video-qr-size",RuText("QR: размер фрагмента (0 — авто)"),0,65535,0);
    add("video-tile-module",RuText("Tile: размер модуля"),1,270,4); add("video-tile-rs",RuText("Tile: восстановление, %"),0,200,0);
    codec = new QComboBox(this); codec->addItems({"qrcode","tile"}); recovery = new QComboBox(this); recovery->addItems({"low","medium","high","highest"});
    form->addRow(RuText("Кодек видео"),codec); form->addRow(RuText("Восстановление QR"),recovery);
    note=new QLabel(this); note->setWordWrap(true); form->addRow(note);
    connect(provider,qOverload<int>(&QComboBox::currentIndexChanged),this,[this]{
        const auto p=provider->currentData().toString(), t=transport->currentData().toString();
        if (p=="salutejazz" || p=="max" || p=="ktalk" || p=="bitrix24") transport->setCurrentIndex(0);
        if (p=="vkcalls" || p=="vkteams" || p=="mtslink" || p=="dion" || (p=="telemost" && (t=="datachannel" || t=="seichannel")) || (p=="wbstream" && t=="datachannel")) transport->setCurrentIndex(1);
        updateFields();
    });
    connect(transport,qOverload<int>(&QComboBox::currentIndexChanged),this,[this]{updateFields();}); updateFields();
    // An automatic width follows the codec until the user sets one: QR 1920, tile 1080 (the bridge's defaults).
    connect(codec,&QComboBox::currentTextChanged,this,[this](const QString &next){
        if(!absent.contains("video-w")) return;
        auto *width=numbers["video-w"];
        const int previous=next=="tile" ? 1920 : 1080;
        if(width->value()==previous) width->setValue(next=="tile" ? 1080 : 1920);
    });
}
void EditOLCRTC::updateFields() {
    const auto t=transport->currentData().toString();
    for (auto it=numbers.begin();it!=numbers.end();++it) {
        const bool visible=t=="videochannel" ? it.key().startsWith("video-") : t=="vp8channel" ? it.key().startsWith("vp8-") : t=="seichannel" ? !it.key().contains('-') || it.key()=="ack-ms" : false;
        it.value()->setVisible(visible); fields[it.key()]->setVisible(visible);
    }
    codec->setEnabled(t=="videochannel"); recovery->setEnabled(t=="videochannel");
    // What the chosen service and channel carry, as the profile builds it (olcrtc::SupportsUDP).
    note->setText((Configs::olcrtc::SupportsUDP(provider->currentData().toString(),t) ? RuText("Канал передаёт TCP и UDP.")
                                                                                   : RuText("Через этот канал передаётся только TCP."))+
                  RuText(" Параметры транспорта должны совпадать с сервером."));
}
void EditOLCRTC::onStart(std::shared_ptr<Configs::Profile> profile) {
    ent=std::move(profile); const auto *o=dynamic_cast<Configs::olcrtc*>(ent->outbound.get()); if(!o)return;
    provider->setCurrentIndex(provider->findData(o->provider)); transport->setCurrentIndex(transport->findData(o->transport));
    room->setText(o->room); key->setText(o->key); token->setText(o->token); channel->setText(o->channel); dns->setText(o->dns); device->setText(o->deviceID);
    absent.clear();
    for(auto it=numbers.begin();it!=numbers.end();++it) {
        if(o->options.contains(it.key())) it.value()->setValue(o->options[it.key()].toVariant().toInt());
        else absent.insert(it.key());
    }
    for(const auto *k : {"video-codec","video-qr-recovery"}) if(!o->options.contains(k)) absent.insert(k);
    codec->setCurrentText(o->options["video-codec"].toString("qrcode")); recovery->setCurrentText(o->options["video-qr-recovery"].toString("low"));
    // The bridge's own width: 1920 for QR, 1080 for tile (script/olcrtc).
    if(absent.contains("video-w")) numbers["video-w"]->setValue(codec->currentText()=="tile" ? 1080 : 1920);
    updateFields();
}
bool EditOLCRTC::onEnd() {
    auto *o=dynamic_cast<Configs::olcrtc*>(ent->outbound.get()); if(!o)return false;
    Configs::olcrtc updated; updated.name=o->name; updated.provider=provider->currentData().toString(); updated.transport=transport->currentData().toString();
    updated.room=room->text().trimmed(); updated.key=key->text().trimmed(); updated.token=token->text().trimmed(); updated.channel=channel->text().trimmed(); updated.dns=dns->text().trimmed(); updated.deviceID=device->text().trimmed();
    for(auto it=numbers.begin();it!=numbers.end();++it) if(it.value()->isVisibleTo(this))updated.options[it.key()]=it.value()->value();
    if(updated.transport=="videochannel"){ updated.options["video-codec"]=codec->currentText(); updated.options["video-qr-recovery"]=recovery->currentText(); }
    // The link's key of the server stands for the room it came with.
    if(o->options.contains("server-key") && updated.room==o->room && updated.key==o->key) updated.options["server-key"]=o->options["server-key"];
    // An option the profile left out stays out while it holds the bridge's value, so a rename does not pin a size.
    const QMap<QString,QString> bridgeValue{{"vp8-fps","60"},{"vp8-batch","64"},{"fps","30"},{"batch","64"},{"frag","900"},{"ack-ms","2000"},
        {"video-h","1080"},{"video-fps","30"},{"video-qr-size","0"},{"video-tile-module","4"},{"video-tile-rs","0"},{"video-codec","qrcode"},{"video-qr-recovery","low"}};
    for(const auto &k : absent) {
        if(!updated.options.contains(k)) continue;
        const auto text=updated.options[k].toVariant().toString();
        // Only the bridge's own value for the chosen codec: a width the user set (1080 for QR, 1920 for tile) stays.
        const auto bridge=k=="video-w" ? QString(codec->currentText()=="tile" ? "1080" : "1920") : bridgeValue.value(k);
        if(text==bridge) updated.options.remove(k);
    }
    if(const auto error=updated.Validate();!error.isEmpty()){MessageBoxWarning("olcRTC",error);return false;}
    if(updated.deviceID.isEmpty())updated.deviceID=o->deviceID;
    return o->ParseFromJson(updated.ExportToJson());
}
