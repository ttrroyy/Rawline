package dpi

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf16"
)

// The guide to both languages of strategies. The apps' editors ask it for everything: which tricks there are, what their
// parameters mean, what may come at the cursor. So a strategy is written the same way on every system.

// Kinds of a parameter, for the field that edits it.
const (
	kindText   = "text"
	kindNumber = "number"
	kindFlag   = "flag"   // given without a value
	kindChoice = "choice" // one of Values
	kindList   = "list"   // several of Values, by comma
	kindPlace  = "place"  // a position in the data
	kindPlaces = "places"
	kindBlob   = "blob" // a name of ready data, or 0x…
)

type words struct{ ru, en string }

func (w words) in(l language) string { return pick(l, w.ru, w.en) }

type parameter struct {
	id, kind string
	title    words
	values   []string
	example  string
}

func (p parameter) sample() string {
	if p.example == "" && len(p.values) > 0 {
		return p.values[0]
	}
	return p.example
}

type trick struct {
	id      string
	tcp     bool
	udp     bool
	title   words
	about   words
	params  []parameter
	fooling bool // the fakes can be spoiled for the server
	sending bool // repeats and the like
	pieces  bool // packets can be cut by IP
	example string
	basic   bool // what a beginner needs; the rest is offered apart
}

var (
	optional      = parameter{id: "optional", kind: kindFlag, title: words{"Пропустить, если данных нет", "Skip when the data is absent"}}
	noDrop        = parameter{id: "nodrop", kind: kindFlag, title: words{"Отправить и исходный пакет", "Send the original packet too"}}
	overlap       = parameter{id: "seqovl", kind: kindNumber, title: words{"Наложение: столько байт перед началом", "Overlap: bytes put before the beginning"}, example: "681"}
	overlapPlace  = parameter{id: "seqovl", kind: kindPlace, title: overlap.title, example: "1"}
	overlapData   = parameter{id: "seqovl_pattern", kind: kindBlob, title: words{"Чем заполнить наложение", "What the overlap is filled with"}}
	otherData     = parameter{id: "blob", kind: kindBlob, title: words{"Отправить эти данные вместо исходных", "Send this data instead of the original"}}
	fakeData      = parameter{id: "blob", kind: kindBlob, title: words{"Данные ложного пакета", "Data of the fake"}, example: "fake_default_tls"}
	helloChanges  = parameter{id: "tls_mod", kind: kindList, title: words{"Изменить ложное приветствие TLS", "Change the fake TLS hello"}, values: []string{"rnd", "rndsni", "dupsid", "padencap", "sni=www.google.com"}}
	direction     = parameter{id: "dir", kind: kindChoice, title: words{"Направление пакетов", "Direction of the packets"}, values: []string{"out", "in", "any"}}
	windowSize    = parameter{id: "wsize", kind: kindNumber, title: words{"Размер окна", "Window size"}, example: "1"}
	windowScale   = parameter{id: "scale", kind: kindNumber, title: words{"Множитель окна", "Window scale"}, example: "6"}
	windowCutoff  = parameter{id: "forced_cutoff", kind: kindList, title: words{"Прекратить после таких данных", "Stop after this data"}, values: payloadNames}
	splitPlaces   = parameter{id: "pos", kind: kindPlaces, title: words{"Где резать", "Where to cut"}, example: "1,midsld"}
	splitPlace    = parameter{id: "pos", kind: kindPlace, title: words{"Где резать", "Where to cut"}, example: "midsld"}
	fillFakes     = parameter{id: "pattern", kind: kindBlob, title: words{"Чем заполнить ложные части", "What the fake parts are filled with"}}
	strategyIndex = parameter{id: "strategy", kind: kindNumber, title: words{"Номер в переборе (для circular)", "Number in the rotation (for circular)"}}
)

func noFake(n string) parameter {
	return parameter{id: "nofake" + n, kind: kindFlag, title: words{"Без ложной части " + n, "Without fake part " + n}}
}

var payloadNames = []string{"all", "unknown", "empty", "known", "http_req", "http_reply", "tls_client_hello", "tls_server_hello", "dtls_client_hello",
	"dtls_server_hello", "quic_initial", "wireguard_initiation", "wireguard_response", "wireguard_cookie", "wireguard_keepalive", "wireguard_data", "dht",
	"discord_ip_discovery", "stun", "xmpp_stream", "xmpp_starttls", "xmpp_proceed", "xmpp_features", "dns_query", "dns_response", "mtproto_initial", "bt_handshake", "utp_bt_handshake"}

var protocolNames = []string{"all", "unknown", "known", "http", "tls", "dtls", "quic", "wireguard", "dht", "discord", "stun", "xmpp", "dns", "mtproto", "bt", "utp_bt"}

var placeNames = []string{"host", "endhost", "sld", "midsld", "endsld", "method", "extlen", "sniext"}

var standardBlobs = []string{"fake_default_tls", "fake_default_http", "fake_default_quic"}

var foolingParams = []parameter{
	{id: "ip_ttl", kind: kindNumber, title: words{"Сколько узлов проходит (TTL)", "How many hops it lives (TTL)"}, example: "5"},
	{id: "ip6_ttl", kind: kindNumber, title: words{"То же для IPv6", "The same for IPv6"}, example: "5"},
	{id: "ip_autottl", kind: kindText, title: words{"TTL по расстоянию до сервера", "TTL by the distance to the server"}, example: "-1,3-20"},
	{id: "ip6_autottl", kind: kindText, title: words{"То же для IPv6", "The same for IPv6"}, example: "-1,3-20"},
	{id: "tcp_ts", kind: kindNumber, title: words{"Сдвиг метки времени TCP", "Shift of the TCP timestamp"}, example: "-600000"},
	{id: "tcp_md5", kind: kindFlag, title: words{"Подпись MD5", "MD5 signature"}},
	{id: "badsum", kind: kindFlag, title: words{"Неверная контрольная сумма", "Wrong checksum"}},
	{id: "tcp_seq", kind: kindNumber, title: words{"Сдвиг номера данных (seq)", "Shift of the sequence number"}, example: "-10000"},
	{id: "tcp_ack", kind: kindNumber, title: words{"Сдвиг номера ответа (ack)", "Shift of the acknowledgement"}, example: "-66000"},
	{id: "tcp_ts_up", kind: kindFlag, title: words{"Метку времени поставить первой", "Put the timestamp first"}},
	{id: "tcp_nop_del", kind: kindFlag, title: words{"Убрать пустые опции TCP", "Remove empty TCP options"}},
	{id: "tcp_flags_set", kind: kindList, title: words{"Поставить флаги TCP", "Set TCP flags"}, values: tcpFlags},
	{id: "tcp_flags_unset", kind: kindList, title: words{"Снять флаги TCP", "Clear TCP flags"}, values: tcpFlags},
	{id: "ip6_hopbyhop", kind: kindFlag, title: words{"IPv6: заголовок hop-by-hop", "IPv6: hop-by-hop header"}},
	{id: "ip6_hopbyhop2", kind: kindFlag, title: words{"IPv6: второй hop-by-hop", "IPv6: second hop-by-hop"}},
	{id: "ip6_destopt", kind: kindFlag, title: words{"IPv6: заголовок destination", "IPv6: destination header"}},
	{id: "ip6_destopt2", kind: kindFlag, title: words{"IPv6: второй destination", "IPv6: second destination"}},
	{id: "ip6_routing", kind: kindFlag, title: words{"IPv6: заголовок routing", "IPv6: routing header"}},
	{id: "ip6_ah", kind: kindFlag, title: words{"IPv6: заголовок AH", "IPv6: AH header"}},
}

var tcpFlags = []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}

var sendingParams = []parameter{
	{id: "repeats", kind: kindNumber, title: words{"Сколько раз отправить", "How many times to send"}, example: "6"},
	{id: "ip_id", kind: kindChoice, title: words{"Номер пакета IP (ip_id)", "IP packet number (ip_id)"}, values: []string{"seq", "rnd", "zero", "none"}},
	{id: "ip_id_conn", kind: kindFlag, title: words{"Считать ip_id на всё соединение", "Count ip_id over the whole connection"}},
}

var piecesParams = []parameter{
	{id: "ipfrag", kind: kindFlag, title: words{"Разрезать пакет по IP", "Cut the packet by IP"}},
	{id: "ipfrag_disorder", kind: kindFlag, title: words{"Части IP не по порядку", "IP parts out of order"}},
	{id: "ipfrag_pos_tcp", kind: kindNumber, title: words{"Место разреза TCP (кратно 8)", "Cut of TCP (a multiple of 8)"}, example: "32"},
	{id: "ipfrag_pos_udp", kind: kindNumber, title: words{"Место разреза UDP (кратно 8)", "Cut of UDP (a multiple of 8)"}, example: "8"},
}

var tricks = []trick{
	{id: "fake", basic: true, tcp: true, udp: true, title: words{"Ложный пакет", "Fake packet"}, fooling: true, sending: true, pieces: true,
		about:  words{"Перед настоящими данными уходит ложный пакет. Фильтр видит его, а сервер должен отбросить, поэтому задайте и то, чем он испорчен.", "A fake goes ahead of the real data. The filter sees it and the server has to drop it, so also set what spoils it."},
		params: []parameter{fakeData, helloChanges, optional}, example: "fake:blob=fake_default_tls:tcp_ts=-600000:repeats=6"},
	{id: "multisplit", basic: true, tcp: true, title: words{"Разрезать данные", "Split the data"}, fooling: true, sending: true, pieces: true,
		about:  words{"Запрос уходит несколькими частями по порядку.", "The request goes in several parts, in order."},
		params: []parameter{splitPlaces, overlap, overlapData, otherData, optional, noDrop}, example: "multisplit:pos=1,midsld"},
	{id: "multidisorder", basic: true, tcp: true, title: words{"Разрезать и поменять порядок", "Split out of order"}, fooling: true, sending: true, pieces: true,
		about:  words{"Части уходят от последней к первой.", "The parts go from the last to the first."},
		params: []parameter{splitPlaces, overlapPlace, overlapData, otherData, optional, noDrop}, example: "multidisorder:pos=1,midsld"},
	{id: "multidisorder_legacy", tcp: true, title: words{"То же в порядке первого zapret", "The same in the order of the first zapret"}, fooling: true, sending: true, pieces: true,
		about:  words{"Как «Разрезать и поменять порядок», но порядок частей как в первом zapret.", "Like “Split out of order”, with the parts ordered as in the first zapret."},
		params: []parameter{splitPlaces, overlapPlace, overlapData, optional}, example: "multidisorder_legacy:pos=1,midsld"},
	{id: "fakedsplit", basic: true, tcp: true, title: words{"Разрезать с ложными частями", "Split with fake parts"}, fooling: true, sending: true,
		about:  words{"Вокруг каждой части уходят ложные.", "Fakes go around each part."},
		params: []parameter{splitPlace, fillFakes, overlap, overlapData, noFake("1"), noFake("2"), noFake("3"), noFake("4"), otherData, optional, noDrop}, example: "fakedsplit:pos=midsld:tcp_ts=-600000"},
	{id: "fakeddisorder", tcp: true, title: words{"Ложные части не по порядку", "Fake parts out of order"}, fooling: true, sending: true,
		about:  words{"Как «Разрезать с ложными частями», но в обратном порядке.", "Like “Split with fake parts”, in reverse order."},
		params: []parameter{splitPlace, fillFakes, overlap, overlapData, noFake("1"), noFake("2"), noFake("3"), noFake("4"), otherData, optional, noDrop}, example: "fakeddisorder:pos=midsld:tcp_ts=-600000"},
	{id: "hostfakesplit", basic: true, tcp: true, title: words{"Ложное имя сайта между частями", "Fake site name between the parts"}, fooling: true, sending: true,
		about: words{"Запрос режется вокруг имени сайта, до и после имени уходит ложное.", "The request is cut around the site's name, a fake name goes before and after it."},
		params: []parameter{{id: "host", kind: kindText, title: words{"Какое имя показать", "Which name to show"}, example: "www.google.com"},
			{id: "midhost", kind: kindPlace, title: words{"Разрезать и само имя", "Cut the name too"}, example: "midsld"},
			{id: "disorder_after", kind: kindPlace, title: words{"Остаток не по порядку, разрез здесь", "The rest out of order, cut here"}, example: "-1"},
			noFake("1"), noFake("2"), otherData, optional, noDrop}, example: "hostfakesplit:host=www.google.com:tcp_ts=-600000"},
	{id: "tcpseg", tcp: true, title: words{"Отправить часть данных", "Send a part of the data"}, fooling: true, sending: true, pieces: true,
		about:  words{"Уходит только отрезок между двумя местами.", "Only the piece between two places goes."},
		params: []parameter{{id: "pos", kind: kindPlaces, title: words{"От и до", "From and to"}, example: "0,-1"}, overlap, overlapData, otherData, optional}, example: "tcpseg:pos=0,-1:seqovl=1"},
	{id: "oob", tcp: true, title: words{"Вставить срочный байт", "Insert an urgent byte"}, fooling: true, sending: true, pieces: true,
		about: words{"В начало вставляется байт, который сервер пропускает. Нужен фильтр «Какие данные: все».", "A byte the server skips is put in. Needs the data filter “all”."},
		params: []parameter{{id: "char", kind: kindText, title: words{"Какой символ", "Which character"}, example: "a"},
			{id: "byte", kind: kindNumber, title: words{"Какой байт", "Which byte"}, example: "0"},
			{id: "urp", kind: kindPlace, title: words{"Где срочный байт", "Where the urgent byte is"}, example: "b"}}, example: "oob"},
	{id: "syndata", tcp: true, title: words{"Данные в первом пакете (SYN)", "Data in the first packet (SYN)"}, fooling: true, sending: true, pieces: true,
		about:  words{"Ложные данные уходят ещё до соединения.", "Fake data goes before the connection is made."},
		params: []parameter{fakeData, helloChanges}, example: "syndata:blob=fake_default_tls"},
	{id: "rst", tcp: true, title: words{"Ложный сброс", "Fake reset"}, fooling: true, sending: true, pieces: true,
		about:  words{"Фильтр думает, что соединение закрыто. Обязательно испортите пакет для сервера.", "The filter thinks the connection is closed. Be sure to spoil the packet for the server."},
		params: []parameter{{id: "rstack", kind: kindFlag, title: words{"RST вместе с ACK", "RST with ACK"}}}, example: "rst:ip_ttl=5"},
	{id: "synack", tcp: true, title: words{"Ложный SYN,ACK", "Fake SYN,ACK"}, sending: true, pieces: true,
		about: words{"Перед соединением уходит ложный ответ сервера.", "A fake answer of the server goes before the connection."}, example: "synack"},
	{id: "synack_split", tcp: true, title: words{"Разделить SYN,ACK", "Split SYN,ACK"}, sending: true, pieces: true,
		about:  words{"Для серверов: ответ на соединение делится на два пакета.", "For servers: the answer to a connection is split in two."},
		params: []parameter{{id: "mode", kind: kindChoice, title: words{"Как", "How"}, values: []string{"syn", "synack", "acksyn"}}}, example: "synack_split"},
	{id: "wsize", tcp: true, title: words{"Уменьшить окно сервера", "Smaller window for the server"},
		about: words{"Меняет размер окна в ответе на соединение.", "Changes the window in the answer to a connection."}, params: []parameter{windowSize, windowScale}, example: "wsize:wsize=1:scale=6"},
	{id: "wssize", tcp: true, title: words{"Уменьшить окно клиента", "Smaller client window"},
		about: words{"Сервер отвечает мелкими частями, и фильтр не видит его ответ целиком. Замедляет соединение.", "The server answers in small parts, so the filter does not see its answer whole. Slows the connection."}, params: []parameter{windowSize, windowScale, windowCutoff}, example: "wssize:wsize=1:scale=6"},
	{id: "wssize_fixer", tcp: true, title: words{"Уменьшить окно и вернуть", "Smaller window, then back"},
		about:  words{"Как «Уменьшить окно клиента», но потом скорость возвращается.", "Like “Smaller client window”, but the speed comes back."},
		params: []parameter{windowSize, windowScale, windowCutoff, {id: "cutoff", kind: kindText, title: words{"Когда вернуть", "When to put it back"}, example: "s5000"}}, example: "wssize_fixer:wsize=1:scale=6"},
	{id: "wssize_first_retry", tcp: true, title: words{"Маленькое окно при повторе", "Small window on a retry"},
		about: words{"Приём Flowseal для видео YouTube.", "Flowseal's trick for YouTube videos."}, example: "wssize_first_retry"},
	{id: "http_hostcase", basic: true, tcp: true, title: words{"Изменить слово Host", "Change the word Host"},
		about: words{"Для сайтов без HTTPS.", "For sites without HTTPS."}, params: []parameter{{id: "spell", kind: kindText, title: words{"Как написать (4 буквы)", "How to spell it (4 letters)"}, example: "hoSt"}}, example: "http_hostcase"},
	{id: "http_domcase", tcp: true, title: words{"Изменить буквы в имени сайта", "Change the letters of the site name"}, about: words{"Для сайтов без HTTPS.", "For sites without HTTPS."}, example: "http_domcase"},
	{id: "http_methodeol", tcp: true, title: words{"Перенос строки перед запросом", "Line break before the request"}, about: words{"Для сайтов без HTTPS. Ставьте последним.", "For sites without HTTPS. Put it last."}, example: "http_methodeol"},
	{id: "http_unixeol", tcp: true, title: words{"Переносы строк как в Unix", "Line breaks as in Unix"}, about: words{"Для сайтов без HTTPS.", "For sites without HTTPS."}, example: "http_unixeol"},
	{id: "tls_client_hello_clone", tcp: true, title: words{"Копия приветствия TLS", "Copy of the TLS hello"},
		about: words{"Делает из настоящего приветствия ложные данные с другим именем. Дальше их берёт «Ложный пакет».", "Makes fake data with another name out of the real hello. A later “Fake packet” takes it."},
		params: []parameter{{id: "blob", kind: kindText, title: words{"Как назвать данные", "What to call the data"}, example: "copy"},
			{id: "fallback", kind: kindBlob, title: words{"Взять это, если не вышло", "Take this when it fails"}},
			{id: "sni_del", kind: kindFlag, title: words{"Убрать имена", "Remove the names"}},
			{id: "sni_del_ext", kind: kindFlag, title: words{"Убрать поле имени", "Remove the name field"}},
			{id: "sni_first", kind: kindText, title: words{"Добавить имя первым", "Add a name first"}, example: "www.google.com"},
			{id: "sni_last", kind: kindText, title: words{"Добавить имя последним", "Add a name last"}, example: "www.google.com"},
			{id: "sni_snt", kind: kindNumber, title: words{"Тип прежних имён", "Type of the old names"}},
			{id: "sni_snt_new", kind: kindNumber, title: words{"Тип новых имён", "Type of the new names"}}}, example: "tls_client_hello_clone:blob=copy:sni_del:sni_first=www.google.com"},
	{id: "udplen", basic: true, udp: true, title: words{"Изменить длину UDP", "Change the UDP length"},
		about: words{"Добавляет или убирает байты в конце пакета. Сервер должен это терпеть.", "Adds or removes bytes at the end of a packet. The server has to put up with it."},
		params: []parameter{{id: "increment", kind: kindNumber, title: words{"На сколько байт", "By how many bytes"}, example: "2"},
			{id: "min", kind: kindNumber, title: words{"Не трогать короче", "Leave shorter ones"}}, {id: "max", kind: kindNumber, title: words{"Не трогать длиннее", "Leave longer ones"}},
			{id: "pattern", kind: kindBlob, title: words{"Чем заполнить", "What to fill with"}}, {id: "pattern_offset", kind: kindNumber, title: words{"С какого места", "From which place"}}}, example: "udplen:increment=2"},
	{id: "quic_upgrade", basic: true, udp: true, title: words{"Другая версия QUIC", "Another QUIC version"},
		about: words{"Приём Flowseal: первый пакет QUIC уходит с версией, которую фильтр не разбирает.", "Flowseal's trick: the first QUIC packet goes with a version the filter does not read."}, example: "quic_upgrade"},
	{id: "dht_dn", udp: true, title: words{"Изменить DHT торрентов", "Change torrents' DHT"}, about: words{"Меняет начало сообщений DHT.", "Changes the beginning of DHT messages."},
		params: []parameter{{id: "dn", kind: kindNumber, title: words{"Начало", "Beginning"}, example: "3"}}, example: "dht_dn"},
	{id: "send", tcp: true, udp: true, title: words{"Отправить копию", "Send a copy"}, fooling: true, sending: true, pieces: true,
		about: words{"Уходит ещё один такой же пакет.", "One more of the same packet goes."}, params: []parameter{{id: "delay", kind: kindNumber, title: words{"С задержкой, мс", "With a delay, ms"}}}, example: "send:repeats=2"},
	{id: "pktmod", tcp: true, udp: true, title: words{"Изменить сам пакет", "Change the packet itself"}, fooling: true,
		about: words{"Меняет настоящий пакет, а не копию.", "Changes the real packet, not a copy."}, example: "pktmod:ip_ttl=64"},
	{id: "drop", tcp: true, udp: true, title: words{"Не отправлять исходный пакет", "Drop the original packet"}, about: words{"Ставьте после приёмов, которые отправили данные сами.", "Put it after tricks that have sent the data themselves."}, example: "drop"},
	{id: "circular", tcp: true, udp: true, title: words{"Перебирать приёмы самому", "Rotate the tricks"},
		about: words{"Ставится первым. Приёмы ниже получают номера strategy=1, 2, 3…, и при сбоях берётся следующий номер.", "Goes first. The tricks below are numbered strategy=1, 2, 3…, and after failures the next number is taken."},
		params: []parameter{{id: "fails", kind: kindNumber, title: words{"После скольких сбоев", "After how many failures"}, example: "3"},
			{id: "time", kind: kindNumber, title: words{"За сколько секунд", "Within how many seconds"}, example: "60"},
			{id: "retrans", kind: kindNumber, title: words{"Повторов пакета до сбоя", "Repeats of a packet to a failure"}, example: "3"},
			{id: "udp_out", kind: kindNumber, title: words{"UDP: отправлено пакетов", "UDP: packets sent"}, example: "4"}, {id: "udp_in", kind: kindNumber, title: words{"UDP: получено не больше", "UDP: received at most"}, example: "1"},
			{id: "reset", kind: kindFlag, title: words{"Сразу обрывать зависшее", "Break a stuck connection at once"}}}, example: "circular:fails=3:time=60"},
	{id: "pass", tcp: true, udp: true, title: words{"Ничего не делать", "Do nothing"}, example: "pass"},
}

// The options of a part: which traffic it is for.
var partOptions = []parameter{
	{id: "name", kind: kindText, title: words{"Название части", "Name of the part"}},
	{id: "filter-tcp", kind: kindText, title: words{"Порты TCP", "TCP ports"}, values: []string{"80,443", "443", "443,2053,2083,2087,2096,8443", "1024-65535", "*"}, example: "80,443"},
	{id: "filter-udp", kind: kindText, title: words{"Порты UDP", "UDP ports"}, values: []string{"443", "19294-19344,50000-50100", "1024-65535", "*"}, example: "443"},
	{id: "filter-l7", kind: kindList, title: words{"Протоколы", "Protocols"}, values: protocolNames},
	{id: "payload", kind: kindList, title: words{"Какие данные", "Which data"}, values: payloadNames},
	{id: "hostlist-domains", kind: kindText, title: words{"Только эти сайты", "Only these sites"}, example: "youtube.com,discord.com"},
	{id: "hostlist-exclude-domains", kind: kindText, title: words{"Кроме этих сайтов", "Except these sites"}},
	{id: "hostlist", kind: kindText, title: words{"Список сайтов", "List of sites"}},
	{id: "hostlist-exclude", kind: kindText, title: words{"Список исключений", "List of exceptions"}},
	{id: "ipset", kind: kindText, title: words{"Список адресов", "List of addresses"}},
	{id: "ipset-exclude", kind: kindText, title: words{"Список адресов-исключений", "List of excepted addresses"}},
	{id: "ipset-ip", kind: kindText, title: words{"Только эти адреса", "Only these addresses"}, example: "203.0.113.0/24"},
	{id: "ipset-exclude-ip", kind: kindText, title: words{"Кроме этих адресов", "Except these addresses"}},
	{id: "filter-l3", kind: kindList, title: words{"Версия IP", "IP version"}, values: []string{"ipv4", "ipv6"}},
	{id: "out-range", kind: kindText, title: words{"Какие исходящие пакеты", "Which outgoing packets"}, values: []string{"a", "-d1", "-n2", "-d10", "-s10000"}, example: "-d10"},
	{id: "in-range", kind: kindText, title: words{"Какие входящие пакеты", "Which incoming packets"}, values: []string{"x", "a", "-s5556", "-s34228"}, example: "-s5556"},
}

// Those the window for a part shows; the rest is for the text.
var partFields = []string{"name", "filter-tcp", "filter-udp", "filter-l7", "payload", "hostlist-domains", "hostlist-exclude-domains", "ipset-ip", "out-range"}

var otherOptions = []parameter{
	{id: "new", kind: kindFlag, title: words{"Начать новую часть", "Begin a new part"}},
	{id: "lua-desync", kind: kindText, title: words{"Приём", "Trick"}},
	{id: "blob", kind: kindText, title: words{"Свои данные: имя:0x…", "Own data: name:0x…"}, example: "mine:0x00000000"},
	{id: "template", kind: kindText, title: words{"Сделать часть шаблоном", "Make the part a template"}},
	{id: "import", kind: kindText, title: words{"Взять шаблон", "Take a template"}},
	{id: "skip", kind: kindFlag, title: words{"Не использовать часть", "Do not use the part"}},
}

// Ready parts for the kinds of traffic people ask for.
var readyParts = []struct {
	title words
	text  string
}{
	{words{"Сайты (HTTPS и HTTP)", "Sites (HTTPS and HTTP)"}, "--name=Sites --filter-tcp=80,443 --payload=tls_client_hello,http_req --lua-desync=multidisorder:pos=1,midsld"},
	{words{"QUIC (YouTube и другие, UDP 443)", "QUIC (YouTube and others, UDP 443)"}, "--name=QUIC --filter-udp=443 --filter-l7=quic --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=6"},
	{words{"Отключить QUIC (сайты откроются по обычному HTTPS)", "Switch QUIC off (sites open over ordinary HTTPS)"}, "--name=No-QUIC --filter-udp=443 --filter-l7=quic --payload=quic_initial --lua-desync=drop"},
	{words{"Голос Discord (UDP)", "Discord voice (UDP)"}, "--name=Voice --filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=6"},
	{words{"Звонки (STUN)", "Calls (STUN)"}, "--name=Calls --filter-udp=* --filter-l7=stun --payload=stun --lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=6"},
	{words{"Игры: UDP", "Games: UDP"}, "--name=Games-UDP --filter-udp=1024-65535 --payload=all --out-range=-d2 --lua-desync=fake:blob=fake_default_quic:repeats=6"},
	{words{"Игры: TCP", "Games: TCP"}, "--name=Games-TCP --filter-tcp=1024-65535 --payload=all --out-range=-d2 --lua-desync=multisplit:pos=1"},
	{words{"WireGuard (UDP)", "WireGuard (UDP)"}, "--name=WireGuard --filter-udp=* --filter-l7=wireguard --payload=wireguard_initiation --lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=4"},
	{words{"Торренты (DHT)", "Torrents (DHT)"}, "--name=DHT --filter-udp=* --filter-l7=dht --payload=dht --lua-desync=dht_dn"},
	{words{"Telegram (TCP)", "Telegram (TCP)"}, "--name=Telegram --filter-tcp=80,443,5222 --filter-l7=mtproto --payload=mtproto_initial --lua-desync=multisplit:pos=1"},
	{words{"Пустая часть", "Empty part"}, "--filter-tcp=443 --payload=tls_client_hello"},
}

// The options of ByeDPI: each is a trick with one value.
type byeTrick struct {
	letter byte
	param  parameter
}

var byeGuide = []byeTrick{
	{'s', parameter{kind: kindPlace, example: "1+s"}}, {'d', parameter{kind: kindPlace, example: "1+s"}},
	{'o', parameter{kind: kindPlace, example: "1+s"}}, {'q', parameter{kind: kindPlace, example: "1+s"}},
	{'f', parameter{kind: kindPlace, example: "-1"}}, {'r', parameter{kind: kindPlace, example: "1+s"}},
	{'t', parameter{kind: kindNumber, example: "5"}}, {'S', parameter{kind: kindFlag}},
	{'n', parameter{kind: kindText, example: "www.google.com", values: []string{"www.google.com", "{sni}"}}}, {'Q', parameter{kind: kindList, values: []string{"rand", "orig", "msize=517"}}},
	{'O', parameter{kind: kindPlace, example: "0"}}, {'l', parameter{kind: kindText, example: ":data"}},
	{'e', parameter{kind: kindText, example: "a"}}, {'M', parameter{kind: kindList, values: []string{"hcsmix", "dcsmix", "rmspace"}}},
	{'m', parameter{kind: kindNumber, example: "1"}}, {'a', parameter{kind: kindNumber, example: "1"}},
	{'Y', parameter{kind: kindFlag}}, {'A', parameter{kind: kindList, values: []string{"torst", "redirect", "ssl_err", "connect", "none"}}},
	{'K', parameter{kind: kindList, values: []string{"tls", "http", "udp", "ipv4"}}}, {'H', parameter{kind: kindText, example: ":youtube.com"}},
	{'j', parameter{kind: kindText, example: ":203.0.113.0/24"}}, {'V', parameter{kind: kindText, example: "443"}},
	{'R', parameter{kind: kindText, example: "1-3"}}, {'T', parameter{kind: kindNumber, example: "3"}},
	{'X', parameter{kind: kindFlag}}, {'U', parameter{kind: kindFlag}},
	{'L', parameter{kind: kindList, values: []string{"sort", "no-post"}}}, {'u', parameter{kind: kindNumber, example: "3600"}},
	{'B', parameter{kind: kindNumber, example: "1"}}, {'W', parameter{kind: kindNumber, example: "1"}},
}

type apiParameter struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Title   string    `json:"title"`
	Values  []apiItem `json:"values,omitempty"`
	Example string    `json:"example,omitempty"`
	More    bool      `json:"more,omitempty"` // rarely needed: under "more"
}

type apiTrick struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	About   string `json:"about,omitempty"`
	TCP     bool   `json:"tcp,omitempty"`
	UDP     bool   `json:"udp,omitempty"`
	Example string `json:"example"`
	// The example for a part that is only for UDP, where the trick needs other data there.
	ExampleUDP string         `json:"example_udp,omitempty"`
	Params     []apiParameter `json:"params,omitempty"`
	More       bool           `json:"more,omitempty"` // for those who know what it is
}

func valueItems(values []string, russian language) []apiItem {
	items := make([]apiItem, 0, len(values))
	for _, value := range values {
		items = append(items, apiItem{ID: value, Title: valueTitle(value, russian)})
	}
	return items
}

type apiGuide struct {
	Tricks []apiTrick     `json:"tricks"`
	Parts  []apiItem      `json:"parts"`            // ready ones to add
	Fields []apiParameter `json:"fields,omitempty"` // of a part
}

func (p parameter) view(russian language, more bool, blobs []string) apiParameter {
	values := p.values
	switch p.kind {
	case kindBlob:
		values = blobs
	case kindPlace, kindPlaces:
		if len(values) == 0 {
			values = append([]string{"1", "2", "-1"}, placeNames...)
		}
	}
	return apiParameter{ID: p.id, Kind: p.kind, Title: p.title.in(russian), Values: valueItems(values, russian), Example: p.example, More: more}
}

func (t trick) parameters() (own, more []parameter) {
	own = t.params
	if t.fooling {
		own, more = append(slices.Clone(own), foolingParams[:8]...), append(more, foolingParams[8:]...)
	}
	if t.sending {
		own, more = append(slices.Clone(own), sendingParams[0]), append(more, sendingParams[1:]...)
	}
	if t.pieces {
		more = append(more, piecesParams...)
	}
	if t.id != "circular" {
		more = append(more, direction, strategyIndex)
	}
	return own, more
}

func blobNames(source files, strategy *zapretStrategy) []string {
	out := slices.Clone(standardBlobs)
	for name := range source.blobs() {
		out = append(out, name)
	}
	if strategy != nil {
		for name := range strategy.blobs {
			out = append(out, name)
		}
		for name := range strategy.files {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func guide(source files, engine string, russian language) (*apiGuide, error) {
	out := &apiGuide{}
	switch engine {
	case EngineZapret:
		blobs := blobNames(source, nil)
		for _, t := range tricks {
			view := apiTrick{ID: t.id, Title: t.title.in(russian), About: t.about.in(russian), TCP: t.tcp, UDP: t.udp, Example: t.example, More: !t.basic}
			if t.id == "fake" {
				view.ExampleUDP = "fake:blob=fake_default_quic:repeats=6"
			}
			own, more := t.parameters()
			for _, p := range own {
				view.Params = append(view.Params, p.view(russian, false, blobs))
			}
			for _, p := range more {
				view.Params = append(view.Params, p.view(russian, true, blobs))
			}
			out.Tricks = append(out.Tricks, view)
		}
		for _, part := range readyParts {
			out.Parts = append(out.Parts, apiItem{ID: part.text, Title: part.title.in(russian), Detail: part.text})
		}
		for _, name := range partFields {
			out.Fields = append(out.Fields, partOptions[slices.IndexFunc(partOptions, func(p parameter) bool { return p.id == name })].view(russian, false, nil))
		}
	case EngineByeDPI:
		for _, entry := range offeredByeGuide() {
			p := entry.param
			p.id, p.title = "value", words{"Значение", "Value"}
			if p.kind == kindPlace {
				p.values = byePlaces("1")
			}
			letter := "-" + string(entry.letter)
			view := apiTrick{ID: letter, Title: byeTitle(entry.letter, russian), TCP: entry.letter != 'a', UDP: entry.letter == 'a', Example: letter + p.sample(), More: !strings.ContainsRune("sdofraMnt", rune(entry.letter))}
			if p.kind != kindFlag {
				view.Params = []apiParameter{p.view(russian, false, nil)}
			}
			if entry.letter == 'A' {
				view.Title = pick(russian, "Следующая группа, если не помогло", "Next group when it did not help")
				view.Example = "-At,r,s"
			}
			out.Tricks = append(out.Tricks, view)
		}
		for _, part := range []struct {
			title words
			text  string
		}{{words{"Если соединение оборвали или оно молчит", "When the connection is cut or silent"}, "-At,r,s -d1+s"}, {words{"Только QUIC и другой UDP", "Only QUIC and other UDP"}, "-An -Ku -a3"}} {
			out.Parts = append(out.Parts, apiItem{ID: part.text, Title: part.title.in(russian), Detail: part.text})
		}
	default:
		return nil, errors.New("unknown engine: " + engine)
	}
	return out, nil
}

type apiCompletion struct {
	From  int       `json:"from"` // what the choice replaces, in UTF-16 units
	To    int       `json:"to"`
	Items []apiItem `json:"items"` // ID is the text to put in
}

const completionLimit = 60

// complete says what may stand at the cursor.
func complete(source files, engine, strategy string, cursor int, russian language) apiCompletion {
	units := utf16.Encode([]rune(strategy))
	cursor = max(0, min(cursor, len(units)))
	at := cursor
	for at > 0 && !strings.ContainsRune(" \t\r\n", rune(units[at-1])) {
		at--
	}
	word := string(utf16.Decode(units[at:cursor]))
	out := apiCompletion{To: cursor, Items: []apiItem{}}
	// offer puts the values that hold what is typed after the last separator.
	offer := func(typed string, items []apiItem) {
		out.From = cursor - len(utf16.Encode([]rune(typed)))
		lower := strings.ToLower(typed)
		for pass := range 2 {
			for _, item := range items {
				begins := strings.HasPrefix(strings.ToLower(item.ID), lower)
				holds := strings.Contains(strings.ToLower(item.ID), lower) || strings.Contains(strings.ToLower(item.Title), lower)
				if item.ID != typed && begins == (pass == 0) && holds && len(out.Items) < completionLimit {
					out.Items = append(out.Items, item)
				}
			}
		}
	}
	plain := func(values []string) []apiItem { return valueItems(values, russian) }
	last := func(text, separators string) string { return text[strings.LastIndexAny(text, separators)+1:] }
	value := func(p parameter, typed string, blobs []string) {
		switch p.kind {
		case kindList:
			offer(last(typed, ","), plain(p.values))
		case kindPlace, kindPlaces:
			offer(last(typed, ","), plain(append([]string{"1", "2", "-1"}, placeNames...)))
		case kindBlob:
			offer(typed, plain(blobs))
		default:
			values := p.values
			if len(values) == 0 && p.example != "" {
				values = []string{p.example}
			}
			offer(typed, plain(values))
		}
	}
	if engine == EngineByeDPI {
		if len(word) < 2 {
			var items []apiItem
			for _, entry := range offeredByeGuide() {
				title := byeTitle(entry.letter, russian)
				if entry.letter == 'A' {
					title = pick(russian, "Следующая группа, если не помогло", "Next group when it did not help")
				}
				items = append(items, apiItem{ID: "-" + string(entry.letter) + entry.param.sample(), Title: title})
			}
			offer(word, items)
			return out
		}
		for _, entry := range offeredByeGuide() {
			if word[0] != '-' || word[1] != entry.letter {
				continue
			}
			typed := word[2:]
			switch {
			case entry.param.kind == kindPlace && !strings.Contains(typed, "+"):
				number := typed
				if number == "" {
					number = "1"
				}
				offer(typed, plain(byePlaces(number)))
			case entry.param.kind != kindPlace && entry.param.kind != kindFlag:
				value(entry.param, typed, nil)
			}
		}
		return out
	}
	name, typed, given := strings.Cut(word, "=")
	if !given {
		var items []apiItem
		for _, t := range tricks {
			items = append(items, apiItem{ID: "--lua-desync=" + t.example, Title: t.title.in(russian), Detail: t.about.in(russian)})
		}
		for _, options := range [][]parameter{partOptions, otherOptions} {
			for _, p := range options {
				text := "--" + p.id
				if p.kind != kindFlag {
					text += "="
				}
				items = append(items, apiItem{ID: text, Title: p.title.in(russian)})
			}
		}
		// The filters first while nothing says otherwise.
		if !strings.Contains("--lua-desync", word) || len(word) < 3 {
			slices.SortStableFunc(items, func(a, b apiItem) int {
				return pickInt(strings.HasPrefix(a.ID, "--lua-desync=")) - pickInt(strings.HasPrefix(b.ID, "--lua-desync="))
			})
		}
		offer(word, items)
		return out
	}
	args, _ := splitArgs(batCommand(strategy))
	known, _ := readZapret(args)
	switch name {
	case "--lua-desync":
		function, rest, more := strings.Cut(typed, ":")
		if !more {
			var items []apiItem
			for _, t := range tricks {
				items = append(items, apiItem{ID: t.example, Title: t.title.in(russian), Detail: t.about.in(russian)})
			}
			offer(typed, items)
			return out
		}
		i := slices.IndexFunc(tricks, func(t trick) bool { return t.id == function })
		if i < 0 {
			return out
		}
		own, extra := tricks[i].parameters()
		all := append(own, extra...)
		argument := last(rest, ":")
		key, content, hasValue := strings.Cut(argument, "=")
		if !hasValue {
			var items []apiItem
			for _, p := range all {
				if slices.ContainsFunc(strings.Split(rest, ":"), func(had string) bool { return had != argument && strings.HasPrefix(had+"=", p.id+"=") }) {
					continue
				}
				text := p.id
				if p.kind != kindFlag {
					text += "="
				}
				items = append(items, apiItem{ID: text, Title: p.title.in(russian)})
			}
			offer(argument, items)
			return out
		}
		for _, p := range all {
			if p.id == key {
				value(p, content, blobNames(source, known))
			}
		}
	case "--hostlist", "--hostlist-exclude", "--ipset", "--ipset-exclude":
		var names []string
		for _, list := range source.names("lists") {
			if strings.HasSuffix(list, ".txt") && strings.HasPrefix(list, "ipset") == strings.HasPrefix(name, "--ipset") {
				names = append(names, list)
			}
		}
		offer(typed, plain(names))
	case "--import":
		var names []string
		if known != nil {
			for _, profile := range known.profiles {
				if profile.template {
					names = append(names, profile.name)
				}
			}
		}
		offer(typed, plain(names))
	default:
		for _, options := range [][]parameter{partOptions, otherOptions} {
			for _, p := range options {
				if "--"+p.id == name {
					value(p, typed, nil)
				}
			}
		}
	}
	return out
}

// offeredByeGuide leaves out what this system has no means for.
func offeredByeGuide() []byeTrick {
	missing := ""
	if !linuxTricks {
		missing += "SY"
	}
	if !decoysSupported {
		missing += "fnlOQ"
	}
	return slices.DeleteFunc(slices.Clone(byeGuide), func(entry byeTrick) bool { return strings.IndexByte(missing, entry.letter) >= 0 })
}

func byePlaces(number string) []string {
	return []string{number, number + "+s", number + "+sm", number + "+se", number + "+h", number + "+nm", number + "+nr", "-1"}
}

func pickInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

var valueTitles = map[string]words{
	"host": {"начало имени сайта", "start of the site name"}, "endhost": {"конец имени сайта", "end of the site name"},
	"sld": {"начало домена (example в www.example.com)", "start of the domain (example in www.example.com)"}, "midsld": {"середина домена", "middle of the domain"},
	"endsld": {"конец домена", "end of the domain"}, "method": {"начало запроса HTTP", "start of the HTTP request"}, "extlen": {"длина полей TLS", "length of the TLS extensions"}, "sniext": {"поле имени TLS", "the TLS name field"},
	"-1": {"перед последним байтом", "before the last byte"}, "1": {"после первого байта", "after the first byte"}, "2": {"после второго байта", "after the second byte"},
	"tls_client_hello": {"приветствие TLS (HTTPS)", "TLS hello (HTTPS)"}, "http_req": {"запрос HTTP", "HTTP request"}, "quic_initial": {"первый пакет QUIC", "first QUIC packet"},
	"discord_ip_discovery": {"голос Discord", "Discord voice"}, "stun": {"звонки", "calls"}, "mtproto_initial": {"начало Telegram", "start of Telegram"}, "wireguard_initiation": {"начало WireGuard", "start of WireGuard"},
	"bt_handshake": {"торренты", "torrents"}, "utp_bt_handshake": {"торренты по UDP", "torrents over UDP"}, "dht": {"торренты, DHT", "torrents, DHT"},
	"all": {"любые", "any"}, "known": {"любые известные", "any known"}, "unknown": {"неизвестные", "unknown"}, "empty": {"пустые", "empty"},
	"rnd": {"случайное", "random"}, "rndsni": {"случайное имя сайта", "random site name"}, "dupsid": {"номер сеанса как у настоящего", "the real session number"}, "padencap": {"спрятать настоящее внутри", "hide the real one inside"},
	"zero": {"ноль", "zero"}, "seq": {"по порядку", "in order"}, "none": {"не менять", "leave"},
	"out": {"исходящие", "outgoing"}, "in": {"входящие", "incoming"}, "any": {"любые", "any"},
	"torst": {"соединение оборвано или молчит", "the connection is cut or silent"}, "redirect": {"подменили страницу", "the page was replaced"}, "ssl_err": {"не ответ TLS", "not a TLS answer"}, "connect": {"не соединилось", "did not connect"},
	"rand": {"случайные байты", "random bytes"}, "orig": {"из настоящего приветствия", "out of the real hello"}, "tls": {"HTTPS", "HTTPS"}, "udp": {"UDP и QUIC", "UDP and QUIC"},
	"hcsmix": {"hOsT вместо Host", "hOsT instead of Host"}, "dcsmix": {"буквы имени сайта вперемешку", "mixed letters of the name"}, "rmspace": {"без пробела", "without the space"},
	"sort": {"начинать с удачных", "begin with the successful ones"}, "no-post": {"не повторять отправленное", "do not send again"},
	"fake_default_tls": {"обычное приветствие TLS", "ordinary TLS hello"}, "fake_default_http": {"обычный запрос HTTP", "ordinary HTTP request"}, "fake_default_quic": {"обычный пакет QUIC", "ordinary QUIC packet"},
}

func valueTitle(value string, russian language) string {
	if title, known := valueTitles[value]; known {
		return title.in(russian)
	}
	number, flag, flagged := strings.Cut(value, "+")
	if flagged {
		title := map[string]words{"s": {"от начала имени сайта", "from the start of the site name"}, "sm": {"от середины имени сайта", "from the middle of the site name"},
			"se": {"от конца имени сайта", "from the end of the site name"}, "h": {"от имени сайта HTTP", "from the HTTP site name"}, "nm": {"от середины данных", "from the middle of the data"}, "nr": {"в случайном месте", "at a random place"}}[flag]
		return number + " " + title.in(russian)
	}
	return ""
}
