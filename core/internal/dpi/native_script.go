package dpi

import (
	"fmt"
	"strings"
)

// rootScript sets up the queue for Android's shell of root, runs the engine and cleans up when either the engine or the
// shell's input ends, so also when the app was killed.
func rootScript(folder string, first uint16, args []string) string {
	quote := func(text string) string { return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'" }
	var command strings.Builder
	command.WriteString("./nfqws2")
	for _, arg := range args {
		command.WriteString(" " + quote(arg))
	}
	ports := fmt.Sprintf("%d:%d", first, first+portsEach-1)
	// A kernel without connbytes gets every packet of the ports: slower, but the same for the filter.
	// All of it is one function: the shell has read the script to its end before something else waits on the same input.
	return strings.NewReplacer("@DIR@", quote(folder), "@PORTS@", ports, "@QUEUE@", fmt.Sprint(first), "@CHAIN@", fmt.Sprintf("rawline_dpi_%d", first),
		"@MARK@", "0x40000000/0x40000000", "@COMMAND@", command.String()).Replace(`run() {
cd @DIR@ || exit 1
exec 3<&0
clean() {
	for t in iptables ip6tables; do
		$t -w -t mangle -D POSTROUTING -j @CHAIN@_o; $t -w -t mangle -D PREROUTING -j @CHAIN@_i
		for c in o i; do $t -w -t mangle -F @CHAIN@_$c; $t -w -t mangle -X @CHAIN@_$c; done
	done >/dev/null 2>&1
}
clean
for t in iptables ip6tables; do
	$t -w -t mangle -N @CHAIN@_o; $t -w -t mangle -N @CHAIN@_i
	for p in tcp udp; do
		q="-j NFQUEUE --queue-num @QUEUE@ --queue-bypass"
		b="-m connbytes --connbytes-mode packets --connbytes 1:20"
		$t -w -t mangle -A @CHAIN@_o -p $p --sport @PORTS@ -m mark ! --mark @MARK@ $b --connbytes-dir original $q 2>/dev/null ||
			$t -w -t mangle -A @CHAIN@_o -p $p --sport @PORTS@ -m mark ! --mark @MARK@ $q || { [ $t = iptables ] && bad=1; }
		$t -w -t mangle -A @CHAIN@_i -p $p --dport @PORTS@ $b --connbytes-dir reply $q 2>/dev/null ||
			$t -w -t mangle -A @CHAIN@_i -p $p --dport @PORTS@ $q || { [ $t = iptables ] && bad=1; }
	done
	$t -w -t mangle -A @CHAIN@_o -p tcp --sport @PORTS@ -m mark ! --mark @MARK@ --tcp-flags FIN,RST NONE -j RETURN 2>/dev/null
	$t -w -t mangle -A @CHAIN@_o -p tcp --sport @PORTS@ -m mark ! --mark @MARK@ $q
	$t -w -t mangle -A POSTROUTING -j @CHAIN@_o; $t -w -t mangle -A PREROUTING -j @CHAIN@_i
done
if [ -n "$bad" ]; then echo "this kernel has no packet queue"; clean; exit 1; fi
chmod 700 ./nfqws2
@COMMAND@ 2>&1 &
engine=$!
{ cat <&3 >/dev/null; kill $engine; } &
watch=$!
wait $engine
clean
kill $watch 2>/dev/null
}
run
exit 1
`)
}
