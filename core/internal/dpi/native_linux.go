//go:build !android

package dpi

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	engineProgram = "nfqws2"
	engineReady   = "initializing raw sockets"
	// Packets the engine makes itself carry this bit and are not given to it again.
	engineMark = 0x40000000
)

var engineCapabilities = []uintptr{unix.CAP_NET_ADMIN, unix.CAP_NET_RAW}

func checkPrivilege() error {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return err
	}
	for _, capability := range engineCapabilities {
		if data[0].Effective&(1<<capability) == 0 {
			return errors.New("the zapret2 engine needs Rawline to run with administrator rights; or switch the packet engine off in the profile")
		}
	}
	return nil
}

// protectedFolder: /run and /tmp often refuse programs.
func protectedFolder(string) (string, error) { return os.MkdirTemp("/var/tmp", runPrefix) }

func engineCommand(folder string, args []string) *exec.Cmd {
	command := plainCommand(folder, args)
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Geteuid() != 0 {
		command.SysProcAttr.AmbientCaps = engineCapabilities
	}
	return command
}

func attachChild(*exec.Cmd) {}

func reusePort(network, _ string, raw syscall.RawConn) error {
	return onSocket(raw, func(fd uintptr) error {
		if len(network) < 3 || network[:3] != "tcp" {
			return nil
		}
		return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	})
}

func portTaken(err error) bool {
	return errors.Is(err, unix.EADDRINUSE) || errors.Is(err, unix.EADDRNOTAVAIL)
}

type queueTable struct {
	name string
}

func (q queueTable) Close() error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	conn.DelTable(&nftables.Table{Name: q.name, Family: nftables.TableFamilyINet})
	return conn.Flush()
}

// openCapture gives the engine the packets of this profile's ports through a queue of its own. A queue nobody reads is
// passed by, so a dead engine leaves the connections working, only without the tricks.
func (n *nativeEngine) openCapture() ([]string, io.Closer, error) {
	queue := n.first
	table := &nftables.Table{Name: fmt.Sprintf("rawline_dpi_%d", n.first), Family: nftables.TableFamilyINet}
	stale, err := nftables.New()
	if err != nil {
		return nil, nil, err
	}
	stale.DelTable(table)
	_ = stale.Flush() // left by a core that was killed
	conn, err := nftables.New()
	if err != nil {
		return nil, nil, err
	}
	conn.AddTable(table)
	accept := nftables.ChainPolicyAccept
	chain := func(name string, hook *nftables.ChainHook, priority nftables.ChainPriority) *nftables.Chain {
		return conn.AddChain(&nftables.Chain{Name: name, Table: table, Type: nftables.ChainTypeFilter, Hooknum: hook, Priority: nftables.ChainPriorityRef(priority), Policy: &accept})
	}
	out := chain("out", nftables.ChainHookPostrouting, 101)
	in := chain("in", nftables.ChainHookPrerouting, 0)
	made := chain("made", nftables.ChainHookOutput, -401)
	unmarked := func(op expr.CmpOp) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(engineMark), Xor: make([]byte, 4)},
			&expr.Cmp{Op: op, Register: 1, Data: make([]byte, 4)},
		}
	}
	port := func(protocol byte, offset uint32) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2},
			&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: binaryutil.BigEndian.PutUint16(n.first)},
			&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: binaryutil.BigEndian.PutUint16(n.first + portsEach - 1)},
		}
	}
	// Only the beginning of a flow is interesting, and the packets that end one.
	beginning := func(direction uint32) []expr.Any {
		return []expr.Any{
			&expr.Ct{Key: expr.CtKeyPKTS, Register: 1, Direction: direction},
			&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: binaryutil.NativeEndian.PutUint64(20)},
		}
	}
	ending := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x05}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0}},
	}
	send := []expr.Any{&expr.Queue{Num: queue, Total: 1, Flag: expr.QueueFlagBypass}}
	rule := func(chain *nftables.Chain, parts ...[]expr.Any) {
		var exprs []expr.Any
		for _, part := range parts {
			exprs = append(exprs, part...)
		}
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: exprs})
	}
	for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		rule(out, unmarked(expr.CmpOpEq), port(protocol, 0), beginning(0), send)
		rule(in, port(protocol, 2), beginning(1), send)
	}
	rule(out, unmarked(expr.CmpOpEq), port(unix.IPPROTO_TCP, 0), ending, send)
	rule(in, port(unix.IPPROTO_TCP, 2), ending, send)
	rule(made, unmarked(expr.CmpOpNeq), []expr.Any{&expr.Notrack{}})
	if err = conn.Flush(); err != nil {
		return nil, nil, fmt.Errorf("nftables: %w", err)
	}
	args := []string{"--qnum=" + strconv.Itoa(int(queue)), fmt.Sprintf("--fwmark=0x%x", engineMark)}
	if os.Geteuid() == 0 {
		args = append(args, "--uid=0:0")
	} else {
		args = append(args, fmt.Sprintf("--uid=%d:%d", os.Getuid(), os.Getgid()))
	}
	return args, queueTable{table.Name}, nil
}
