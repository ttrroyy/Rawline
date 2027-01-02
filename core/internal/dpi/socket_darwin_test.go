package dpi

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A fake packet of -f needs bytes that change after they were sent, so that what is sent again is the truth. Linux and
// Windows send pages of a file or of memory as they are; Apple's sendfile, the only such call an app has there, copies
// them first. Should this test ever fail, -f has become possible on macOS and iOS.
func TestAppleCopiesWhatItSends(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.(*net.TCPConn).SetReadBuffer(4096)
	_ = client.(*net.TCPConn).SetWriteBuffer(2 << 20)
	// More than the other side takes unread: what follows waits in the system's buffer.
	queue := make([]byte, 1<<20)
	if _, err = client.Write(queue); err != nil {
		t.Fatal(err)
	}
	const size = 16384
	fake, truth := bytes.Repeat([]byte{'f'}, size), bytes.Repeat([]byte{'t'}, size)
	file, err := os.OpenFile(filepath.Join(t.TempDir(), "page"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err = file.Write(fake); err != nil {
		t.Fatal(err)
	}
	page, err := unix.Mmap(int(file.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(page)
	raw, err := client.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var offset int64
	sent := 0
	if err = raw.Write(func(fd uintptr) bool {
		var n int
		n, err = unix.Sendfile(int(fd), int(file.Fd()), &offset, size-sent)
		sent += n
		offset = int64(sent)
		return sent == size || err != unix.EAGAIN
	}); err != nil || sent != size {
		t.Fatalf("sendfile: %d bytes, %v", sent, err)
	}
	copy(page, truth)
	if _, err = io.CopyN(io.Discard, server, int64(len(queue))); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, size)
	if _, err = io.ReadFull(server, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, fake) {
		t.Errorf("the system sent %d changed bytes: fake packets can be made here", bytes.Count(got, []byte{'t'}))
	}
}
