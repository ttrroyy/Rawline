package main

import (
	"encoding/binary"
	"slices"
	"sync"
	"testing"
	"time"
)

func reorderPacket(seq, ack uint32, size int, sack ...uint32) []byte {
	options := 0
	if len(sack) > 0 {
		options = 4 + 4*len(sack)
	}
	p := make([]byte, 40+options+size)
	p[0], p[8], p[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], []byte{192, 0, 2, 1, 10, 77, 0, 2, 1, 187, 156, 64})
	binary.BigEndian.PutUint32(p[24:], seq)
	binary.BigEndian.PutUint32(p[28:], ack)
	p[32], p[33] = byte((20+options)/4)<<4, 16
	if len(sack) > 0 {
		copy(p[40:], []byte{1, 1, 5, byte(2 + 4*len(sack))})
		for i, v := range sack {
			binary.BigEndian.PutUint32(p[44+4*i:], v)
		}
	}
	return p
}

type reorderSink struct {
	mu      sync.Mutex
	packets [][]byte
}

func (s *reorderSink) deliver(p []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packets = append(s.packets, slices.Clone(p))
	return nil
}

func (s *reorderSink) all() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.packets)
}

func (s *reorderSink) field(offset int) (values []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.packets {
		values = append(values, binary.BigEndian.Uint32(p[offset:]))
	}
	return values
}

func TestReorderPutsSegmentsInOrder(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	for _, seq := range []uint32{100, 400, 300, 200, 500, 200} {
		_ = r.write(reorderPacket(seq, 1, 100))
	}
	if got := sink.field(24); !slices.Equal(got, []uint32{100, 200, 300, 400, 500, 200}) {
		t.Fatalf("passed on %v", got)
	}
	if r.held != 0 {
		t.Fatalf("%d packets are still held", r.held)
	}
}

func TestReorderGivesUpOnALostSegment(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	for _, seq := range []uint32{100, 300, 400} {
		_ = r.write(reorderPacket(seq, 1, 100))
	}
	if got := sink.field(24); len(got) != 1 {
		t.Fatalf("passed on %v before the time was up", got)
	}
	time.Sleep(reorderHold + 100*time.Millisecond)
	_ = r.write(reorderPacket(500, 1, 100))
	_ = r.write(reorderPacket(200, 1, 100)) // sent again
	if got := sink.field(24); !slices.Equal(got, []uint32{100, 300, 400, 500, 200}) {
		t.Fatalf("passed on %v", got)
	}
}

func TestReorderKeepsAYoungGapToItself(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	_ = r.write(reorderPacket(1, 1000, 0))
	_ = r.write(reorderPacket(1, 1000, 0, 1200, 1300))
	_ = r.write(reorderPacket(1, 1000, 0, 1200, 1400))
	_ = r.write(reorderPacket(1, 1400, 0))
	time.Sleep(reorderHold + 100*time.Millisecond)
	if got := sink.field(28); !slices.Equal(got, []uint32{1000, 1400}) {
		t.Fatalf("acknowledgements %v", got)
	}
	for _, p := range sink.all() {
		if sackOption(p[20:]) != nil {
			t.Fatal("a gap that closed in time was reported")
		}
	}
	_ = r.write(reorderPacket(1, 1500, 0, 1700, 1800))
	_ = r.write(reorderPacket(1, 1500, 0, 1700, 1900))
	time.Sleep(reorderHold + 100*time.Millisecond)
	packets := sink.all()
	last := packets[len(packets)-1]
	if option := sackOption(last[20:]); option == nil || binary.BigEndian.Uint32(option[6:]) != 1900 {
		t.Fatal("a gap that stayed was not reported")
	}
}

// Two gaps that showed together are given up together, not one after the other.
func TestReorderCountsFromWhenTheGapShowed(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	for _, seq := range []uint32{100, 300, 500, 700} {
		_ = r.write(reorderPacket(seq, 1, 100))
	}
	time.Sleep(reorderHold + reorderHold/2)
	if got := sink.field(24); !slices.Equal(got, []uint32{100, 300, 500, 700}) {
		t.Fatalf("passed on %v", got)
	}
}

func TestReorderWaitFollowsTheDelaysSeen(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	_ = r.write(reorderPacket(100, 1, 100))
	_ = r.write(reorderPacket(300, 1, 100))
	_ = r.write(reorderPacket(200, 1, 100))
	if got := r.wait(); got != reorderHoldLeast {
		t.Fatalf("the wait is %v after a gap that closed at once", got)
	}
	// Given up and then came after all: the wait grows.
	_ = r.write(reorderPacket(500, 1, 100))
	time.Sleep(100 * time.Millisecond)
	_ = r.write(reorderPacket(400, 1, 100))
	if got := r.wait(); got < 100*time.Millisecond {
		t.Fatalf("the wait is %v after a packet 100 ms late", got)
	}
	// Far too late is a segment sent again and teaches nothing.
	r.closedAfter(time.Second)
	if got := r.wait(); got > reorderHoldMost {
		t.Fatalf("the wait is %v", got)
	}
}

func TestReorderChecksumAndOtherPackets(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	_ = r.write(reorderPacket(1, 1000, 3))
	_ = r.write(reorderPacket(4, 1000, 3, 1200, 1300))
	tcp := sink.packets[1][20:]
	sum := uint32(6) + uint32(len(tcp))
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(sink.packets[1][i:]))
	}
	for i := 0; i < len(tcp); i += 2 {
		if i+1 == len(tcp) {
			sum += uint32(tcp[i]) << 8
		} else {
			sum += uint32(binary.BigEndian.Uint16(tcp[i:]))
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	if sum != 0xffff {
		t.Fatalf("checksum is off: %x", sum)
	}
	udp := reorderPacket(1, 1, 10)
	udp[9] = 17
	_ = r.write(udp)
	_ = r.write([]byte{0x60, 1, 2})
	if len(sink.packets) != 4 {
		t.Fatal("other packets must pass at once")
	}
}

func TestReorderAcknowledgementsAfterABareSYN(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	syn := reorderPacket(1, 0, 0)
	syn[33] = 2
	_ = r.write(syn)
	for _, ack := range []uint32{3_000_000_000, 3_000_001_000, 3_000_002_000} {
		_ = r.write(reorderPacket(2, ack, 0))
	}
	if n := len(sink.all()); n != 4 {
		t.Fatalf("%d packets of 4 passed", n)
	}
}

func TestReorderDoesNotWaitForEachLoss(t *testing.T) {
	var sink reorderSink
	r := newTCPReorder(sink.deliver)
	defer r.close()
	_ = r.write(reorderPacket(1, 1000, 0))
	_ = r.write(reorderPacket(1, 1000, 0, 5000, 6000))
	time.Sleep(reorderAckHold + 60*time.Millisecond)
	if n := len(sink.all()); n != 2 {
		t.Fatalf("%d packets of 2 passed after the wait", n)
	}
	// The next hole of the same loss: its list goes on at once.
	p := reorderPacket(1, 2000, 0, 5000, 6000)
	_ = r.write(p)
	all := sink.all()
	if header, ok := tcpHeaderOf(all[len(all)-1]); len(all) != 3 || !ok || sackOption(all[2][header:]) == nil {
		t.Fatal("the list was held back again")
	}
}
