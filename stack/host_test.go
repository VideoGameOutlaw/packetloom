package stack

import (
	"net/netip"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

// wired joins two hosts with a perfect wire and runs them to a given time.
type wired struct {
	h   [2]*Host
	now Time
	log []wire.TCP
	big int
}

func pair() *wired {
	w := &wired{now: time.Second}
	for i := range w.h {
		w.h[i] = New("h", uint64(i))
		w.h[i].AddIface(wire.MAC{2, 5: byte(i + 1)}, 1500, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 24),
			netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 15: byte(i + 1)}), 64))
	}
	return w
}

func (w *wired) run(d time.Duration) {
	end := w.now + d
	type item struct {
		to int
		f  []byte
	}
	var q []item
	put := func(from int, out []Out) {
		for _, o := range out {
			w.big = max(w.big, len(o.Frame)-14)
			if p, err := wire.ParseIPv4(o.Frame[14:]); err == nil && p.Proto == wire.ProtoTCP {
				s, _ := wire.ParseTCP(p.Src, p.Dst, p.Payload)
				w.log = append(w.log, s)
			}
			q = append(q, item{1 - from, o.Frame})
		}
	}
	for w.now <= end {
		for i, h := range w.h {
			put(i, h.Step(w.now, 0, nil))
		}
		for len(q) > 0 {
			x := q[0]
			q = q[1:]
			w.now += 100 * time.Microsecond
			put(x.to, w.h[x.to].Step(w.now, 0, x.f))
		}
		next := end + 1
		for _, h := range w.h {
			if t, ok := h.NextTimer(); ok {
				next = min(next, t)
			}
		}
		w.now = max(next, w.now+1)
	}
}

// TestTimeWaitReuse: the server closes first and sits in TIME-WAIT; the same
// four-tuple connects again with a newer timestamp and must be accepted
// (RFC 6191), while an older SYN must not be.
func TestTimeWaitReuse(t *testing.T) {
	w := pair()
	a, b := w.h[0], w.h[1]
	b.Listen(80, tcp.Config{}, 4, false)
	dst := netip.MustParseAddrPort("10.0.0.2:80")
	c1 := a.Dial(w.now, dst)
	w.run(time.Second)
	s1 := b.Accept(80)
	s1.Close(w.now)
	w.run(time.Second)
	c1.Close(w.now)
	w.run(time.Second)
	if s1.State() != tcp.TimeWait || c1.State() != tcp.Closed {
		t.Fatalf("server %v, client %v", s1.State(), c1.State())
	}
	first := w.log[0]
	old := wire.TCP{Flags: wire.SYN, Opt: wire.TCPOptions{HasTS: true, TSval: first.Opt.TSval - 1}}
	if s1.CanReuse(&old) {
		t.Error("an old SYN may not replace TIME-WAIT")
	}
	a.nextPort--
	c2 := a.Dial(w.now, dst)
	syn := c2.Output()[0]
	if syn.Src != first.Src || syn.Opt.TSval <= first.Opt.TSval || int32(syn.Seq-first.Seq) <= 0 {
		t.Fatalf("second SYN %v, first %v: clocks must move forward on one tuple", &syn, &first)
	}
	out := wire.Ethernet{Dst: b.If[0].MAC, Src: a.If[0].MAC, Type: wire.EtherIPv4, Payload: wire.IPv4{TTL: 64, Proto: wire.ProtoTCP,
		Src: a.Addr(), Dst: b.Addr(), Payload: syn.Marshal(a.Addr(), b.Addr())}.Marshal()}
	reply := b.Step(w.now, 0, out.Marshal())
	if len(reply) != 1 {
		t.Fatalf("%d replies", len(reply))
	}
	p, _ := wire.ParseIPv4(reply[0].Frame[14:])
	r, _ := wire.ParseTCP(p.Src, p.Dst, p.Payload)
	if r.Flags != wire.SYN|wire.ACK || r.Ack != syn.Seq+1 {
		t.Fatalf("answer %v", &r)
	}
	if s1.State() != tcp.Closed {
		t.Errorf("old connection is %v", s1.State())
	}
}

// TestOneListenerServesBothFamilies checks that each family gets the segment
// size its own header leaves room for.
func TestOneListenerServesBothFamilies(t *testing.T) {
	w := pair()
	w.h[1].Listen(80, tcp.Config{}, 4, false)
	for _, d := range []string{"10.0.0.2:80", "[fd00::2]:80"} {
		c := w.h[0].Dial(w.now, netip.MustParseAddrPort(d))
		w.run(time.Second)
		s := w.h[1].Accept(80)
		w.big = 0
		s.Write(w.now, make([]byte, 50000))
		w.run(5 * time.Second)
		if c.Readable() != 50000 || w.big != 1500 || w.h[1].Stats.FragsSent != 0 {
			t.Errorf("%s: %d bytes, largest packet %d, %d fragments", d, c.Readable(), w.big, w.h[1].Stats.FragsSent)
		}
	}
}

func TestReassembly(t *testing.T) {
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i)
	}
	r := reassembly{total: -1}
	for _, c := range [][2]int{{64, 100}, {0, 32}, {0, 32}, {32, 64}} { // out of order, with a duplicate
		got, bad := r.add(c[0], data[c[0]:c[1]], c[1] < 100, true)
		if bad {
			t.Fatal("rejected")
		}
		if (got != nil) != (c[0] == 32) || got != nil && string(got) != string(data) {
			t.Fatalf("after %v: %v", c, got)
		}
	}
	r = reassembly{total: -1}
	r.add(0, data[:32], true, true)
	if _, bad := r.add(24, data[24:56], true, true); !bad {
		t.Error("IPv6 overlap accepted (RFC 5722)")
	}
	if _, bad := (&reassembly{total: -1}).add(65528, data[:16], false, false); !bad {
		t.Error("oversized packet accepted")
	}
}
