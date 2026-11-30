package refmodel

import (
	"bytes"
	"flag"
	"math/rand/v2"
	"testing"

	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

var seqs = flag.Int("seqs", 1_000_000, "randomised segment sequences for the receiver model")

// TestReceiverAgainstModel feeds random segments, overlapping, duplicated,
// reordered and out of window, to a connection and to the reference receiver,
// and requires identical streams, ACK numbers and SACK knowledge.
func TestReceiverAgainstModel(t *testing.T) {
	n := *seqs
	if testing.Short() {
		n /= 20
	}
	total := 0
	for i := range n {
		total += oneReceiver(t, uint64(i))
		if t.Failed() {
			t.Fatalf("seed %d", i)
		}
	}
	t.Logf("%d sequences, %d segments", n, total)
}

func oneReceiver(t *testing.T, seed uint64) int {
	r := rand.New(rand.NewPCG(seed, 1))
	isn, peer := r.Uint32(), r.Uint32()
	if seed%4 == 0 {
		peer = ^uint32(0) - uint32(r.IntN(40)) // wrap inside the test
	}
	buf := 16 + r.IntN(120)
	c := tcp.NewClient(tcp.Config{ISS: isn, RcvBuf: buf, MSS: 100, NoTimestamps: r.IntN(2) == 0}, 1)
	c.Output()
	syn := wire.TCP{Seq: peer, Ack: isn + 1, Flags: wire.SYN | wire.ACK, Wnd: 1000, Opt: wire.TCPOptions{MSS: 100, SACKOK: true}}
	c.Step(2, &syn)
	first := c.Output()
	ack := first[len(first)-1]
	m := NewReceiver(peer+1, ack.Ack+uint32(ack.Wnd))
	// The peer's stream: byte value depends only on position, except that a
	// hostile peer occasionally sends conflicting copies.
	at := func(q uint32) byte { return byte(q*167 + q>>8) }
	finAt := peer + 1 + uint32(r.IntN(3*buf))
	var got []byte
	tmp := make([]byte, 64)
	now := tcp.Time(3)
	steps := 4 + r.IntN(12)
	for range steps {
		now += tcp.Time(r.IntN(50_000_000))
		if r.IntN(4) == 0 {
			k := c.Read(now, tmp[:1+r.IntN(len(tmp))])
			got = append(got, tmp[:k]...)
		} else {
			seq := m.Next() + uint32(r.IntN(buf+20)-10)
			if r.IntN(3) == 0 {
				seq = m.Next()
			}
			data := make([]byte, r.IntN(40))
			for k := range data {
				data[k] = at(seq + uint32(k))
				if r.IntN(400) == 0 {
					data[k] ^= 1
				}
			}
			fl := uint8(wire.ACK)
			end := seq + uint32(len(data))
			if int32(end-finAt) >= 0 && int32(seq-finAt) <= 0 && r.IntN(2) == 0 {
				data = data[:finAt-seq]
				fl |= wire.FIN
			}
			s := wire.TCP{Seq: seq, Ack: isn + 1, Flags: fl, Wnd: 1000, Payload: data}
			if acceptable(&s, m.next, m.edge) {
				m.Segment(seq, data, s.Has(wire.FIN))
			}
			c.Step(now, &s)
		}
		c.Step(now, nil)
		for _, o := range c.Output() {
			if o.Has(wire.RST) {
				t.Errorf("unexpected reset")
			}
			if o.Ack != m.Next() {
				t.Errorf("ack %d, model %d", o.Ack, m.Next())
			}
			if int32(o.Ack+uint32(o.Wnd)-m.edge) < 0 {
				t.Errorf("window shrank: %d < %d", o.Ack+uint32(o.Wnd), m.edge)
			}
			m.SetEdge(o.Ack + uint32(o.Wnd))
			for k, b := range o.Opt.SACK {
				if int32(b.Start-o.Ack) < 0 {
					if k > 0 {
						t.Errorf("stale SACK block %d", k)
					}
					continue // D-SACK
				}
				for q := b.Start; q != b.End; q++ {
					if !m.Holds(q) {
						t.Errorf("SACKed byte %d is not held", q-peer)
					}
				}
			}
			if m.Pending() > 0 && len(o.Opt.SACK) == 0 {
				t.Errorf("model holds %d bytes but no SACK", m.Pending())
			}
		}
		if inf := c.Info(); inf.RcvNxt != m.Next() {
			t.Errorf("rcv.nxt %d, model %d", inf.RcvNxt, m.Next())
		}
		if t.Failed() {
			return steps
		}
	}
	for c.Readable() > 0 {
		k := c.Read(now, tmp)
		got = append(got, tmp[:k]...)
	}
	if !bytes.Equal(got, m.Data()) {
		t.Errorf("stream differs: %d bytes, model %d", len(got), len(m.Data()))
	}
	if m.Done() != c.EOF() {
		t.Errorf("EOF %v, model %v", c.EOF(), m.Done())
	}
	return steps
}

// acceptable is the RFC 9293 table, restated independently.
func acceptable(s *wire.TCP, next, edge uint32) bool {
	wnd, n := edge-next, s.Len()
	in := func(q uint32) bool { return q-next < wnd }
	if n == 0 {
		if wnd == 0 {
			return s.Seq == next
		}
		return in(s.Seq)
	}
	return wnd > 0 && (in(s.Seq) || in(s.Seq+n-1))
}
