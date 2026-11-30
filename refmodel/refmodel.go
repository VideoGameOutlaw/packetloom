// Package refmodel is an executable specification of the byte-stream contract
// of TCP. It is deliberately naive: a receiver is a map from sequence numbers
// to bytes, and a wire monitor checks every segment both ends emit.
package refmodel

import (
	"fmt"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Receiver is a reference receiver. It knows nothing of buffers or timers.
type Receiver struct {
	next  uint32
	have  map[uint32]byte
	data  []byte
	edge  uint32
	finAt uint32
	fin   bool
	done  bool
}

// NewReceiver starts at the first data byte with the given right window edge.
func NewReceiver(next, edge uint32) *Receiver {
	return &Receiver{next: next, edge: edge, have: map[uint32]byte{}}
}

// SetEdge records a newly advertised right window edge.
func (r *Receiver) SetEdge(e uint32) {
	if int32(e-r.edge) > 0 {
		r.edge = e
	}
}

// Segment offers a segment that passed the acceptability test.
func (r *Receiver) Segment(seq uint32, data []byte, fin bool) {
	end := seq + uint32(len(data))
	if fin && !r.fin && int32(end-r.edge) <= 0 {
		r.fin, r.finAt = true, end
		for q := range r.have { // a stream has nothing after its end
			if int32(q-end) >= 0 {
				delete(r.have, q)
			}
		}
	}
	for i, b := range data {
		q := seq + uint32(i)
		if int32(q-r.next) < 0 || int32(q-r.edge) >= 0 || r.fin && int32(q-r.finAt) >= 0 {
			continue
		}
		if _, ok := r.have[q]; !ok {
			r.have[q] = b
		}
	}
	for {
		b, ok := r.have[r.next]
		if !ok {
			break
		}
		delete(r.have, r.next)
		r.data = append(r.data, b)
		r.next++
	}
	if r.fin && !r.done && r.next == r.finAt {
		r.next++
		r.done = true
	}
}

// Next is the acknowledgment number a correct receiver sends.
func (r *Receiver) Next() uint32 { return r.next }

// Data is the stream delivered so far.
func (r *Receiver) Data() []byte { return r.data }

// Holds reports whether a byte above Next is buffered.
func (r *Receiver) Holds(q uint32) bool { _, ok := r.have[q]; return ok }

// Pending is the number of buffered out-of-order bytes.
func (r *Receiver) Pending() int { return len(r.have) }

// Done reports that the FIN was consumed.
func (r *Receiver) Done() bool { return r.done }

// Monitor watches both directions of a connection, at the points where
// segments leave the endpoints, and reports the first broken invariant.
type Monitor struct {
	side [2]side
	err  error
	// Segments is the number checked.
	Segments int
}

type side struct {
	isn     uint32
	synSeen bool
	sent    uint32 // highest sequence number sent, exclusive
	acked   uint32
	hasAck  bool
	scale   uint8
	wsOffer bool
	tsOffer bool
	edge    uint32
	hasEdge bool
	bytes   map[uint32]byte
	fin     bool
	finSeq  uint32
}

// Err is the first violation.
func (m *Monitor) Err() error { return m.err }

func (m *Monitor) fail(format string, a ...any) {
	if m.err == nil {
		m.err = fmt.Errorf(format, a...)
	}
}

// Sent observes a segment emitted by side i (0 or 1).
func (m *Monitor) Sent(i int, s *wire.TCP) {
	m.Segments++
	me, peer := &m.side[i], &m.side[1-i]
	if me.bytes == nil {
		me.bytes = map[uint32]byte{}
	}
	if s.Has(wire.RST) {
		return
	}
	end := s.Seq + s.Len()
	if s.Has(wire.SYN) {
		if me.synSeen && s.Seq != me.isn {
			m.fail("side %d changed its initial sequence number", i)
		}
		if !me.synSeen {
			me.synSeen, me.isn, me.sent = true, s.Seq, end
			me.wsOffer = s.Opt.HasWS
			me.scale = s.Opt.WS
		}
	}
	if !me.synSeen {
		m.fail("side %d sent %v before SYN", i, s)
		return
	}
	scaled := me.wsOffer && peer.wsOffer && !s.Has(wire.SYN)

	// Data must stay inside the window the peer advertised, retransmitted
	// bytes must not change, and nothing may follow FIN.
	seq := s.Seq
	if s.Has(wire.SYN) {
		seq++
	}
	for k, b := range s.Payload {
		q := seq + uint32(k)
		if old, ok := me.bytes[q]; ok && old != b {
			m.fail("side %d retransmitted different data at %d", i, q)
		}
		me.bytes[q] = b
		if me.fin && int32(q-me.finSeq) >= 0 {
			m.fail("side %d sent data after FIN", i)
		}
	}
	if s.Has(wire.FIN) {
		fs := seq + uint32(len(s.Payload))
		if me.fin && fs != me.finSeq {
			m.fail("side %d moved its FIN", i)
		}
		me.fin, me.finSeq = true, fs
	}
	if len(s.Payload) > 0 && peer.hasEdge && int32(seq+uint32(len(s.Payload))-peer.edge) > 0 {
		m.fail("side %d sent past the window: %v edge %d", i, s, peer.edge)
	}
	if int32(end-me.sent) > 0 {
		if s.Len() > 0 && s.Seq != me.sent && int32(s.Seq-me.sent) > 0 {
			m.fail("side %d left a gap: seq %d, sent %d", i, s.Seq, me.sent)
		}
		me.sent = end
	}

	if !s.Has(wire.ACK) {
		return
	}
	if !peer.synSeen {
		m.fail("side %d acknowledged a peer that has not spoken", i)
		return
	}
	if int32(s.Ack-peer.sent) > 0 {
		m.fail("side %d acknowledged unsent data: ack %d, sent %d", i, s.Ack, peer.sent)
	}
	if me.hasAck && int32(s.Ack-me.acked) < 0 {
		m.fail("side %d moved its ACK backwards: %d to %d", i, me.acked, s.Ack)
	}
	me.acked, me.hasAck = s.Ack, true
	wnd, slack := uint32(s.Wnd), uint32(0)
	if scaled {
		wnd <<= me.scale
		slack = 1<<me.scale - 1 // RFC 7323 section 2.4 permits rounding
	}
	edge := s.Ack + wnd
	if me.hasEdge && int32(edge+slack-me.edge) < 0 {
		m.fail("side %d shrank its window: edge %d to %d", i, me.edge, edge)
	}
	if !me.hasEdge || int32(edge-me.edge) > 0 {
		me.edge, me.hasEdge = edge, true
	}
	for k, r := range s.Opt.SACK {
		if int32(r.End-r.Start) <= 0 || int32(r.End-peer.sent) > 0 {
			m.fail("side %d sent an impossible SACK block %v", i, r)
		}
		if k > 0 && int32(r.Start-s.Ack) < 0 {
			m.fail("side %d sent an old SACK block %v beyond the first", i, r)
		}
	}
}
