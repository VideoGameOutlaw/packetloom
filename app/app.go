// Package app holds small applications that run inside the simulator.
package app

import (
	"net/netip"

	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/tcp"
)

// Bulk sends Total bytes (or, if 0, without end) to a sink, starting at Start
// and, if Stop is set, closing then.
type Bulk struct {
	Dst         netip.AddrPort
	Start, Stop stack.Time
	Total       int64
	NewCC       func() tcp.Congestion
	ECN, Pacing bool

	Conn *tcp.Conn
	Sent int64
	Done stack.Time
}

var zeros [65536]byte

// Poll implements stack.App.
func (b *Bulk) Poll(now stack.Time, h *stack.Host) stack.Time {
	if now < b.Start {
		return b.Start
	}
	if b.Conn == nil {
		cfg := h.TCP
		h.TCP.NewCC, h.TCP.ECN, h.TCP.Pacing = b.NewCC, b.ECN, b.Pacing
		b.Conn = h.Dial(now, b.Dst)
		h.TCP = cfg
		if b.Conn == nil {
			return 0
		}
	}
	for {
		w := b.Conn.Writable()
		if b.Total > 0 {
			w = int(min(int64(w), b.Total-b.Sent))
		}
		if w <= 0 || b.Stop > 0 && now >= b.Stop {
			break
		}
		n := b.Conn.Write(now, zeros[:min(w, len(zeros))])
		if n == 0 {
			break
		}
		b.Sent += int64(n)
	}
	if b.Done == 0 && (b.Total > 0 && b.Sent == b.Total && b.Conn.Buffered() == 0 || b.Stop > 0 && now >= b.Stop) {
		b.Done = now
		b.Conn.Close(now)
	}
	if b.Stop > now {
		return b.Stop
	}
	return 0
}

// Sink accepts connections on a port, discards what they send and closes when
// they do. Received counts bytes over all connections, in accept order in Per.
type Sink struct {
	Port     uint16
	Received int64
	Conns    []*tcp.Conn
	Per      []int64
	// Reply, if positive, is written back on each connection after accept.
	Reply int
}

var scratch [65536]byte

// Poll implements stack.App.
func (s *Sink) Poll(now stack.Time, h *stack.Host) stack.Time {
	for {
		c := h.Accept(s.Port)
		if c == nil {
			break
		}
		s.Conns = append(s.Conns, c)
		s.Per = append(s.Per, 0)
		if s.Reply > 0 {
			c.Write(now, zeros[:min(s.Reply, len(zeros))])
			c.Close(now)
		}
	}
	for i, c := range s.Conns {
		for c.Readable() > 0 {
			n := c.Read(now, scratch[:])
			s.Received += int64(n)
			s.Per[i] += int64(n)
		}
		if c.State() == tcp.CloseWait {
			c.Close(now)
		}
	}
	return 0
}
