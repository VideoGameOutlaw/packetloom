// Package routing holds two interior routing protocols that run as
// applications on a stack.Host: a distance-vector protocol that speaks RIPv2,
// and a link-state protocol with its own compact encoding.
package routing

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/VideoGameOutlaw/packetloom/stack"
)

// Time is virtual time.
type Time = time.Duration

const (
	ripPort = 520
	// Infinity is the unreachable metric of RIP.
	Infinity = 16
)

var ripGroup = netip.MustParseAddr("224.0.0.9")

type dvRoute struct {
	prefix  netip.Prefix
	via     netip.Addr
	ifn     int
	metric  int
	learned bool
	expires Time // timeout, or deletion time once unreachable
	changed bool
}

// DV is a RIPv2 router (RFC 2453) with split horizon, poisoned reverse and
// triggered updates.
type DV struct {
	Update, Timeout, Garbage time.Duration
	Changes                  int
	LastChange               Time

	table   map[netip.Prefix]*dvRoute
	next    Time
	trigger Time
	started bool
	dirty   bool
}

// NewDV returns a router with the RFC's timers divided by scale.
func NewDV(scale int) *DV {
	d := time.Duration(scale)
	return &DV{Update: 30 * time.Second / d, Timeout: 180 * time.Second / d, Garbage: 120 * time.Second / d, table: map[netip.Prefix]*dvRoute{}}
}

// Attach installs the router on a host.
func (d *DV) Attach(h *stack.Host) {
	h.BindUDP(ripPort, func(now Time, g stack.Datagram) { d.receive(now, h, g) })
	h.Apps = append(h.Apps, d)
}

// Poll implements stack.App.
func (d *DV) Poll(now Time, h *stack.Host) Time {
	if !d.started {
		d.started = true
		for i, f := range h.If {
			if f.V4.IsValid() {
				p := f.V4.Masked()
				d.table[p] = &dvRoute{prefix: p, ifn: i, metric: 0}
			}
		}
		d.next = now
	}
	for p, r := range d.table {
		if !r.learned || r.expires > now {
			continue
		}
		if r.metric < Infinity {
			d.unreachable(now, r)
		} else {
			delete(d.table, p)
		}
	}
	if d.dirty {
		d.dirty = false
		d.install(h)
	}
	if d.next <= now {
		d.advertise(now, h, false)
		d.next = now + d.Update*time.Duration(90+h.Rand.IntN(20))/100
		d.trigger = 0
	} else if d.trigger != 0 && d.trigger <= now {
		d.advertise(now, h, true)
		d.trigger = 0
	}
	t := d.next
	if d.trigger != 0 {
		t = min(t, d.trigger)
	}
	for _, r := range d.table {
		if r.learned {
			t = min(t, r.expires)
		}
	}
	return t
}

func (d *DV) changed(now Time, r *dvRoute) {
	r.changed = true
	d.dirty = true
	d.Changes++
	d.LastChange = now
	if d.trigger == 0 {
		d.trigger = now + d.Update/30
	}
}

func (d *DV) unreachable(now Time, r *dvRoute) {
	r.metric = Infinity
	r.expires = now + d.Garbage
	d.changed(now, r)
}

func (d *DV) install(h *stack.Host) {
	var rs []stack.Route
	for _, r := range d.table {
		if r.learned && r.metric < Infinity {
			rs = append(rs, stack.Route{Prefix: r.prefix, Via: r.via, If: r.ifn, Metric: r.metric})
		}
	}
	slices.SortFunc(rs, func(a, b stack.Route) int { return comparePrefix(a.Prefix, b.Prefix) })
	h.ReplaceRoutes("dv", rs)
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func maskOf(p netip.Prefix) uint32 { return ^uint32(0) << (32 - p.Bits()) }

func (d *DV) advertise(now Time, h *stack.Host, onlyChanged bool) {
	rs := make([]*dvRoute, 0, len(d.table))
	for _, r := range d.table {
		if !onlyChanged || r.changed {
			rs = append(rs, r)
		}
	}
	slices.SortFunc(rs, func(a, b *dvRoute) int { return comparePrefix(a.prefix, b.prefix) })
	for i, f := range h.If {
		if !f.V4.IsValid() || len(rs) == 0 {
			continue
		}
		for part := range slices.Chunk(rs, 25) {
			b := []byte{2, 2, 0, 0}
			for _, r := range part {
				m := min(r.metric+1, Infinity)
				if r.learned && r.ifn == i {
					m = Infinity // split horizon with poisoned reverse
				}
				b = binary.BigEndian.AppendUint32(b, 2<<16)
				b = append(b, r.prefix.Addr().AsSlice()...)
				b = binary.BigEndian.AppendUint32(b, maskOf(r.prefix))
				b = append(b, 0, 0, 0, 0)
				b = binary.BigEndian.AppendUint32(b, uint32(m))
			}
			h.SendUDP(now, i, ripPort, netip.AddrPortFrom(ripGroup, ripPort), b)
		}
	}
	for _, r := range rs {
		r.changed = false
	}
}

func (d *DV) receive(now Time, h *stack.Host, g stack.Datagram) {
	b := g.Data
	if g.Src.Port() != ripPort || len(b) < 4 || b[0] != 2 || b[1] != 2 || !h.If[g.If].V4.Contains(g.Src.Addr()) || g.Src.Addr() == h.If[g.If].V4.Addr() {
		return
	}
	for b = b[4:]; len(b) >= 20; b = b[20:] {
		if binary.BigEndian.Uint16(b) != 2 {
			continue
		}
		mask := binary.BigEndian.Uint32(b[8:])
		bits := 0
		for m := mask; m&(1<<31) != 0; m <<= 1 {
			bits++
		}
		metric := int(binary.BigEndian.Uint32(b[16:]))
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte(b[4:8])), bits)
		if metric < 1 || metric > Infinity || p != p.Masked() || mask != maskOf(p) && bits > 0 {
			continue
		}
		r := d.table[p]
		switch {
		case r == nil:
			if metric < Infinity {
				r = &dvRoute{prefix: p, via: g.Src.Addr(), ifn: g.If, metric: metric, learned: true, expires: now + d.Timeout}
				d.table[p] = r
				d.changed(now, r)
			}
		case !r.learned:
		case r.via == g.Src.Addr():
			if metric < Infinity {
				r.expires = now + d.Timeout
			}
			if metric != r.metric {
				if metric == Infinity {
					d.unreachable(now, r)
				} else {
					r.metric = metric
					d.changed(now, r)
				}
			}
		case metric < r.metric:
			r.via, r.ifn, r.metric, r.expires = g.Src.Addr(), g.If, metric, now+d.Timeout
			d.changed(now, r)
		}
	}
}

// Metric returns the current distance to a prefix, or Infinity.
func (d *DV) Metric(p netip.Prefix) int {
	if r := d.table[p]; r != nil {
		return r.metric
	}
	return Infinity
}
