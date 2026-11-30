package routing

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/VideoGameOutlaw/packetloom/stack"
)

const (
	lsPort  = 5709
	lsHello = 1
	lsFlood = 2
	lsAck   = 3
	lsMax   = 1 << 20
)

var lsGroup = netip.MustParseAddr("224.0.0.5")

type lsLink struct {
	router uint32
	cost   uint32
}

type lsPrefix struct {
	prefix netip.Prefix
	cost   uint32
}

// lsa is a router's link-state advertisement.
type lsa struct {
	router, seq uint32
	expires     Time
	links       []lsLink
	prefixes    []lsPrefix
}

type lsNeighbor struct {
	router  uint32
	addr    netip.Addr
	ifn     int
	twoWay  bool
	expires Time
	pending map[uint32]uint32 // router -> sequence awaiting acknowledgment
	resend  Time
}

// LS is a link-state router: hellos find neighbours, advertisements flood
// reliably, and Dijkstra's algorithm picks next hops.
type LS struct {
	ID                   uint32
	Hello, Dead, Refresh time.Duration
	Cost                 map[int]uint32 // per interface, default 1
	Changes              int
	LastChange           Time
	SPFRuns              int

	db      map[uint32]*lsa
	nbr     map[netip.Addr]*lsNeighbor
	seq     uint32
	next    Time
	refresh Time
	started bool
	routes  []stack.Route
}

// NewLS returns a router with a one second hello and four second dead
// interval.
func NewLS(id uint32) *LS {
	return &LS{ID: id, Hello: time.Second, Dead: 4 * time.Second, Refresh: 300 * time.Second,
		Cost: map[int]uint32{}, db: map[uint32]*lsa{}, nbr: map[netip.Addr]*lsNeighbor{}}
}

// Attach installs the router on a host.
func (l *LS) Attach(h *stack.Host) {
	h.BindUDP(lsPort, func(now Time, g stack.Datagram) { l.receive(now, h, g) })
	h.Apps = append(h.Apps, l)
}

func (l *LS) neighbors() []*lsNeighbor {
	r := make([]*lsNeighbor, 0, len(l.nbr))
	for _, n := range l.nbr {
		r = append(r, n)
	}
	slices.SortFunc(r, func(a, b *lsNeighbor) int { return a.addr.Compare(b.addr) })
	return r
}

// Poll implements stack.App.
func (l *LS) Poll(now Time, h *stack.Host) Time {
	if !l.started {
		l.started = true
		l.originate(now, h)
		l.next = now
	}
	for _, n := range l.neighbors() {
		if n.expires <= now {
			delete(l.nbr, n.addr)
			l.originate(now, h)
		}
	}
	if l.refresh <= now {
		l.originate(now, h)
	}
	for id, a := range l.db {
		if a.expires <= now {
			delete(l.db, id)
			l.compute(now, h)
		}
	}
	if l.next <= now {
		l.next = now + l.Hello
		l.hello(now, h)
	}
	t := min(l.next, l.refresh)
	for _, n := range l.neighbors() {
		if len(n.pending) > 0 && n.resend <= now {
			n.resend = now + l.Hello
			ids := make([]uint32, 0, len(n.pending))
			for id := range n.pending {
				ids = append(ids, id)
			}
			slices.Sort(ids)
			for _, id := range ids {
				if a := l.db[id]; a != nil {
					h.SendUDP(now, n.ifn, lsPort, netip.AddrPortFrom(n.addr, lsPort), encodeLSA(a, now))
				} else {
					delete(n.pending, id)
				}
			}
		}
		if len(n.pending) > 0 {
			t = min(t, n.resend)
		}
		t = min(t, n.expires)
	}
	for _, a := range l.db {
		t = min(t, a.expires)
	}
	return t
}

func (l *LS) hello(now Time, h *stack.Host) {
	for i, f := range h.If {
		if !f.V4.IsValid() {
			continue
		}
		b := binary.BigEndian.AppendUint32([]byte{lsHello}, l.ID)
		for _, n := range l.neighbors() {
			if n.ifn == i {
				b = binary.BigEndian.AppendUint32(b, n.router)
			}
		}
		h.SendUDP(now, i, lsPort, netip.AddrPortFrom(lsGroup, lsPort), b)
	}
}

func (l *LS) cost(ifn int) uint32 {
	if c, ok := l.Cost[ifn]; ok {
		return c
	}
	return 1
}

// originate issues a new advertisement for this router.
func (l *LS) originate(now Time, h *stack.Host) {
	l.seq++
	l.refresh = now + l.Refresh
	a := &lsa{router: l.ID, seq: l.seq, expires: now + 3*l.Refresh}
	for i, f := range h.If {
		if f.V4.IsValid() {
			a.prefixes = append(a.prefixes, lsPrefix{f.V4.Masked(), l.cost(i)})
		}
	}
	for _, n := range l.neighbors() {
		if n.twoWay {
			a.links = append(a.links, lsLink{n.router, l.cost(n.ifn)})
		}
	}
	l.db[l.ID] = a
	l.flood(now, a, netip.Addr{})
	l.compute(now, h)
}

// flood queues an advertisement for every neighbour but one.
func (l *LS) flood(now Time, a *lsa, except netip.Addr) {
	for _, n := range l.nbr {
		if n.twoWay && n.addr != except {
			n.pending[a.router] = a.seq
			n.resend = now
		}
	}
}

func encodeLSA(a *lsa, now Time) []byte {
	be := binary.BigEndian
	b := be.AppendUint32([]byte{lsFlood}, a.router)
	b = be.AppendUint32(b, a.seq)
	b = be.AppendUint32(b, uint32((a.expires-now)/time.Millisecond))
	b = be.AppendUint16(b, uint16(len(a.links)))
	b = be.AppendUint16(b, uint16(len(a.prefixes)))
	for _, k := range a.links {
		b = be.AppendUint32(b, k.router)
		b = be.AppendUint32(b, k.cost)
	}
	for _, p := range a.prefixes {
		b = append(b, p.prefix.Addr().AsSlice()...)
		b = append(b, byte(p.prefix.Bits()))
		b = be.AppendUint32(b, p.cost)
	}
	return b
}

func decodeLSA(b []byte, now Time) *lsa {
	be := binary.BigEndian
	if len(b) < 17 {
		return nil
	}
	a := &lsa{router: be.Uint32(b[1:]), seq: be.Uint32(b[5:]), expires: now + Time(be.Uint32(b[9:]))*time.Millisecond}
	nl, np := int(be.Uint16(b[13:])), int(be.Uint16(b[15:]))
	b = b[17:]
	if len(b) != 8*nl+9*np {
		return nil
	}
	for range nl {
		a.links = append(a.links, lsLink{be.Uint32(b), min(be.Uint32(b[4:]), lsMax)})
		b = b[8:]
	}
	for range np {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte(b[:4])), int(b[4]))
		if !p.IsValid() {
			return nil
		}
		a.prefixes = append(a.prefixes, lsPrefix{p, min(be.Uint32(b[5:]), lsMax)})
		b = b[9:]
	}
	return a
}

func (l *LS) receive(now Time, h *stack.Host, g stack.Datagram) {
	b := g.Data
	from := g.Src.Addr()
	if len(b) < 5 || !h.If[g.If].V4.Contains(from) || from == h.If[g.If].V4.Addr() {
		return
	}
	be := binary.BigEndian
	n := l.nbr[from]
	switch b[0] {
	case lsHello:
		if n == nil {
			n = &lsNeighbor{router: be.Uint32(b[1:]), addr: from, ifn: g.If, pending: map[uint32]uint32{}}
			l.nbr[from] = n
			l.next = now // answer at once so adjacency forms quickly
		}
		n.expires = now + l.Dead
		two := false
		for q := b[5:]; len(q) >= 4; q = q[4:] {
			two = two || be.Uint32(q) == l.ID
		}
		if two != n.twoWay {
			n.twoWay = two
			if two { // synchronise the whole database
				for id, a := range l.db {
					n.pending[id] = a.seq
				}
				n.resend = now
			}
			l.originate(now, h)
		}
	case lsFlood:
		a := decodeLSA(b, now)
		if a == nil || n == nil {
			return
		}
		ack := be.AppendUint32(be.AppendUint32([]byte{lsAck}, a.router), a.seq)
		h.SendUDP(now, g.If, lsPort, netip.AddrPortFrom(from, lsPort), ack)
		old := l.db[a.router]
		if a.router == l.ID {
			if int32(a.seq-l.seq) > 0 { // a ghost from before a restart
				l.seq = a.seq
				l.originate(now, h)
			}
			return
		}
		if old != nil && int32(a.seq-old.seq) <= 0 {
			return
		}
		l.db[a.router] = a
		l.flood(now, a, from)
		l.compute(now, h)
	case lsAck:
		if n != nil && len(b) >= 9 {
			id := be.Uint32(b[1:])
			if s, ok := n.pending[id]; ok && int32(be.Uint32(b[5:])-s) >= 0 {
				delete(n.pending, id)
			}
		}
	}
}

// Distances runs Dijkstra over the database. A link counts only when both
// ends report it.
func (l *LS) Distances() (dist map[uint32]uint32, first map[uint32]uint32) {
	dist, first = map[uint32]uint32{l.ID: 0}, map[uint32]uint32{}
	done := map[uint32]bool{}
	for {
		best, ok := uint32(0), false
		for id, d := range dist {
			if !done[id] && (!ok || d < dist[best] || d == dist[best] && id < best) {
				best, ok = id, true
			}
		}
		if !ok {
			return
		}
		done[best] = true
		a := l.db[best]
		if a == nil {
			continue
		}
		for _, k := range a.links {
			back := l.db[k.router]
			if back == nil || !slices.ContainsFunc(back.links, func(x lsLink) bool { return x.router == best }) {
				continue
			}
			d := dist[best] + k.cost
			hop := first[best]
			if best == l.ID {
				hop = k.router
			}
			if old, seen := dist[k.router]; !seen || d < old || d == old && !done[k.router] && hop < first[k.router] {
				dist[k.router], first[k.router] = d, hop
			}
		}
	}
}

func (l *LS) compute(now Time, h *stack.Host) {
	l.SPFRuns++
	dist, first := l.Distances()
	best := map[netip.Prefix]stack.Route{}
	for id, a := range l.db {
		d, ok := dist[id]
		if !ok || id == l.ID {
			continue
		}
		var via *lsNeighbor
		for _, n := range l.neighbors() {
			if n.twoWay && n.router == first[id] && (via == nil || l.cost(n.ifn) < l.cost(via.ifn)) {
				via = n
			}
		}
		if via == nil {
			continue
		}
		for _, p := range a.prefixes {
			r := stack.Route{Prefix: p.prefix, Via: via.addr, If: via.ifn, Metric: int(d + p.cost), Proto: "ls"}
			if o, ok := best[p.prefix]; !ok || r.Metric < o.Metric || r.Metric == o.Metric && r.Via.Less(o.Via) {
				best[p.prefix] = r
			}
		}
	}
	var rs []stack.Route
	for p, r := range best {
		connected := false
		for _, f := range h.If {
			connected = connected || f.V4.IsValid() && f.V4.Masked() == p
		}
		if !connected {
			rs = append(rs, r)
		}
	}
	slices.SortFunc(rs, func(a, b stack.Route) int { return comparePrefix(a.Prefix, b.Prefix) })
	if !slices.Equal(rs, l.routes) {
		l.Changes++
		l.LastChange = now
		l.routes = rs
		h.ReplaceRoutes("ls", rs)
	}
}
