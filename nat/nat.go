// Package nat is a connection tracker with a stateful firewall and NAT44, to
// be installed as hooks on a forwarding stack.Host.
package nat

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Time is virtual time.
type Time = time.Duration

// Tuple identifies one direction of a flow. For ICMP echo both ports hold the
// identifier.
type Tuple struct {
	Proto    uint8
	Src, Dst netip.AddrPort
}

// Reverse swaps the endpoints.
func (t Tuple) Reverse() Tuple { return Tuple{t.Proto, t.Dst, t.Src} }

// State is the tracked state of a flow.
type State uint8

// Connection states.
const (
	New State = iota
	Established
	Closing
	Invalid
	Related
)

// Entry is a tracked connection.
type Entry struct {
	Orig, Reply Tuple // Reply is what answers look like on the wire
	State       State
	Expires     Time
}

// Rule is a firewall rule. Zero fields match anything.
type Rule struct {
	In, Out  int // interface numbers plus one
	Proto    uint8
	Src, Dst netip.Prefix
	DPort    uint16
	States   []State
	Allow    bool
}

// Forward publishes an inside service on the outside address.
type Forward struct {
	Proto   uint8
	Port    uint16
	To      netip.AddrPort
	Outside int
}

type mapKey struct {
	proto uint8
	in    netip.AddrPort
}

// Table tracks connections and translates addresses.
type Table struct {
	Host      *stack.Host
	Outside   int // interface to masquerade on, -1 for none
	Forwards  []Forward
	Rules     []Rule
	Default   bool // verdict when no rule matches
	MaxFlows  int
	flows     map[Tuple]*Entry
	mappings  map[mapKey]uint16
	usedPorts map[mapKey]bool // keyed by proto and outside address:port
	nextSweep Time
	Translated, Dropped,
	Expired int
}

// Install creates a table and attaches its hooks to a host.
func Install(h *stack.Host, outside int) *Table {
	t := &Table{Host: h, Outside: outside, Default: true, MaxFlows: 65536, flows: map[Tuple]*Entry{}, mappings: map[mapKey]uint16{}, usedPorts: map[mapKey]bool{}}
	h.Pre, h.Fwd, h.Post = t.pre, t.fwd, t.post
	return t
}

// Len is the number of tracked flows.
func (t *Table) Len() int { return len(t.flows) / 2 }

func (t *Table) timeout(e *Entry) time.Duration {
	switch {
	case e.Orig.Proto == wire.ProtoTCP && e.State == Established:
		return 2*time.Hour + 4*time.Minute // RFC 5382
	case e.Orig.Proto == wire.ProtoTCP && e.State == Closing:
		return 4 * time.Minute
	case e.Orig.Proto == wire.ProtoTCP:
		return 2 * time.Minute
	case e.Orig.Proto == wire.ProtoUDP && e.State == Established:
		return 5 * time.Minute // RFC 4787
	}
	return time.Minute
}

// parse extracts the tuple of an IPv4 packet. l4 is the transport offset.
func parse(pkt []byte) (tu Tuple, l4 int, ok bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return
	}
	l4 = int(pkt[0]&15) * 4
	if l4 < 20 || len(pkt) < l4+8 || binary.BigEndian.Uint16(pkt[6:])&0x1fff != 0 {
		return
	}
	tu.Proto = pkt[9]
	src, dst := netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
	var a, b uint16
	switch tu.Proto {
	case wire.ProtoTCP:
		if len(pkt) < l4+20 {
			return
		}
		fallthrough
	case wire.ProtoUDP:
		a, b = binary.BigEndian.Uint16(pkt[l4:]), binary.BigEndian.Uint16(pkt[l4+2:])
	case wire.ProtoICMP:
		if pkt[l4] != wire.ICMPEcho && pkt[l4] != wire.ICMPEchoReply {
			return
		}
		a = binary.BigEndian.Uint16(pkt[l4+4:])
		b = a
	default:
		return
	}
	tu.Src, tu.Dst = netip.AddrPortFrom(src, a), netip.AddrPortFrom(dst, b)
	return tu, l4, true
}

func (t *Table) lookup(now Time, tu Tuple) *Entry {
	e := t.flows[tu]
	if e != nil && e.Expires <= now {
		t.remove(e)
		return nil
	}
	return e
}

func (t *Table) remove(e *Entry) {
	delete(t.flows, e.Orig)
	delete(t.flows, e.Reply)
	t.Expired++
}

func (t *Table) sweep(now Time) {
	if now < t.nextSweep {
		return
	}
	t.nextSweep = now + 30*time.Second
	for _, e := range t.flows {
		if e.Expires <= now {
			t.remove(e)
		}
	}
	live := map[mapKey]bool{}
	for _, e := range t.flows {
		live[mapKey{e.Orig.Proto, e.Orig.Src}] = true
	}
	for k, p := range t.mappings {
		if !live[k] {
			delete(t.mappings, k)
			delete(t.usedPorts, mapKey{k.proto, netip.AddrPortFrom(t.outAddr(), p)})
		}
	}
}

func (t *Table) outAddr() netip.Addr { return t.Host.If[t.Outside].V4.Addr() }

// pre undoes translation: replies to masqueraded flows and published ports.
func (t *Table) pre(now Time, in, _ int, pkt []byte) ([]byte, stack.Verdict) {
	t.sweep(now)
	tu, l4, ok := parse(pkt)
	if !ok {
		return t.preICMPError(now, pkt)
	}
	if e := t.lookup(now, tu); e != nil {
		if tu == e.Reply {
			return t.rewrite(pkt, l4, tu, e.Orig.Reverse()), stack.Accept
		}
		if tu.Proto != wire.ProtoICMP && e.Reply.Src != e.Orig.Dst { // a published port, original direction
			return t.rewrite(pkt, l4, tu, Tuple{tu.Proto, tu.Src, e.Reply.Src}), stack.Accept
		}
		return pkt, stack.Accept
	}
	for _, f := range t.Forwards {
		if in == f.Outside && f.Proto == tu.Proto && f.Port == tu.Dst.Port() && tu.Dst.Addr() == t.Host.If[in].V4.Addr() {
			to := Tuple{tu.Proto, tu.Src, f.To}
			if t.add(now, tu, to.Reverse()) == nil {
				return pkt, stack.Drop
			}
			return t.rewrite(pkt, l4, tu, to), stack.Accept
		}
	}
	return pkt, stack.Accept
}

func (t *Table) add(now Time, orig, reply Tuple) *Entry {
	if t.Len() >= t.MaxFlows {
		t.Dropped++
		return nil
	}
	e := &Entry{Orig: orig, Reply: reply}
	e.Expires = now + t.timeout(e)
	t.flows[orig], t.flows[reply] = e, e
	return e
}

// find locates the entry of a packet seen between pre and post, when its
// addresses are in their inside form.
func (t *Table) find(now Time, tu Tuple) (e *Entry, reply bool) {
	if e = t.lookup(now, tu); e != nil {
		return e, tu == e.Reply
	}
	if e = t.lookup(now, tu.Reverse()); e != nil { // reply already untranslated
		return e, tu == e.Orig.Reverse()
	}
	return nil, false
}

// track advances the connection state for a packet.
func (t *Table) track(now Time, e *Entry, reply bool, pkt []byte, l4 int) {
	switch {
	case e.Orig.Proto == wire.ProtoTCP:
		fl := pkt[l4+13]
		if fl&(wire.RST|wire.FIN) != 0 {
			e.State = Closing
		} else if reply && e.State == New {
			e.State = Established
		}
	case reply && e.State == New:
		e.State = Established
	}
	e.Expires = now + t.timeout(e)
}

func (t *Table) fwd(now Time, in, out int, pkt []byte) ([]byte, stack.Verdict) {
	tu, l4, ok := parse(pkt)
	st := Invalid
	var e *Entry
	reply := false
	if ok {
		e, reply = t.find(now, tu)
		switch {
		case e == nil && tu.Proto == wire.ProtoTCP && pkt[l4+13]&(wire.SYN|wire.ACK|wire.RST) != wire.SYN:
			st = Invalid
		case e == nil || e.State == New && !reply:
			st = New
		default:
			st = Established
		}
	} else if t.related(now, pkt) {
		st = Related
	}
	if st != Invalid && !t.allowed(in, out, tu, st, pkt) || st == Invalid && !t.allowed(in, out, tuInvalid(pkt), st, pkt) {
		t.Dropped++
		return pkt, stack.Drop
	}
	if e == nil && ok && st == New {
		reply := tu.Reverse()
		if out == t.Outside {
			p, free := t.mapping(tu)
			if !free {
				t.Dropped++
				return pkt, stack.Drop
			}
			dst := netip.AddrPortFrom(t.outAddr(), p)
			reply.Dst = dst
			if tu.Proto == wire.ProtoICMP {
				reply.Src = netip.AddrPortFrom(reply.Src.Addr(), p)
			}
		}
		if e = t.add(now, tu, reply); e == nil {
			return pkt, stack.Drop
		}
	}
	if e != nil {
		t.track(now, e, reply, pkt, l4)
	}
	return pkt, stack.Accept
}

func tuInvalid(pkt []byte) Tuple {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return Tuple{}
	}
	return Tuple{pkt[9], netip.AddrPortFrom(netip.AddrFrom4([4]byte(pkt[12:16])), 0), netip.AddrPortFrom(netip.AddrFrom4([4]byte(pkt[16:20])), 0)}
}

func (t *Table) allowed(in, out int, tu Tuple, st State, pkt []byte) bool {
	for _, r := range t.Rules {
		if r.In != 0 && r.In != in+1 || r.Out != 0 && r.Out != out+1 || r.Proto != 0 && r.Proto != pkt[9] ||
			r.Src.IsValid() && !r.Src.Contains(tu.Src.Addr()) || r.Dst.IsValid() && !r.Dst.Contains(tu.Dst.Addr()) ||
			r.DPort != 0 && r.DPort != tu.Dst.Port() {
			continue
		}
		if len(r.States) > 0 {
			hit := false
			for _, s := range r.States {
				hit = hit || s == st
			}
			if !hit {
				continue
			}
		}
		return r.Allow
	}
	return t.Default
}

// mapping allocates an outside port, endpoint-independently (RFC 4787 REQ-1)
// and preserving the inside port where possible.
func (t *Table) mapping(tu Tuple) (uint16, bool) {
	k := mapKey{tu.Proto, tu.Src}
	if p, ok := t.mappings[k]; ok {
		return p, true
	}
	p := tu.Src.Port()
	for range 65536 {
		o := mapKey{tu.Proto, netip.AddrPortFrom(t.outAddr(), p)}
		if p >= 1024 && !t.usedPorts[o] {
			t.usedPorts[o] = true
			t.mappings[k] = p
			return p, true
		}
		p++
	}
	return 0, false
}

// post applies source translation on the way out.
func (t *Table) post(now Time, in, out int, pkt []byte) ([]byte, stack.Verdict) {
	if in < 0 {
		return pkt, stack.Accept
	}
	tu, l4, ok := parse(pkt)
	if !ok {
		if out == t.Outside && !t.related(now, pkt) && len(pkt) > 20 && pkt[0]>>4 == 4 {
			return pkt, stack.Drop // fragments and unknown protocols cannot be translated
		}
		return pkt, stack.Accept
	}
	e, reply := t.find(now, tu)
	if e == nil {
		return pkt, stack.Accept
	}
	want := e.Reply.Reverse() // original direction as the far side must see it
	if reply {
		want = e.Orig.Reverse()
	}
	if want.Src != tu.Src {
		if tu.Proto == wire.ProtoICMP {
			want.Dst = netip.AddrPortFrom(tu.Dst.Addr(), want.Src.Port())
		}
		return t.rewrite(pkt, l4, tu, want), stack.Accept
	}
	return pkt, stack.Accept
}

// rewrite changes a packet's endpoints, updating checksums incrementally.
func (t *Table) rewrite(pkt []byte, l4 int, from, to Tuple) []byte {
	if from == to {
		return pkt
	}
	t.Translated++
	p := append([]byte(nil), pkt...)
	be := binary.BigEndian
	var l4sum int
	switch from.Proto {
	case wire.ProtoTCP:
		l4sum = l4 + 16
	case wire.ProtoUDP:
		l4sum = l4 + 6
	case wire.ProtoICMP:
		l4sum = l4 + 2
	}
	set := func(off int, v uint16, ip, pseudo bool) {
		old := be.Uint16(p[off:])
		if old == v {
			return
		}
		be.PutUint16(p[off:], v)
		if ip {
			be.PutUint16(p[10:], wire.UpdateChecksum(be.Uint16(p[10:]), old, v))
		}
		if pseudo && !(from.Proto == wire.ProtoUDP && be.Uint16(p[l4sum:]) == 0) {
			s := wire.UpdateChecksum(be.Uint16(p[l4sum:]), old, v)
			if from.Proto == wire.ProtoUDP && s == 0 {
				s = 0xffff
			}
			be.PutUint16(p[l4sum:], s)
		}
	}
	tr := from.Proto != wire.ProtoICMP
	a, b := to.Src.Addr().As4(), to.Dst.Addr().As4()
	set(12, be.Uint16(a[:]), true, tr)
	set(14, be.Uint16(a[2:]), true, tr)
	set(16, be.Uint16(b[:]), true, tr)
	set(18, be.Uint16(b[2:]), true, tr)
	if tr {
		set(l4, to.Src.Port(), false, true)
		set(l4+2, to.Dst.Port(), false, true)
	} else {
		set(l4+4, to.Src.Port(), false, true)
	}
	return p
}

// related reports whether an ICMP error quotes a tracked packet.
func (t *Table) related(now Time, pkt []byte) bool {
	e, _ := t.quoted(now, pkt)
	return e != nil
}

func (t *Table) quoted(now Time, pkt []byte) (*Entry, Tuple) {
	if len(pkt) < 56 || pkt[0]>>4 != 4 || pkt[9] != wire.ProtoICMP {
		return nil, Tuple{}
	}
	hl := int(pkt[0]&15) * 4
	if len(pkt) < hl+36 || pkt[hl] != wire.ICMPUnreachable && pkt[hl] != wire.ICMPTimeExceeded {
		return nil, Tuple{}
	}
	inner := pkt[hl+8:]
	il := int(inner[0]&15) * 4
	if len(inner) < il+8 {
		return nil, Tuple{}
	}
	tu := Tuple{Proto: inner[9]}
	a, b := binary.BigEndian.Uint16(inner[il:]), binary.BigEndian.Uint16(inner[il+2:])
	if tu.Proto == wire.ProtoICMP {
		a = binary.BigEndian.Uint16(inner[il+4:])
		b = a
	}
	tu.Src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(inner[12:16])), a)
	tu.Dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(inner[16:20])), b)
	if e := t.lookup(now, tu.Reverse()); e != nil {
		return e, tu
	}
	if e := t.lookup(now, tu); e != nil {
		return e, tu
	}
	return nil, tu
}

// preICMPError translates an error about a masqueraded packet so that it
// reaches, and makes sense to, the inside host (RFC 5508).
func (t *Table) preICMPError(now Time, pkt []byte) ([]byte, stack.Verdict) {
	e, tu := t.quoted(now, pkt)
	if e == nil || tu.Src != e.Reply.Dst || e.Reply.Dst == e.Orig.Src {
		return pkt, stack.Accept
	}
	p := append([]byte(nil), pkt...)
	hl := int(p[0]&15) * 4
	in := p[hl+8:]
	il := int(in[0]&15) * 4
	a := e.Orig.Src.Addr().As4()
	copy(p[16:], a[:])
	copy(in[12:], a[:])
	off := il
	if tu.Proto == wire.ProtoICMP {
		off = il + 4
	}
	binary.BigEndian.PutUint16(in[off:], e.Orig.Src.Port())
	binary.BigEndian.PutUint16(in[10:], 0)
	binary.BigEndian.PutUint16(in[10:], wire.Checksum(in[:il]))
	binary.BigEndian.PutUint16(p[hl+2:], 0)
	binary.BigEndian.PutUint16(p[hl+2:], wire.Checksum(p[hl:]))
	binary.BigEndian.PutUint16(p[10:], 0)
	binary.BigEndian.PutUint16(p[10:], wire.Checksum(p[:hl]))
	t.Translated++
	return p, stack.Accept
}
