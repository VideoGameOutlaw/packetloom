package stack

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

type fragKey struct {
	src, dst netip.Addr
	id       uint32
	proto    uint8
}

// reassembly collects fragments of one packet.
type reassembly struct {
	deadline Time
	parts    []fragPart
	total    int // -1 until the last fragment is seen
	first    []byte
	bytes    int
}

type fragPart struct {
	off  int
	data []byte
}

const (
	maxReassembly = 64
	reasmTimeout  = 30 * time.Second
)

// add inserts a fragment. It returns the whole payload once complete.
// strict rejects the packet on any overlap (RFC 5722); otherwise the first
// copy of each byte wins.
func (r *reassembly) add(off int, data []byte, more, strict bool) (whole []byte, bad bool) {
	end := off + len(data)
	if end > 65535 || more && len(data)%8 != 0 || len(data) == 0 {
		return nil, true
	}
	if !more {
		if r.total >= 0 && r.total != end {
			return nil, true
		}
		r.total = end
	}
	for _, p := range r.parts {
		if off < p.off+len(p.data) && p.off < end {
			if off == p.off && len(data) == len(p.data) {
				return nil, false // exact duplicate
			}
			if strict {
				return nil, true
			}
		}
	}
	r.parts = append(r.parts, fragPart{off, append([]byte(nil), data...)})
	r.bytes += len(data)
	if r.total < 0 || r.bytes < r.total || len(r.parts) > 1024 {
		return nil, len(r.parts) > 1024
	}
	buf := make([]byte, r.total)
	have := make([]bool, r.total)
	n := 0
	for _, p := range r.parts {
		for i, b := range p.data {
			if at := p.off + i; at < r.total && !have[at] {
				buf[at], have[at] = b, true
				n++
			}
		}
	}
	if n < r.total {
		return nil, false
	}
	return buf, false
}

func (h *Host) receive(now Time, port int, frame []byte) {
	e, err := wire.ParseEthernet(frame)
	if err != nil {
		h.Stats.Malformed++
		return
	}
	if e.Dst != h.If[port].MAC && !e.Dst.Multicast() {
		return
	}
	switch e.Type {
	case wire.EtherARP:
		h.receiveARP(now, port, e.Payload)
	case wire.EtherIPv4, wire.EtherIPv6:
		h.receiveIP(now, port, e.Payload, e.Dst.Multicast())
	}
}

func (h *Host) count(err error) {
	if err == wire.ErrChecksum {
		h.Stats.BadChecksum++
	} else {
		h.Stats.Malformed++
	}
}

func (h *Host) receiveIP(now Time, port int, pkt []byte, group bool) {
	if len(pkt) == 0 {
		return
	}
	if h.Pre != nil {
		var v Verdict
		if pkt, v = h.Pre(now, port, -1, pkt); v == Drop {
			h.Stats.Filtered++
			return
		}
	}
	if pkt[0]>>4 == 6 {
		h.receive6(now, port, pkt, group)
		return
	}
	p, err := wire.ParseIPv4(pkt)
	if err != nil {
		h.count(err)
		return
	}
	local := h.owns(p.Dst) || p.Dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || isBroadcast(h.If[port].V4, p.Dst) || p.Dst.IsMulticast()
	if !local {
		if h.Forward && !group {
			h.forward4(now, port, p)
		}
		return
	}
	if p.MF || p.FragOff > 0 {
		pl := h.reassemble(now, fragKey{p.Src, p.Dst, uint32(p.ID), p.Proto}, p.FragOff, p.Payload, p.MF, false)
		if pl == nil {
			return
		}
		p.Payload, p.MF, p.FragOff = pl, false, 0
	}
	h.deliver(now, port, p.Src, p.Dst, p.Proto, p.TOS&3, p.Payload, p.Marshal)
}

func (h *Host) reassemble(now Time, k fragKey, off int, data []byte, more, strict bool) []byte {
	r := h.reasm[k]
	if r == nil {
		if len(h.reasm) >= maxReassembly {
			return nil
		}
		r = &reassembly{deadline: now + reasmTimeout, total: -1}
		h.reasm[k] = r
	}
	pl, bad := r.add(off, data, more, strict)
	if bad || pl != nil {
		delete(h.reasm, k)
	}
	if pl != nil {
		h.Stats.Reassembled++
	}
	return pl
}

func (h *Host) receive6(now Time, port int, pkt []byte, group bool) {
	p, err := wire.ParseIPv6(pkt)
	if err != nil {
		h.count(err)
		return
	}
	local := h.owns(p.Dst) || p.Dst.IsMulticast()
	if !local {
		if h.Forward && !group {
			h.forward6(now, port, p)
		}
		return
	}
	for _, e := range p.Ext {
		switch e.Proto {
		case wire.ProtoHopByHop, wire.ProtoDestOpts:
			if act, _, ok := wire.CheckOptions(e.Body); !ok {
				if act >= 2 && (act == 2 || !p.Dst.IsMulticast()) {
					h.icmpError(now, port, pkt, errOption, 0)
				}
				return
			}
		case wire.ProtoRouting:
			if len(e.Body) >= 2 && e.Body[1] != 0 { // segments left: RFC 5095
				h.icmpError(now, port, pkt, errHeader, 0)
				return
			}
		}
	}
	if p.Frag {
		pl := h.reassemble(now, fragKey{p.Src, p.Dst, p.FragID, p.Proto}, p.FragOff, p.Payload, p.MF, true)
		if p.FragOff == 0 && !p.MF {
			pl = p.Payload // atomic fragment, RFC 6946
		}
		if pl == nil {
			return
		}
		p.Payload, p.Frag = pl, false
	}
	if p.Proto == wire.ProtoICMPv6 {
		m, err := wire.ParseICMP6(p.Src, p.Dst, p.Payload)
		if err != nil {
			h.count(err)
			return
		}
		if m.Type == wire.ICMP6NeighborSol || m.Type == wire.ICMP6NeighborAdv {
			h.receiveND(now, port, &p, m)
			return
		}
	}
	h.deliver(now, port, p.Src, p.Dst, p.Proto, p.TC&3, p.Payload, p.Marshal)
}

// deliver hands a local packet to its transport. whole rebuilds the IP packet
// for ICMP errors.
func (h *Host) deliver(now Time, port int, src, dst netip.Addr, proto, ecn uint8, b []byte, whole func() []byte) {
	switch proto {
	case wire.ProtoICMP, wire.ProtoICMPv6:
		h.receiveICMP(now, port, src, dst, b)
	case wire.ProtoUDP:
		u, err := wire.ParseUDP(src, dst, b)
		if err != nil {
			h.count(err)
			return
		}
		if f := h.udp[u.Dst]; f != nil {
			f(now, Datagram{port, netip.AddrPortFrom(src, u.Src), netip.AddrPortFrom(dst, u.Dst), u.Payload})
			return
		}
		h.Stats.NoPort++
		if h.owns(dst) {
			h.icmpError(now, port, whole(), errPort, 0)
		}
	case wire.ProtoTCP:
		t, err := wire.ParseTCP(src, dst, b)
		if err != nil {
			h.count(err)
			return
		}
		t.ECN = ecn
		if h.owns(dst) {
			h.receiveTCP(now, src, dst, &t)
		}
	case wire.ProtoNoNext:
	default:
		h.icmpError(now, port, whole(), errProto, 0)
	}
}

func (h *Host) receiveTCP(now Time, src, dst netip.Addr, t *wire.TCP) {
	f := tcp.Flow{Local: dst, Remote: src, LocalPort: t.Dst, RemotePort: t.Src}
	c := h.conns[f]
	l := h.listeners[t.Dst]
	if c != nil && l != nil && c.CanReuse(t) {
		delete(h.conns, f) // the old incarnation's timer will retire it
		c.Abort(now)
		c = nil
	}
	if c != nil {
		c.Step(now, t)
		return
	}
	if l != nil {
		if r, ok := h.Lookup(src); ok { // depends on the family and path of this peer
			l.Config.MSS = h.mss(r.If, src, h.limits[t.Dst])
		}
		out, done := l.Step(now, f, t, h.Rand.Uint32())
		for i := range out {
			h.sendTCP(now, dst, src, &out[i])
		}
		if done != nil {
			h.addConn(f, done)
			h.accepted[t.Dst] = append(h.accepted[t.Dst], done)
		}
		return
	}
	if t.Has(wire.RST) {
		return
	}
	h.Stats.NoPort++
	r := wire.TCP{Src: t.Dst, Dst: t.Src, Flags: wire.RST}
	if t.Has(wire.ACK) {
		r.Seq = t.Ack
	} else {
		r.Flags |= wire.ACK
		r.Ack = t.Seq + t.Len()
	}
	h.sendTCP(now, dst, src, &r)
}

func (h *Host) sendTCP(now Time, src, dst netip.Addr, s *wire.TCP) {
	r, ok := h.Lookup(dst)
	if !ok {
		h.Stats.NoRoute++
		return
	}
	h.sendIP(now, r.If, src, dst, wire.ProtoTCP, s.ECN, 64, true, s.Marshal(src, dst))
}

// sendIP builds, filters, fragments and transmits a locally originated packet.
func (h *Host) sendIP(now Time, ifn int, src, dst netip.Addr, proto, tc, ttl uint8, df bool, payload []byte) {
	mtu := h.If[ifn].MTU
	if m, ok := h.pmtu[dst]; ok {
		mtu = min(mtu, m)
	}
	next := dst
	if r, ok := h.Lookup(dst); ok && r.Via.IsValid() && !dst.IsMulticast() && !dst.IsLinkLocalUnicast() {
		next = r.Via
	}
	h.ipID++
	if dst.Is4() {
		p := wire.IPv4{TOS: tc, ID: uint16(h.ipID), DF: df, TTL: ttl, Proto: proto, Src: src, Dst: dst, Payload: payload}
		if df {
			mtu = h.If[ifn].MTU // the network reports DF failures
		}
		fr := p.Fragment(mtu)
		if len(fr) > 1 {
			h.Stats.FragsSent += len(fr)
		}
		for _, f := range fr {
			h.post(now, -1, ifn, next, f.Marshal())
		}
		return
	}
	p := wire.IPv6{TC: tc, Hop: ttl, Proto: proto, Src: src, Dst: dst, Payload: payload}
	if proto == wire.ProtoTCP {
		mtu = h.If[ifn].MTU
	}
	fr := p.Fragment(mtu, h.ipID)
	if len(fr) > 1 {
		h.Stats.FragsSent += len(fr)
	}
	for _, f := range fr {
		h.post(now, -1, ifn, next, f.Marshal())
	}
}

func (h *Host) post(now Time, in, out int, next netip.Addr, pkt []byte) {
	if h.Post != nil {
		var v Verdict
		if pkt, v = h.Post(now, in, out, pkt); v == Drop {
			h.Stats.Filtered++
			return
		}
	}
	h.resolve(now, out, next, pkt)
}

// route decides where a forwarded packet goes, applying the forward hook.
func (h *Host) route(now Time, in int, dst netip.Addr, pkt []byte) (Route, netip.Addr, bool) {
	r, ok := h.Lookup(dst)
	if !ok {
		h.Stats.NoRoute++
		h.icmpError(now, in, pkt, errNet, 0)
		return r, dst, false
	}
	if h.Fwd != nil {
		if _, v := h.Fwd(now, in, r.If, pkt); v == Drop {
			h.Stats.Filtered++
			return r, dst, false
		}
	}
	next := dst
	if r.Via.IsValid() {
		next = r.Via
	}
	return r, next, true
}

func (h *Host) forward4(now Time, in int, p wire.IPv4) {
	if p.TTL <= 1 {
		h.Stats.TTLExpired++
		h.icmpError(now, in, p.Marshal(), errTTL, 0)
		return
	}
	r, next, ok := h.route(now, in, p.Dst, p.Marshal())
	if !ok {
		return
	}
	fr := p.Fragment(h.If[r.If].MTU)
	if fr == nil {
		h.icmpError(now, in, p.Marshal(), errTooBig, h.If[r.If].MTU)
		return
	}
	h.Stats.Forwarded++
	for _, f := range fr {
		f.TTL--
		h.post(now, in, r.If, next, f.Marshal())
	}
}

func (h *Host) forward6(now Time, in int, p wire.IPv6) {
	pkt := p.Marshal()
	if p.Hop <= 1 {
		h.Stats.TTLExpired++
		h.icmpError(now, in, pkt, errTTL, 0)
		return
	}
	if p.Src.IsLinkLocalUnicast() || p.Dst.IsLinkLocalUnicast() {
		return
	}
	r, next, ok := h.route(now, in, p.Dst, pkt)
	if !ok {
		return
	}
	if len(pkt) > h.If[r.If].MTU { // IPv6 routers never fragment
		h.icmpError(now, in, pkt, errTooBig, h.If[r.If].MTU)
		return
	}
	h.Stats.Forwarded++
	pkt[7]--
	h.post(now, in, r.If, next, pkt)
}

type icmpKind int

const (
	errNet icmpKind = iota
	errHost
	errProto
	errPort
	errTooBig
	errTTL
	errHeader
	errOption
)

// icmpError reports a problem with pkt to its source, subject to the limits
// of RFC 1122 section 3.2.2 and RFC 4443 section 2.4.
func (h *Host) icmpError(now Time, ifn int, pkt []byte, k icmpKind, mtu int) {
	if len(pkt) < 20 {
		return
	}
	if now-h.icmpAt >= time.Second {
		h.icmpAt, h.icmpN = now, 0
	}
	if h.icmpN++; h.icmpN > 100 {
		return
	}
	if pkt[0]>>4 == 4 {
		p, err := wire.ParseIPv4(pkt)
		if err != nil || p.FragOff > 0 || p.Src.IsUnspecified() || p.Src.IsMulticast() || p.Dst.IsMulticast() || h.owns(p.Src) && !h.owns(p.Dst) && k != errHost {
			return
		}
		if p.Proto == wire.ProtoICMP && len(p.Payload) > 0 && p.Payload[0] != wire.ICMPEcho && p.Payload[0] != wire.ICMPEchoReply {
			return
		}
		m := wire.ICMP{Type: wire.ICMPUnreachable, Payload: pkt[:min(len(pkt), 548)]}
		switch k {
		case errTTL:
			m.Type = wire.ICMPTimeExceeded
		case errHost:
			m.Code = 1
		case errProto:
			m.Code = 2
		case errPort:
			m.Code = 3
		case errTooBig:
			m.Code, m.Rest = 4, uint32(mtu)
		}
		src := h.If[ifn].V4.Addr()
		if h.owns(p.Dst) {
			src = p.Dst
		}
		h.Stats.ICMPSent++
		if r, ok := h.Lookup(p.Src); ok && src.IsValid() && !h.owns(p.Src) {
			h.sendIP(now, r.If, src, p.Src, wire.ProtoICMP, 0, 64, false, m.Marshal())
		}
		return
	}
	p, err := wire.ParseIPv6(pkt)
	if err != nil || p.Src.IsUnspecified() || p.Src.IsMulticast() || p.Dst.IsMulticast() && k != errTooBig && k != errOption || h.owns(p.Src) {
		return
	}
	if p.Proto == wire.ProtoICMPv6 && len(p.Payload) > 0 && p.Payload[0] < 128 {
		return
	}
	m := wire.ICMP{Type: wire.ICMP6Unreachable, Payload: pkt[:min(len(pkt), 1232)]}
	switch k {
	case errTTL:
		m.Type = wire.ICMP6TimeExceeded
	case errHost:
		m.Code = 3
	case errPort:
		m.Code = 4
	case errTooBig:
		m.Type, m.Rest = wire.ICMP6TooBig, uint32(mtu)
	case errProto:
		m.Type, m.Code, m.Rest = wire.ICMP6ParamProblem, 1, 6
	case errHeader:
		m.Type = wire.ICMP6ParamProblem
	case errOption:
		m.Type, m.Code = wire.ICMP6ParamProblem, 2
	}
	r, ok := h.Lookup(p.Src)
	if !ok {
		if !p.Src.IsLinkLocalUnicast() {
			return
		}
		r.If = ifn
	}
	src := h.source(r.If, p.Src)
	h.Stats.ICMPSent++
	h.sendIP(now, r.If, src, p.Src, wire.ProtoICMPv6, 0, 64, false, m.Marshal6(src, p.Src))
}

func (h *Host) receiveICMP(now Time, port int, src, dst netip.Addr, b []byte) {
	var m wire.ICMP
	var err error
	if src.Is4() {
		m, err = wire.ParseICMP(b)
	} else {
		m, err = wire.ParseICMP6(src, dst, b)
	}
	if err != nil {
		h.count(err)
		return
	}
	v6 := src.Is6()
	from := dst
	if !h.owns(dst) {
		from = h.source(port, src)
	}
	switch {
	case !v6 && m.Type == wire.ICMPEcho:
		m.Type = wire.ICMPEchoReply
		h.sendIP(now, port, from, src, wire.ProtoICMP, 0, 64, false, m.Marshal())
	case v6 && m.Type == wire.ICMP6Echo:
		m.Type = wire.ICMP6EchoReply
		h.sendIP(now, port, from, src, wire.ProtoICMPv6, 0, 64, false, m.Marshal6(from, src))
	case !v6 && m.Type == wire.ICMPEchoReply || v6 && m.Type == wire.ICMP6EchoReply:
		if h.Echo != nil {
			h.Echo(now, src, uint16(m.Rest), m.Payload)
		}
	case !v6 && m.Type == wire.ICMPUnreachable && m.Code == 4:
		if len(m.Payload) >= 28 {
			hl := int(m.Payload[0]&15) * 4
			if len(m.Payload) >= hl+8 {
				d := netip.AddrFrom4([4]byte(m.Payload[16:20]))
				s := netip.AddrFrom4([4]byte(m.Payload[12:16]))
				h.tooBig(now, s, d, m.Payload[9], m.Payload[hl:], max(int(m.Rest&0xffff), 576), 40)
			}
		}
	case v6 && m.Type == wire.ICMP6TooBig:
		if len(m.Payload) >= 48 {
			s := netip.AddrFrom16([16]byte(m.Payload[8:24]))
			d := netip.AddrFrom16([16]byte(m.Payload[24:40]))
			h.tooBig(now, s, d, m.Payload[6], m.Payload[40:], max(int(m.Rest), 1280), 60)
		}
	}
}

// tooBig applies path MTU discovery to the connection that sent the packet.
func (h *Host) tooBig(now Time, src, dst netip.Addr, proto uint8, transport []byte, mtu, hdr int) {
	if !h.owns(src) {
		return
	}
	if proto == wire.ProtoTCP {
		f := tcp.Flow{Local: src, Remote: dst, LocalPort: binary.BigEndian.Uint16(transport), RemotePort: binary.BigEndian.Uint16(transport[2:])}
		c := h.conns[f]
		if c == nil {
			return // a blind attacker must name a live connection
		}
		c.PathMTU(now, binary.BigEndian.Uint32(transport[4:]), mtu-hdr)
	}
	if old, ok := h.pmtu[dst]; !ok || mtu < old {
		h.pmtu[dst] = mtu
	}
}
