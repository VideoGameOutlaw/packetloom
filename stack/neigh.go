package stack

import (
	"net/netip"
	"slices"
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

type neighKey struct {
	ifn  int
	addr netip.Addr
}

// neighbor is an ARP or neighbour cache entry. at is its next deadline:
// a retry while unresolved, the end of validity afterwards.
type neighbor struct {
	mac      wire.MAC
	resolved bool
	tries    int
	at       Time
	pending  [][]byte // whole IP packets
}

const (
	neighValid   = 60 * time.Second
	neighRetry   = time.Second
	neighTries   = 3
	neighPending = 64
)

// resolve transmits an IP packet to a next hop, resolving it first if needed.
func (h *Host) resolve(now Time, ifn int, next netip.Addr, pkt []byte) {
	i := h.If[ifn]
	var dst wire.MAC
	switch {
	case next.IsMulticast():
		dst = wire.MulticastMAC(next)
	case next.Is4() && (next == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || isBroadcast(i.V4, next)):
		dst = wire.Broadcast
	default:
		k := neighKey{ifn, next}
		n := h.neigh[k]
		if n == nil {
			n = &neighbor{}
			h.neigh[k] = n
		}
		if !n.resolved {
			if len(n.pending) < neighPending {
				n.pending = append(n.pending, pkt)
			}
			if n.at == 0 {
				n.at = now + neighRetry
				h.solicit(now, k)
			}
			return
		}
		dst = n.mac
	}
	h.frame(ifn, dst, pkt)
}

func isBroadcast(p netip.Prefix, a netip.Addr) bool {
	if !p.IsValid() || !a.Is4() || p.Bits() >= 31 || !p.Contains(a) {
		return false
	}
	x := a.As4()
	v := uint32(x[0])<<24 | uint32(x[1])<<16 | uint32(x[2])<<8 | uint32(x[3])
	return v|(^uint32(0)<<(32-p.Bits())) == ^uint32(0)
}

func (h *Host) frame(ifn int, dst wire.MAC, pkt []byte) {
	i := h.If[ifn]
	if i.Down {
		return
	}
	t := uint16(wire.EtherIPv4)
	if pkt[0]>>4 == 6 {
		t = wire.EtherIPv6
	}
	h.out = append(h.out, Out{ifn, wire.Ethernet{Dst: dst, Src: i.MAC, Type: t, Payload: pkt}.Marshal()})
}

func (h *Host) solicit(now Time, k neighKey) {
	i := h.If[k.ifn]
	if k.addr.Is4() {
		a := wire.ARP{Op: wire.ARPRequest, SenderMAC: i.MAC, SenderAddr: i.V4.Addr(), TargetAddr: k.addr}
		h.out = append(h.out, Out{k.ifn, wire.Ethernet{Dst: wire.Broadcast, Src: i.MAC, Type: wire.EtherARP, Payload: a.Marshal()}.Marshal()})
		return
	}
	dst := wire.SolicitedNode(k.addr)
	src := h.source(k.ifn, k.addr)
	m := wire.ICMP{Type: wire.ICMP6NeighborSol, Payload: wire.ND{Target: k.addr, LL: i.MAC, HasLL: true}.Marshal(wire.NDSourceLL)}
	h.sendIP(now, k.ifn, src, dst, wire.ProtoICMPv6, 0, 255, false, m.Marshal6(src, dst))
}

// learn records a resolution and releases packets that waited for it.
func (h *Host) learn(now Time, ifn int, a netip.Addr, m wire.MAC, create bool) {
	k := neighKey{ifn, a}
	n := h.neigh[k]
	if n == nil {
		if !create {
			return
		}
		n = &neighbor{}
		h.neigh[k] = n
	}
	n.mac, n.resolved, n.tries, n.at = m, true, 0, now+neighValid
	p := n.pending
	n.pending = nil
	for _, pkt := range p {
		h.frame(ifn, m, pkt)
	}
}

func (h *Host) expireNeighbors(now Time) {
	var due []neighKey
	for k, n := range h.neigh {
		if n.at != 0 && n.at <= now {
			due = append(due, k)
		}
	}
	slices.SortFunc(due, func(a, b neighKey) int {
		if a.ifn != b.ifn {
			return a.ifn - b.ifn
		}
		return a.addr.Compare(b.addr)
	})
	for _, k := range due {
		n := h.neigh[k]
		if n.resolved {
			delete(h.neigh, k) // stale: resolve again on next use
			continue
		}
		if n.tries++; n.tries >= neighTries {
			for _, p := range n.pending {
				h.icmpError(now, k.ifn, p, errHost, 0)
			}
			delete(h.neigh, k)
			continue
		}
		n.at = now + neighRetry
		h.solicit(now, k)
	}
}

func (h *Host) receiveARP(now Time, ifn int, b []byte) {
	a, err := wire.ParseARP(b)
	if err != nil {
		h.Stats.Malformed++
		return
	}
	i := h.If[ifn]
	mine := i.V4.IsValid() && a.TargetAddr == i.V4.Addr()
	if !a.SenderAddr.IsUnspecified() && i.V4.IsValid() && a.SenderAddr != i.V4.Addr() {
		h.learn(now, ifn, a.SenderAddr, a.SenderMAC, mine)
	}
	if mine && a.Op == wire.ARPRequest {
		r := wire.ARP{Op: wire.ARPReply, SenderMAC: i.MAC, SenderAddr: i.V4.Addr(), TargetMAC: a.SenderMAC, TargetAddr: a.SenderAddr}
		h.out = append(h.out, Out{ifn, wire.Ethernet{Dst: a.SenderMAC, Src: i.MAC, Type: wire.EtherARP, Payload: r.Marshal()}.Marshal()})
	}
}

// receiveND handles neighbour solicitations and advertisements.
func (h *Host) receiveND(now Time, ifn int, p *wire.IPv6, m wire.ICMP) {
	if p.Hop != 255 || m.Code != 0 { // RFC 4861 section 7.1: must be on-link
		return
	}
	opt := uint8(wire.NDSourceLL)
	if m.Type == wire.ICMP6NeighborAdv {
		opt = wire.NDTargetLL
	}
	n, err := wire.ParseND(m.Payload, opt)
	if err != nil || n.Target.IsMulticast() {
		h.Stats.Malformed++
		return
	}
	if m.Type == wire.ICMP6NeighborAdv {
		if n.HasLL {
			h.learn(now, ifn, n.Target, n.LL, false)
		}
		return
	}
	if !h.owns(n.Target) {
		return
	}
	dst := p.Src
	flags := uint32(0x60000000) // solicited, override
	if p.Src.IsUnspecified() {  // duplicate address detection by the peer
		dst = netip.AddrFrom16([16]byte{0xff, 2, 15: 1})
		flags = 0x20000000
	} else if n.HasLL {
		h.learn(now, ifn, p.Src, n.LL, true)
	}
	r := wire.ICMP{Type: wire.ICMP6NeighborAdv, Rest: flags, Payload: wire.ND{Target: n.Target, LL: h.If[ifn].MAC, HasLL: true}.Marshal(wire.NDTargetLL)}
	h.sendIP(now, ifn, n.Target, dst, wire.ProtoICMPv6, 0, 255, false, r.Marshal6(n.Target, dst))
}
