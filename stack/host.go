// Package stack joins the protocol engines into a host or router: interfaces,
// ARP and neighbour discovery, IPv4 and IPv6 with fragmentation, ICMP, UDP and
// TCP. Like the engines it is a pure state machine driven by Step.
package stack

import (
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Time is virtual time.
type Time = time.Duration

// Out is a frame leaving through a port.
type Out struct {
	Port  int
	Frame []byte
}

// Iface is a network interface.
type Iface struct {
	MAC  wire.MAC
	V4   netip.Prefix
	V6   []netip.Prefix
	MTU  int
	Down bool
}

// Route is a forwarding table entry. An invalid Via means on-link.
type Route struct {
	Prefix netip.Prefix
	Via    netip.Addr
	If     int
	Metric int
	Proto  string // empty for static and connected routes
}

// Datagram is a received UDP datagram.
type Datagram struct {
	If       int
	Src, Dst netip.AddrPort
	Data     []byte
}

// App runs on top of a host. Poll is called after every step; it returns the
// time it next wants to run, or 0.
type App interface {
	Poll(now Time, h *Host) Time
}

// Verdict is a packet filter decision.
type Verdict bool

// Filter verdicts.
const (
	Accept Verdict = true
	Drop   Verdict = false
)

// Hook inspects and may rewrite an IP packet. in or out is -1 when unknown.
type Hook func(now Time, in, out int, pkt []byte) ([]byte, Verdict)

type connEntry struct {
	flow tcp.Flow
	c    *tcp.Conn
}

// Stats counts host events.
type Stats struct {
	BadChecksum, Malformed, NoRoute, TTLExpired int
	Forwarded, Reassembled, FragsSent, Filtered int
	ICMPSent, NoPort                            int
}

// Host is a network node.
type Host struct {
	Name    string
	If      []*Iface
	Routes  []Route
	Forward bool
	Pre     Hook // on receipt, before routing
	Fwd     Hook // forwarded packets only
	Post    Hook // after routing, before transmission
	Apps    []App
	Echo    func(now Time, from netip.Addr, seq uint16, rtt []byte)
	TCP     tcp.Config // template for outgoing connections
	Stats   Stats
	Rand    *rand.Rand

	out       []Out
	neigh     map[neighKey]*neighbor
	udp       map[uint16]func(Time, Datagram)
	listeners map[uint16]*tcp.Listener
	limits    map[uint16]int // the MSS each listener was configured with
	conns     map[tcp.Flow]*tcp.Conn
	order     []connEntry
	accepted  map[uint16][]*tcp.Conn
	reasm     map[fragKey]*reassembly
	pmtu      map[netip.Addr]int
	ipID      uint32
	nextPort  uint16
	icmpAt    Time
	icmpN     int
	appAt     Time
	secret    [16]byte
}

// New returns a host with a seeded random source.
func New(name string, seed uint64) *Host {
	h := &Host{Name: name, Rand: rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15)),
		neigh: map[neighKey]*neighbor{}, udp: map[uint16]func(Time, Datagram){}, listeners: map[uint16]*tcp.Listener{},
		conns: map[tcp.Flow]*tcp.Conn{}, accepted: map[uint16][]*tcp.Conn{}, reasm: map[fragKey]*reassembly{}, limits: map[uint16]int{}, pmtu: map[netip.Addr]int{}}
	h.nextPort = 49152 + uint16(h.Rand.IntN(8192))
	h.ipID = h.Rand.Uint32()
	for i := range h.secret {
		h.secret[i] = byte(h.Rand.Uint32())
	}
	return h
}

// AddIface adds an interface and its on-link routes, returning its port.
func (h *Host) AddIface(mac wire.MAC, mtu int, prefixes ...netip.Prefix) int {
	i := &Iface{MAC: mac, MTU: mtu}
	n := len(h.If)
	h.If = append(h.If, i)
	i.V6 = append(i.V6, netip.PrefixFrom(wire.LinkLocal(mac), 64))
	for _, p := range prefixes {
		if p.Addr().Is4() {
			i.V4 = p
		} else {
			i.V6 = append(i.V6, p)
		}
		h.Routes = append(h.Routes, Route{Prefix: p.Masked(), If: n})
	}
	return n
}

// AddRoute adds a static route.
func (h *Host) AddRoute(p netip.Prefix, via netip.Addr) {
	for i, f := range h.If {
		if f.V4.IsValid() && f.V4.Contains(via) {
			h.Routes = append(h.Routes, Route{Prefix: p, Via: via, If: i})
			return
		}
		for _, q := range f.V6 {
			if q.Contains(via) {
				h.Routes = append(h.Routes, Route{Prefix: p, Via: via, If: i})
				return
			}
		}
	}
}

// ReplaceRoutes substitutes all routes learned by a protocol.
func (h *Host) ReplaceRoutes(proto string, rs []Route) {
	h.Routes = slices.DeleteFunc(h.Routes, func(r Route) bool { return r.Proto == proto })
	for _, r := range rs {
		r.Proto = proto
		h.Routes = append(h.Routes, r)
	}
}

// Lookup finds the best route: longest prefix, then lowest metric.
func (h *Host) Lookup(dst netip.Addr) (Route, bool) {
	best, ok := Route{}, false
	for _, r := range h.Routes {
		if h.If[r.If].Down || !r.Prefix.Contains(dst) {
			continue
		}
		if !ok || r.Prefix.Bits() > best.Prefix.Bits() || r.Prefix.Bits() == best.Prefix.Bits() && r.Metric < best.Metric {
			best, ok = r, true
		}
	}
	return best, ok
}

// Addr returns the primary IPv4 address.
func (h *Host) Addr() netip.Addr {
	for _, i := range h.If {
		if i.V4.IsValid() {
			return i.V4.Addr()
		}
	}
	return netip.Addr{}
}

func (h *Host) owns(a netip.Addr) bool {
	for _, i := range h.If {
		if i.V4.IsValid() && i.V4.Addr() == a {
			return true
		}
		for _, p := range i.V6 {
			if p.Addr() == a {
				return true
			}
		}
	}
	return false
}

// source picks a local address for talking to dst through interface n.
func (h *Host) source(n int, dst netip.Addr) netip.Addr {
	i := h.If[n]
	if dst.Is4() {
		return i.V4.Addr()
	}
	if !dst.IsLinkLocalUnicast() && !dst.IsLinkLocalMulticast() {
		for _, p := range i.V6 {
			if !p.Addr().IsLinkLocalUnicast() {
				return p.Addr()
			}
		}
	}
	return i.V6[0].Addr()
}

// Step advances the host: a frame received on a port, or with frame nil only
// timers. It returns the frames to transmit.
func (h *Host) Step(now Time, port int, frame []byte) []Out {
	if frame != nil && port >= 0 && port < len(h.If) && !h.If[port].Down {
		h.receive(now, port, frame)
	}
	h.expire(now)
	return h.Drain(now)
}

// Drain lets applications run and collects all pending output. Call it after
// using a connection outside Step.
func (h *Host) Drain(now Time) []Out {
	for range 4 { // applications may react to each other's loopback effects
		h.appAt = 0
		for _, a := range h.Apps {
			if t := a.Poll(now, h); t > now && (h.appAt == 0 || t < h.appAt) {
				h.appAt = t
			}
		}
		n := len(h.out)
		h.flushTCP(now)
		if len(h.out) == n {
			break
		}
	}
	o := h.out
	h.out = nil
	return o
}

func (h *Host) flushTCP(now Time) {
	closed := false
	for _, e := range h.order {
		for _, s := range e.c.Output() {
			h.sendTCP(now, e.flow.Local, e.flow.Remote, &s)
		}
		closed = closed || e.c.State() == tcp.Closed
	}
	if closed {
		h.order = slices.DeleteFunc(h.order, func(e connEntry) bool {
			if e.c.State() != tcp.Closed {
				return false
			}
			if h.conns[e.flow] == e.c {
				delete(h.conns, e.flow)
			}
			return true
		})
	}
}

// NextTimer returns the earliest deadline of any engine on the host.
func (h *Host) NextTimer() (best Time, ok bool) {
	add := func(t Time) {
		if t != 0 && (!ok || t < best) {
			best, ok = t, true
		}
	}
	add(h.appAt)
	for _, e := range h.order {
		if t, o := e.c.NextTimer(); o {
			add(t)
		}
	}
	for _, l := range h.listeners {
		if t, o := l.NextTimer(); o {
			add(t)
		}
	}
	for _, n := range h.neigh {
		add(n.at)
	}
	for _, r := range h.reasm {
		add(r.deadline)
	}
	return
}

func (h *Host) expire(now Time) {
	for _, e := range h.order {
		if t, ok := e.c.NextTimer(); ok && t <= now {
			e.c.Step(now, nil)
		}
	}
	for _, p := range sortedKeys(h.listeners) {
		r := h.listeners[p].Expire(now)
		flows := make([]tcp.Flow, 0, len(r))
		for f := range r {
			flows = append(flows, f)
		}
		slices.SortFunc(flows, func(a, b tcp.Flow) int {
			if c := a.Remote.Compare(b.Remote); c != 0 {
				return c
			}
			return int(a.RemotePort) - int(b.RemotePort)
		})
		for _, f := range flows {
			for _, s := range r[f] {
				h.sendTCP(now, f.Local, f.Remote, &s)
			}
		}
	}
	h.expireNeighbors(now)
	for k, r := range h.reasm {
		if r.deadline <= now {
			delete(h.reasm, k)
		}
	}
}

func sortedKeys[V any](m map[uint16]V) []uint16 {
	k := make([]uint16, 0, len(m))
	for p := range m {
		k = append(k, p)
	}
	slices.Sort(k)
	return k
}

// Listen starts a TCP listener on a port.
func (h *Host) Listen(port uint16, cfg tcp.Config, backlog int, cookies bool) *tcp.Listener {
	var secret [16]byte
	for i := range secret {
		secret[i] = byte(h.Rand.Uint32())
	}
	l := tcp.NewListener(cfg, backlog, cookies, secret)
	h.listeners[port] = l
	h.limits[port] = cfg.MSS
	return l
}

// Accept returns the next established connection on a port, or nil.
func (h *Host) Accept(port uint16) *tcp.Conn {
	q := h.accepted[port]
	if len(q) == 0 {
		return nil
	}
	h.accepted[port] = q[1:]
	return q[0]
}

// Dial opens a TCP connection using h.TCP as the template.
func (h *Host) Dial(now Time, dst netip.AddrPort) *tcp.Conn {
	r, ok := h.Lookup(dst.Addr())
	if !ok {
		return nil
	}
	src := h.source(r.If, dst.Addr())
	f := tcp.Flow{Local: src, Remote: dst.Addr(), RemotePort: dst.Port()}
	for range 16384 {
		h.nextPort++
		if h.nextPort < 49152 {
			h.nextPort = 49152
		}
		f.LocalPort = h.nextPort
		if h.conns[f] == nil {
			break
		}
	}
	cfg := h.TCP
	cfg.LocalPort, cfg.RemotePort = f.LocalPort, dst.Port()
	cfg.ISS = h.tupleHash(f, 1) + uint32(now/(4*time.Microsecond))
	cfg.TSOffset = h.tupleHash(f, 2)
	cfg.MSS = h.mss(r.If, dst.Addr(), cfg.MSS)
	c := tcp.NewClient(cfg, now)
	h.addConn(f, c)
	return c
}

// tupleHash keys a value to a four-tuple, so that a later connection on the
// same tuple starts with a larger sequence number (RFC 6528) and timestamp
// (RFC 7323 section 5.4), and can replace one in TIME-WAIT.
func (h *Host) tupleHash(f tcp.Flow, kind byte) uint32 {
	d := sha256.New()
	d.Write(h.secret[:])
	d.Write(f.Local.AsSlice())
	d.Write(f.Remote.AsSlice())
	d.Write([]byte{byte(f.LocalPort >> 8), byte(f.LocalPort), byte(f.RemotePort >> 8), byte(f.RemotePort), kind})
	return binary.BigEndian.Uint32(d.Sum(nil))
}

func (h *Host) mss(ifn int, dst netip.Addr, limit int) int {
	m := h.If[ifn].MTU
	if p, ok := h.pmtu[dst]; ok {
		m = min(m, p)
	}
	m -= ipHeader(dst) + 20
	if limit != 0 {
		m = min(m, limit)
	}
	return m
}

func ipHeader(a netip.Addr) int {
	if a.Is4() {
		return 20
	}
	return 40
}

func (h *Host) addConn(f tcp.Flow, c *tcp.Conn) {
	h.conns[f] = c
	h.order = append(h.order, connEntry{f, c})
}

// Conns lists live connections in creation order.
func (h *Host) Conns() []*tcp.Conn {
	r := make([]*tcp.Conn, len(h.order))
	for i, e := range h.order {
		r[i] = e.c
	}
	return r
}

// BindUDP registers a datagram handler.
func (h *Host) BindUDP(port uint16, f func(Time, Datagram)) { h.udp[port] = f }

// SendUDP sends a datagram. ifn selects the interface for broadcast and
// multicast destinations and is otherwise ignored.
func (h *Host) SendUDP(now Time, ifn int, srcPort uint16, dst netip.AddrPort, data []byte) {
	if !dst.Addr().IsMulticast() && dst.Addr() != netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		r, ok := h.Lookup(dst.Addr())
		if !ok {
			h.Stats.NoRoute++
			return
		}
		ifn = r.If
	}
	src := h.source(ifn, dst.Addr())
	if !src.IsValid() {
		src = netip.IPv4Unspecified()
	}
	b := wire.UDP{Src: srcPort, Dst: dst.Port(), Payload: data}.Marshal(src, dst.Addr())
	h.sendIP(now, ifn, src, dst.Addr(), wire.ProtoUDP, 0, 64, false, b)
}

// Ping sends an ICMP or ICMPv6 echo request.
func (h *Host) Ping(now Time, dst netip.Addr, id, seq uint16, data []byte) {
	r, ok := h.Lookup(dst)
	if !ok {
		h.Stats.NoRoute++
		return
	}
	src := h.source(r.If, dst)
	m := wire.ICMP{Type: wire.ICMPEcho, Rest: uint32(id)<<16 | uint32(seq), Payload: data}
	if dst.Is4() {
		h.sendIP(now, r.If, src, dst, wire.ProtoICMP, 0, 64, false, m.Marshal())
		return
	}
	m.Type = wire.ICMP6Echo
	h.sendIP(now, r.If, src, dst, wire.ProtoICMPv6, 0, 64, false, m.Marshal6(src, dst))
}

// Inject queues a raw frame for transmission, for traffic generators.
func (h *Host) Inject(port int, frame []byte) { h.out = append(h.out, Out{port, frame}) }

func (h *Host) flowOf(c *tcp.Conn) tcp.Flow {
	for _, e := range h.order {
		if e.c == c {
			return e.flow
		}
	}
	return tcp.Flow{}
}

// LocalAddr is the local endpoint of a live connection.
func (h *Host) LocalAddr(c *tcp.Conn) netip.AddrPort {
	f := h.flowOf(c)
	return netip.AddrPortFrom(f.Local, f.LocalPort)
}

// RemoteAddr is the remote endpoint of a live connection.
func (h *Host) RemoteAddr(c *tcp.Conn) netip.AddrPort {
	f := h.flowOf(c)
	return netip.AddrPortFrom(f.Remote, f.RemotePort)
}

// Unlisten removes a listener and resets connections nobody accepted.
func (h *Host) Unlisten(now Time, port uint16) {
	delete(h.listeners, port)
	for _, c := range h.accepted[port] {
		c.Abort(now)
	}
	delete(h.accepted, port)
}
