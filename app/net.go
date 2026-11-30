package app

import (
	"net/netip"

	"github.com/VideoGameOutlaw/packetloom/dhcp"
	"github.com/VideoGameOutlaw/packetloom/dns"
	"github.com/VideoGameOutlaw/packetloom/stack"
)

// DHCP runs a DHCP client on an interface and configures it.
type DHCP struct {
	If     int
	Client *dhcp.Client
}

// NewDHCP attaches a client to a host's interface.
func NewDHCP(h *stack.Host, ifn int) *DHCP {
	d := &DHCP{If: ifn, Client: dhcp.NewClient(h.If[ifn].MAC, h.Rand.Uint32)}
	d.Client.OnLease = func(l dhcp.Lease) {
		h.If[ifn].V4 = l.Addr
		var rs []stack.Route
		if l.Addr.IsValid() {
			rs = append(rs, stack.Route{Prefix: l.Addr.Masked(), If: ifn})
			if l.Router.IsValid() {
				rs = append(rs, stack.Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Via: l.Router, If: ifn})
			}
		}
		h.ReplaceRoutes("dhcp", rs)
	}
	h.BindUDP(dhcp.ClientPort, func(now stack.Time, g stack.Datagram) {
		if g.If == ifn {
			d.Client.Step(now, g.Data)
		}
	})
	h.Apps = append(h.Apps, d)
	return d
}

// Poll implements stack.App.
func (d *DHCP) Poll(now stack.Time, h *stack.Host) stack.Time {
	d.Client.Step(now, nil)
	for _, s := range d.Client.Output() {
		h.SendUDP(now, d.If, dhcp.ClientPort, netip.AddrPortFrom(s.To, dhcp.ServerPort), s.Data)
	}
	return d.Client.NextTimer()
}

// ServeDHCP binds a DHCP server to a host.
func ServeDHCP(h *stack.Host, ifn int, s *dhcp.Server) {
	h.BindUDP(dhcp.ServerPort, func(now stack.Time, g stack.Datagram) {
		if r := s.Handle(now, g.Data); r != nil && g.If == ifn {
			to := g.Src.Addr()
			if to.IsUnspecified() {
				to = netip.AddrFrom4([4]byte{255, 255, 255, 255})
			}
			h.SendUDP(now, ifn, dhcp.ServerPort, netip.AddrPortFrom(to, dhcp.ClientPort), r)
		}
	})
}

// ServeDNS binds an authoritative DNS server to UDP port 53 of a host.
func ServeDNS(h *stack.Host, s *dns.Server) {
	h.BindUDP(53, func(now stack.Time, g stack.Datagram) {
		if r := s.Handle(g.Data, 512); r != nil {
			h.SendUDP(now, g.If, 53, g.Src, r)
		}
	})
}

// Resolver runs an iterative resolver on a host.
type Resolver struct {
	R       *dns.Resolver
	Port    uint16
	Results []dns.Result
}

// NewResolver attaches a resolver to a host.
func NewResolver(h *stack.Host, port uint16, roots []netip.Addr) *Resolver {
	r := &Resolver{R: dns.NewResolver(roots, func() uint16 { return uint16(h.Rand.Uint32()) }), Port: port}
	h.BindUDP(port, func(now stack.Time, g stack.Datagram) {
		if g.Src.Port() == 53 {
			r.R.Step(now, g.Src.Addr(), g.Data)
		}
	})
	h.Apps = append(h.Apps, r)
	return r
}

// Poll implements stack.App.
func (r *Resolver) Poll(now stack.Time, h *stack.Host) stack.Time {
	r.R.Step(now, netip.Addr{}, nil)
	for _, q := range r.R.Output() {
		h.SendUDP(now, 0, r.Port, netip.AddrPortFrom(q.To, 53), q.Data)
	}
	r.Results = append(r.Results, r.R.Results()...)
	t, _ := r.R.NextTimer()
	return t
}
