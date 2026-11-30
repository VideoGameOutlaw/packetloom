package app_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/app"
	"github.com/VideoGameOutlaw/packetloom/dhcp"
	"github.com/VideoGameOutlaw/packetloom/dns"
	"github.com/VideoGameOutlaw/packetloom/http1"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/tcp"
)

type web struct{ conns map[*tcp.Conn]*http1.Server }

func (w *web) Poll(now stack.Time, h *stack.Host) stack.Time {
	for c := h.Accept(80); c != nil; c = h.Accept(80) {
		w.conns[c] = http1.NewServer(func(m *http1.Message) *http1.Message {
			return &http1.Message{Status: 200, Reason: "OK", Body: []byte("hello " + m.Header.Get("Host")), Close: true}
		})
	}
	var b [2048]byte
	for c, s := range w.conns {
		for c.Readable() > 0 {
			c.Write(now, s.Step(b[:c.Read(now, b[:])]))
		}
		if s.Closed {
			c.Close(now)
			delete(w.conns, c)
		}
	}
	return 0
}

// TestBootToPage takes a bare host from nothing to a web page: DHCP gives it
// an address, the resolver walks from a root server, and HTTP fetches a page
// through a NAT, all inside the simulator.
func TestBootToPage(t *testing.T) {
	n, err := sim.Build(`
host pc
router gw nat 1
host root
host site
switch isp
link pc gw=192.168.1.1/24 delay 1ms loss 0.02
link gw=203.0.113.1/24 isp delay 5ms
link root=203.0.113.53/24 isp delay 2ms
link site=203.0.113.80/24 isp delay 2ms`)
	if err != nil {
		t.Fatal(err)
	}
	pc, gw := n.Hosts["pc"], n.Hosts["gw"]
	app.ServeDHCP(gw, 0, &dhcp.Server{Addr: netip.MustParsePrefix("192.168.1.1/24"), First: netip.MustParseAddr("192.168.1.50"), Count: 10,
		Router: netip.MustParseAddr("192.168.1.1"), DNS: netip.MustParseAddr("203.0.113.53"), LeaseTime: time.Hour})
	rootZone, err := dns.ParseZone("", "@ 9 SOA a. b. 1 1 1 1 30\ntest 900 NS ns.test.\nns.test 900 A 203.0.113.80")
	if err != nil {
		t.Fatal(err)
	}
	siteZone, err := dns.ParseZone("test", "@ 9 SOA a. b. 1 1 1 1 30\nwww.loom 60 A 203.0.113.80")
	if err != nil {
		t.Fatal(err)
	}
	app.ServeDNS(n.Hosts["root"], &dns.Server{Zones: []*dns.Zone{rootZone}})
	app.ServeDNS(n.Hosts["site"], &dns.Server{Zones: []*dns.Zone{siteZone}})
	n.Hosts["site"].Listen(80, tcp.Config{}, 4, false)
	n.Hosts["site"].Apps = append(n.Hosts["site"].Apps, &web{map[*tcp.Conn]*http1.Server{}})

	d := app.NewDHCP(pc, 0)
	n.Run(30 * time.Second)
	if d.Client.State != dhcp.Bound || pc.Addr() != netip.MustParseAddr("192.168.1.50") {
		t.Fatalf("DHCP %v %v", d.Client.State, pc.Addr())
	}
	r := app.NewResolver(pc, 5353, []netip.Addr{d.Client.Lease.DNS})
	r.R.Lookup(n.Now, "www.loom.test", dns.A)
	n.Run(n.Now + 20*time.Second)
	if len(r.Results) != 1 || len(r.Results[0].Answer) != 1 {
		t.Fatalf("DNS %+v", r.Results)
	}
	c := pc.Dial(n.Now, netip.AddrPortFrom(r.Results[0].Answer[0].Addr, 80))
	h := http1.NewClient()
	n.Run(n.Now + 5*time.Second)
	c.Write(n.Now, h.Send(&http1.Message{Method: "GET", Target: "/", Header: http1.Header{{Name: "Host", Value: "www.loom.test"}}}))
	n.Run(n.Now + 5*time.Second)
	b := make([]byte, 4096)
	ms, err := h.Step(b[:c.Read(n.Now, b)])
	if err != nil || len(ms) != 1 || string(ms[0].Body) != "hello www.loom.test" {
		t.Fatalf("HTTP %v %v (%v)", ms, err, c.State())
	}
	if n.NAT["gw"].Translated == 0 {
		t.Fatal("the NAT was not involved")
	}
}
