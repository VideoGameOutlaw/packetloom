package sim_test

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"net/netip"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/app"
	"github.com/VideoGameOutlaw/packetloom/bridge"
	"github.com/VideoGameOutlaw/packetloom/nat"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

func build(t *testing.T, text string) *sim.Topology {
	t.Helper()
	n, err := sim.Build(text)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// ping sends one echo and reports whether the reply returned intact.
func ping(n *sim.Topology, from, to string, size int, wait time.Duration) bool {
	h := n.Hosts[from]
	data := bytes.Repeat([]byte{0xa5}, size)
	ok := false
	h.Echo = func(_ time.Duration, _ netip.Addr, _ uint16, b []byte) { ok = bytes.Equal(b, data) }
	h.Ping(n.Now, netip.MustParseAddr(to), 7, 1, data)
	n.Run(n.Now + wait)
	return ok
}

func TestPingARPAndND(t *testing.T) {
	n := build(t, `
host a
host b
link a=10.0.0.1/24,fd00::1/64 b=10.0.0.2/24,fd00::2/64 rate 100mbit delay 1ms`)
	kinds := map[uint16]int{}
	n.Trace = func(r sim.Record) { e, _ := wire.ParseEthernet(r.Frame); kinds[e.Type]++ }
	if !ping(n, "a", "10.0.0.2", 56, time.Second) || !ping(n, "a", "fd00::2", 56, time.Second) {
		t.Fatal("no echo reply")
	}
	// ARP request and reply, ICMP echo pair; NS, NA and ICMPv6 echo pair.
	if kinds[wire.EtherARP] != 2 || kinds[wire.EtherIPv4] != 2 || kinds[wire.EtherIPv6] != 4 {
		t.Fatalf("frames by type: %v", kinds)
	}
	if ping(n, "a", "10.0.0.9", 8, 5*time.Second) {
		t.Fatal("reply from a host that does not exist")
	}
}

const routed = `
host a
host b
router r1
router r2
link a=10.0.1.2/24,fd01::2/64 r1=10.0.1.1/24,fd01::1/64 delay 1ms
link r1=10.0.9.1/24,fd09::1/64 r2=10.0.9.2/24,fd09::2/64 delay 5ms mtu 1300
link r2=10.0.2.1/24,fd02::1/64 b=10.0.2.2/24,fd02::2/64 delay 1ms
route a 0.0.0.0/0 via 10.0.1.1
route b 0.0.0.0/0 via 10.0.2.1
route a ::/0 via fd01::1
route b ::/0 via fd02::1
route r1 10.0.2.0/24 via 10.0.9.2
route r2 10.0.1.0/24 via 10.0.9.1
route r1 fd02::/64 via fd09::2
route r2 fd01::/64 via fd09::1
`

func TestFragmentationAcrossSmallMTU(t *testing.T) {
	n := build(t, routed)
	if !ping(n, "a", "10.0.2.2", 5000, time.Second) {
		t.Fatal("IPv4 fragments were not reassembled")
	}
	if n.Hosts["b"].Stats.Reassembled != 1 {
		t.Fatalf("reassembled %d", n.Hosts["b"].Stats.Reassembled)
	}
	// IPv6 routers do not fragment: the first attempt earns a Packet Too Big
	// for the request, the second one for the reply; then both ends know.
	for range 2 {
		if ping(n, "a", "fd02::2", 1400, time.Second) {
			t.Fatal("oversized IPv6 packet crossed a small link")
		}
	}
	if !ping(n, "a", "fd02::2", 1400, time.Second) {
		t.Fatal("path MTU was not learned")
	}
}

func transfer(t *testing.T, n *sim.Topology, from, to, addr string, total int64, cc func() tcp.Congestion, limit time.Duration) (*app.Bulk, *app.Sink) {
	t.Helper()
	s := &app.Sink{Port: 80}
	n.Hosts[to].Listen(80, tcp.Config{RcvBuf: 4 << 20, ECN: true}, 16, true)
	n.Hosts[to].Apps = append(n.Hosts[to].Apps, s)
	b := &app.Bulk{Dst: netip.AddrPortFrom(netip.MustParseAddr(addr), 80), Total: total, NewCC: cc}
	n.Hosts[from].Apps = append(n.Hosts[from].Apps, b)
	n.Run(n.Now + limit)
	return b, s
}

func TestPathMTUDiscovery(t *testing.T) {
	for _, dst := range []string{"10.0.2.2", "fd02::2"} {
		n := build(t, routed)
		biggest, tooBig := 0, 0
		n.Trace = func(r sim.Record) {
			if r.Link.Name == "r2-b" && r.To == n.Index("b") {
				biggest = max(biggest, len(r.Frame)-14)
			}
			e, _ := wire.ParseEthernet(r.Frame)
			if e.Type == wire.EtherIPv4 {
				if p, _ := wire.ParseIPv4(e.Payload); p.Proto == wire.ProtoICMP && len(p.Payload) > 1 && p.Payload[0] == 3 && p.Payload[1] == 4 {
					tooBig++
				}
			} else if e.Type == wire.EtherIPv6 {
				if p, _ := wire.ParseIPv6(e.Payload); p.Proto == wire.ProtoICMPv6 && len(p.Payload) > 0 && p.Payload[0] == 2 {
					tooBig++
				}
			}
		}
		_, s := transfer(t, n, "a", "b", dst, 500_000, tcp.NewCubic, 20*time.Second)
		if s.Received != 500_000 {
			t.Fatalf("%s: received %d", dst, s.Received)
		}
		if biggest != 1300 || tooBig == 0 {
			t.Fatalf("%s: largest packet %d, too-big messages %d", dst, biggest, tooBig)
		}
	}
}

func TestTTLExpiryAndUnreachable(t *testing.T) {
	n := build(t, routed)
	got := map[[2]uint8]int{}
	n.Trace = func(r sim.Record) {
		if r.To != n.Index("a") {
			return
		}
		e, _ := wire.ParseEthernet(r.Frame)
		if p, err := wire.ParseIPv4(e.Payload); err == nil && p.Proto == wire.ProtoICMP {
			m, err := wire.ParseICMP(p.Payload)
			if err != nil {
				t.Error(err)
			}
			got[[2]uint8{m.Type, m.Code}]++
		}
	}
	a := n.Hosts["a"]
	a.SendUDP(0, 0, 4000, netip.MustParseAddrPort("10.0.2.2:9"), []byte("x")) // closed port
	n.Hosts["r1"].AddRoute(netip.MustParsePrefix("10.7.0.0/16"), netip.MustParseAddr("10.0.9.2"))
	n.Hosts["r2"].AddRoute(netip.MustParsePrefix("10.7.0.0/16"), netip.MustParseAddr("10.0.9.1")) // a loop
	a.SendUDP(0, 0, 4000, netip.MustParseAddrPort("10.7.0.1:9"), []byte("x"))
	a.SendUDP(0, 0, 4000, netip.MustParseAddrPort("192.0.2.1:9"), []byte("x")) // no route at r1
	n.Run(time.Second)
	want := map[[2]uint8]int{{3, 3}: 1, {11, 0}: 1, {3, 0}: 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("ICMP errors %v, want %v", got, want)
	}
}

func TestDeterminism(t *testing.T) {
	run := func(seed int) string {
		n := build(t, fmt.Sprintf(`
seed %d
host a
host b
link a=10.0.0.1/24 b=10.0.0.2/24 rate 5mbit delay 20ms jitter 8ms ge 0.02 0.3 0 0.6 reorder 0.02 10ms dup 0.01 corrupt 0.01 queue fqcodel 100000`, seed))
		h := fnv.New64a()
		n.Trace = func(r sim.Record) { fmt.Fprint(h, r.Sent, r.Arrive, r.Fate); h.Write(r.Frame) }
		_, s := transfer(t, n, "a", "b", "10.0.0.2", 300_000, tcp.NewCubic, 60*time.Second)
		if s.Received != 300_000 {
			t.Fatalf("seed %d received %d", seed, s.Received)
		}
		return fmt.Sprintf("%x", h.Sum64())
	}
	if a, b := run(1), run(1); a != b {
		t.Fatalf("same seed, different runs: %s %s", a, b)
	}
	if run(1) == run(2) {
		t.Fatal("different seeds gave the same run")
	}
}

func TestSpanningTreeBreaksLoops(t *testing.T) {
	n := build(t, `
host a
host b
switch s1 stp priority 4096
switch s2 stp
switch s3 stp
link a=10.0.0.1/24 s1
link s1 s2
link s2 s3
link s3 s1
link b=10.0.0.2/24 s3`)
	n.Run(60 * time.Second)
	for name, s := range n.Switches {
		if s.Root() != n.Switches["s1"].ID {
			t.Fatalf("%s elected %x", name, s.Root())
		}
	}
	blocked := 0
	for _, s := range n.Switches {
		for p := range s.Ports() {
			if s.State(p) == bridge.Blocking {
				blocked++
			}
		}
	}
	if blocked != 1 {
		t.Fatalf("%d blocked ports, want exactly 1 in a triangle", blocked)
	}
	frames := 0
	n.Trace = func(r sim.Record) {
		if e, _ := wire.ParseEthernet(r.Frame); e.Type == wire.EtherARP && r.Fate == sim.Delivered {
			frames++
		}
	}
	if !ping(n, "a", "10.0.0.2", 10, time.Second) {
		t.Fatal("no path through the tree")
	}
	if frames > 12 {
		t.Fatalf("%d ARP frames: the loop is open", frames)
	}
	n.Find("s1", "s3").Down = true
	n.Run(n.Now + 60*time.Second)
	if !ping(n, "a", "10.0.0.2", 10, 2*time.Second) {
		t.Fatal("tree did not heal after link failure")
	}
}

const square = `
host a
host b
router r1 %[1]s
router r2 %[1]s
router r3 %[1]s
router r4 %[1]s
link a=10.1.0.2/24 r1=10.1.0.1/24
link r1=10.0.12.1/24 r2=10.0.12.2/24 delay 2ms
link r2=10.0.24.2/24 r4=10.0.24.4/24 delay 2ms
link r1=10.0.13.1/24 r3=10.0.13.3/24 delay 2ms cost 5
link r3=10.0.34.3/24 r4=10.0.34.4/24 delay 2ms cost 5
link r4=10.4.0.1/24 b=10.4.0.2/24
route a 0.0.0.0/0 via 10.1.0.1
route b 0.0.0.0/0 via 10.4.0.1
`

func TestRoutingConvergesAndHeals(t *testing.T) {
	for _, proto := range []string{"dv", "ls"} {
		n := build(t, fmt.Sprintf(square, proto))
		n.Run(20 * time.Second)
		if !ping(n, "a", "10.4.0.2", 10, time.Second) {
			t.Fatalf("%s: no route", proto)
		}
		r, _ := n.Hosts["r1"].Lookup(netip.MustParseAddr("10.4.0.2"))
		if proto == "ls" && r.Via != netip.MustParseAddr("10.0.12.2") {
			t.Fatalf("ls chose %v over the cheaper path", r.Via)
		}
		via := "r2"
		if r.Via == netip.MustParseAddr("10.0.13.3") {
			via = "r3"
		}
		l := n.Find("r1", via)
		l.Down = true
		healed := time.Duration(0)
		start := n.Now
		for n.Now < start+60*time.Second {
			if ping(n, "a", "10.4.0.2", 10, 100*time.Millisecond) {
				healed = n.Now - start
				break
			}
		}
		if healed == 0 {
			t.Fatalf("%s did not heal", proto)
		}
		// Link state detects by dead interval; distance vector by timeout.
		limit := map[string]time.Duration{"ls": 5 * time.Second, "dv": 25 * time.Second}[proto]
		if healed > limit {
			t.Fatalf("%s healed after %v, limit %v", proto, healed, limit)
		}
		t.Logf("%s healed in %v", proto, healed)
		l.Down = false
		n.Run(n.Now + 30*time.Second)
		if r2, _ := n.Hosts["r1"].Lookup(netip.MustParseAddr("10.4.0.2")); proto == "ls" && r2.Via != r.Via {
			t.Fatalf("%s did not return to %v", proto, r.Via)
		}
	}
}

func TestDVDoesNotCountPastInfinity(t *testing.T) {
	n := build(t, fmt.Sprintf(square, "dv"))
	n.Run(20 * time.Second)
	n.Find("r4", "b").Down = true
	n.Hosts["r4"].If[2].Down = true
	p := netip.MustParsePrefix("10.4.0.0/24")
	n.Find("r2", "r4").Down = true
	n.Find("r3", "r4").Down = true
	n.Run(n.Now + 60*time.Second)
	for name, d := range n.DV {
		if name != "r4" && d.Metric(p) < 16 {
			t.Fatalf("%s still believes %s is %d away", name, p, d.Metric(p))
		}
	}
}

const home = `
host in1
host in2
host out
router gw nat 1
switch lan
link in1=192.168.0.10/24 lan
link in2=192.168.0.11/24 lan
link lan gw=192.168.0.1/24
link gw=203.0.113.1/24 out=203.0.113.9/24 delay 5ms mtu 1400
route in1 0.0.0.0/0 via 192.168.0.1
route in2 0.0.0.0/0 via 192.168.0.1
`

func TestNATAndFirewall(t *testing.T) {
	n := build(t, home)
	var seen []netip.AddrPort
	out := n.Hosts["out"]
	out.BindUDP(53, func(now time.Duration, d stack.Datagram) {
		seen = append(seen, d.Src)
		out.SendUDP(now, 0, 53, d.Src, append([]byte("re:"), d.Data...))
	})
	got := map[string]string{}
	for _, name := range []string{"in1", "in2"} {
		h := n.Hosts[name]
		h.BindUDP(5000, func(_ time.Duration, d stack.Datagram) { got[name] = string(d.Data) })
		h.SendUDP(0, 0, 5000, netip.MustParseAddrPort("203.0.113.9:53"), []byte(name))
	}
	n.Run(time.Second)
	if got["in1"] != "re:in1" || got["in2"] != "re:in2" {
		t.Fatalf("replies %v", got)
	}
	if len(seen) != 2 || seen[0] == seen[1] || seen[0].Addr() != netip.MustParseAddr("203.0.113.1") || seen[1].Addr() != seen[0].Addr() {
		t.Fatalf("outside saw %v", seen)
	}
	if !ping(n, "in1", "203.0.113.9", 50, time.Second) {
		t.Fatal("ICMP echo did not cross the NAT")
	}
	// TCP through NAT, including path MTU errors quoting translated packets.
	_, s := transfer(t, n, "in2", "out", "203.0.113.9", 100_000, tcp.NewReno, 10*time.Second)
	if s.Received != 100_000 {
		t.Fatalf("TCP through NAT delivered %d", s.Received)
	}
	if n.Hosts["out"].Stats.BadChecksum+n.Hosts["in2"].Stats.BadChecksum != 0 {
		t.Fatal("NAT broke a checksum")
	}
	// Unsolicited inbound is refused unless published.
	gw := n.NAT["gw"]
	gw.Rules = []nat.Rule{{In: 2, States: []nat.State{nat.New, nat.Invalid}, DPort: 8080, Allow: true}, {In: 2, States: []nat.State{nat.New, nat.Invalid}}}
	in := &app.Sink{Port: 8080}
	n.Hosts["in1"].Listen(8080, tcp.Config{}, 4, false)
	n.Hosts["in1"].Apps = append(n.Hosts["in1"].Apps, in)
	out.AddRoute(netip.MustParsePrefix("192.168.0.0/24"), netip.MustParseAddr("203.0.113.1"))
	blocked := &app.Bulk{Dst: netip.MustParseAddrPort("192.168.0.10:80"), Total: 10}
	open := &app.Bulk{Dst: netip.MustParseAddrPort("203.0.113.1:8080"), Total: 1000}
	gw.Forwards = []nat.Forward{{Proto: wire.ProtoTCP, Port: 8080, To: netip.MustParseAddrPort("192.168.0.10:8080"), Outside: 1}}
	out.Apps = append(out.Apps, blocked, open)
	n.Run(n.Now + 5*time.Second)
	if blocked.Conn.State() != tcp.SynSent {
		t.Fatalf("firewall let an unsolicited connection reach %v", blocked.Conn.State())
	}
	if in.Received != 1000 {
		t.Fatalf("published port delivered %d: client %v", in.Received, open.Conn.State())
	}
}

func TestSynFloodAgainstCookies(t *testing.T) {
	for _, cookies := range []bool{false, true} {
		n := build(t, `
host good
host bad
host srv
switch s
link good=10.0.0.1/8 s delay 2ms
link bad=10.0.0.2/8 s delay 2ms
link srv=10.0.0.3/8 s delay 2ms`)
		l := n.Hosts["srv"].Listen(80, tcp.Config{}, 64, cookies)
		sink := &app.Sink{Port: 80}
		n.Hosts["srv"].Apps = append(n.Hosts["srv"].Apps, sink)
		bad := n.Index("bad")
		// Forged sources: the attacker never answers the SYN-ACK. The server
		// must know a MAC to reply to, so the forged hosts are static here.
		for i := range 3000 {
			n.At(time.Duration(i)*time.Millisecond, func() {
				src := netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)})
				dst := netip.MustParseAddr("10.0.0.3")
				s := wire.TCP{Src: uint16(1024 + i), Dst: 80, Seq: uint32(i) * 77777, Flags: wire.SYN, Wnd: 1000}
				p := wire.IPv4{TTL: 64, Proto: wire.ProtoTCP, Src: src, Dst: dst, Payload: s.Marshal(src, dst)}
				f := wire.Ethernet{Dst: n.Hosts["srv"].If[0].MAC, Src: n.Hosts["bad"].If[0].MAC, Type: wire.EtherIPv4, Payload: p.Marshal()}
				n.Nodes[bad].(*stack.Host).Inject(0, f.Marshal())
				n.Kick(bad)
			})
		}
		b := &app.Bulk{Dst: netip.MustParseAddrPort("10.0.0.3:80"), Total: 50_000, Start: time.Second}
		n.Hosts["good"].Apps = append(n.Hosts["good"].Apps, b)
		n.Run(3 * time.Second)
		if cookies && (sink.Received != 50_000 || l.CookiesAccepted != 1 || l.CookiesSent < 2000) {
			t.Fatalf("with cookies: received %d, accepted %d, sent %d", sink.Received, l.CookiesAccepted, l.CookiesSent)
		}
		if cookies && !b.Conn.SackOK() {
			t.Fatal("cookie handshake lost SACK")
		}
		if !cookies && sink.Received != 0 {
			t.Fatal("without cookies the flood should have starved the client")
		}
	}
}

func TestLossyTransferOnBothFamilies(t *testing.T) {
	for i, dst := range []string{"10.0.0.2", "fd00::2"} {
		n := build(t, `
host a
host b
link a=10.0.0.1/24,fd00::1/64 b=10.0.0.2/24,fd00::2/64 rate 50mbit delay 5ms loss 0.02`)
		_, s := transfer(t, n, "a", "b", dst, 200_000, tcp.NewCubic, 30*time.Second)
		if s.Received != 200_000 {
			t.Fatalf("%d: %s received %d", i, dst, s.Received)
		}
	}
}
