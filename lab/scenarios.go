package lab

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/VideoGameOutlaw/packetloom/app"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

var nan = math.NaN()

// ports classifies a frame by a TCP or UDP port, or -1.
func ports(f []byte) (src, dst int, proto byte) {
	if len(f) < 38 || binary.BigEndian.Uint16(f[12:]) != wire.EtherIPv4 {
		return -1, -1, 0
	}
	hl := 14 + int(f[14]&15)*4
	if f[23] != wire.ProtoTCP && f[23] != wire.ProtoUDP || len(f) < hl+4 {
		return -1, -1, f[23]
	}
	return int(binary.BigEndian.Uint16(f[hl:])), int(binary.BigEndian.Uint16(f[hl+2:])), f[23]
}

// byPort numbers flows by well-known TCP port; everything else is other.
func byPort(other int, m map[int]int) func([]byte) int {
	return func(f []byte) int {
		s, d, _ := ports(f)
		if v, ok := m[s]; ok {
			return v
		}
		if v, ok := m[d]; ok {
			return v
		}
		return other
	}
}

// pinger sends an echo request on a fixed interval and times the replies.
type pinger struct {
	dst       netip.Addr
	every     time.Duration
	next      stack.Time
	seq       uint16
	sent      map[uint16]stack.Time
	last      float64 // ms
	all       []float64
	received  int
	gaps      []stack.Time
	lastReply stack.Time
}

func newPinger(h *stack.Host, dst string, every time.Duration) *pinger {
	p := &pinger{dst: netip.MustParseAddr(dst), every: every, sent: map[uint16]stack.Time{}, last: nan}
	h.Echo = func(now stack.Time, _ netip.Addr, seq uint16, _ []byte) {
		if t, ok := p.sent[seq]; ok {
			p.last = (now - t).Seconds() * 1000
			p.all = append(p.all, p.last)
			p.received++
			p.gaps = append(p.gaps, now-p.lastReply)
			p.lastReply = now
		}
	}
	h.Apps = append(h.Apps, p)
	return p
}

// Poll implements stack.App.
func (p *pinger) Poll(now stack.Time, h *stack.Host) stack.Time {
	for p.next <= now {
		p.seq++
		p.sent[p.seq] = now
		h.Ping(now, p.dst, 1, p.seq, make([]byte, 32))
		p.next += p.every
	}
	return p.next
}

func (p *pinger) quantile(q float64) float64 {
	if len(p.all) == 0 {
		return nan
	}
	s := slices.Clone(p.all)
	slices.Sort(s)
	return s[int(q*float64(len(s)-1))]
}

func addBulk(t *sim.Topology, from, to, dst string, port uint16, cc func() tcp.Congestion, edit func(*app.Bulk)) (*app.Bulk, *app.Sink) {
	s := &app.Sink{Port: port}
	t.Hosts[to].Listen(port, tcp.Config{RcvBuf: 4 << 20, ECN: true}, 64, false)
	t.Hosts[to].Apps = append(t.Hosts[to].Apps, s)
	b := &app.Bulk{Dst: netip.AddrPortFrom(netip.MustParseAddr(dst), port), NewCC: cc}
	if edit != nil {
		edit(b)
	}
	t.Hosts[from].Apps = append(t.Hosts[from].Apps, b)
	return b, s
}

// plotConn samples cwnd, ssthresh and smoothed RTT of a connection.
func (r *Run) plotConn(n *sim.Net, name string, b *app.Bulk, color int, ssthresh bool) {
	live := func(f func() float64) func() float64 {
		return func() float64 {
			if b.Conn == nil || b.Conn.State() < tcp.Established {
				return nan
			}
			return f()
		}
	}
	r.sample(n, name+" cwnd", 0, color, false, live(func() float64 { return float64(b.Conn.Cwnd()) / 1024 }))
	if ssthresh {
		r.sample(n, name+" ssthresh", 0, color, true, live(func() float64 {
			return float64(min(b.Conn.Info().Ssthresh, 4*b.Conn.Cwnd())) / 1024
		}))
	}
	r.sample(n, name+" RTT", 1, color, false, live(func() float64 { return b.Conn.Info().SRTT.Seconds() * 1000 }))
}

var threePanels = []Panel{{"Congestion window", "KiB"}, {"Round-trip time", "ms"}, {"Bottleneck queue", "KiB"}}

func build(r *Run) (*sim.Topology, error) {
	t, err := sim.Build(r.Topology)
	if err != nil {
		return nil, err
	}
	r.record(t.Net)
	return t, nil
}

func (r *Run) until() time.Duration { return time.Duration(r.Duration * 1e9) }

func bufferbloat() (*Scenario, error) {
	s := &Scenario{ID: "bufferbloat", Title: "Bufferbloat", Text: "One upload and one ping share a 2 Mbit/s uplink with a 200 kB buffer. A plain queue lets the upload fill it, and every ping waits behind it. FQ-CoDel gives the ping its own queue and drops early from the upload's."}
	for _, q := range []string{"droptail", "fqcodel"} {
		r := &Run{Name: map[string]string{"droptail": "Drop-tail", "fqcodel": "FQ-CoDel"}[q], Duration: 8, Focus: 3.2, Span: 0.42, Step: 0.02, Panels: threePanels,
			Lanes: []string{"laptop", "gateway", "office"}, Flows: []string{"upload", "ping", "other"}, flow: byPort(2, map[int]int{80: 0})}
		base := r.flow
		r.flow = func(f []byte) int {
			if _, _, p := ports(f); p == wire.ProtoICMP {
				return 1
			}
			return base(f)
		}
		r.Topology = fmt.Sprintf(`seed 4
host laptop
router gateway
host office
link laptop=10.0.0.2/24 gateway=10.0.0.1/24 rate 100mbit delay 1ms
link gateway=10.1.0.1/24 office=10.1.0.2/24 rate 2mbit delay 15ms queue %s 200000
route laptop 0.0.0.0/0 via 10.0.0.1
route office 0.0.0.0/0 via 10.1.0.1
`, q)
		t, err := build(r)
		if err != nil {
			return nil, err
		}
		b, k := addBulk(t, "laptop", "office", "10.1.0.2", 80, tcp.NewCubic, func(b *app.Bulk) { b.Start = 500 * time.Millisecond })
		p := newPinger(t.Hosts["laptop"], "10.1.0.2", 100*time.Millisecond)
		r.plotConn(t.Net, "upload", b, 0, true)
		r.sample(t.Net, "ping", 1, 1, false, func() float64 { return p.last })
		bq := t.Links[1].Queue(t.Index("gateway"))
		r.sample(t.Net, "queue", 2, 3, false, func() float64 { return float64(bq.Bytes()) / 1024 })
		t.Run(r.until())
		r.fact("Median ping", "ms", "%.0f", p.quantile(0.5))
		r.fact("95th centile", "ms", "%.0f", p.quantile(0.95))
		r.fact("Upload", "Mbit/s", "%.2f", float64(k.Received)*8/(r.Duration-0.5)/1e6)
		r.fact("Resent", "segments", "%d", b.Conn.Stats.Retransmits)
		s.Runs = append(s.Runs, r)
	}
	return s, nil
}

func fairness() (*Scenario, error) {
	s := &Scenario{ID: "fairness", Title: "CUBIC against BBR", Text: "Two senders share a 3 Mbit/s line of 40 ms. CUBIC grows until a packet is lost; the BBR-style controller models the bandwidth and the empty-queue delay. Who wins depends on the buffer between them."}
	for _, q := range []int{8000, 90000} {
		r := &Run{Name: map[int]string{8000: "Shallow, 8 kB", 90000: "Deep, 90 kB"}[q], Duration: 12, Focus: 5, Span: 0.3, Step: 0.03, Panels: threePanels,
			Lanes: []string{"cubic", "bbr", "relay", "sink"}, Flows: []string{"CUBIC", "BBR", "other"}, flow: byPort(2, map[int]int{80: 0, 81: 1})}
		r.Topology = fmt.Sprintf(`seed 9
host cubic
host bbr
router relay
host sink
link cubic=10.0.1.2/24 relay=10.0.1.1/24 rate 100mbit delay 2ms
link bbr=10.0.2.2/24 relay=10.0.2.1/24 rate 100mbit delay 2ms
link relay=10.0.3.1/24 sink=10.0.3.2/24 rate 3mbit delay 18ms queue droptail %d
route cubic 0.0.0.0/0 via 10.0.1.1
route bbr 0.0.0.0/0 via 10.0.2.1
route sink 0.0.0.0/0 via 10.0.3.1
`, q)
		t, err := build(r)
		if err != nil {
			return nil, err
		}
		b0, k0 := addBulk(t, "cubic", "sink", "10.0.3.2", 80, tcp.NewCubic, nil)
		b1, k1 := addBulk(t, "bbr", "sink", "10.0.3.2", 81, tcp.NewBBR, nil)
		r.plotConn(t.Net, "CUBIC", b0, 0, true)
		r.plotConn(t.Net, "BBR", b1, 1, false)
		bq := t.Links[2].Queue(t.Index("relay"))
		r.sample(t.Net, "queue", 2, 3, false, func() float64 { return float64(bq.Bytes()) / 1024 })
		t.Run(r.until())
		x, y := float64(k0.Received)*8/r.Duration/1e6, float64(k1.Received)*8/r.Duration/1e6
		r.fact("CUBIC", "Mbit/s", "%.2f", x)
		r.fact("BBR", "Mbit/s", "%.2f", y)
		r.fact("Jain index", "of 1", "%.3f", (x+y)*(x+y)/2/(x*x+y*y))
		r.fact("Resent, each", "", "%d, %d", b0.Conn.Stats.Retransmits, b1.Conn.Stats.Retransmits)
		s.Runs = append(s.Runs, r)
	}
	return s, nil
}

func incast() (*Scenario, error) {
	s := &Scenario{ID: "incast", Title: "Incast", Text: "Eight servers answer one client in the same instant through a switch port with 128 kB of memory. With drop-tail their windows double until the port overflows. With ECN the port marks packets once it is a quarter full, the senders halve their windows, and most of the loss never happens."}
	for _, ecn := range []bool{false, true} {
		r := &Run{Name: map[bool]string{false: "Drop-tail", true: "ECN marking"}[ecn], Duration: 0.8, Focus: 0.06, Span: 0.05, Step: 0.002, Panels: threePanels,
			Lanes: []string{"s1", "s2", "s3", "s4", "switch", "client", "s5", "s6", "s7", "s8"}, Flows: []string{"odd replies", "even replies", "other"}}
		q := "droptail 128000"
		if ecn {
			q += " ecn"
		}
		r.Topology = "seed 3\nhost client\nswitch switch\nlink switch client=10.0.0.100/24 rate 40mbit delay 200us queue " + q + "\n"
		m := map[int]int{}
		for i := range 8 {
			r.Topology += fmt.Sprintf("host s%d\nlink s%d=10.0.0.%d/24 switch rate 200mbit delay 200us\n", i+1, i+1, i+1)
			m[80+i] = i % 2
		}
		r.flow = byPort(2, m)
		t, err := build(r)
		if err != nil {
			return nil, err
		}
		var bs []*app.Bulk
		for i := range 8 {
			b, _ := addBulk(t, fmt.Sprintf("s%d", i+1), "client", "10.0.0.100", uint16(80+i), tcp.NewReno, func(b *app.Bulk) {
				b.Total, b.ECN, b.Start = 160_000, ecn, 5*time.Millisecond
			})
			bs = append(bs, b)
		}
		r.plotConn(t.Net, "s1", bs[0], 0, true)
		r.plotConn(t.Net, "s2", bs[1], 1, false)
		bq := t.Links[0].Queue(t.Index("switch"))
		r.sample(t.Net, "queue", 2, 3, false, func() float64 { return float64(bq.Bytes()) / 1024 })
		t.Run(r.until())
		last, re, rto := time.Duration(0), 0, 0
		for _, b := range bs {
			if b.Done == 0 {
				last = r.until()
			}
			last = max(last, b.Done)
			re += b.Conn.Stats.Retransmits
			rto += b.Conn.Stats.RTOs
		}
		marks, drops := 0, 0
		for _, x := range r.records {
			if x.CE && x.Link == t.Links[0] {
				marks++
			}
			if x.Fate == sim.QueueDrop {
				drops++
			}
		}
		r.fact("All done", "ms", "%.0f", last.Seconds()*1000)
		r.fact("Dropped", "packets", "%d", drops)
		r.fact("Resent by timeout", "of "+fmt.Sprint(re), "%d", rto)
		r.fact("CE marks", "packets", "%d", marks)
		s.Runs = append(s.Runs, r)
	}
	return s, nil
}

func wifi() (*Scenario, error) {
	s := &Scenario{ID: "wifi", Title: "Lossy wireless", Text: "A 4 Mbit/s radio hop loses packets in bursts (Gilbert-Elliott) and delivers some late. SACK with RACK repairs many holes per round trip and gives reordered packets time to arrive. Without SACK the sender learns of one hole at a time and falls back on timeouts."}
	for _, sack := range []bool{true, false} {
		r := &Run{Name: map[bool]string{true: "SACK and RACK", false: "No SACK"}[sack], Duration: 8, Focus: 2.5, Span: 0.35, Step: 0.02, Panels: threePanels,
			Lanes: []string{"station", "mast", "server"}, Flows: []string{"download", "other"}, flow: byPort(1, map[int]int{80: 0})}
		r.Topology = `seed 21
host station
router mast
host server
link server=10.0.1.2/24 mast=10.0.1.1/24 rate 100mbit delay 10ms
link mast=10.0.2.1/24 station=10.0.2.2/24 rate 4mbit delay 8ms ge 0.006 0.35 0 0.5 reorder 0.03 12ms queue droptail 60000
route server 0.0.0.0/0 via 10.0.1.1
route station 0.0.0.0/0 via 10.0.2.1
`
		t, err := build(r)
		if err != nil {
			return nil, err
		}
		t.Hosts["server"].TCP.NoSACK = !sack
		b, k := addBulk(t, "server", "station", "10.0.2.2", 80, tcp.NewCubic, nil)
		r.plotConn(t.Net, "download", b, 0, true)
		bq := t.Links[1].Queue(t.Index("mast"))
		r.sample(t.Net, "queue", 2, 3, false, func() float64 { return float64(bq.Bytes()) / 1024 })
		t.Run(r.until())
		r.fact("Goodput", "Mbit/s", "%.2f", float64(k.Received)*8/r.Duration/1e6)
		r.fact("Recoveries", "fast", "%d", b.Conn.Stats.FastRecoveries)
		r.fact("Timeouts", "fired", "%d", b.Conn.Stats.RTOs)
		r.fact("Resent", "segments", "%d", b.Conn.Stats.Retransmits)
		s.Runs = append(s.Runs, r)
	}
	return s, nil
}

func synFlood() (*Scenario, error) {
	s := &Scenario{ID: "synflood", Title: "SYN flood and cookies", Text: "Inside the simulator a hostile host sends 400 connection requests a second from addresses that never answer. The server keeps at most 32 half-open connections. A patron tries to connect at 0.5 s. Cookies put the server's memory into the reply, so that a full table no longer matters."}
	for _, cookies := range []bool{true, false} {
		r := &Run{Name: map[bool]string{true: "Cookies", false: "No cookies"}[cookies], Duration: 3, Focus: 0.55, Span: 0.12, Step: 0.01,
			Panels: []Panel{{"Half-open connections", "of 32"}, {"Patron received", "KiB"}, {"Cookies issued", "total"}},
			Lanes:  []string{"flood", "patron", "exchange", "server"}, Flows: []string{"patron", "flood", "other"}}
		r.Topology = `seed 5
host patron
host flood
host server
router exchange
link patron=10.0.1.2/24 exchange=10.0.1.1/24 rate 20mbit delay 8ms
link flood=10.0.2.2/24 exchange=10.0.2.1/24 rate 20mbit delay 8ms
link exchange=10.0.3.1/24 server=10.0.3.2/24 rate 20mbit delay 3ms
route patron 0.0.0.0/0 via 10.0.1.1
route server 0.0.0.0/0 via 10.0.3.1
route flood 0.0.0.0/0 via 10.0.2.1
`
		r.flow = func(f []byte) int {
			if s, d, _ := ports(f); s != 80 && d != 80 {
				return 2
			}
			if string(f[26:29]) == "\x0a\x00\x01" || string(f[30:33]) == "\x0a\x00\x01" {
				return 0
			}
			return 1
		}
		t, err := build(r)
		if err != nil {
			return nil, err
		}
		// The forged sources live in 198.18.0.0/15, the benchmarking range. The
		// exchange routes them back to the flooding host, which says nothing.
		t.Hosts["exchange"].AddRoute(netip.MustParsePrefix("198.18.0.0/15"), netip.MustParseAddr("10.0.2.2"))
		l := t.Hosts["server"].Listen(80, tcp.Config{}, 32, cookies)
		k := &app.Sink{Port: 80, Reply: 60000}
		t.Hosts["server"].Apps = append(t.Hosts["server"].Apps, k)
		fi := t.Index("flood")
		fh := t.Hosts["flood"]
		gw := t.Hosts["exchange"].If[1].MAC
		for i := range 1160 {
			t.At(100*time.Millisecond+time.Duration(i)*2500*time.Microsecond, func() {
				src := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
				dst := netip.MustParseAddr("10.0.3.2")
				x := wire.TCP{Src: uint16(1024 + i*7), Dst: 80, Seq: uint32(i) * 2654435761, Flags: wire.SYN, Wnd: 1024, Opt: wire.TCPOptions{MSS: 1460}}
				p := wire.IPv4{TTL: 64, Proto: wire.ProtoTCP, Src: src, Dst: dst, Payload: x.Marshal(src, dst)}
				fh.Inject(0, wire.Ethernet{Dst: gw, Src: fh.If[0].MAC, Type: wire.EtherIPv4, Payload: p.Marshal()}.Marshal())
				t.Kick(fi)
			})
		}
		b := &app.Bulk{Dst: netip.MustParseAddrPort("10.0.3.2:80"), Total: 200, Start: 500 * time.Millisecond}
		rd := &reader{b: b}
		t.Hosts["patron"].Apps = append(t.Hosts["patron"].Apps, b, rd)
		// The silent host must not reset its victims' replies.
		fh.Pre = func(_ stack.Time, _, _ int, pkt []byte) ([]byte, stack.Verdict) { return pkt, stack.Drop }
		r.sample(t.Net, "half-open", 0, 1, false, func() float64 { return float64(len(l.Half)) })
		r.sample(t.Net, "received", 1, 0, false, func() float64 { return float64(rd.n) / 1024 })
		r.sample(t.Net, "cookies", 2, 3, false, func() float64 { return float64(l.CookiesSent) })
		t.Run(r.until())
		got := "no"
		if b.Conn.State() >= tcp.Established || rd.n > 0 {
			got = "yes"
		}
		r.fact("Patron served", "", "%s", got)
		r.fact("Received", "KiB", "%.1f", float64(rd.n)/1024)
		r.fact("Cookies", "issued", "%d", l.CookiesSent)
		r.fact("SYNs refused", "dropped", "%d", l.SynDropped)
		s.Runs = append(s.Runs, r)
	}
	return s, nil
}

// reader counts what a Bulk connection receives.
type reader struct {
	b *app.Bulk
	n int
}

// Poll implements stack.App.
func (r *reader) Poll(now stack.Time, _ *stack.Host) stack.Time {
	var buf [4096]byte
	for r.b.Conn != nil && r.b.Conn.Readable() > 0 {
		r.n += r.b.Conn.Read(now, buf[:])
	}
	return 0
}

func convergence() (*Scenario, error) {
	s := &Scenario{ID: "routing", Title: "Routing after a cut", Text: "Pings cross a square of four routers. At 10 s the link in use is cut. The link-state router misses hellos, floods the news and recomputes. The distance-vector router can only wait for the old route to expire."}
	for _, proto := range []string{"ls", "dv"} {
		r := &Run{Name: map[string]string{"ls": "Link state", "dv": "Distance vector"}[proto], Duration: 40, Focus: 10.6, Span: 5, Step: 0.1,
			Panels: []Panel{{"Pings answered", "total"}, {"Round-trip time", "ms"}, {"Route changes at r1", "total"}},
			Lanes:  []string{"paris", "r1", "r2", "r3", "r4", "lyon"}, Flows: []string{"ping", "routing", "other"}}
		r.flow = func(f []byte) int {
			_, _, p := ports(f)
			switch p {
			case wire.ProtoICMP:
				return 0
			case wire.ProtoUDP:
				return 1
			}
			return 2
		}
		r.Topology = fmt.Sprintf(`seed 8
host paris
host lyon
router r1 %[1]s
router r2 %[1]s
router r3 %[1]s
router r4 %[1]s
link paris=10.1.0.2/24 r1=10.1.0.1/24 delay 1ms
link r1=10.0.12.1/24 r2=10.0.12.2/24 delay 4ms
link r2=10.0.24.2/24 r4=10.0.24.4/24 delay 4ms
link r1=10.0.13.1/24 r3=10.0.13.3/24 delay 12ms cost 5
link r3=10.0.34.3/24 r4=10.0.34.4/24 delay 12ms cost 5
link r4=10.4.0.1/24 lyon=10.4.0.2/24 delay 1ms
route paris 0.0.0.0/0 via 10.1.0.1
route lyon 0.0.0.0/0 via 10.4.0.1
`, proto)
		t, err := build(r)
		if err != nil {
			return nil, err
		}
		p := newPinger(t.Hosts["paris"], "10.4.0.2", 200*time.Millisecond)
		dst := netip.MustParseAddr("10.4.0.2")
		t.At(10*time.Second, func() {
			via := "r2"
			if x, _ := t.Hosts["r1"].Lookup(dst); x.Via == netip.MustParseAddr("10.0.13.3") {
				via = "r3"
			}
			t.Find("r1", via).Down = true
		})
		changes := func() float64 {
			if d := t.DV["r1"]; d != nil {
				return float64(d.Changes)
			}
			return float64(t.LS["r1"].Changes)
		}
		r.sample(t.Net, "answered", 0, 0, false, func() float64 { return float64(p.received) })
		r.sample(t.Net, "ping", 1, 0, false, func() float64 { return p.last })
		r.sample(t.Net, "changes", 2, 1, false, changes)
		t.Run(r.until())
		outage := time.Duration(0)
		for _, g := range p.gaps[1:] {
			outage = max(outage, g)
		}
		ctl := 0
		for _, x := range r.records {
			if r.flow(x.Frame) == 1 {
				ctl++
			}
		}
		r.fact("Outage", "s", "%.1f", outage.Seconds())
		r.fact("Pings lost", "of 200", "%d", int(p.seq)-p.received)
		r.fact("RTT after", "ms", "%.0f", p.last)
		r.fact("Routing", "packets", "%d", ctl)
		s.Runs = append(s.Runs, r)
	}
	return s, nil
}
