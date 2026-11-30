package sim_test

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/app"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

// dumbbell runs one long flow per controller through a shared bottleneck and
// returns each flow's goodput in bit/s, measured after a warm-up.
func dumbbell(t *testing.T, link string, ccs []func() tcp.Congestion, ecn bool, warm, dur time.Duration, probe func(*sim.Topology, []*app.Bulk)) []float64 {
	t.Helper()
	if testing.Short() {
		t.Skip("long simulation")
	}
	text := "seed 11\nswitch s\nhost dst\nlink s dst=10.0.0.200/24 " + link + "\n"
	for i := range ccs {
		text += fmt.Sprintf("host h%d\nlink h%d=10.0.0.%d/24 s rate 1gbit delay 100us\n", i, i, i+1)
	}
	n := build(t, text)
	var bulk []*app.Bulk
	var sinks []*app.Sink
	for i, cc := range ccs {
		port := uint16(80 + i)
		n.Hosts["dst"].Listen(port, tcp.Config{RcvBuf: 8 << 20, ECN: ecn}, 4, false)
		s := &app.Sink{Port: port}
		n.Hosts["dst"].Apps = append(n.Hosts["dst"].Apps, s)
		h := n.Hosts[fmt.Sprintf("h%d", i)]
		h.TCP.SndBuf = 4 << 20
		b := &app.Bulk{Dst: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.200"), port), NewCC: cc, ECN: ecn, Start: time.Duration(i) * 100 * time.Millisecond}
		h.Apps = append(h.Apps, b)
		bulk, sinks = append(bulk, b), append(sinks, s)
	}
	n.Run(warm)
	before := make([]int64, len(ccs))
	for i, s := range sinks {
		before[i] = s.Received
	}
	if probe != nil {
		probe(n, bulk)
	}
	n.Run(warm + dur)
	out := make([]float64, len(ccs))
	for i, s := range sinks {
		out[i] = float64(s.Received-before[i]) * 8 / dur.Seconds()
	}
	return out
}

func rep(f func() tcp.Congestion, n int) (r []func() tcp.Congestion) {
	for range n {
		r = append(r, f)
	}
	return
}

// TestMathis compares Reno under random loss with the Mathis et al. (1997)
// macroscopic model: rate = MSS/RTT * C/sqrt(p), where C = sqrt(3/2b) and b
// is the number of segments per ACK. Delayed ACKs (b = 2) are in use, but
// with appropriate byte counting growth is per byte, so b = 1 applies.
func TestMathis(t *testing.T) {
	for _, p := range []float64{0.0005, 0.001, 0.002, 0.005, 0.01} {
		// 50 ms RTT, a link far faster than the model predicts.
		got := dumbbell(t, fmt.Sprintf("rate 1gbit delay 25ms loss %g queue droptail 20000000", p), rep(tcp.NewReno, 1), false, 20*time.Second, 200*time.Second, nil)[0]
		// Loss applies in both directions, but lost ACKs cost Reno nothing.
		want := 1448 * 8 / 0.0502 * math.Sqrt(1.5/p)
		t.Logf("p=%g measured %.2f Mbit/s, model %.2f (ratio %.2f)", p, got/1e6, want/1e6, got/want)
		if r := got / want; r < 0.75 || r > 1.25 {
			t.Errorf("p=%g: ratio %.2f", p, r)
		}
	}
}

// TestCubicCurve loses one segment and compares the window trajectory of the
// next congestion avoidance epoch with W(t) = C(t-K)^3 + Wmax.
func TestCubicCurve(t *testing.T) {
	const mss = 1448
	c := tcp.NewCubic().(*tcp.Cubic)
	c.Init(mss, 10*mss)
	c.SetCwnd(1000 * mss)
	c.OnLoss(0, 1000*mss)
	c.SetCwnd(c.Ssthresh())
	if got := float64(c.Cwnd()) / mss; math.Abs(got-700) > 0.01 {
		t.Fatalf("after loss cwnd %g, want beta*1000 = 700", got)
	}
	k := math.Cbrt(1000 * 0.3 / 0.4)
	rtt := 100 * time.Millisecond
	now := time.Duration(0)
	worst := 0.0
	for now < time.Duration((k+4)*1e9) {
		w := c.Cwnd()
		n := w / mss / 2
		for i := range n { // one RTT of ACKs, two segments each
			c.OnAck(tcp.AckSample{Now: now + rtt*time.Duration(i)/time.Duration(n), Acked: 2 * mss, SRTT: rtt, CwndLimited: true})
		}
		now += rtt
		want := tcp.CubicWindow(now.Seconds(), k, 1000)
		worst = max(worst, math.Abs(float64(c.Cwnd())/mss-want)/want)
	}
	t.Logf("K=%.2fs, worst deviation from the cubic %.2f%%", k, worst*100)
	if worst > 0.02 {
		t.Fatalf("deviation %.3f", worst)
	}
}

func TestUtilisation(t *testing.T) {
	// 20 Mbit/s, 40 ms: the BDP is 100 kB, and so is the buffer.
	for _, name := range []string{"reno", "cubic", "bbr", "vegas"} {
		got := dumbbell(t, "rate 20mbit delay 20ms queue droptail 100000", rep(tcp.ControllerByName(name), 1), false, 10*time.Second, 40*time.Second, nil)[0]
		u := got / (20e6 * 1448 / 1514)
		t.Logf("%s utilisation %.3f", name, u)
		if u < 0.93 || u > 1.005 {
			t.Errorf("%s utilisation %.3f", name, u)
		}
	}
}

func jain(x []float64) float64 {
	s, q := 0.0, 0.0
	for _, v := range x {
		s += v
		q += v * v
	}
	return s * s / (float64(len(x)) * q)
}

func TestFairness(t *testing.T) {
	for _, name := range []string{"reno", "cubic", "bbr"} {
		got := dumbbell(t, "rate 20mbit delay 20ms queue red 200000", rep(tcp.ControllerByName(name), 4), false, 30*time.Second, 90*time.Second, nil)
		j := jain(got)
		t.Logf("%s Jain index %.3f %v", name, j, got)
		if j < 0.9 {
			t.Errorf("%s Jain index %.3f", name, j)
		}
	}
	// FQ-CoDel equalises even unlike controllers.
	got := dumbbell(t, "rate 20mbit delay 20ms queue fqcodel 1000000", []func() tcp.Congestion{tcp.NewCubic, tcp.NewBBR, tcp.NewReno}, false, 10*time.Second, 40*time.Second, nil)
	t.Logf("fq-codel cubic/bbr/reno Jain %.3f", jain(got))
	if jain(got) < 0.97 {
		t.Errorf("fq-codel shares %v", got)
	}
}

// queueDelay measures the 50th and 95th percentile sojourn time at the
// bottleneck in the steady state.
func queueDelay(t *testing.T, link string, ecn bool, flows int) (p50, p95 time.Duration, util float64, retrans int) {
	var d []time.Duration
	var bulks []*app.Bulk
	got := dumbbell(t, link, rep(tcp.NewReno, flows), ecn, 20*time.Second, 60*time.Second, func(n *sim.Topology, b []*app.Bulk) {
		bulks = b
		for _, x := range b {
			retrans -= x.Conn.Stats.Retransmits
		}
		n.Trace = func(r sim.Record) {
			if r.Link.Name == "s-dst" && r.To == n.Index("dst") && len(r.Frame) > 1000 && r.Fate == sim.Delivered {
				d = append(d, r.Out-r.Sent)
			}
		}
	})
	for _, x := range bulks {
		retrans += x.Conn.Stats.Retransmits
	}
	sum := 0.0
	for _, g := range got {
		sum += g
	}
	slices.Sort(d)
	return d[len(d)/2], d[len(d)*95/100], sum / (20e6 * 1448 / 1514), retrans
}

func TestCoDelHoldsItsTarget(t *testing.T) {
	m50, _, _, _ := queueDelay(t, "rate 20mbit delay 20ms queue droptail 1000000", false, 4)
	c50, c95, u, _ := queueDelay(t, "rate 20mbit delay 20ms queue codel 1000000", false, 4)
	e50, _, eu, re := queueDelay(t, "rate 20mbit delay 20ms queue codel 1000000 ecn", true, 4)
	t.Logf("drop-tail p50 %v; CoDel p50 %v p95 %v util %.3f; CoDel+ECN p50 %v util %.3f retransmits %d", m50, c50, c95, u, e50, eu, re)
	if m50 < 200*time.Millisecond {
		t.Errorf("drop-tail should be bloated, p50 %v", m50)
	}
	if c50 > 10*time.Millisecond || c95 > 30*time.Millisecond {
		t.Errorf("CoDel p50 %v p95 %v against a 5 ms target", c50, c95)
	}
	if u < 0.9 || eu < 0.9 {
		t.Errorf("utilisation %.3f, with ECN %.3f", u, eu)
	}
	if e50 > 10*time.Millisecond || re > 0 {
		t.Errorf("ECN: p50 %v with %d retransmits; marking should replace loss", e50, re)
	}
}

// TestRACKUnderReordering: persistent reordering must not
// collapse throughput, and recovery must not need timeouts.
func TestRACKUnderReordering(t *testing.T) {
	var b *app.Bulk
	got := dumbbell(t, "rate 20mbit delay 20ms reorder 0.05 8ms queue droptail 300000", rep(tcp.NewCubic, 1), false, 5*time.Second, 30*time.Second, func(_ *sim.Topology, x []*app.Bulk) { b = x[0] })[0]
	st := b.Conn.Stats
	t.Logf("reordering: %.2f Mbit/s, %d retransmits, %d RTOs, %d D-SACKs", got/1e6, st.Retransmits, st.RTOs, st.DSACKs)
	if got < 17e6 || st.RTOs > 0 {
		t.Errorf("reordering hurt: %.2f Mbit/s, %d RTOs", got/1e6, st.RTOs)
	}
}

func TestTailLossProbeAvoidsTimeouts(t *testing.T) {
	// A short transfer whose tail is lost once, with nothing behind it to
	// provoke duplicate ACKs.
	run := func(noTLP bool) (time.Duration, int) {
		n := build(t, "host a\nhost b\nlink a=10.0.0.1/24 b=10.0.0.2/24 rate 100mbit delay 10ms")
		n.Hosts["a"].TCP.NoTLP = noTLP
		n.Hosts["b"].Listen(80, tcp.Config{}, 4, false)
		n.Hosts["b"].Apps = append(n.Hosts["b"].Apps, &app.Sink{Port: 80})
		b := &app.Bulk{Dst: netip.MustParseAddrPort("10.0.0.2:80"), Total: 14480}
		n.Hosts["a"].Apps = append(n.Hosts["a"].Apps, b)
		l := n.Find("a", "b")
		seen := 0
		n.Trace = func(r sim.Record) { // cut the wire for the last three segments
			if r.From == 0 && len(r.Frame) > 1000 {
				if seen++; seen == 7 {
					l.Down = true
					n.At(n.Now+500*time.Microsecond, func() { l.Down = false })
				}
			}
		}
		n.Run(5 * time.Second)
		return b.Done, b.Conn.Stats.RTOs
	}
	with, r1 := run(false)
	without, r2 := run(true)
	t.Logf("tail loss: %v with TLP (%d RTOs), %v without (%d RTOs)", with, r1, without, r2)
	if r1 != 0 || r2 == 0 || with >= without {
		t.Error("the probe did not replace the timeout")
	}
}

func TestGilbertElliottStationaryRate(t *testing.T) {
	g := &sim.GilbertElliott{P: 0.02, R: 0.25, LossGood: 0.001, LossBad: 0.7}
	r := rand.New(rand.NewPCG(1, 2))
	lost, n := 0, 2_000_000
	for range n {
		if g.Lose(r) {
			lost++
		}
	}
	got, want := float64(lost)/float64(n), g.Mean()
	if math.Abs(got-want)/want > 0.02 {
		t.Fatalf("loss %.5f, stationary rate %.5f", got, want)
	}
}

func TestQueuesConserveFrames(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for name, mk := range map[string]func() sim.Queue{
		"droptail": func() sim.Queue { return sim.NewDropTail(50000) }, "red": func() sim.Queue { return sim.NewRED(50000, 8000, 25000, 0.1, true) },
		"codel": func() sim.Queue { return sim.NewCoDel(50000, true) }, "fqcodel": func() sim.Queue { return sim.NewFQCoDel(50000, false) },
	} {
		q := mk()
		in, out, drop := 0, 0, 0
		seen := map[int]bool{}
		now := time.Duration(0)
		take := func() bool {
			p, d := q.Dequeue(now)
			drop += len(d)
			if p == nil {
				return false
			}
			if seen[p.ID] {
				t.Fatalf("%s delivered frame %d twice", name, p.ID)
			}
			seen[p.ID] = true
			ip, err := wire.ParseIPv4(p.Frame[14:])
			if err != nil || p.Marked && ip.TOS&3 != wire.CE {
				t.Fatalf("%s damaged a frame: %v", name, err)
			}
			out++
			return true
		}
		for range 50000 {
			now += time.Duration(r.IntN(2_000_000))
			if r.IntN(2) == 0 {
				in++
				src := netip.AddrFrom4([4]byte{10, 0, 0, byte(r.IntN(5))})
				p := wire.IPv4{TOS: uint8(r.IntN(3)), TTL: 9, Proto: 17, Src: src, Dst: src, Payload: make([]byte, 8+r.IntN(1400))}
				drop += len(q.Enqueue(now, &sim.Packet{ID: in, Enqueued: now, Frame: wire.Ethernet{Type: wire.EtherIPv4, Payload: p.Marshal()}.Marshal()}, r))
			} else {
				take()
			}
		}
		for take() {
		}
		if in != out+drop || q.Bytes() != 0 {
			t.Fatalf("%s: in %d, out %d, dropped %d, left %d bytes", name, in, out, drop, q.Bytes())
		}
	}
}

// TestPacingSmoothsBursts compares the peak queue of one slow start into a
// deep buffer behind a fast access link, with and without pacing.
func TestPacingSmoothsBursts(t *testing.T) {
	run := func(pace bool) int {
		n := build(t, `
host a
router r
host b
link a=10.0.1.2/24 r=10.0.1.1/24 rate 1gbit delay 100us
link r=10.0.2.1/24 b=10.0.2.2/24 rate 20mbit delay 40ms queue droptail 10000000
route a 0.0.0.0/0 via 10.0.1.1
route b 0.0.0.0/0 via 10.0.2.1`)
		n.Hosts["b"].Listen(80, tcp.Config{RcvBuf: 4 << 20}, 4, false)
		n.Hosts["b"].Apps = append(n.Hosts["b"].Apps, &app.Sink{Port: 80})
		b := &app.Bulk{Dst: netip.MustParseAddrPort("10.0.2.2:80"), Total: 150_000, NewCC: tcp.NewReno, Pacing: pace}
		n.Hosts["a"].Apps = append(n.Hosts["a"].Apps, b)
		peak := 0
		q := n.Find("r", "b").Queue(n.Index("r"))
		for i := range 5000 {
			n.At(time.Duration(i)*200*time.Microsecond, func() { peak = max(peak, q.Bytes()) })
		}
		n.Run(3 * time.Second)
		if b.Done == 0 {
			t.Fatal("transfer did not finish")
		}
		return peak
	}
	plain, paced := run(false), run(true)
	t.Logf("peak queue %d bytes unpaced, %d paced", plain, paced)
	if paced*3 > plain*2 {
		t.Errorf("pacing barely helped: %d against %d", paced, plain)
	}
}
