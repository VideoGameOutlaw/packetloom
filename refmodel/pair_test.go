package refmodel

import (
	"bytes"
	"math/rand/v2"
	"sort"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

type flight struct {
	at  tcp.Time
	n   int
	to  int
	seg wire.TCP
}

// TestPairsUnderChaos runs two real endpoints against each other across a
// network that loses, duplicates, reorders and delays, with random buffers,
// options and application behaviour. Every emitted segment passes through the
// monitor, and both streams must arrive exactly once and in order.
func TestPairsUnderChaos(t *testing.T) {
	n := 6000
	if testing.Short() {
		n = 600
	}
	segs := 0
	for i := range n {
		segs += onePair(t, uint64(i))
		if t.Failed() {
			t.Fatalf("seed %d", i)
		}
	}
	t.Logf("%d connections, %d segments checked", n, segs)
}

func onePair(t *testing.T, seed uint64) int {
	r := rand.New(rand.NewPCG(seed, 2))
	ccs := []func() tcp.Congestion{tcp.NewReno, tcp.NewCubic, tcp.NewBBR, tcp.NewVegas}
	conf := func(p uint16) tcp.Config {
		return tcp.Config{LocalPort: p, RemotePort: 3 - p, ISS: r.Uint32(), TSOffset: r.Uint32(), MSS: 64 + r.IntN(1400),
			RcvBuf: 1 + r.IntN(1<<uint(6+r.IntN(13))), SndBuf: 100 + r.IntN(1<<uint(4+r.IntN(14))), NewCC: ccs[r.IntN(4)],
			NoSACK: r.IntN(4) == 0, NoTimestamps: r.IntN(4) == 0, NoScale: r.IntN(4) == 0, NoDelay: r.IntN(2) == 0, ECN: r.IntN(2) == 0,
			Pacing: r.IntN(3) == 0, TimeWait: 10 * time.Minute, MaxRetries: 60}
	}
	ca, cb := conf(1), conf(2)
	loss, dup, reo := r.Float64()*0.25, r.Float64()*0.1, r.Float64()*0.3
	if r.IntN(4) == 0 {
		loss, dup, reo = 0, 0, 0
	}
	var mon Monitor
	var conn [2]*tcp.Conn
	var l *tcp.Listener
	flow := tcp.Flow{LocalPort: 2, RemotePort: 1}
	now := tcp.Time(time.Millisecond)
	conn[0] = tcp.NewClient(ca, now)
	simultaneous := r.IntN(5) == 0
	if simultaneous {
		conn[1] = tcp.NewClient(cb, now)
	} else {
		backlog := 4
		cookies := r.IntN(3) == 0
		if cookies {
			backlog = 0
		}
		l = tcp.NewListener(cb, backlog, cookies, [16]byte{1})
	}
	var net []flight
	fn := 0
	send := func(from int, segs []wire.TCP) {
		for k := range segs {
			s := segs[k]
			if l == nil || conn[1] != nil || from == 0 || cb.ISS == s.Seq || !s.Has(wire.RST) {
				mon.Sent(from, &s)
			}
			if s.ECN == wire.ECT0 && r.IntN(20) == 0 {
				s.ECN = wire.CE
			}
			copies := 1
			if r.Float64() < loss {
				copies = 0
			}
			if r.Float64() < dup {
				copies++
			}
			for range copies {
				d := 5*time.Millisecond + time.Duration(r.IntN(1000))*time.Microsecond
				if r.Float64() < reo {
					d += time.Duration(r.IntN(30)) * time.Millisecond
				}
				fn++
				net = append(net, flight{now + d, fn, 1 - from, s})
			}
		}
		sort.SliceStable(net, func(a, b int) bool { return net[a].at < net[b].at || net[a].at == net[b].at && net[a].n < net[b].n })
	}
	var want, got [2][]byte
	for k := range want {
		want[k] = make([]byte, min(r.IntN(1<<uint(4+r.IntN(13))), 300*[2]int{cb.RcvBuf, ca.RcvBuf}[k]))
		for j := range want[k] {
			want[k][j] = byte(r.Uint32())
		}
	}
	var off [2]int
	var closed [2]bool
	tmp := make([]byte, 4096)
	deadline := now + 6*time.Hour
	slow := r.IntN(4) == 0
	for now < deadline {
		for k := range conn {
			c := conn[k]
			if c == nil {
				continue
			}
			if off[k] < len(want[k]) {
				off[k] += c.Write(now, want[k][off[k]:min(len(want[k]), off[k]+1+r.IntN(5000))])
			} else if !closed[k] && c.State() != tcp.SynSent {
				c.Close(now)
				closed[k] = true
			}
			if !slow || r.IntN(5) == 0 {
				n := c.Read(now, tmp[:1+r.IntN(len(tmp))])
				got[1-k] = append(got[1-k], tmp[:n]...)
			}
			send(k, c.Output())
		}
		if conn[0].State() == tcp.Closed && conn[1] != nil && conn[1].State() == tcp.Closed && conn[0].Readable()+conn[1].Readable() == 0 {
			break
		}
		next := now + 20*time.Millisecond
		busy := off[0] < len(want[0]) || off[1] < len(want[1]) || slow
		if !busy {
			next = now + time.Second
		}
		if len(net) > 0 {
			next = min(next, net[0].at)
		}
		for k := range conn {
			if conn[k] != nil {
				if at, ok := conn[k].NextTimer(); ok {
					next = min(next, at)
				}
			}
		}
		if l != nil {
			if at, ok := l.NextTimer(); ok {
				next = min(next, at)
			}
		}
		now = max(now, next)
		for len(net) > 0 && net[0].at <= now {
			f := net[0]
			net = net[1:]
			if f.to == 1 && conn[1] == nil {
				o, done := l.Step(now, flow, &f.seg, cb.ISS)
				if done != nil {
					conn[1] = done
				}
				send(1, o)
				continue
			}
			conn[f.to].Step(now, &f.seg)
			send(f.to, conn[f.to].Output())
		}
		for k := range conn {
			if conn[k] != nil {
				conn[k].Step(now, nil)
				send(k, conn[k].Output())
			}
		}
		if l != nil {
			for _, o := range l.Expire(now) {
				send(1, o)
			}
		}
		if mon.Err() != nil {
			t.Error(mon.Err())
			return mon.Segments
		}
	}
	if conn[1] == nil {
		t.Errorf("no connection; client %v %v", conn[0].State(), conn[0].Err())
		return mon.Segments
	}
	for k := range conn {
		if !bytes.Equal(want[k], got[k]) {
			t.Errorf("side %d: sent %d (wrote %d), delivered %d; states %v %v, errs %v %v, now %v\n%+v\n%+v", k, len(want[k]), off[k], len(got[k]), conn[0].State(), conn[1].State(), conn[0].Err(), conn[1].Err(), now, conn[k].Info(), conn[k].Stats)
		}
		if e := conn[k].Err(); e != nil {
			t.Errorf("side %d: %v", k, e)
		}
		if conn[k].State() != tcp.Closed {
			t.Errorf("side %d stuck in %v: %+v %+v", k, conn[k].State(), conn[k].Info(), conn[k].Stats)
		}
	}
	return mon.Segments
}
