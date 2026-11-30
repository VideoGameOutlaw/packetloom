package sim

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Packet is a frame in a queue.
type Packet struct {
	ID       int
	Frame    []byte
	Enqueued Time
	Marked   bool
}

// Queue is a packet queue with its drop and mark policy.
type Queue interface {
	Enqueue(now Time, p *Packet, r *rand.Rand) (dropped []*Packet)
	Dequeue(now Time) (p *Packet, dropped []*Packet)
	Bytes() int
}

// mark sets CE on an ECN-capable packet and reports whether it could.
func (p *Packet) mark() bool {
	f := p.Frame
	if len(f) < 34 {
		return false
	}
	switch binary.BigEndian.Uint16(f[12:]) {
	case wire.EtherIPv4:
		old := binary.BigEndian.Uint16(f[14:])
		if old&3 == 0 {
			return false
		}
		g := append([]byte(nil), f...)
		g[15] |= 3
		binary.BigEndian.PutUint16(g[24:], wire.UpdateChecksum(binary.BigEndian.Uint16(g[24:]), old, old|3))
		p.Frame = g
	case wire.EtherIPv6:
		if f[15]>>4&3 == 0 {
			return false
		}
		g := append([]byte(nil), f...)
		g[15] |= 3 << 4
		p.Frame = g
	default:
		return false
	}
	p.Marked = true
	return true
}

type fifo struct {
	q     []*Packet
	bytes int
}

func (f *fifo) push(p *Packet) { f.q = append(f.q, p); f.bytes += len(p.Frame) }
func (f *fifo) pop() *Packet {
	if len(f.q) == 0 {
		return nil
	}
	p := f.q[0]
	f.q[0] = nil
	f.q = f.q[1:]
	f.bytes -= len(p.Frame)
	return p
}

// DropTail is a byte-limited FIFO. If MarkAt is positive, ECN-capable packets
// that arrive to a queue at least that long are marked, as in DCTCP switches.
type DropTail struct {
	fifo
	Limit, MarkAt int
}

// NewDropTail returns a FIFO that holds up to limit bytes.
func NewDropTail(limit int) *DropTail { return &DropTail{Limit: limit} }

// Enqueue implements Queue.
func (d *DropTail) Enqueue(_ Time, p *Packet, _ *rand.Rand) []*Packet {
	if d.bytes+len(p.Frame) > d.Limit {
		return []*Packet{p}
	}
	if d.MarkAt > 0 && d.bytes >= d.MarkAt {
		p.mark()
	}
	d.push(p)
	return nil
}

// Dequeue implements Queue.
func (d *DropTail) Dequeue(Time) (*Packet, []*Packet) { return d.pop(), nil }

// Bytes implements Queue.
func (d *DropTail) Bytes() int { return d.bytes }

// RED is random early detection (Floyd and Jacobson 1993) in bytes.
type RED struct {
	fifo
	Limit, Min, Max int
	MaxP, Weight    float64
	ECN             bool
	Avg             float64
	count           int
	idleAt          Time
	TxTime          time.Duration // typical packet time, for idle decay
}

// NewRED returns a RED queue with conventional weights.
func NewRED(limit, lo, hi int, maxP float64, ecn bool) *RED {
	return &RED{Limit: limit, Min: lo, Max: hi, MaxP: maxP, Weight: 0.002, ECN: ecn, count: -1, TxTime: time.Millisecond}
}

// Enqueue implements Queue.
func (q *RED) Enqueue(now Time, p *Packet, r *rand.Rand) []*Packet {
	if q.bytes == 0 {
		m := float64(now-q.idleAt) / float64(q.TxTime)
		q.Avg *= math.Pow(1-q.Weight, m)
	} else {
		q.Avg += q.Weight * (float64(q.bytes) - q.Avg)
	}
	hit := false
	switch {
	case q.Avg >= float64(q.Max):
		hit = true
		q.count = 0
	case q.Avg >= float64(q.Min):
		q.count++
		pb := q.MaxP * (q.Avg - float64(q.Min)) / float64(q.Max-q.Min)
		if pa := pb / max(1e-9, 1-float64(q.count)*pb); pa < 0 || r.Float64() < pa || float64(q.count)*pb >= 1 {
			hit = true
			q.count = 0
		}
	default:
		q.count = -1
	}
	if q.bytes+len(p.Frame) > q.Limit || hit && !(q.ECN && q.Avg < float64(q.Max) && p.mark()) {
		return []*Packet{p}
	}
	q.push(p)
	return nil
}

// Dequeue implements Queue.
func (q *RED) Dequeue(now Time) (*Packet, []*Packet) {
	p := q.pop()
	if q.bytes == 0 {
		q.idleAt = now
	}
	return p, nil
}

// Bytes implements Queue.
func (q *RED) Bytes() int { return q.bytes }

// codel is the RFC 8289 control law, shared by CoDel and FQ-CoDel.
type codel struct {
	target, interval time.Duration
	ecn              bool
	firstAbove       Time
	dropNext         Time
	count, lastCount int
	dropping         bool
}

func (c *codel) law(t Time) Time {
	return t + time.Duration(float64(c.interval)/math.Sqrt(float64(c.count)))
}

func (c *codel) take(now Time, f *fifo) (p *Packet, ok bool) {
	p = f.pop()
	if p == nil {
		c.firstAbove = 0
		return nil, false
	}
	if now-p.Enqueued < c.target || f.bytes <= 1514 {
		c.firstAbove = 0
		return p, false
	}
	if c.firstAbove == 0 {
		c.firstAbove = now + c.interval
		return p, false
	}
	return p, now >= c.firstAbove
}

func (c *codel) dequeue(now Time, f *fifo) (*Packet, []*Packet) {
	var dropped []*Packet
	p, ok := c.take(now, f)
	if p == nil {
		c.dropping = false
		return nil, nil
	}
	if c.dropping {
		if !ok {
			c.dropping = false
		}
		for c.dropping && now >= c.dropNext {
			c.count++
			if c.ecn && p.mark() {
				c.dropNext = c.law(c.dropNext)
				return p, dropped
			}
			dropped = append(dropped, p)
			if p, ok = c.take(now, f); !ok {
				c.dropping = false
			} else {
				c.dropNext = c.law(c.dropNext)
			}
		}
	} else if ok {
		marked := c.ecn && p.mark()
		if !marked {
			dropped = append(dropped, p)
			p, _ = c.take(now, f)
		}
		c.dropping = true
		delta := c.count - c.lastCount
		c.count = 1
		if delta > 1 && now-c.dropNext < 16*c.interval {
			c.count = delta
		}
		c.dropNext = c.law(now)
		c.lastCount = c.count
	}
	return p, dropped
}

// CoDel is RFC 8289.
type CoDel struct {
	fifo
	codel
	Limit int
}

// NewCoDel returns a CoDel queue with the RFC's 5 ms target and 100 ms interval.
func NewCoDel(limit int, ecn bool) *CoDel {
	return &CoDel{Limit: limit, codel: codel{target: 5 * time.Millisecond, interval: 100 * time.Millisecond, ecn: ecn}}
}

// Enqueue implements Queue.
func (q *CoDel) Enqueue(_ Time, p *Packet, _ *rand.Rand) []*Packet {
	if q.bytes+len(p.Frame) > q.Limit {
		return []*Packet{p}
	}
	q.push(p)
	return nil
}

// Dequeue implements Queue.
func (q *CoDel) Dequeue(now Time) (*Packet, []*Packet) { return q.dequeue(now, &q.fifo) }

// Bytes implements Queue.
func (q *CoDel) Bytes() int { return q.bytes }

type fqFlow struct {
	fifo
	codel
	credit int
	active bool
}

// FQCoDel is RFC 8290: deficit round robin over hashed flows, CoDel in each.
type FQCoDel struct {
	Limit    int
	Quantum  int
	flows    [1024]*fqFlow
	newQ     []*fqFlow
	oldQ     []*fqFlow
	bytes    int
	ecn      bool
	salt     uint32
	saltInit bool
}

// NewFQCoDel returns an FQ-CoDel queue.
func NewFQCoDel(limit int, ecn bool) *FQCoDel {
	return &FQCoDel{Limit: limit, Quantum: 1514, ecn: ecn}
}

// flowHash is FNV-1a over the addresses, protocol and ports.
func flowHash(f []byte, salt uint32) uint32 {
	h := uint32(2166136261) ^ salt
	add := func(b []byte) {
		for _, x := range b {
			h = (h ^ uint32(x)) * 16777619
		}
	}
	if len(f) < 34 {
		return h
	}
	switch binary.BigEndian.Uint16(f[12:]) {
	case wire.EtherIPv4:
		add(f[26:34])
		add(f[23:24])
		hl := 14 + int(f[14]&15)*4
		if binary.BigEndian.Uint16(f[20:])&0x3fff == 0 && len(f) >= hl+4 && (f[23] == wire.ProtoTCP || f[23] == wire.ProtoUDP) {
			add(f[hl : hl+4])
		}
	case wire.EtherIPv6:
		if len(f) >= 58 {
			add(f[22:54])
			add(f[20:21])
			if f[20] == wire.ProtoTCP || f[20] == wire.ProtoUDP {
				add(f[54:58])
			}
		}
	}
	return h ^ h>>16
}

// Enqueue implements Queue. Over the limit it drops from the fattest flow.
func (q *FQCoDel) Enqueue(_ Time, p *Packet, r *rand.Rand) []*Packet {
	if !q.saltInit {
		q.salt, q.saltInit = r.Uint32(), true
	}
	i := flowHash(p.Frame, q.salt) % uint32(len(q.flows))
	f := q.flows[i]
	if f == nil {
		f = &fqFlow{codel: codel{target: 5 * time.Millisecond, interval: 100 * time.Millisecond, ecn: q.ecn}}
		q.flows[i] = f
	}
	f.push(p)
	q.bytes += len(p.Frame)
	if !f.active {
		f.active = true
		f.credit = q.Quantum
		q.newQ = append(q.newQ, f)
	}
	var dropped []*Packet
	for q.bytes > q.Limit {
		fat := f
		for _, l := range [][]*fqFlow{q.newQ, q.oldQ} {
			for _, g := range l {
				if g.bytes > fat.bytes {
					fat = g
				}
			}
		}
		d := fat.pop()
		q.bytes -= len(d.Frame)
		dropped = append(dropped, d)
	}
	return dropped
}

// Dequeue implements Queue.
func (q *FQCoDel) Dequeue(now Time) (*Packet, []*Packet) {
	var dropped []*Packet
	for {
		list, isNew := &q.newQ, true
		if len(q.newQ) == 0 {
			list, isNew = &q.oldQ, false
		}
		if len(*list) == 0 {
			return nil, dropped
		}
		f := (*list)[0]
		if f.credit <= 0 {
			f.credit += q.Quantum
			*list = (*list)[1:]
			q.oldQ = append(q.oldQ, f)
			continue
		}
		p, d := f.dequeue(now, &f.fifo)
		for _, x := range d {
			q.bytes -= len(x.Frame)
		}
		dropped = append(dropped, d...)
		if p == nil {
			*list = (*list)[1:]
			if isNew && len(q.oldQ) > 0 {
				q.oldQ = append(q.oldQ, f) // prevents starvation by churning flows
			} else {
				f.active = false
			}
			continue
		}
		q.bytes -= len(p.Frame)
		f.credit -= len(p.Frame)
		return p, dropped
	}
}

// Bytes implements Queue.
func (q *FQCoDel) Bytes() int { return q.bytes }

// LossModel decides the fate of each frame.
type LossModel interface {
	Lose(r *rand.Rand) bool
	Clone() LossModel
}

// Bernoulli loses frames independently.
type Bernoulli float64

// Lose implements LossModel.
func (b Bernoulli) Lose(r *rand.Rand) bool { return r.Float64() < float64(b) }

// Clone implements LossModel.
func (b Bernoulli) Clone() LossModel { return b }

// GilbertElliott is a two-state burst loss model: P is the chance of entering
// the bad state, R of leaving it, and LossGood and LossBad the loss in each.
type GilbertElliott struct {
	P, R, LossGood, LossBad float64
	bad                     bool
}

// Lose implements LossModel.
func (g *GilbertElliott) Lose(r *rand.Rand) bool {
	if g.bad {
		g.bad = r.Float64() >= g.R
	} else {
		g.bad = r.Float64() < g.P
	}
	if g.bad {
		return r.Float64() < g.LossBad
	}
	return r.Float64() < g.LossGood
}

// Clone implements LossModel.
func (g *GilbertElliott) Clone() LossModel { c := *g; c.bad = false; return &c }

// Mean is the stationary loss rate.
func (g *GilbertElliott) Mean() float64 {
	b := g.P / (g.P + g.R)
	return b*g.LossBad + (1-b)*g.LossGood
}
