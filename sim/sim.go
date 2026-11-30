// Package sim is a deterministic, event-driven network simulator. Nodes are
// state machines; links model rate, delay, jitter, loss, reordering,
// duplication, corruption and queueing. The same seed always produces the
// same packets at the same nanosecond.
package sim

import (
	"container/heap"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/VideoGameOutlaw/packetloom/stack"
)

// Time is virtual time.
type Time = time.Duration

// Node is anything with ports: a host, router or switch.
type Node interface {
	Step(now Time, port int, frame []byte) []stack.Out
	NextTimer() (Time, bool)
}

// Fate says what became of a frame.
type Fate uint8

// Frame fates.
const (
	Delivered Fate = iota
	QueueDrop
	LossDrop
	LinkDown
	Corrupted // delivered with flipped bits
	Duplicate
)

func (f Fate) String() string {
	return [...]string{"delivered", "queue drop", "lost", "link down", "corrupted", "duplicate"}[f]
}

// Record describes one frame crossing (or failing to cross) a link.
type Record struct {
	ID                int
	Link              *Link
	From, To          int  // node indexes
	Sent, Out, Arrive Time // enqueued, transmission finished, delivered
	Frame             []byte
	Fate              Fate
	CE                bool // marked by the queue
}

type event struct {
	at   Time
	seq  uint64
	run  func()
	node int // for timer events; -1 otherwise
}

type eventHeap []event

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	return h[i].at < h[j].at || h[i].at == h[j].at && h[i].seq < h[j].seq
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(event)) }
func (h *eventHeap) Pop() any {
	o := *h
	e := o[len(o)-1]
	o[len(o)-1] = event{}
	*h = o[:len(o)-1]
	return e
}

// Net is a simulated network.
type Net struct {
	Now    Time
	Nodes  []Node
	Names  []string
	Links  []*Link
	Rand   *rand.Rand
	Trace  func(Record)
	Events int

	events  eventHeap
	seq     uint64
	ports   []map[int]*end
	timerAt []Time
	frameID int
}

// NewNet returns an empty network.
func NewNet(seed uint64) *Net {
	return &Net{Rand: rand.New(rand.NewPCG(seed, 0xda3e39cb94b95bdb))}
}

// Add adds a node.
func (n *Net) Add(name string, nd Node) int {
	n.Nodes = append(n.Nodes, nd)
	n.Names = append(n.Names, name)
	n.ports = append(n.ports, map[int]*end{})
	n.timerAt = append(n.timerAt, 0)
	return len(n.Nodes) - 1
}

// Index finds a node by name, or -1.
func (n *Net) Index(name string) int {
	for i, s := range n.Names {
		if s == name {
			return i
		}
	}
	return -1
}

// At schedules a function.
func (n *Net) At(t Time, f func()) {
	n.push(event{at: max(t, n.Now), run: f, node: -1})
}

func (n *Net) push(e event) {
	n.seq++
	e.seq = n.seq
	heap.Push(&n.events, e)
}

// Kick collects output a node produced outside Step and re-reads its timers.
func (n *Net) Kick(i int) {
	if h, ok := n.Nodes[i].(interface{ Drain(Time) []stack.Out }); ok {
		n.emit(i, h.Drain(n.Now))
	}
	n.schedule(i)
}

func (n *Net) schedule(i int) {
	t, ok := n.Nodes[i].NextTimer()
	if !ok {
		return
	}
	t = max(t, n.Now)
	if cur := n.timerAt[i]; cur != 0 && cur <= t && cur >= n.Now {
		return
	}
	n.timerAt[i] = t
	n.push(event{at: t, node: i})
}

func (n *Net) emit(i int, out []stack.Out) {
	for _, o := range out {
		if e := n.ports[i][o.Port]; e != nil {
			e.enqueue(o.Frame)
		}
	}
}

func (n *Net) deliver(i, port int, frame []byte) {
	n.emit(i, n.Nodes[i].Step(n.Now, port, frame))
	n.schedule(i)
}

// Run advances the simulation until the given time or until nothing is left.
func (n *Net) Run(until Time) {
	for i := range n.Nodes {
		n.Kick(i)
	}
	for len(n.events) > 0 && n.events[0].at <= until {
		e := heap.Pop(&n.events).(event)
		n.Now = e.at
		n.Events++
		if e.run != nil {
			e.run()
			continue
		}
		if n.timerAt[e.node] != e.at {
			continue // superseded
		}
		n.timerAt[e.node] = 0
		if t, ok := n.Nodes[e.node].NextTimer(); ok && t <= n.Now {
			n.emit(e.node, n.Nodes[e.node].Step(n.Now, -1, nil))
		}
		n.schedule(e.node)
	}
	n.Now = max(n.Now, until)
}

// Params configures one direction of a link.
type Params struct {
	Rate          float64 // bits per second, 0 for infinite
	Delay, Jitter time.Duration
	Loss          LossModel
	Reorder       float64 // probability of an extra ReorderDelay
	ReorderDelay  time.Duration
	Dup, Corrupt  float64
	Queue         func() Queue
}

// Link is a full-duplex link.
type Link struct {
	Name string
	A, B int
	Down bool
	ends [2]*end
}

// end is the transmitting side of one direction.
type end struct {
	net      *Net
	link     *Link
	from, to int
	toPort   int
	p        Params
	q        Queue
	busy     bool
	lastArr  Time
	loss     LossModel
	Sent     int64
}

// Connect joins two node ports. ab and ba configure the two directions.
func (n *Net) Connect(a, aPort, b, bPort int, ab, ba Params) *Link {
	l := &Link{Name: fmt.Sprintf("%s-%s", n.Names[a], n.Names[b]), A: a, B: b}
	mk := func(from, to, toPort int, p Params) *end {
		e := &end{net: n, link: l, from: from, to: to, toPort: toPort, p: p}
		if p.Queue != nil {
			e.q = p.Queue()
		} else {
			e.q = NewDropTail(1 << 20)
		}
		if p.Loss != nil {
			e.loss = p.Loss.Clone()
		}
		return e
	}
	l.ends[0] = mk(a, b, bPort, ab)
	l.ends[1] = mk(b, a, aPort, ba)
	n.ports[a][aPort] = l.ends[0]
	n.ports[b][bPort] = l.ends[1]
	n.Links = append(n.Links, l)
	return l
}

// Find returns a link by its "a-b" name in either order.
func (n *Net) Find(a, b string) *Link {
	for _, l := range n.Links {
		if l.Name == a+"-"+b || l.Name == b+"-"+a {
			return l
		}
	}
	return nil
}

// Queue returns the queue transmitting from node index from.
func (l *Link) Queue(from int) Queue {
	if l.ends[0].from == from {
		return l.ends[0].q
	}
	return l.ends[1].q
}

// SentBytes is the number of bytes transmitted from node index from.
func (l *Link) SentBytes(from int) int64 {
	if l.ends[0].from == from {
		return l.ends[0].Sent
	}
	return l.ends[1].Sent
}

func (e *end) record(p *Packet, f Fate, out, arrive Time) {
	if e.net.Trace != nil {
		e.net.Trace(Record{ID: p.ID, Link: e.link, From: e.from, To: e.to, Sent: p.Enqueued, Out: out, Arrive: arrive, Frame: p.Frame, Fate: f, CE: p.Marked})
	}
}

func (e *end) enqueue(frame []byte) {
	n := e.net
	n.frameID++
	p := &Packet{ID: n.frameID, Frame: frame, Enqueued: n.Now}
	if e.link.Down {
		e.record(p, LinkDown, n.Now, n.Now)
		return
	}
	for _, d := range e.q.Enqueue(n.Now, p, n.Rand) {
		e.record(d, QueueDrop, n.Now, n.Now)
	}
	e.pump()
}

func (e *end) pump() {
	if e.busy {
		return
	}
	n := e.net
	p, dropped := e.q.Dequeue(n.Now)
	for _, d := range dropped {
		e.record(d, QueueDrop, n.Now, n.Now)
	}
	if p == nil {
		return
	}
	e.Sent += int64(len(p.Frame))
	if e.p.Rate <= 0 {
		e.launch(p, n.Now)
		e.pump()
		return
	}
	e.busy = true
	tx := time.Duration(float64(len(p.Frame)*8) / e.p.Rate * 1e9)
	n.At(n.Now+tx, func() {
		e.busy = false
		e.launch(p, n.Now)
		e.pump()
	})
}

// launch puts a fully serialised frame on the wire.
func (e *end) launch(p *Packet, out Time) {
	n := e.net
	if e.link.Down {
		e.record(p, LinkDown, out, out)
		return
	}
	if e.loss != nil && e.loss.Lose(n.Rand) {
		e.record(p, LossDrop, out, out)
		return
	}
	d := e.p.Delay
	if e.p.Jitter > 0 {
		d += time.Duration(n.Rand.Float64() * float64(e.p.Jitter))
	}
	at := out + d
	if e.p.Reorder > 0 && n.Rand.Float64() < e.p.Reorder {
		at += e.p.ReorderDelay
	} else {
		at = max(at, e.lastArr) // jitter alone keeps order
		e.lastArr = at
	}
	fate := Delivered
	if e.p.Corrupt > 0 && n.Rand.Float64() < e.p.Corrupt {
		fate = Corrupted
		f := append([]byte(nil), p.Frame...)
		f[14+n.Rand.IntN(len(f)-14)] ^= 1 << n.Rand.IntN(8)
		p.Frame = f
	}
	send := func(at Time, fate Fate) {
		e.record(p, fate, out, at)
		n.At(at, func() {
			if !e.link.Down {
				n.deliver(e.to, e.toPort, append([]byte(nil), p.Frame...))
			}
		})
	}
	send(at, fate)
	if e.p.Dup > 0 && n.Rand.Float64() < e.p.Dup {
		send(at+time.Millisecond, Duplicate)
	}
}
