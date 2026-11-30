// Package bridge is a learning Ethernet switch with the IEEE 802.1D spanning
// tree protocol.
package bridge

import (
	"bytes"
	"encoding/binary"
	"time"

	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Time is virtual time.
type Time = time.Duration

// PortState is an 802.1D port state.
type PortState uint8

// Port states.
const (
	Blocking PortState = iota
	Listening
	Learning
	Forwarding
)

func (s PortState) String() string {
	return [...]string{"blocking", "listening", "learning", "forwarding"}[s]
}

var groupAddr = wire.MAC{1, 0x80, 0xc2, 0, 0, 0}

// Vector is a spanning tree priority vector. Smaller is better.
type Vector struct {
	Root   [8]byte
	Cost   uint32
	Bridge [8]byte
	Port   uint16
}

func (v Vector) less(o Vector) bool {
	if c := bytes.Compare(v.Root[:], o.Root[:]); c != 0 {
		return c < 0
	}
	if v.Cost != o.Cost {
		return v.Cost < o.Cost
	}
	if c := bytes.Compare(v.Bridge[:], o.Bridge[:]); c != 0 {
		return c < 0
	}
	return v.Port < o.Port
}

type port struct {
	state PortState
	since Time // when the current listening or learning state began
	heard bool
	rx    Vector // best BPDU heard
	rxAge time.Duration
	rxAt  Time
	cost  uint32
	desig bool
	rxTC  bool
}

type macEntry struct {
	port int
	at   Time
}

// Switch is a bridge.
type Switch struct {
	ID        [8]byte
	STP       bool
	Hello     time.Duration
	MaxAge    time.Duration
	FwdDelay  time.Duration
	Aging     time.Duration
	ports     []port
	mac       wire.MAC
	table     map[wire.MAC]macEntry
	root      Vector
	rootPort  int
	nextHello Time
	tcUntil   Time
	out       []stack.Out
	Flooded   int
	Forwarded int
}

// New returns a switch. With stp false every port forwards immediately.
func New(nports int, priority uint16, mac wire.MAC, stp bool) *Switch {
	s := &Switch{STP: stp, Hello: 2 * time.Second, MaxAge: 20 * time.Second, FwdDelay: 15 * time.Second, Aging: 300 * time.Second,
		mac: mac, table: map[wire.MAC]macEntry{}, rootPort: -1, ports: make([]port, nports)}
	binary.BigEndian.PutUint16(s.ID[:], priority)
	copy(s.ID[2:], mac[:])
	for i := range s.ports {
		s.ports[i].cost = 4 // 1 Gbit/s
	}
	s.elect(0)
	return s
}

// Ports is the number of ports.
func (s *Switch) Ports() int { return len(s.ports) }

// State returns a port's state.
func (s *Switch) State(p int) PortState {
	if !s.STP {
		return Forwarding
	}
	return s.ports[p].state
}

// Root returns the current root bridge.
func (s *Switch) Root() [8]byte { return s.root.Root }

// own is the vector this bridge would advertise on port i.
func (s *Switch) own(i int) Vector {
	return Vector{s.root.Root, s.root.Cost, s.ID, 0x8000 | uint16(i+1)}
}

// elect recomputes the root, the root port and all port roles.
func (s *Switch) elect(now Time) {
	best := Vector{Root: s.ID, Bridge: s.ID}
	s.rootPort = -1
	var bestVia Vector
	for i := range s.ports {
		p := &s.ports[i]
		if !p.heard || p.rx.Bridge == s.ID {
			continue
		}
		via := p.rx
		via.Cost += p.cost
		if via.Root == s.ID || bytes.Compare(via.Root[:], s.ID[:]) >= 0 {
			continue
		}
		if s.rootPort < 0 || via.less(bestVia) {
			bestVia, s.rootPort = via, i
		}
	}
	if s.rootPort >= 0 {
		best = bestVia
	}
	s.root = best
	for i := range s.ports {
		p := &s.ports[i]
		p.desig = i != s.rootPort && (!p.heard || s.own(i).less(p.rx) || p.rx.Bridge == s.ID && p.rx.Port == s.own(i).Port)
		if i == s.rootPort || p.desig {
			if p.state == Blocking {
				p.state, p.since = Listening, now
			}
		} else if p.state != Blocking {
			if p.state == Forwarding {
				s.topologyChange(now)
			}
			p.state = Blocking
		}
	}
}

func (s *Switch) topologyChange(now Time) {
	s.table = map[wire.MAC]macEntry{}
	if s.rootPort < 0 {
		s.tcUntil = now + s.MaxAge + s.FwdDelay
		return
	}
	s.send(s.rootPort, []byte{0, 0, 0, 0x80}) // topology change notification
}

func (s *Switch) send(p int, bpdu []byte) {
	pl := append([]byte{0x42, 0x42, 3}, bpdu...)
	s.out = append(s.out, stack.Out{Port: p, Frame: wire.Ethernet{Dst: groupAddr, Src: s.mac, Type: uint16(len(pl)), Payload: pl}.Marshal()})
}

// config sends a configuration BPDU on a designated port.
func (s *Switch) config(now Time, i int) {
	v := s.own(i)
	b := make([]byte, 35)
	if s.rootPort < 0 && now < s.tcUntil || s.rootPort >= 0 && s.ports[s.rootPort].rxTC {
		b[4] = 1
	}
	copy(b[5:], v.Root[:])
	binary.BigEndian.PutUint32(b[13:], v.Cost)
	copy(b[17:], v.Bridge[:])
	binary.BigEndian.PutUint16(b[25:], v.Port)
	age := time.Duration(0)
	if s.rootPort >= 0 {
		age = s.ports[s.rootPort].rxAge + now - s.ports[s.rootPort].rxAt + s.Hello/8
	}
	for k, d := range []time.Duration{age, s.MaxAge, s.Hello, s.FwdDelay} {
		binary.BigEndian.PutUint16(b[27+2*k:], uint16(d*256/time.Second))
	}
	s.send(i, b)
}

func (s *Switch) hello(now Time) {
	for i := range s.ports {
		if s.ports[i].desig {
			s.config(now, i)
		}
	}
}

func (s *Switch) receiveBPDU(now Time, i int, b []byte) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 {
		return
	}
	p := &s.ports[i]
	if b[3] == 0x80 {
		if p.desig {
			s.topologyChange(now)
		}
		return
	}
	if b[3] != 0 || len(b) < 35 {
		return
	}
	var v Vector
	copy(v.Root[:], b[5:])
	v.Cost = binary.BigEndian.Uint32(b[13:])
	copy(v.Bridge[:], b[17:])
	v.Port = binary.BigEndian.Uint16(b[25:])
	age := time.Duration(binary.BigEndian.Uint16(b[27:])) * time.Second / 256
	if age >= s.MaxAge {
		return
	}
	same := p.heard && v.Bridge == p.rx.Bridge && v.Port == p.rx.Port
	if p.heard && !same && p.rx.less(v) {
		if p.desig {
			s.config(now, i) // correct an inferior neighbour
		}
		return
	}
	prev := p.rx
	p.heard, p.rx, p.rxAge, p.rxAt = true, v, age, now
	if tc := b[4]&1 != 0; i == s.rootPort {
		if tc && !p.rxTC {
			s.table = map[wire.MAC]macEntry{}
		}
		p.rxTC = tc
	}
	old := s.root
	if !same || prev != v {
		s.elect(now)
	}
	if i == s.rootPort && s.rootPort >= 0 || s.root != old {
		s.hello(now) // relay the root's configuration downstream
	} else if p.desig && s.own(i).less(v) {
		s.config(now, i)
	}
}

// Step implements sim.Node.
func (s *Switch) Step(now Time, in int, frame []byte) []stack.Out {
	if frame != nil && in >= 0 && in < len(s.ports) {
		s.receive(now, in, frame)
	}
	if s.STP {
		s.tick(now)
	}
	o := s.out
	s.out = nil
	return o
}

func (s *Switch) tick(now Time) {
	changed := false
	for i := range s.ports {
		p := &s.ports[i]
		if p.heard && now-p.rxAt+p.rxAge >= s.MaxAge {
			p.heard = false
			changed = true
		}
	}
	if changed {
		s.elect(now)
		s.hello(now)
	}
	for i := range s.ports {
		p := &s.ports[i]
		if (p.state == Listening || p.state == Learning) && now-p.since >= s.FwdDelay {
			p.state++
			p.since = now
			if p.state == Forwarding {
				s.topologyChange(now)
			}
		}
	}
	if s.nextHello <= now {
		s.nextHello = now + s.Hello
		if s.rootPort < 0 {
			s.hello(now)
		}
	}
}

// NextTimer implements sim.Node.
func (s *Switch) NextTimer() (Time, bool) {
	if !s.STP {
		return 0, false
	}
	t := s.nextHello
	for i := range s.ports {
		p := &s.ports[i]
		if p.state == Listening || p.state == Learning {
			t = min(t, p.since+s.FwdDelay)
		}
		if p.heard {
			t = min(t, p.rxAt-p.rxAge+s.MaxAge)
		}
	}
	return t, true
}

func (s *Switch) receive(now Time, in int, frame []byte) {
	e, err := wire.ParseEthernet(frame)
	if err != nil {
		return
	}
	if e.Dst == groupAddr {
		if s.STP && len(e.Payload) >= 3 && e.Type <= 1500 && e.Payload[0] == 0x42 && e.Payload[1] == 0x42 {
			s.receiveBPDU(now, in, e.Payload[3:min(len(e.Payload), int(e.Type))])
		}
		return // never forwarded
	}
	st := s.State(in)
	if st < Learning {
		return
	}
	if !e.Src.Multicast() {
		s.table[e.Src] = macEntry{in, now}
	}
	if st != Forwarding {
		return
	}
	if m, ok := s.table[e.Dst]; ok && !e.Dst.Multicast() && now-m.at < s.Aging {
		if m.port != in && s.State(m.port) == Forwarding {
			s.Forwarded++
			s.out = append(s.out, stack.Out{Port: m.port, Frame: frame})
		}
		return
	}
	s.Flooded++
	for i := range s.ports {
		if i != in && s.State(i) == Forwarding {
			s.out = append(s.out, stack.Out{Port: i, Frame: frame})
		}
	}
}
