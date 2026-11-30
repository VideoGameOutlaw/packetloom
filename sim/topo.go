package sim

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/packetloom/bridge"
	"github.com/VideoGameOutlaw/packetloom/nat"
	"github.com/VideoGameOutlaw/packetloom/routing"
	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Topology is a network built from a text description.
//
// The language has one statement per line; # starts a comment.
//
//	seed N
//	host NAME                          an end system
//	router NAME [dv | ls | nat IFACE]  a forwarding node; nat masquerades on IFACE
//	switch NAME [stp] [priority N]     a learning switch
//	link A[=PREFIX,...] B[=PREFIX,...] [rate R] [delay D] [jitter D] [mtu N]
//	     [loss P | ge P R GOOD BAD] [reorder P D] [dup P] [corrupt P]
//	     [queue droptail BYTES | red BYTES | codel BYTES | fqcodel BYTES] [ecn]
//	     [cost N]
//	route NAME PREFIX via ADDRESS
//	at TIME down A B  |  at TIME up A B
//
// With ecn, red, codel and fqcodel mark instead of dropping, and droptail marks
// arrivals once it is a quarter full. Options of a link apply in both directions. A link's interfaces are
// numbered in order of appearance on each node.
type Topology struct {
	*Net
	Hosts    map[string]*stack.Host
	Switches map[string]*bridge.Switch
	DV       map[string]*routing.DV
	LS       map[string]*routing.LS
	NAT      map[string]*nat.Table
}

type topoNode struct {
	kind     string
	stp      bool
	priority uint16
	proto    string
	natIf    int
	ports    int
}

// ParseRate reads a bit rate such as 10mbit.
func ParseRate(s string) (float64, error) {
	for _, u := range []struct {
		suffix string
		mul    float64
	}{{"gbit", 1e9}, {"mbit", 1e6}, {"kbit", 1e3}, {"bit", 1}} {
		if n, ok := strings.CutSuffix(s, u.suffix); ok {
			v, err := strconv.ParseFloat(n, 64)
			return v * u.mul, err
		}
	}
	return 0, fmt.Errorf("bad rate %q", s)
}

// Build parses a topology description.
func Build(text string) (*Topology, error) {
	t := &Topology{Hosts: map[string]*stack.Host{}, Switches: map[string]*bridge.Switch{}, DV: map[string]*routing.DV{}, LS: map[string]*routing.LS{}, NAT: map[string]*nat.Table{}}
	nodes := map[string]*topoNode{}
	var order []string
	var later [][]string
	seed := uint64(1)
	for ln, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("topology line %d: %s", ln+1, why) }
		f = append(f, strconv.Itoa(ln+1))
		n := len(f) - 1
		switch f[0] {
		case "seed":
			if n != 2 {
				return nil, bad("seed needs a number")
			}
			v, err := strconv.ParseUint(f[1], 0, 64)
			if err != nil {
				return nil, bad(err.Error())
			}
			seed = v
		case "host", "router", "switch":
			if n < 2 || nodes[f[1]] != nil {
				return nil, bad("needs a new name")
			}
			nd := &topoNode{kind: f[0], priority: 32768, natIf: -1}
			for i := 2; i < n; i++ {
				switch {
				case f[0] == "switch" && f[i] == "stp":
					nd.stp = true
				case f[0] == "switch" && f[i] == "priority" && i+1 < n, f[0] == "router" && f[i] == "nat" && i+1 < n:
					v, err := strconv.ParseUint(f[i+1], 10, 16)
					if err != nil {
						return nil, bad(err.Error())
					}
					nd.priority, nd.natIf = uint16(v), int(v)
					if f[0] == "switch" {
						nd.natIf = -1
					}
					i++
				case f[0] == "router" && (f[i] == "dv" || f[i] == "ls"):
					nd.proto = f[i]
				default:
					return nil, bad("unknown option " + f[i])
				}
			}
			nodes[f[1]] = nd
			order = append(order, f[1])
		case "link", "route", "at":
			if f[0] == "link" {
				if n < 3 {
					return nil, bad("link needs two ends")
				}
				for _, e := range f[1:3] {
					name, _, _ := strings.Cut(e, "=")
					if nodes[name] == nil {
						return nil, bad("unknown node " + name)
					}
					nodes[name].ports++
				}
			}
			later = append(later, f)
		default:
			return nil, bad("unknown statement " + f[0])
		}
	}
	t.Net = NewNet(seed)
	for i, name := range order {
		nd := nodes[name]
		if nd.kind == "switch" {
			s := bridge.New(nd.ports, nd.priority, wire.MAC{2, 0, 0, 1, 0, byte(i + 1)}, nd.stp)
			t.Switches[name] = s
			t.Add(name, s)
			continue
		}
		h := stack.New(name, seed*1000003+uint64(i))
		h.Forward = nd.kind == "router"
		t.Hosts[name] = h
		t.Add(name, h)
		switch nd.proto {
		case "dv":
			t.DV[name] = routing.NewDV(10)
			t.DV[name].Attach(h)
		case "ls":
			t.LS[name] = routing.NewLS(uint32(i + 1))
			t.LS[name].Attach(h)
		}
		if nd.natIf >= 0 {
			t.NAT[name] = nat.Install(h, nd.natIf)
		}
	}
	used := map[string]int{}
	for _, f := range later {
		ln := f[len(f)-1]
		if err := t.statement(f[:len(f)-1], used); err != nil {
			return nil, fmt.Errorf("topology line %s: %w", ln, err)
		}
	}
	for name, nd := range nodes {
		if h := t.Hosts[name]; h != nil && nd.natIf >= len(h.If) {
			return nil, fmt.Errorf("router %s has no interface %d", name, nd.natIf)
		}
	}
	return t, nil
}

func (t *Topology) statement(f []string, used map[string]int) error {
	switch f[0] {
	case "route":
		if len(f) != 5 || f[3] != "via" || t.Hosts[f[1]] == nil {
			return fmt.Errorf("want: route NAME PREFIX via ADDRESS")
		}
		p, err := netip.ParsePrefix(f[2])
		if err != nil {
			return err
		}
		a, err := netip.ParseAddr(f[4])
		if err != nil {
			return err
		}
		t.Hosts[f[1]].AddRoute(p, a)
	case "at":
		if len(f) != 5 || f[2] != "down" && f[2] != "up" {
			return fmt.Errorf("want: at TIME down|up A B")
		}
		d, err := time.ParseDuration(f[1])
		if err != nil {
			return err
		}
		l := t.Find(f[3], f[4])
		if l == nil {
			return fmt.Errorf("no link %s-%s", f[3], f[4])
		}
		down := f[2] == "down"
		t.At(d, func() { l.Down = down })
	case "link":
		return t.link(f, used)
	}
	return nil
}

func (t *Topology) link(f []string, used map[string]int) error {
	var p Params
	mtu, cost, ecn := 1500, 0, false
	qkind, qsize := "droptail", 1<<20
	for i := 3; i < len(f); i++ {
		arg := func() (string, error) {
			if i++; i < len(f) {
				return f[i], nil
			}
			return "", fmt.Errorf("%s needs a value", f[i-1])
		}
		dur := func(d *time.Duration) error {
			s, err := arg()
			if err == nil {
				*d, err = time.ParseDuration(s)
			}
			return err
		}
		prob := func(v *float64) error {
			s, err := arg()
			if err == nil {
				*v, err = strconv.ParseFloat(s, 64)
			}
			return err
		}
		num := func(v *int) error {
			s, err := arg()
			if err == nil {
				*v, err = strconv.Atoi(s)
			}
			return err
		}
		var err error
		switch f[i] {
		case "rate":
			var s string
			if s, err = arg(); err == nil {
				p.Rate, err = ParseRate(s)
			}
		case "delay":
			err = dur(&p.Delay)
		case "jitter":
			err = dur(&p.Jitter)
		case "mtu":
			err = num(&mtu)
		case "cost":
			err = num(&cost)
		case "loss":
			var v float64
			err = prob(&v)
			p.Loss = Bernoulli(v)
		case "ge":
			g := &GilbertElliott{}
			for _, v := range []*float64{&g.P, &g.R, &g.LossGood, &g.LossBad} {
				if err == nil {
					err = prob(v)
				}
			}
			p.Loss = g
		case "reorder":
			if err = prob(&p.Reorder); err == nil {
				err = dur(&p.ReorderDelay)
			}
		case "dup":
			err = prob(&p.Dup)
		case "corrupt":
			err = prob(&p.Corrupt)
		case "queue":
			if qkind, err = arg(); err == nil {
				err = num(&qsize)
			}
		case "ecn":
			ecn = true
		default:
			err = fmt.Errorf("unknown link option %q", f[i])
		}
		if err != nil {
			return err
		}
	}
	size := qsize
	switch qkind {
	case "droptail":
		p.Queue = func() Queue {
			q := NewDropTail(size)
			if ecn {
				q.MarkAt = size / 4
			}
			return q
		}
	case "red":
		p.Queue = func() Queue { return NewRED(size, size/6, size/2, 0.1, ecn) }
	case "codel":
		p.Queue = func() Queue { return NewCoDel(size, ecn) }
	case "fqcodel":
		p.Queue = func() Queue { return NewFQCoDel(size, ecn) }
	default:
		return fmt.Errorf("unknown queue %q", qkind)
	}
	var idx, port [2]int
	for i, e := range f[1:3] {
		name, addrs, _ := strings.Cut(e, "=")
		idx[i] = t.Index(name)
		port[i] = used[name]
		used[name]++
		h := t.Hosts[name]
		if h == nil {
			continue
		}
		var ps []netip.Prefix
		for _, s := range strings.Split(addrs, ",") {
			if s == "" {
				continue
			}
			q, err := netip.ParsePrefix(s)
			if err != nil {
				return err
			}
			ps = append(ps, q)
		}
		h.AddIface(wire.MAC{2, 0, 0, 0, byte(idx[i] + 1), byte(port[i])}, mtu, ps...)
		if l := t.LS[name]; l != nil && cost > 0 {
			l.Cost[port[i]] = uint32(cost)
		}
	}
	t.Connect(idx[0], port[0], idx[1], port[1], p, p)
	return nil
}
