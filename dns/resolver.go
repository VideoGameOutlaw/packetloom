package dns

import (
	"net/netip"
	"slices"
	"time"
)

// Time is virtual time.
type Time = time.Duration

// Query is a message the resolver wants sent.
type Query struct {
	To   netip.Addr
	Data []byte
}

// Result is the outcome of a lookup.
type Result struct {
	Name   string
	Type   uint16
	RCode  uint8
	Answer []RR // the CNAME chain and the final records
	Err    bool // no server answered
}

type cacheKey struct {
	name string
	typ  uint16
}

type cacheEntry struct {
	rrs      []RR
	rcode    uint8
	negative bool
	expires  Time
}

// Resolver is an iterative resolver. Give it root server addresses; feed it
// responses and timer ticks through Step.
type Resolver struct {
	Roots   []netip.Addr
	Timeout time.Duration
	NewID   func() uint16

	cache   map[cacheKey]cacheEntry
	tasks   []*task
	out     []Query
	results []Result
	Queries int
}

// task is one lookup in progress. A task may wait for a subtask that finds
// the address of a name server.
type task struct {
	name    string // original question
	typ     uint16
	at      string // current name after CNAMEs
	answer  []RR
	zone    string
	servers []netip.Addr
	names   []string // name servers without known addresses
	tried   int
	id      uint16
	waiting bool
	sentTo  netip.Addr
	at2     Time // retransmission deadline
	steps   int
	parent  *task
	sub     *task
}

// NewResolver returns a resolver.
func NewResolver(roots []netip.Addr, newID func() uint16) *Resolver {
	return &Resolver{Roots: roots, Timeout: time.Second, NewID: newID, cache: map[cacheKey]cacheEntry{}}
}

// Lookup starts a query. Its result appears in Results.
func (r *Resolver) Lookup(now Time, name string, typ uint16) {
	t := &task{name: Canonical(name), typ: typ, at: Canonical(name)}
	r.tasks = append(r.tasks, t)
	r.advance(now, t)
}

// Output returns and clears pending queries.
func (r *Resolver) Output() []Query { o := r.out; r.out = nil; return o }

// Results returns and clears finished lookups.
func (r *Resolver) Results() []Result { o := r.results; r.results = nil; return o }

func (r *Resolver) cached(now Time, n string, t uint16) (cacheEntry, bool) {
	e, ok := r.cache[cacheKey{n, t}]
	if ok && e.expires > now {
		return e, true
	}
	return e, false
}

func (r *Resolver) finish(now Time, t *task, rcode uint8, failed bool) {
	r.tasks = slices.DeleteFunc(r.tasks, func(x *task) bool { return x == t })
	if p := t.parent; p != nil {
		p.sub = nil
		if !failed {
			for _, a := range t.answer {
				if a.Type == A {
					p.servers = append(p.servers, a.Addr)
				}
			}
		}
		r.advance(now, p)
		return
	}
	r.results = append(r.results, Result{t.name, t.typ, rcode, t.answer, failed})
}

const (
	maxSteps = 60
	attempts = 3 // per server
)

// advance moves a task until it must wait for the network.
func (r *Resolver) advance(now Time, t *task) {
	for t.steps++; t.steps < maxSteps; t.steps++ {
		if e, ok := r.cached(now, t.at, t.typ); ok {
			if !e.negative {
				for _, x := range e.rrs {
					x.TTL = uint32((e.expires - now) / time.Second)
					t.answer = append(t.answer, x)
				}
			}
			r.finish(now, t, e.rcode, false)
			return
		}
		if e, ok := r.cached(now, t.at, CNAME); ok && !e.negative && t.typ != CNAME {
			t.answer = append(t.answer, e.rrs...)
			t.at = e.rrs[0].Target
			t.zone, t.servers, t.names = "", nil, nil
			continue
		}
		if len(t.servers) == 0 && len(t.names) == 0 && t.tried == 0 {
			r.closest(now, t)
		}
		if t.tried < attempts*len(t.servers) {
			r.ask(now, t, t.servers[t.tried%len(t.servers)])
			return
		}
		if len(t.names) > 0 { // resolve a glueless name server
			n := t.names[0]
			t.names = t.names[1:]
			for p := t; p != nil; p = p.parent {
				if p.at == n && p.typ == A {
					n = "" // would wait for itself
				}
			}
			if n == "" {
				continue
			}
			t.sub = &task{name: n, at: n, typ: A, parent: t, steps: t.steps}
			r.tasks = append(r.tasks, t.sub)
			r.advance(now, t.sub)
			return
		}
		break
	}
	r.finish(now, t, ServFail, true)
}

// closest seeds the server list from the deepest cached delegation.
func (r *Resolver) closest(now Time, t *task) {
	for z := t.at; z != ""; z = parentOf(z) {
		e, ok := r.cached(now, z, NS)
		if !ok || e.negative {
			continue
		}
		t.zone = z
		for _, ns := range e.rrs {
			if a, ok := r.cached(now, ns.Target, A); ok && !a.negative {
				for _, x := range a.rrs {
					t.servers = append(t.servers, x.Addr)
				}
			} else {
				t.names = append(t.names, ns.Target)
			}
		}
		return
	}
	t.zone = ""
	t.servers = append([]netip.Addr(nil), r.Roots...)
}

func (r *Resolver) ask(now Time, t *task, to netip.Addr) {
	t.id = r.NewID()
	t.waiting, t.sentTo, t.at2 = true, to, now+r.Timeout
	m := Message{ID: t.id, Question: []Question{{t.at, t.typ, IN}}}
	b, err := m.Pack()
	if err != nil {
		r.finish(now, t, FormErr, true)
		return
	}
	r.Queries++
	r.out = append(r.out, Query{to, b})
}

// NextTimer is the earliest retransmission deadline.
func (r *Resolver) NextTimer() (best Time, ok bool) {
	for _, t := range r.tasks {
		if t.waiting && (!ok || t.at2 < best) {
			best, ok = t.at2, true
		}
	}
	return
}

// Step processes a response, or with nil data the timers.
func (r *Resolver) Step(now Time, from netip.Addr, data []byte) {
	if data != nil {
		r.response(now, from, data)
	}
	for _, t := range slices.Clone(r.tasks) {
		if t.waiting && t.at2 <= now {
			t.waiting = false
			t.tried++
			r.advance(now, t)
		}
	}
}

func (r *Resolver) response(now Time, from netip.Addr, data []byte) {
	m, err := Parse(data)
	if err != nil || !m.Response || len(m.Question) != 1 {
		return
	}
	var t *task
	for _, x := range r.tasks {
		if x.waiting && x.id == m.ID && x.sentTo == from && m.Question[0] == (Question{x.at, x.typ, IN}) {
			t = x
		}
	}
	if t == nil {
		return // unsolicited
	}
	t.waiting = false
	// Only believe records inside the zone the server was asked about.
	ok := func(x RR) bool { return under(x.Name, t.zone) && x.Class == IN }
	var direct, cname []RR
	for _, x := range m.Answer {
		if !ok(x) {
			continue
		}
		if x.Name == t.at && x.Type == t.typ {
			direct = append(direct, x)
		}
		if x.Name == t.at && x.Type == CNAME && t.typ != CNAME {
			cname = append(cname, x)
		}
	}
	// Follow a chain inside one answer by caching every set it carries.
	sets := map[cacheKey][]RR{}
	for _, x := range m.Answer {
		if ok(x) {
			k := cacheKey{x.Name, x.Type}
			sets[k] = append(sets[k], x)
		}
	}
	for k, s := range sets {
		r.store(now, k, s)
	}
	switch {
	case len(direct) > 0 || len(cname) > 0:
	case m.RCode == NXDomain || m.RCode == NoError && m.Authoritative:
		ttl := uint32(60)
		for _, x := range m.Authority {
			if x.Type == SOA && ok(x) {
				ttl = min(x.TTL, x.SOA.Minimum) // RFC 2308
			}
		}
		r.cache[cacheKey{t.at, t.typ}] = cacheEntry{rcode: m.RCode, negative: true, expires: now + time.Duration(ttl)*time.Second}
		if ttl == 0 {
			r.finish(now, t, m.RCode, false)
			return
		}
	case m.RCode == NoError:
		zone, ns := "", []RR(nil)
		for _, x := range m.Authority {
			// A referral must lead strictly closer to the name.
			if x.Type == NS && ok(x) && under(t.at, x.Name) && len(x.Name) > len(t.zone) && (zone == "" || zone == x.Name) {
				zone = x.Name
				ns = append(ns, x)
			}
		}
		if zone == "" {
			t.tried++
			break
		}
		r.store(now, cacheKey{zone, NS}, ns)
		glue := map[string][]RR{}
		for _, x := range m.Additional {
			if x.Type == A && ok(x) {
				glue[x.Name] = append(glue[x.Name], x)
			}
		}
		t.zone, t.servers, t.names, t.tried = zone, nil, nil, 0
		for _, n := range ns {
			if g := glue[n.Target]; len(g) > 0 {
				r.store(now, cacheKey{n.Target, A}, g)
				for _, x := range g {
					t.servers = append(t.servers, x.Addr)
				}
			} else {
				t.names = append(t.names, n.Target)
			}
		}
	default:
		t.tried++ // SERVFAIL, REFUSED: try the next server
	}
	if len(cname) > 0 && len(direct) == 0 {
		t.tried = 0
	}
	r.advance(now, t)
}

func (r *Resolver) store(now Time, k cacheKey, s []RR) {
	ttl := uint32(86400)
	for _, x := range s {
		ttl = min(ttl, x.TTL)
	}
	r.cache[k] = cacheEntry{rrs: s, expires: now + max(time.Duration(ttl)*time.Second, 1)}
}
