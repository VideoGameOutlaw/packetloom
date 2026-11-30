package dns

import (
	"bufio"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Zone is authoritative data for an origin.
type Zone struct {
	Origin  string
	records map[string][]RR
}

// Server answers queries from its zones. It never recurses.
type Server struct{ Zones []*Zone }

func under(name, parent string) bool {
	return parent == "" || name == parent || strings.HasSuffix(name, "."+parent)
}

func parentOf(n string) string {
	_, p, _ := strings.Cut(n, ".")
	return p
}

// ParseZone reads a simple zone text: "name ttl type data" per line. The
// names @ and those without a final dot are relative to the origin.
func ParseZone(origin, text string) (*Zone, error) {
	z := &Zone{Origin: Canonical(origin), records: map[string][]RR{}}
	abs := func(n string) string {
		switch {
		case n == "@":
			return z.Origin
		case strings.HasSuffix(n, "."):
			return Canonical(n)
		case z.Origin == "":
			return Canonical(n)
		}
		return Canonical(n) + "." + z.Origin
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	for ln := 1; sc.Scan(); ln++ {
		line, _, _ := strings.Cut(sc.Text(), ";")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		bad := func() error { return fmt.Errorf("dns: zone line %d: %q", ln, line) }
		if len(f) < 4 {
			return nil, bad()
		}
		ttl, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil {
			return nil, bad()
		}
		r := RR{Name: abs(f[0]), Class: IN, TTL: uint32(ttl)}
		switch strings.ToUpper(f[2]) {
		case "A", "AAAA":
			r.Type = A
			if r.Addr, err = netip.ParseAddr(f[3]); err != nil {
				return nil, bad()
			}
			if r.Addr.Is6() {
				r.Type = AAAA
			}
		case "NS":
			r.Type, r.Target = NS, abs(f[3])
		case "CNAME":
			r.Type, r.Target = CNAME, abs(f[3])
		case "PTR":
			r.Type, r.Target = PTR, abs(f[3])
		case "MX":
			v, err := strconv.ParseUint(f[3], 10, 16)
			if err != nil || len(f) < 5 {
				return nil, bad()
			}
			r.Type, r.Pref, r.Target = MX, uint16(v), abs(f[4])
		case "TXT":
			r.Type = TXT
			_, s, _ := strings.Cut(line, `"`)
			s, _, ok := strings.Cut(s, `"`)
			if !ok {
				return nil, bad()
			}
			r.Text = []string{s}
		case "SOA":
			if len(f) < 10 {
				return nil, bad()
			}
			r.Type = SOA
			r.SOA.MName, r.SOA.RName = abs(f[3]), abs(f[4])
			for i, p := range []*uint32{&r.SOA.Serial, &r.SOA.Refresh, &r.SOA.Retry, &r.SOA.Expire, &r.SOA.Minimum} {
				v, err := strconv.ParseUint(f[5+i], 10, 32)
				if err != nil {
					return nil, bad()
				}
				*p = uint32(v)
			}
		default:
			return nil, bad()
		}
		if !under(r.Name, z.Origin) {
			return nil, bad()
		}
		z.records[r.Name] = append(z.records[r.Name], r)
	}
	return z, nil
}

// exists reports whether a name or any descendant has records, so that empty
// non-terminals are not reported as missing (RFC 8020).
func (z *Zone) exists(n string) bool {
	if len(z.records[n]) > 0 {
		return true
	}
	for k := range z.records {
		if under(k, n) {
			return true
		}
	}
	return false
}

func (z *Zone) rrset(n string, t uint16) (r []RR) {
	for _, x := range z.records[n] {
		if x.Type == t || t == ANY {
			r = append(r, x)
		}
	}
	return
}

// delegation finds an NS set between the origin (exclusive) and the name.
func (z *Zone) delegation(n string) []RR {
	var cut []RR
	for c := n; c != z.Origin && c != ""; c = parentOf(c) {
		if ns := z.rrset(c, NS); len(ns) > 0 {
			cut = ns // the topmost cut wins
		}
	}
	return cut
}

// Answer builds the response to a query.
func (s *Server) Answer(q *Message) *Message {
	r := &Message{ID: q.ID, Response: true, Opcode: q.Opcode, RecursionDesired: q.RecursionDesired, Question: q.Question}
	if q.Opcode != 0 {
		r.RCode = NotImp
		return r
	}
	if len(q.Question) != 1 {
		r.RCode = FormErr
		return r
	}
	name, typ := q.Question[0].Name, q.Question[0].Type
	var z *Zone
	for _, c := range s.Zones {
		if under(name, c.Origin) && (z == nil || len(c.Origin) > len(z.Origin)) {
			z = c
		}
	}
	if z == nil || q.Question[0].Class != IN {
		r.RCode = Refused
		return r
	}
	r.Authoritative = true
	for hops := 0; hops < 8; hops++ {
		if cut := z.delegation(name); cut != nil {
			if hops == 0 {
				r.Authoritative = false
			}
			r.Authority = append(r.Authority, cut...)
			for _, ns := range cut {
				r.Additional = append(r.Additional, z.rrset(ns.Target, A)...)
				r.Additional = append(r.Additional, z.rrset(ns.Target, AAAA)...)
			}
			return r
		}
		owner := name
		if !z.exists(name) { // wildcard synthesis (RFC 4592)
			enc := parentOf(name)
			for !z.exists(enc) && enc != z.Origin {
				enc = parentOf(enc)
			}
			owner = "*." + enc
			if enc == "" {
				owner = "*"
			}
			if len(z.records[owner]) == 0 {
				if hops == 0 {
					r.RCode = NXDomain
				}
				r.Authority = append(r.Authority, z.rrset(z.Origin, SOA)...)
				return r
			}
		}
		set := z.rrset(owner, typ)
		if len(set) == 0 && typ != CNAME {
			if cn := z.rrset(owner, CNAME); len(cn) > 0 {
				c := cn[0]
				c.Name = name
				r.Answer = append(r.Answer, c)
				if !under(c.Target, z.Origin) {
					return r
				}
				name = c.Target
				continue
			}
		}
		for _, x := range set {
			x.Name = name
			r.Answer = append(r.Answer, x)
		}
		if len(set) == 0 {
			r.Authority = append(r.Authority, z.rrset(z.Origin, SOA)...)
		}
		return r
	}
	return r
}

// Handle decodes a query and encodes its response, truncating to limit bytes
// (512 for UDP without EDNS, 65535 for TCP). It returns nil for noise.
func (s *Server) Handle(b []byte, limit int) []byte {
	q, err := Parse(b)
	if err != nil {
		if len(b) >= 12 && b[2]&0x80 == 0 {
			return []byte{b[0], b[1], 0x80, FormErr, 11: 0}
		}
		return nil
	}
	if q.Response {
		return nil
	}
	for _, o := range q.Additional {
		if o.Type == OPT && limit == 512 {
			limit = min(max(int(o.Class), 512), 1232)
		}
	}
	r := s.Answer(q)
	out, err := r.Pack()
	if err != nil {
		return nil
	}
	if len(out) > limit {
		r.Truncated = true
		r.Answer, r.Authority, r.Additional = nil, nil, nil
		out, _ = r.Pack()
	}
	return out
}
