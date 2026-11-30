package dns

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestRFC1035CompressionExample is the worked example of RFC 1035 section
// 4.1.4: F.ISI.ARPA, FOO.F.ISI.ARPA, ARPA and the root.
func TestRFC1035CompressionExample(t *testing.T) {
	p := &packer{names: map[string]int{}, b: make([]byte, 20)}
	p.name("f.isi.arpa", true)
	p.b = append(p.b, make([]byte, 40-len(p.b))...)
	p.name("foo.f.isi.arpa", true)
	p.b = append(p.b, make([]byte, 64-len(p.b))...)
	p.name("arpa", true)
	p.b = append(p.b, make([]byte, 92-len(p.b))...)
	p.name("", true)
	want := []byte{20: 1, 21: 'f', 22: 3, 23: 'i', 24: 's', 25: 'i', 26: 4, 27: 'a', 28: 'r', 29: 'p', 30: 'a', 31: 0,
		40: 3, 41: 'f', 42: 'o', 43: 'o', 44: 0xc0, 45: 20, 64: 0xc0, 65: 26, 92: 0}
	if !bytes.Equal(p.b, want) {
		t.Fatalf("got  %x\nwant %x", p.b, want)
	}
	for at, name := range map[int]string{20: "f.isi.arpa", 40: "foo.f.isi.arpa", 64: "arpa", 92: ""} {
		q := &parser{b: want, off: at}
		if got := q.name(); got != name || q.err != nil {
			t.Errorf("at %d: %q %v", at, got, q.err)
		}
	}
}

// TestKnownEncoding decodes a hand-assembled response for example.com and
// requires the encoder to reproduce it exactly.
func TestKnownEncoding(t *testing.T) {
	raw, _ := hex.DecodeString("1a2b" + "8580" + "0001000100000000" +
		"076578616d706c6503636f6d00" + "0001" + "0001" +
		"c00c" + "0001" + "0001" + "00000e10" + "0004" + "5db8d822")
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := &Message{ID: 0x1a2b, Response: true, Authoritative: true, RecursionDesired: true, RecursionAvailable: true,
		Question: []Question{{"example.com", A, IN}},
		Answer:   []RR{{Name: "example.com", Type: A, Class: IN, TTL: 3600, Addr: netip.MustParseAddr("93.184.216.34")}}}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("%+v", m)
	}
	if b, _ := m.Pack(); !bytes.Equal(b, raw) {
		t.Fatalf("re-encoded %x", b)
	}
}

func TestBadNamesAreRejected(t *testing.T) {
	for in, off := range map[string]int{
		"c000":         0, // points at itself
		"c002c000":     2, // forward then back: a loop
		"0161c000":     2, // runs into itself again
		"3f61":         0, // label past the end
		"0461620000":   9, // offset past the end
		"4161":         0, // reserved label type
		"0161":         0, // no terminator
		"03612e6200":   0, // a dot inside a label
		"c0040000c000": 4, // loop
	} {
		b, _ := hex.DecodeString(in)
		p := &parser{b: b, off: off}
		if n := p.name(); p.err == nil {
			t.Errorf("%s at %d accepted as %q", in, off, n)
		}
	}
}

const testZone = `
@        3600 SOA ns1 host 1 2 3 4 300
@        3600 NS  ns1
@        3600 MX  10 mail
@        3600 TXT "woven by hand"
ns1      3600 A   10.0.0.53
mail     3600 A   10.0.0.25
www      60   CNAME web
web      60   A   10.0.0.80
web      60   AAAA fd00::80
a.b.deep 60   A   10.0.0.99
*.wild   60   A   10.0.0.77
sub      3600 NS  ns.sub
ns.sub   3600 A   10.0.1.53
out      60   CNAME other.example.
big      60   TXT "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
`

func server(t *testing.T) *Server {
	z, err := ParseZone("loom.test", testZone)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		r := z.records["big.loom.test"][0]
		r.Text = []string{fmt.Sprint(i, r.Text[0])}
		z.records["big.loom.test"] = append(z.records["big.loom.test"], r)
	}
	return &Server{Zones: []*Zone{z}}
}

func TestAuthoritativeAnswers(t *testing.T) {
	s := server(t)
	for _, c := range []struct {
		name  string
		typ   uint16
		rcode uint8
		aa    bool
		want  string
	}{
		{"www.loom.test", A, NoError, true, "cname:web.loom.test a:10.0.0.80"},
		{"www.loom.test", CNAME, NoError, true, "cname:web.loom.test"},
		{"web.loom.test", AAAA, NoError, true, "a:fd00::80"},
		{"web.loom.test", MX, NoError, true, "| soa"},
		{"nope.loom.test", A, NXDomain, true, "| soa"},
		{"b.deep.loom.test", A, NoError, true, "| soa"}, // empty non-terminal
		{"x.y.wild.loom.test", A, NoError, true, "a:10.0.0.77"},
		{"host.sub.loom.test", A, NoError, false, "| ns:ns.sub.loom.test + a:10.0.1.53"},
		{"out.loom.test", A, NoError, true, "cname:other.example"},
		{"elsewhere.test", A, Refused, false, ""},
	} {
		r := s.Answer(&Message{Question: []Question{{c.name, c.typ, IN}}})
		var f []string
		show := func(rs []RR) {
			for _, x := range rs {
				switch x.Type {
				case A, AAAA:
					f = append(f, "a:"+x.Addr.String())
				case CNAME:
					f = append(f, "cname:"+x.Target)
				case NS:
					f = append(f, "ns:"+x.Target)
				case SOA:
					f = append(f, "soa")
				}
			}
		}
		show(r.Answer)
		if len(r.Authority) > 0 {
			f = append(f, "|")
			show(r.Authority)
		}
		if len(r.Additional) > 0 {
			f = append(f, "+")
			show(r.Additional)
		}
		if got := strings.Join(f, " "); got != c.want || r.RCode != c.rcode || r.Authoritative != c.aa {
			t.Errorf("%s/%d: rcode %d aa %v %q, want %d %v %q", c.name, c.typ, r.RCode, r.Authoritative, got, c.rcode, c.aa, c.want)
		}
	}
}

// pipeConn carries Go's resolver queries to our server in memory. It is not a
// PacketConn, so Go uses the two-byte length framing of DNS over TCP.
func oracle(s *Server) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var h [2]byte
			for {
				if _, err := readFull(b, h[:]); err != nil {
					return
				}
				q := make([]byte, int(h[0])<<8|int(h[1]))
				if _, err := readFull(b, q); err != nil {
					return
				}
				r := s.Handle(q, 65535)
				b.Write(append([]byte{byte(len(r) >> 8), byte(len(r))}, r...))
			}
		}()
		return a, nil
	}}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k, err := c.Read(b[n:])
		if err != nil {
			return n, err
		}
		n += k
	}
	return n, nil
}

// TestServerAgainstGoResolver uses the standard library's resolver as oracle.
func TestServerAgainstGoResolver(t *testing.T) {
	r := oracle(server(t))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip", "www.loom.test.")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, a := range ips {
		got = append(got, a.Unmap().String())
	}
	sort.Strings(got)
	if fmt.Sprint(got) != "[10.0.0.80 fd00::80]" {
		t.Errorf("addresses %v", got)
	}
	if mx, err := r.LookupMX(ctx, "loom.test."); err != nil || len(mx) != 1 || mx[0].Host != "mail.loom.test." || mx[0].Pref != 10 {
		t.Errorf("MX %v %v", mx, err)
	}
	if tx, err := r.LookupTXT(ctx, "loom.test."); err != nil || fmt.Sprint(tx) != "[woven by hand]" {
		t.Errorf("TXT %v %v", tx, err)
	}
	if tx, err := r.LookupTXT(ctx, "big.loom.test."); err != nil || len(tx) != 9 {
		t.Errorf("big TXT %d %v", len(tx), err)
	}
	if cn, err := r.LookupCNAME(ctx, "www.loom.test."); err != nil || cn != "web.loom.test." {
		t.Errorf("CNAME %v %v", cn, err)
	}
	_, err = r.LookupHost(ctx, "nope.loom.test.")
	if de, ok := err.(*net.DNSError); !ok || !de.IsNotFound {
		t.Errorf("NXDOMAIN gave %v", err)
	}
}

func TestTruncation(t *testing.T) {
	s := server(t)
	q, _ := (&Message{ID: 5, Question: []Question{{"big.loom.test", TXT, IN}}}).Pack()
	b := s.Handle(q, 512)
	m, err := Parse(b)
	if err != nil || !m.Truncated || len(b) > 512 || len(m.Answer) != 0 {
		t.Fatalf("%d bytes, %+v %v", len(b), m, err)
	}
	m, _ = Parse(s.Handle(q, 65535))
	if m.Truncated || len(m.Answer) != 9 {
		t.Fatalf("%+v", m)
	}
}

func zone(t *testing.T, origin, text string) *Server {
	z, err := ParseZone(origin, text)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Zones: []*Zone{z}}
}

// TestResolverWalksTheTree resolves through a root, a top-level domain and
// leaf servers, with a glueless delegation, a CNAME across zones, a dead
// server, spoofed answers, and then everything again from cache.
func TestResolverWalksTheTree(t *testing.T) {
	ip := netip.MustParseAddr
	servers := map[netip.Addr]*Server{
		ip("1.0.0.1"): zone(t, "", "@ 9 SOA a. b. 1 1 1 1 30\ntest 900 NS ns.test.\nns.test 900 A 2.0.0.1\nnet 900 NS ns.net.\nns.net 900 A 2.0.0.2"),
		ip("2.0.0.1"): zone(t, "test", "@ 9 SOA a. b. 1 1 1 1 30\nloom 900 NS ns1.loom.test.\nloom 900 NS dead.loom.test.\nns1.loom 900 A 3.0.0.1\ndead.loom 900 A 3.0.0.9\nfar 900 NS ns.host.net."),
		ip("2.0.0.2"): zone(t, "net", "@ 9 SOA a. b. 1 1 1 1 30\nhost 900 NS ns.host.net.\nns.host 900 A 3.0.0.2"),
		ip("3.0.0.1"): zone(t, "loom.test", "@ 9 SOA a. b. 1 1 1 1 30\nwww 60 CNAME www.far.test.\nweb 60 A 10.0.0.80"),
		ip("3.0.0.2"): {Zones: []*Zone{zone(t, "far.test", "@ 9 SOA a. b. 1 1 1 1 30\nwww 60 A 10.9.9.9").Zones[0],
			zone(t, "host.net", "@ 9 SOA a. b. 1 1 1 1 30\nns 900 A 3.0.0.2").Zones[0]}},
	}
	id := uint16(100)
	r := NewResolver([]netip.Addr{ip("1.0.0.1")}, func() uint16 { id += 7; return id })
	now := Time(time.Second)
	run := func(name string, typ uint16) Result {
		r.Lookup(now, name, typ)
		for range 200 {
			if res := r.Results(); len(res) > 0 {
				return res[0]
			}
			q := r.Output()
			if len(q) == 0 {
				at, ok := r.NextTimer()
				if !ok {
					t.Fatal("stalled")
				}
				now = max(now, at)
				r.Step(now, netip.Addr{}, nil)
			}
			for _, x := range q {
				now += 10 * time.Millisecond
				s := servers[x.To]
				if s == nil {
					continue
				}
				m, _ := Parse(x.Data)
				forged := &Message{ID: m.ID, Response: true, Authoritative: true, Question: m.Question, Answer: []RR{{Name: m.Question[0].Name, Type: A, Class: IN, TTL: 9, Addr: ip("6.6.6.6")}}}
				b, _ := forged.Pack()
				r.Step(now, ip("9.9.9.9"), b) // right ID, wrong server
				forged.ID++
				b, _ = forged.Pack()
				r.Step(now, x.To, b) // right server, wrong ID
				rep := s.Answer(m)
				// Poison attempt: out-of-zone data in a legitimate answer.
				rep.Additional = append(rep.Additional, RR{Name: "ns.evil.example", Type: A, Class: IN, TTL: 900, Addr: ip("6.6.6.6")})
				b, _ = rep.Pack()
				r.Step(now, x.To, b)
			}
		}
		t.Fatal("no result")
		return Result{}
	}
	last := func(x Result) string {
		if len(x.Answer) == 0 {
			return "none"
		}
		return x.Answer[len(x.Answer)-1].Addr.String()
	}
	if x := run("web.loom.test", A); last(x) != "10.0.0.80" {
		t.Fatalf("%+v", x)
	}
	if x := run("www.loom.test", A); last(x) != "10.9.9.9" || len(x.Answer) != 2 {
		t.Fatalf("%+v", x)
	}
	if x := run("missing.loom.test", A); x.RCode != NXDomain || x.Err {
		t.Fatalf("%+v", x)
	}
	n := r.Queries
	for _, c := range []string{"web.loom.test", "www.loom.test", "missing.loom.test"} {
		run(c, A)
	}
	if r.Queries != n {
		t.Fatalf("%d queries despite the cache", r.Queries-n)
	}
	now += 2 * time.Minute
	if run("web.loom.test", A); r.Queries != n+1 {
		t.Fatalf("after expiry want one query to the cached delegation, got %d", r.Queries-n)
	}
	for k := range r.cache {
		if under(k.name, "evil.example") {
			t.Fatal("cache poisoned")
		}
	}
	if x := run("host.nowhere", A); x.RCode != NXDomain {
		t.Fatalf("%+v", x)
	}
}

func FuzzParse(f *testing.F) {
	q, _ := (&Message{ID: 1, Question: []Question{{"a.b.c", A, IN}}}).Pack()
	f.Add(q)
	s := &Server{}
	z, _ := ParseZone("loom.test", testZone)
	s.Zones = []*Zone{z}
	for _, n := range []string{"www.loom.test", "loom.test", "x.sub.loom.test"} {
		q, _ := (&Message{ID: 1, Question: []Question{{n, ANY, IN}}}).Pack()
		f.Add(q)
		f.Add(s.Handle(q, 65535))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil {
			return
		}
		out, err := m.Pack()
		if err != nil {
			return // e.g. an empty interior label cannot occur, long names can
		}
		m2, err := Parse(out)
		if err != nil {
			t.Fatalf("own encoding rejected: %v\n%x\n%x", err, b, out)
		}
		if !reflect.DeepEqual(m, m2) {
			t.Fatalf("round trip\n%+v\n%+v", m, m2)
		}
		s.Handle(b, 512)
	})
}
