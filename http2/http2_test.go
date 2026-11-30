package http2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// TestHPACKAppendixC are the Huffman examples of RFC 7541 C.4 and C.6.
func TestHPACKAppendixC(t *testing.T) {
	reqs := []struct {
		hs  []Header
		hex string
	}{
		{[]Header{{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}}, "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"},
		{[]Header{{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}, {"cache-control", "no-cache"}}, "8286 84be 5886 a8eb 1064 9cbf"},
		{[]Header{{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"}, {":authority", "www.example.com"}, {"custom-key", "custom-value"}}, "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"},
	}
	e, d := NewEncoder(), NewDecoder()
	for i, r := range reqs {
		if got := e.Encode(nil, r.hs); !bytes.Equal(got, unhex(r.hex)) {
			t.Errorf("C.4.%d encoded %x", i+1, got)
		}
		if got, err := d.Decode(unhex(r.hex)); err != nil || !reflect.DeepEqual(got, r.hs) {
			t.Errorf("C.4.%d decoded %v %v", i+1, got, err)
		}
	}
	if d.t.size != 164 || len(d.t.ents) != 3 {
		t.Errorf("after C.4.3 the table holds %d octets, want 164", d.t.size)
	}
	// C.6: responses with a 256 octet table, so that evictions occur.
	d = NewDecoder()
	d.t.max, d.allowed = 256, 256
	for i, r := range []struct {
		hex  string
		size int
		last Header
	}{
		{"4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3", 222, Header{"location", "https://www.example.com"}},
		{"4883 640e ffc1 c0bf", 222, Header{"location", "https://www.example.com"}},
		{"88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07", 215, Header{"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"}},
	} {
		got, err := d.Decode(unhex(r.hex))
		if err != nil || d.t.size != r.size || got[len(got)-1] != r.last {
			t.Errorf("C.6.%d: %v %v table %d", i+1, got, err, d.t.size)
		}
	}
}

func TestHPACKIntegers(t *testing.T) { // RFC 7541 C.1
	if b := appendInt(nil, 0, 5, 1337); !bytes.Equal(b, []byte{0x1f, 0x9a, 0x0a}) {
		t.Fatalf("%x", b)
	}
	if v, rest, err := readInt([]byte{0x1f, 0x9a, 0x0a, 9}, 5); v != 1337 || len(rest) != 1 || err != nil {
		t.Fatal(v, rest, err)
	}
	if _, _, err := readInt(bytes.Repeat([]byte{0xff}, 12), 5); err == nil {
		t.Fatal("unbounded integer accepted")
	}
}

func TestHPACKRandomTablesStayInStep(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	e, d := NewEncoder(), NewDecoder()
	for range 20000 {
		if r.IntN(50) == 0 {
			e.SetMax(r.IntN(4097))
		}
		var hs []Header
		for range r.IntN(8) {
			v := make([]byte, r.IntN(60))
			for i := range v {
				v[i] = byte(r.IntN(256))
			}
			hs = append(hs, Header{[]string{"a", "cookie", "x-long-name", ":path", "etag"}[r.IntN(5)], string(v[:len(v)*r.IntN(2)])})
		}
		got, err := d.Decode(e.Encode(nil, hs))
		if err != nil || len(got) != len(hs) || len(hs) > 0 && !reflect.DeepEqual(got, hs) {
			t.Fatalf("%v\n%v\n%v", err, hs, got)
		}
		if e.t.size != d.t.size || !reflect.DeepEqual(e.t.ents, d.t.ents) && len(e.t.ents) > 0 {
			t.Fatal("tables diverged")
		}
	}
}

// pump runs an engine on one end of a pipe. Reads and writes are separate so
// that the synchronous pipe cannot deadlock.
type pump struct {
	mu   sync.Mutex
	c    *Conn
	conn net.Conn
	wake chan struct{}
	done chan struct{}
	on   func(*Conn, Event)
}

func newPump(c *Conn, conn net.Conn, on func(*Conn, Event)) *pump {
	p := &pump{c: c, conn: conn, wake: make(chan struct{}, 1), done: make(chan struct{}), on: on}
	go func() {
		for {
			select {
			case <-p.wake:
			case <-p.done:
				return
			}
			for {
				p.mu.Lock()
				out := c.Output()
				p.mu.Unlock()
				if len(out) == 0 {
					break
				}
				if _, err := conn.Write(out); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer close(p.done)
		defer conn.Close()
		buf := make([]byte, 8000)
		for {
			n, err := conn.Read(buf)
			p.do(func() {
				ev, _ := c.Step(buf[:n])
				for _, e := range ev {
					on(c, e)
				}
			})
			if err != nil || c.Err() != nil {
				return
			}
		}
	}()
	p.do(func() {})
	return p
}

func (p *pump) do(f func()) {
	p.mu.Lock()
	f()
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// echoServer answers every request with its method, path and body.
func echoServer() func(*Conn, Event) {
	type req struct {
		head string
		body []byte
	}
	open := map[uint32]*req{}
	return func(c *Conn, e Event) {
		switch e.Kind {
		case EvHeaders:
			if open[e.Stream] == nil {
				r := &req{}
				for _, h := range e.Headers {
					if h.Name == ":method" || h.Name == ":path" {
						r.head += h.Value + " "
					}
				}
				open[e.Stream] = r
			}
		case EvData:
			open[e.Stream].body = append(open[e.Stream].body, e.Data...)
			c.Consume(e.Stream, len(e.Data))
		case EvReset:
			delete(open, e.Stream)
			return
		default:
			return
		}
		if e.End {
			r := open[e.Stream]
			delete(open, e.Stream)
			body := append([]byte(r.head), r.body...)
			c.Respond(e.Stream, []Header{{":status", "200"}, {"content-length", fmt.Sprint(len(body))}, {"x-engine", "packetloom"}}, false)
			c.Write(e.Stream, body, true)
		}
	}
}

func h2c() *http.Protocols {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return p
}

// TestServerAgainstGoClient runs net/http's HTTP/2 client over an in-memory
// pipe against the server engine, concurrently and with large bodies.
func TestServerAgainstGoClient(t *testing.T) {
	var mu sync.Mutex
	var pumps []*pump
	tr := &http.Transport{Protocols: h2c(), Dial: func(string, string) (net.Conn, error) {
		a, b := net.Pipe()
		mu.Lock()
		pumps = append(pumps, newPump(NewServer(Config{Window: 100_000}), b, echoServer()))
		mu.Unlock()
		return a, nil
	}}
	defer tr.CloseIdleConnections()
	cl := http.Client{Transport: tr, Timeout: 30 * time.Second}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := strings.Repeat(fmt.Sprint(i, ","), i*2500)
			r, err := cl.Post(fmt.Sprintf("http://loom/p%d", i), "text/plain", strings.NewReader(body))
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(r.Body)
			r.Body.Close()
			if want := fmt.Sprintf("POST /p%d %s", i, body); err != nil || string(got) != want || r.ProtoMajor != 2 || r.Header.Get("X-Engine") != "packetloom" {
				t.Errorf("request %d: %v, %d bytes want %d, HTTP/%d", i, err, len(got), len(want), r.ProtoMajor)
			}
		}()
	}
	wg.Wait()
	for _, p := range pumps {
		p.do(func() {
			if err := p.c.Err(); err != nil {
				t.Error(err)
			}
		})
	}
}

type oneListener struct {
	c    chan net.Conn
	done chan struct{}
}

func (l *oneListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneListener) Close() error   { close(l.done); return nil }
func (l *oneListener) Addr() net.Addr { return &net.IPAddr{} }

// TestClientAgainstGoServer runs the client engine against net/http's server.
func TestClientAgainstGoServer(t *testing.T) {
	a, b := net.Pipe()
	l := &oneListener{c: make(chan net.Conn, 1), done: make(chan struct{})}
	l.c <- b
	srv := &http.Server{Protocols: h2c(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		w.Header().Set("Trailer", "X-Sum")
		fmt.Fprintf(w, "%s %s ", r.Method, r.URL.Path)
		w.Write(got)
		w.Header().Set("X-Sum", fmt.Sprint(len(got)))
	})}
	go srv.Serve(l)
	defer srv.Close()
	bodies := map[uint32][]byte{}
	trailer := map[uint32]string{}
	done := make(chan bool, 100)
	p := newPump(NewClient(Config{Window: 70_000}), a, func(c *Conn, e Event) {
		switch e.Kind {
		case EvHeaders:
			for _, h := range e.Headers {
				if h.Name == "x-sum" {
					trailer[e.Stream] = h.Value
				}
			}
		case EvData:
			bodies[e.Stream] = append(bodies[e.Stream], e.Data...)
			c.Consume(e.Stream, len(e.Data))
		case EvReset:
			t.Errorf("reset %d", e.Code)
		}
		if e.End {
			done <- true
		}
	})
	want := map[uint32]string{}
	p.do(func() {
		for i := range 20 {
			body := bytes.Repeat([]byte{byte('a' + i)}, i*20000)
			id := p.c.Open([]Header{{":method", "POST"}, {":scheme", "http"}, {":authority", "loom"}, {":path", fmt.Sprintf("/q%d", i)}, {"cookie", "a=b"}}, false)
			p.c.Write(id, body, true)
			want[id] = fmt.Sprintf("POST /q%d %s", i, body)
		}
	})
	for range 20 {
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("timed out")
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, w := range want {
		if string(bodies[id]) != w || trailer[id] != fmt.Sprint(len(w)-len(fmt.Sprintf("POST /q%d ", (id-1)/2))) {
			t.Errorf("stream %d: %d bytes want %d, trailer %q", id, len(bodies[id]), len(w), trailer[id])
		}
	}
	if p.c.Err() != nil {
		t.Error(p.c.Err())
	}
}

func link(t *testing.T, a, b *Conn) (evA, evB []Event) {
	t.Helper()
	for range 10000 {
		x, y := a.Output(), b.Output()
		if len(x)+len(y) == 0 {
			return
		}
		e, _ := b.Step(x)
		evB = append(evB, e...)
		e, _ = a.Step(y)
		evA = append(evA, e...)
	}
	t.Fatal("engines never fell silent")
	return
}

var get = []Header{{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "x"}}

func TestPrioritySchedule(t *testing.T) {
	c, s := NewClient(Config{Window: 1 << 24}), NewServer(Config{})
	link(t, c, s)
	prio := []string{"u=5", "u=3, i", "u=3, i", "u=1", "u=3"}
	ids := make([]uint32, len(prio))
	for i, p := range prio {
		ids[i] = c.Open(append(get[:4:4], Header{"priority", p}), true)
	}
	link(t, c, s)
	for _, id := range ids {
		s.Respond(id, []Header{{":status", "200"}}, false)
		s.Write(id, make([]byte, 3*16384), true)
	}
	ev, _ := c.Step(s.Output())
	var order []uint32
	for _, e := range ev {
		if e.Kind == EvData && len(e.Data) > 0 {
			order = append(order, e.Stream)
		}
	}
	// u=1 first, then the sequential u=3, then the incremental pair sharing,
	// then u=5.
	want := []uint32{7, 7, 7, 9, 9, 9, 3, 5, 3, 5, 3, 5, 1, 1, 1}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
}

func TestFlowControlBlocksAndResumes(t *testing.T) {
	c, s := NewClient(Config{Window: 20000}), NewServer(Config{})
	link(t, c, s)
	id := c.Open(get, true)
	link(t, c, s)
	s.Respond(id, []Header{{":status", "200"}}, false)
	s.Write(id, make([]byte, 100000), true)
	got := 0
	ev, _ := link(t, c, s)
	for _, e := range ev {
		got += len(e.Data)
	}
	if got != 20000 || s.Queued(id) != 80000 {
		t.Fatalf("received %d with a 20000 byte window, %d queued", got, s.Queued(id))
	}
	for got < 100000 {
		c.Consume(id, got)
		ev, _ := link(t, c, s)
		n := 0
		for _, e := range ev {
			n += len(e.Data)
		}
		if n == 0 {
			t.Fatalf("stalled at %d", got)
		}
		got += n
	}
	if got != 100000 || len(s.streams) != 0 {
		t.Fatalf("got %d, %d streams left", got, len(s.streams))
	}
}

func fr(t, fl uint8, id uint32, p []byte) []byte {
	c := Conn{}
	c.frame(t, fl, id, p)
	return c.out
}

// TestProtocolErrors checks the error the RFC requires for each violation.
func TestProtocolErrors(t *testing.T) {
	block := NewEncoder().Encode(nil, get)
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	cat := func(b ...[]byte) []byte { return bytes.Join(b, nil) }
	for _, c := range []struct {
		name string
		in   []byte
		code ErrCode
	}{
		{"DATA on stream 0", fr(fData, 0, 0, []byte("x")), ProtocolError},
		{"DATA on idle stream", fr(fData, 0, 1, []byte("x")), ProtocolError},
		{"even stream", fr(fHeaders, 5, 2, block), ProtocolError},
		{"stream number reused", cat(fr(fHeaders, 5, 3, block), fr(fHeaders, 5, 1, block)), StreamClosed},
		{"CONTINUATION alone", fr(fContinuation, 4, 1, nil), ProtocolError},
		{"interleaved block", cat(fr(fHeaders, 0, 1, block), fr(fPing, 0, 0, make([]byte, 8))), ProtocolError},
		{"frame too large", fr(fData, 0, 1, make([]byte, 16385)), FrameSizeError},
		{"PING length", fr(fPing, 0, 0, make([]byte, 7)), FrameSizeError},
		{"PING on stream", fr(fPing, 0, 1, make([]byte, 8)), ProtocolError},
		{"SETTINGS length", fr(fSettings, 0, 0, make([]byte, 5)), FrameSizeError},
		{"SETTINGS max frame", fr(fSettings, 0, 0, unhex("000500000001")), ProtocolError},
		{"SETTINGS window", fr(fSettings, 0, 0, unhex("000480000000")), FlowControlError},
		{"window overflow", fr(fWindow, 0, 0, u32(1<<31-1)), FlowControlError},
		{"zero window update", fr(fWindow, 0, 0, u32(0)), ProtocolError},
		{"RST idle", fr(fRST, 0, 9, u32(8)), ProtocolError},
		{"bad padding", cat(fr(fHeaders, 4, 1, block), fr(fData, flagPadded, 1, []byte{9, 1})), ProtocolError},
		{"bad HPACK", fr(fHeaders, 5, 1, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), CompressionError},
		{"push", fr(fPush, 4, 1, make([]byte, 8)), ProtocolError},
		{"ping flood", bytes.Repeat(fr(fPing, 0, 0, make([]byte, 8)), 1100), EnhanceYourCalm},
	} {
		s := NewServer(Config{})
		s.Output()
		_, err := s.Step(cat([]byte(Preface), fr(fSettings, 0, 0, nil), c.in))
		ce, ok := err.(ConnError)
		if !ok || ce.Code != c.code {
			t.Errorf("%s: %v, want code %d", c.name, err, c.code)
		}
		out := s.Output()
		if i := bytes.LastIndex(out, u32(uint32(c.code))); ok && i < 0 {
			t.Errorf("%s: no GOAWAY with the code", c.name)
		}
	}
	// Opening and cancelling streams without end (CVE-2023-44487).
	s := NewServer(Config{})
	s.Step(cat([]byte(Preface), fr(fSettings, 0, 0, nil)))
	var err error
	for i := uint32(1); i < 4000 && err == nil; i += 2 {
		_, err = s.Step(cat(fr(fHeaders, 5, i, block), fr(fRST, 0, i, u32(8))))
		s.Output()
	}
	if ce, ok := err.(ConnError); !ok || ce.Code != EnhanceYourCalm {
		t.Errorf("rapid reset: %v", err)
	}
	// A quiet peer may ping as long as it reads the replies.
	s = NewServer(Config{})
	s.Step(cat([]byte(Preface), fr(fSettings, 0, 0, nil)))
	for range 5000 {
		if _, err := s.Step(fr(fPing, 0, 0, make([]byte, 8))); err != nil {
			t.Fatal(err)
		}
		s.Output()
	}
	// Violations confined to one stream.
	for name, hs := range map[string][]Header{
		"upper case":    append(get[:4:4], Header{"Accept", "x"}),
		"no path":       get[:2],
		"pseudo late":   {{":method", "GET"}, {"a", "b"}, {":path", "/"}, {":scheme", "http"}},
		"pseudo twice":  append(get[:4:4], Header{":path", "/"}),
		"connection":    append(get[:4:4], Header{"connection", "close"}),
		"CRLF in value": append(get[:4:4], Header{"x", "a\r\nb"}),
		"bad length":    append(get[:4:4], Header{"content-length", "1x"}),
	} {
		s := NewServer(Config{})
		ev, err := s.Step(cat([]byte(Preface), fr(fSettings, 0, 0, nil), fr(fHeaders, 5, 1, NewEncoder().Encode(nil, hs))))
		if err != nil || len(ev) != 1 || ev[0].Kind != EvReset || ev[0].Code != ProtocolError {
			t.Errorf("%s: %v %v", name, ev, err)
		}
	}
}

func FuzzConn(f *testing.F) {
	f.Add(append([]byte(Preface), fr(fSettings, 0, 0, nil)...), true)
	f.Add(append(fr(fSettings, 0, 0, nil), fr(fHeaders, 5, 1, NewEncoder().Encode(nil, get))...), false)
	f.Fuzz(func(t *testing.T, b []byte, raw bool) {
		s := NewServer(Config{Window: 1000})
		if !raw {
			s.Step([]byte(Preface))
		}
		ev, err := s.Step(b)
		for _, e := range ev {
			if e.Kind == EvData {
				s.Consume(e.Stream, len(e.Data))
			}
		}
		s.Output()
		if err != nil {
			if _, e2 := s.Step([]byte("more")); e2 == nil {
				t.Fatal("recovered from a fatal error")
			}
		}
	})
}

func FuzzHPACK(f *testing.F) {
	f.Add(unhex("828684418cf1e3c2e5f23a6ba0ab90f4ff"))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := NewDecoder()
		hs, err := d.Decode(b)
		if err != nil {
			return
		}
		if d.t.size > d.t.max {
			t.Fatal("table over its limit")
		}
		again, err := NewDecoder().Decode(NewEncoder().Encode(nil, hs))
		if err != nil || len(hs) > 0 && !reflect.DeepEqual(hs, again) {
			t.Fatalf("%v %v %v", err, hs, again)
		}
	})
}
