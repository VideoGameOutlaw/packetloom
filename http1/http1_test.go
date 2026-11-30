package http1

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"testing"
)

func echo(m *Message) *Message {
	r := &Message{Status: 200, Reason: "OK", Body: []byte(m.Method + " " + m.Target + " " + string(m.Body))}
	if m.Target == "/chunked" {
		r.Header = Header{{"Transfer-Encoding", "chunked"}}
		r.Body = bytes.Repeat([]byte("loom"), 5000)
	}
	return r
}

// TestAgainstGoClient drives the server engine with net/http as the client.
func TestAgainstGoClient(t *testing.T) {
	tr := &http.Transport{Dial: func(string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			s, buf := NewServer(echo), make([]byte, 700)
			for !s.Closed {
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				if out := s.Step(buf[:n]); len(out) > 0 {
					b.Write(out)
				}
			}
		}()
		return a, nil
	}}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr}
	for i := range 5 {
		body := strings.Repeat("x", i*3000)
		for _, chunked := range []bool{false, true} {
			var rd io.Reader = strings.NewReader(body)
			if chunked {
				rd = struct{ io.Reader }{rd} // unknown length
			}
			r, err := c.Post("http://x/p", "text/plain", rd)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if string(got) != "POST /p "+body {
				t.Fatalf("%d bytes back for %d", len(got), len(body))
			}
		}
	}
	r, err := c.Get("http://x/chunked")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(r.Body); len(got) != 20000 || r.ContentLength != -1 {
		t.Fatalf("chunked: %d, length %d", len(got), r.ContentLength)
	}
	if r, err = c.Head("http://x/abc"); err != nil || r.ContentLength != int64(len("HEAD /abc ")) {
		t.Fatalf("HEAD: %v %v", r, err)
	}
}

// TestAgainstGoServer drives net/http's server with the client engine, with
// pipelined requests.
func TestAgainstGoServer(t *testing.T) {
	a, b := net.Pipe()
	l := &oneListener{c: make(chan net.Conn, 1), done: make(chan struct{})}
	l.c <- b
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/flush" {
			w.(http.Flusher).Flush()
		}
		fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.Path, got)
	})}
	go srv.Serve(l)
	defer srv.Close()
	c := NewClient()
	var out []byte
	for _, m := range []*Message{
		{Method: "GET", Target: "/1", Header: Header{{"Host", "x"}}},
		{Method: "HEAD", Target: "/2", Header: Header{{"Host", "x"}}},
		{Method: "POST", Target: "/3", Header: Header{{"Host", "x"}, {"Transfer-Encoding", "chunked"}}, Body: []byte("thread")},
		{Method: "GET", Target: "/flush", Header: Header{{"Host", "x"}}},
	} {
		out = append(out, c.Send(m)...)
	}
	go a.Write(out)
	var got []*Message
	buf := make([]byte, 64)
	for len(got) < 4 {
		n, err := a.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		ms, err := c.Step(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ms...)
	}
	for i, want := range []string{"GET /1 ", "", "POST /3 thread", "GET /flush "} {
		if string(got[i].Body) != want || got[i].Status != 200 {
			t.Errorf("response %d: %d %q", i, got[i].Status, got[i].Body)
		}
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

func TestSmugglingIsRejected(t *testing.T) {
	const h = "POST / HTTP/1.1\r\nHost: x\r\n"
	for name, in := range map[string]string{
		"CL and TE":             h + "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"two lengths":           h + "Content-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
		"length list":           h + "Content-Length: 4, 4\r\n\r\nabcd",
		"signed length":         h + "Content-Length: +4\r\n\r\nabcd",
		"TE list":               h + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
		"space before colon":    h + "Content-Length : 4\r\n\r\nabcd",
		"obsolete folding":      h + "X: a\r\n b\r\n\r\n",
		"bare LF":               "GET / HTTP/1.1\nHost: x\n\n",
		"no host":               "GET / HTTP/1.1\r\n\r\n",
		"two hosts":             "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
		"NUL in value":          h + "X: a\x00b\r\n\r\n",
		"CR in value":           h + "X: a\rb\r\n\r\n",
		"negative chunk":        h + "Transfer-Encoding: chunked\r\n\r\n-1\r\n",
		"huge chunk":            h + "Transfer-Encoding: chunked\r\n\r\nffffffffff\r\n",
		"chunk without CRLF":    h + "Transfer-Encoding: chunked\r\n\r\n3\r\nabcX0\r\n\r\n",
		"bad version":           "GET / HTTP/2.0\r\n\r\n",
		"space in target":       "GET /a b HTTP/1.1\r\nHost: x\r\n\r\n",
		"header over the limit": h + "X: " + strings.Repeat("a", 70000) + "\r\n\r\n",
	} {
		for _, step := range []int{1, 7, len(in)} {
			p := NewRequestParser()
			var err error
			for b := []byte(in); len(b) > 0 && err == nil; b = b[min(step, len(b)):] {
				var ms []*Message
				ms, err = p.Step(b[:min(step, len(b))])
				if len(ms) > 0 {
					t.Errorf("%s: accepted", name)
				}
			}
			if err == nil {
				t.Errorf("%s: no error at step %d", name, step)
			}
		}
	}
}

// FuzzRequest requires that splitting the input never changes the result, and
// that whatever is accepted here means the same to net/http.
func FuzzRequest(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), uint64(1))
	f.Add([]byte("POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nT: v\r\n\r\nGET /b HTTP/1.1\r\nHost: y\r\n\r\n"), uint64(2))
	f.Add([]byte("PUT /c HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"), uint64(3))
	f.Fuzz(func(t *testing.T, in []byte, seed uint64) {
		whole, err1 := NewRequestParser().Step(in)
		r := rand.New(rand.NewPCG(seed, 1))
		p := NewRequestParser()
		var parts []*Message
		var err2 error
		for b := in; len(b) > 0 && err2 == nil; {
			n := 1 + r.IntN(len(b))
			var ms []*Message
			ms, err2 = p.Step(b[:n])
			parts = append(parts, ms...)
			b = b[n:]
		}
		if len(whole) != len(parts) || (err1 == nil) != (err2 == nil) {
			t.Fatalf("whole %d %v, split %d %v", len(whole), err1, len(parts), err2)
		}
		if len(whole) == 0 {
			return
		}
		m := whole[0]
		br := bufio.NewReader(bytes.NewReader(in))
		req, err := http.ReadRequest(br)
		if err != nil {
			return // the standard library is stricter about targets and hosts
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return
		}
		if req.Method != m.Method || !bytes.Equal(body, m.Body) {
			t.Fatalf("%q %q against net/http %q %q", m.Method, m.Body, req.Method, body)
		}
	})
}
