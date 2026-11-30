package app_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/http2"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/tcp"
)

// h2 runs an HTTP/2 engine over a simulated TCP connection.
type h2 struct {
	accept uint16
	c      *tcp.Conn
	e      *http2.Conn
	out    []byte
	on     func(http2.Event)
}

func (x *h2) Poll(now stack.Time, h *stack.Host) stack.Time {
	if x.c == nil && x.accept != 0 {
		x.c = h.Accept(x.accept)
	}
	if x.c == nil || x.c.State() < tcp.Established {
		return 0
	}
	var b [4096]byte
	for x.c.Readable() > 0 {
		ev, _ := x.e.Step(b[:x.c.Read(now, b[:])])
		for _, v := range ev {
			x.on(v)
		}
	}
	x.out = append(x.out, x.e.Output()...)
	x.out = x.out[x.c.Write(now, x.out):]
	return 0
}

// TestHTTP2OverLossyLink fetches several prioritised bodies at once over a
// slow, lossy simulated path. The urgent one must finish first.
func TestHTTP2OverLossyLink(t *testing.T) {
	n, err := sim.Build("seed 6\nhost a\nhost b\nlink a=10.0.0.1/24 b=10.0.0.2/24 rate 5mbit delay 20ms loss 0.01")
	if err != nil {
		t.Fatal(err)
	}
	n.Hosts["b"].Listen(443, tcp.Config{}, 4, false)
	srv := &h2{accept: 443, e: http2.NewServer(http2.Config{})}
	srv.on = func(e http2.Event) {
		if e.Kind == http2.EvHeaders {
			srv.e.Respond(e.Stream, []http2.Header{{Name: ":status", Value: "200"}}, false)
			srv.e.Write(e.Stream, make([]byte, 300_000), true)
		}
	}
	cl := &h2{e: http2.NewClient(http2.Config{})}
	got := map[uint32]int{}
	var order []uint32
	cl.on = func(e http2.Event) {
		if e.Kind == http2.EvData {
			got[e.Stream] += len(e.Data)
			cl.e.Consume(e.Stream, len(e.Data))
			if e.End {
				order = append(order, e.Stream)
			}
		}
	}
	n.Hosts["b"].Apps = append(n.Hosts["b"].Apps, srv)
	n.Hosts["a"].Apps = append(n.Hosts["a"].Apps, cl)
	cl.c = n.Hosts["a"].Dial(0, netip.MustParseAddrPort("10.0.0.2:443"))
	for i, u := range []int{5, 3, 0} {
		cl.e.Open([]http2.Header{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "http"}, {Name: ":path", Value: fmt.Sprint("/", i)},
			{Name: ":authority", Value: "b"}, {Name: "priority", Value: fmt.Sprintf("u=%d", u)}}, true)
	}
	n.Run(20 * time.Second)
	for _, id := range []uint32{1, 3, 5} {
		if got[id] != 300_000 {
			t.Errorf("stream %d received %d", id, got[id])
		}
	}
	if fmt.Sprint(order) != "[5 3 1]" {
		t.Errorf("finished in order %v", order)
	}
	if cl.e.Err() != nil || srv.e.Err() != nil {
		t.Error(cl.e.Err(), srv.e.Err())
	}
}
