package dhcp

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

func fixture() (*Client, *Server) {
	x := uint32(1)
	c := NewClient(wire.MAC{2, 0, 0, 0, 0, 7}, func() uint32 { x = x*1664525 + 1013904223; return x })
	s := &Server{Addr: netip.MustParsePrefix("10.0.0.1/24"), First: netip.MustParseAddr("10.0.0.100"), Count: 2,
		Router: netip.MustParseAddr("10.0.0.1"), DNS: netip.MustParseAddr("10.0.0.53"), LeaseTime: time.Hour}
	return c, s
}

type sent struct {
	at Time
	to netip.Addr
	m  *Message
}

// drive runs the client against the server until the deadline.
func drive(t *testing.T, c *Client, s *Server, from, until Time) (log []sent) {
	now := from
	for now <= until {
		c.Step(now, nil)
		for {
			out := c.Output()
			if len(out) == 0 {
				break
			}
			for _, o := range out {
				m, err := Parse(o.Data)
				if err != nil {
					t.Fatal(err)
				}
				log = append(log, sent{now, o.To, m})
				if r := s.Handle(now, o.Data); r != nil {
					c.Step(now, r)
				}
			}
		}
		next := c.NextTimer()
		if next <= now {
			next = now + time.Millisecond
		}
		now = next
	}
	return
}

func TestLeaseLifecycle(t *testing.T) {
	c, s := fixture()
	log := drive(t, c, s, time.Second, 10*time.Second)
	if len(log) != 2 || log[0].m.Type != Discover || log[1].m.Type != Request || c.State != Bound {
		t.Fatalf("state %v, %d messages", c.State, len(log))
	}
	if c.Lease.Addr != netip.MustParsePrefix("10.0.0.100/24") || c.Lease.DNS != s.DNS || c.Lease.Router != s.Router {
		t.Fatalf("%+v", c.Lease)
	}
	if !log[0].m.Broadcast || log[0].to != everyone {
		t.Fatal("DISCOVER must be broadcast and ask for broadcast replies")
	}
	// T1 = half the lease: a unicast renewal.
	log = drive(t, c, s, 10*time.Second, 31*time.Minute)
	if len(log) != 1 || log[0].to != s.Addr.Addr() || log[0].at != time.Second+30*time.Minute || log[0].m.Client != c.Lease.Addr.Addr() || log[0].m.ReqAddr.IsValid() {
		t.Fatalf("renewal %+v", log)
	}
	bound := log[0].at
	// The server vanishes: unicast until T2, broadcast until expiry, then INIT.
	s.Silent = true
	lostAt := Time(0)
	c.OnLease = func(l Lease) {
		if !l.Addr.IsValid() {
			lostAt = 1
		}
	}
	log = drive(t, c, s, bound+time.Minute, bound+61*time.Minute)
	for _, x := range log {
		age := x.at - bound
		want := s.Addr.Addr()
		if age >= 52*time.Minute+30*time.Second {
			want = everyone
		}
		if x.m.Type == Request && x.to != want {
			t.Errorf("at T+%v sent to %v", age, x.to)
		}
	}
	if lostAt == 0 || c.State != Selecting {
		t.Fatalf("lease should have expired, state %v", c.State)
	}
	s.Silent = false
	drive(t, c, s, bound+70*time.Minute, bound+75*time.Minute)
	if c.State != Bound {
		t.Fatalf("did not recover: %v", c.State)
	}
}

func TestBackoffAndNak(t *testing.T) {
	c, s := fixture()
	s.Silent = true
	log := drive(t, c, s, 0, 130*time.Second)
	for i, base := range []time.Duration{4, 8, 16, 32, 64} {
		if i+1 >= len(log) {
			t.Fatalf("only %d transmissions", len(log))
		}
		if d := log[i+1].at - log[i].at; d < base*time.Second-time.Second || d > base*time.Second+time.Second {
			t.Errorf("gap %d was %v, want %d s +- 1 s", i, d, base)
		}
	}
	s.Silent = false
	drive(t, c, s, 200*time.Second, 400*time.Second)
	if c.State != Bound {
		t.Fatal(c.State)
	}
	// The pool is renumbered: renewal is refused and the client starts over.
	s.leases = nil
	s.First = netip.MustParseAddr("10.0.0.200")
	drive(t, c, s, 400*time.Second, 2200*time.Second)
	if c.State != Bound || c.Lease.Addr.Addr() != s.First {
		t.Fatalf("%v %v", c.State, c.Lease.Addr)
	}
}

func TestPoolExhaustion(t *testing.T) {
	_, s := fixture()
	for i := range 3 {
		c, _ := fixture()
		c.mac[0] = byte(2 + i*2)
		drive(t, c, s, 0, 3*time.Second)
		if (c.State == Bound) != (i < 2) {
			t.Fatalf("client %d: %v", i, c.State)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add((&Message{Type: Discover, XID: 9, Broadcast: true}).Marshal())
	f.Add((&Message{Reply: true, Type: Ack, Your: netip.MustParseAddr("1.2.3.4"), Mask: 24, Lease: 60, Server: netip.MustParseAddr("1.1.1.1")}).Marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil || m.Mask > 32 {
			return
		}
		m2, err := Parse(m.Marshal())
		if err != nil || !reflect.DeepEqual(m, m2) {
			t.Fatalf("%v\n%+v\n%+v", err, m, m2)
		}
	})
}
