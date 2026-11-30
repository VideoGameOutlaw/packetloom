// Package dhcp is a DHCPv4 client (RFC 2131) as a pure state machine, with
// the message codec and a small server to test it against.
package dhcp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Time is virtual time.
type Time = time.Duration

// Message types.
const (
	Discover = 1 + iota
	Offer
	Request
	Decline
	Ack
	Nak
	Release
)

const (
	optMask     = 1
	optRouter   = 3
	optDNS      = 6
	optReqAddr  = 50
	optLease    = 51
	optType     = 53
	optServer   = 54
	optParams   = 55
	optRenew    = 58
	optRebind   = 59
	cookie      = 0x63825363
	ServerPort  = 67
	ClientPort  = 68
	fixedLength = 240
)

// ErrFormat reports an undecodable message.
var ErrFormat = errors.New("dhcp: malformed message")

// Message is a BOOTP message with its DHCP options.
type Message struct {
	Reply           bool
	XID             uint32
	Secs            uint16
	Broadcast       bool
	Client, Your    netip.Addr // ciaddr, yiaddr
	MAC             wire.MAC
	Type            uint8
	Mask            uint8 // prefix length, 0 if absent
	Router, DNS     netip.Addr
	Server, ReqAddr netip.Addr
	Lease           uint32
	Renew, Rebind   uint32
}

func addr4(a netip.Addr) []byte {
	if !a.Is4() {
		return make([]byte, 4)
	}
	return a.AsSlice()
}

// Marshal encodes the message.
func (m *Message) Marshal() []byte {
	be := binary.BigEndian
	b := make([]byte, fixedLength)
	b[0] = 1
	if m.Reply {
		b[0] = 2
	}
	b[1], b[2] = 1, 6
	be.PutUint32(b[4:], m.XID)
	be.PutUint16(b[8:], m.Secs)
	if m.Broadcast {
		b[10] = 0x80
	}
	copy(b[12:], addr4(m.Client))
	copy(b[16:], addr4(m.Your))
	copy(b[28:], m.MAC[:])
	be.PutUint32(b[236:], cookie)
	opt := func(c byte, v ...byte) { b = append(append(b, c, byte(len(v))), v...) }
	opt(optType, m.Type)
	if m.Mask > 0 {
		opt(optMask, be.AppendUint32(nil, ^uint32(0)<<(32-m.Mask))...)
	}
	for _, o := range []struct {
		c byte
		a netip.Addr
	}{{optRouter, m.Router}, {optDNS, m.DNS}, {optReqAddr, m.ReqAddr}, {optServer, m.Server}} {
		if o.a.IsValid() {
			opt(o.c, addr4(o.a)...)
		}
	}
	for _, o := range []struct {
		c byte
		v uint32
	}{{optLease, m.Lease}, {optRenew, m.Renew}, {optRebind, m.Rebind}} {
		if o.v > 0 {
			opt(o.c, be.AppendUint32(nil, o.v)...)
		}
	}
	if !m.Reply {
		opt(optParams, optMask, optRouter, optDNS, optLease, optRenew, optRebind)
	}
	b = append(b, 255)
	for len(b) < 300 { // BOOTP minimum
		b = append(b, 0)
	}
	return b
}

// Parse decodes a message.
func Parse(b []byte) (*Message, error) {
	be := binary.BigEndian
	if len(b) < fixedLength || be.Uint32(b[236:]) != cookie || b[1] != 1 || b[2] != 6 {
		return nil, ErrFormat
	}
	m := &Message{Reply: b[0] == 2, XID: be.Uint32(b[4:]), Secs: be.Uint16(b[8:]), Broadcast: b[10]&0x80 != 0,
		Client: netip.AddrFrom4([4]byte(b[12:16])), Your: netip.AddrFrom4([4]byte(b[16:20]))}
	copy(m.MAC[:], b[28:])
	for o := b[fixedLength:]; len(o) > 0; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		if o[0] == 255 {
			break
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return nil, ErrFormat
		}
		v := o[2 : 2+int(o[1])]
		switch {
		case o[0] == optType && len(v) == 1:
			m.Type = v[0]
		case len(v) < 4:
		case o[0] == optMask:
			for x := be.Uint32(v); x&(1<<31) != 0; x <<= 1 {
				m.Mask++
			}
		case o[0] == optRouter:
			m.Router = netip.AddrFrom4([4]byte(v[:4]))
		case o[0] == optDNS:
			m.DNS = netip.AddrFrom4([4]byte(v[:4]))
		case o[0] == optReqAddr:
			m.ReqAddr = netip.AddrFrom4([4]byte(v[:4]))
		case o[0] == optServer:
			m.Server = netip.AddrFrom4([4]byte(v[:4]))
		case o[0] == optLease:
			m.Lease = be.Uint32(v)
		case o[0] == optRenew:
			m.Renew = be.Uint32(v)
		case o[0] == optRebind:
			m.Rebind = be.Uint32(v)
		}
		o = o[2+len(v):]
	}
	if m.Type == 0 {
		return nil, ErrFormat
	}
	return m, nil
}

// State is a client state from RFC 2131 figure 5.
type State uint8

// Client states.
const (
	Init State = iota
	Selecting
	Requesting
	Bound
	Renewing
	Rebinding
)

func (s State) String() string {
	return [...]string{"INIT", "SELECTING", "REQUESTING", "BOUND", "RENEWING", "REBINDING"}[s]
}

// Lease is what the client obtained.
type Lease struct {
	Addr        netip.Prefix
	Router, DNS netip.Addr
	Server      netip.Addr
	Until       Time
}

// Send is a message to transmit. To is the limited broadcast address unless
// the client is renewing.
type Send struct {
	To   netip.Addr
	Data []byte
}

// Client is a DHCP client.
type Client struct {
	State State
	Lease Lease
	// OnLease is called when the lease is gained, renewed or (with an invalid
	// Addr) lost.
	OnLease func(Lease)

	mac            wire.MAC
	rand           func() uint32
	xid            uint32
	offer          *Message
	began          Time
	at             Time // next transmission
	tries          int
	t1, t2, expiry Time
	out            []Send
}

// NewClient returns a client that starts at its first Step.
func NewClient(mac wire.MAC, rand func() uint32) *Client { return &Client{mac: mac, rand: rand} }

// Output returns and clears messages to send.
func (c *Client) Output() []Send { o := c.out; c.out = nil; return o }

// NextTimer is the next deadline.
func (c *Client) NextTimer() Time {
	switch c.State {
	case Bound:
		return c.t1
	case Renewing:
		return min(c.at, c.t2)
	case Rebinding:
		return min(c.at, c.expiry)
	}
	return c.at
}

var everyone = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func (c *Client) send(now Time, m Message, to netip.Addr) {
	m.XID, m.MAC, m.Secs = c.xid, c.mac, uint16((now-c.began)/time.Second)
	m.Broadcast = !m.Client.IsValid()
	c.out = append(c.out, Send{to, m.Marshal()})
}

// backoff is 4, 8, 16, 32, 64 seconds, each randomised by a second.
func (c *Client) backoff(now Time) {
	d := 4 * time.Second << min(c.tries, 4)
	c.tries++
	c.at = now + d + time.Duration(c.rand()%2000)*time.Millisecond - time.Second
}

// Step processes a message, or with nil data the timers.
func (c *Client) Step(now Time, data []byte) {
	if data != nil {
		if m, err := Parse(data); err == nil && m.Reply && m.XID == c.xid && m.MAC == c.mac {
			c.receive(now, m)
		}
	}
	switch c.State {
	case Init:
		if now >= c.at {
			c.xid, c.began, c.tries, c.offer = c.rand(), now, 0, nil
			c.State = Selecting
			c.discover(now)
		}
	case Selecting:
		if now >= c.at {
			c.discover(now)
		}
	case Requesting:
		if now >= c.at {
			if c.tries > 4 {
				c.restart(now)
				return
			}
			c.request(now)
		}
	case Bound:
		if now >= c.t1 {
			c.State, c.xid, c.began = Renewing, c.rand(), now
			c.renew(now)
		}
	case Renewing:
		if now >= c.t2 {
			c.State = Rebinding
			c.renew(now)
		} else if now >= c.at {
			c.renew(now)
		}
	case Rebinding:
		if now >= c.expiry {
			c.lost(now)
		} else if now >= c.at {
			c.renew(now)
		}
	}
}

func (c *Client) discover(now Time) {
	c.send(now, Message{Type: Discover}, everyone)
	c.backoff(now)
}

func (c *Client) request(now Time) {
	c.send(now, Message{Type: Request, ReqAddr: c.offer.Your, Server: c.offer.Server}, everyone)
	c.backoff(now)
}

// renew asks the server, or when rebinding anyone, to extend the lease.
func (c *Client) renew(now Time) {
	to, limit := c.Lease.Server, c.t2
	if c.State == Rebinding {
		to, limit = everyone, c.expiry
	}
	c.send(now, Message{Type: Request, Client: c.Lease.Addr.Addr()}, to)
	c.at = now + max((limit-now)/2, time.Minute) // RFC 2131 section 4.4.5
}

func (c *Client) restart(now Time) {
	c.State, c.at = Init, now+time.Second
}

func (c *Client) lost(now Time) {
	c.Lease = Lease{}
	if c.OnLease != nil {
		c.OnLease(c.Lease)
	}
	c.restart(now)
}

func (c *Client) receive(now Time, m *Message) {
	switch {
	case c.State == Selecting && m.Type == Offer && m.Server.IsValid():
		c.offer, c.State, c.tries = m, Requesting, 0
		c.request(now)
	case c.State >= Requesting && c.State != Bound && m.Type == Nak:
		if c.State == Requesting {
			c.restart(now)
		} else {
			c.lost(now)
		}
	case c.State >= Requesting && c.State != Bound && m.Type == Ack && m.Lease > 0 && m.Your.IsValid():
		if c.State == Requesting && m.Server != c.offer.Server {
			return
		}
		d := time.Duration(m.Lease) * time.Second
		c.t1, c.t2, c.expiry = now+d/2, now+d*7/8, now+d
		if m.Renew > 0 && m.Renew < m.Lease {
			c.t1 = now + time.Duration(m.Renew)*time.Second
		}
		if m.Rebind > m.Renew && m.Rebind < m.Lease {
			c.t2 = now + time.Duration(m.Rebind)*time.Second
		}
		mask := m.Mask
		if mask == 0 {
			mask = 24
		}
		c.Lease = Lease{netip.PrefixFrom(m.Your, int(mask)), m.Router, m.DNS, m.Server, c.expiry}
		c.State = Bound
		if c.OnLease != nil {
			c.OnLease(c.Lease)
		}
	}
}

// Server hands out addresses from a pool. It answers every message through
// Handle and keeps no timers.
type Server struct {
	Addr        netip.Prefix
	First       netip.Addr
	Count       int
	Router, DNS netip.Addr
	LeaseTime   time.Duration
	Silent      bool // ignore everything, for tests
	leases      map[wire.MAC]lease
}

type lease struct {
	addr  netip.Addr
	until Time
}

func (s *Server) pick(now Time, m wire.MAC) (netip.Addr, bool) {
	if l, ok := s.leases[m]; ok {
		return l.addr, true
	}
	a := s.First
	for range s.Count {
		free := true
		for k, l := range s.leases {
			if l.addr == a {
				if l.until > now {
					free = false
				} else {
					delete(s.leases, k)
				}
			}
		}
		if free {
			return a, true
		}
		a = a.Next()
	}
	return a, false
}

// Handle returns the reply to a message, or nil.
func (s *Server) Handle(now Time, data []byte) []byte {
	m, err := Parse(data)
	if err != nil || m.Reply || s.Silent {
		return nil
	}
	if s.leases == nil {
		s.leases = map[wire.MAC]lease{}
	}
	r := Message{Reply: true, XID: m.XID, MAC: m.MAC, Server: s.Addr.Addr(), Broadcast: m.Broadcast}
	a, ok := s.pick(now, m.MAC)
	switch m.Type {
	case Discover:
		if !ok {
			return nil
		}
		r.Type = Offer
		s.leases[m.MAC] = lease{a, now + 10*time.Second}
	case Request:
		want := m.ReqAddr
		if m.Client.IsValid() && !m.Client.IsUnspecified() {
			want = m.Client
		}
		if m.Server.IsValid() && m.Server != s.Addr.Addr() {
			return nil
		}
		if !ok || want != a {
			r.Type = Nak
			return r.Marshal()
		}
		r.Type = Ack
		s.leases[m.MAC] = lease{a, now + s.LeaseTime}
	case Release:
		delete(s.leases, m.MAC)
		return nil
	default:
		return nil
	}
	r.Your, r.Mask, r.Router, r.DNS, r.Lease = a, uint8(s.Addr.Bits()), s.Router, s.DNS, uint32(s.LeaseTime/time.Second)
	return r.Marshal()
}
