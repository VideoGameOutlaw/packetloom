package tcp

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Flow identifies a connection from the local point of view.
type Flow struct {
	Local, Remote         netip.Addr
	LocalPort, RemotePort uint16
}

// Listener is the LISTEN state. It owns half-open connections until they
// complete, and falls back to SYN cookies when the backlog is full.
type Listener struct {
	Config  Config
	Backlog int  // half-open limit
	Cookies bool // answer statelessly when the backlog is full
	Secret  [16]byte
	Half    map[Flow]*Conn

	cookieAt                                 Time
	CookiesSent, CookiesAccepted, SynDropped int
}

// NewListener returns a listener with the given half-open limit.
func NewListener(cfg Config, backlog int, cookies bool, secret [16]byte) *Listener {
	return &Listener{Config: cfg, Backlog: backlog, Cookies: cookies, Secret: secret, Half: map[Flow]*Conn{}}
}

var cookieMSS = [8]uint16{216, 536, 1024, 1220, 1360, 1400, 1440, 1460}

func (l *Listener) hash(f Flow, kind byte, count uint32) uint32 {
	h := sha256.New()
	h.Write(l.Secret[:])
	h.Write(f.Local.AsSlice())
	h.Write(f.Remote.AsSlice())
	var b [9]byte
	binary.BigEndian.PutUint16(b[0:], f.LocalPort)
	binary.BigEndian.PutUint16(b[2:], f.RemotePort)
	b[4] = kind
	binary.BigEndian.PutUint32(b[5:], count)
	h.Write(b[:])
	return binary.BigEndian.Uint32(h.Sum(nil))
}

// cookie packs a 5-bit minute counter, a 3-bit MSS index and a 24-bit keyed
// hash (D. J. Bernstein's layout) into an initial sequence number.
func (l *Listener) cookie(f Flow, irs, count uint32, mss int) uint32 {
	h := l.hash(f, 1, count<<8|uint32(mss)) & 0xffffff
	return l.hash(f, 2, 0) + irs + (count&31<<27 | uint32(mss)<<24 | h)
}

// checkCookie validates the ACK of a cookie SYN-ACK and returns the MSS.
func (l *Listener) checkCookie(f Flow, irs, cookie uint32, now Time) (int, bool) {
	v := cookie - l.hash(f, 2, 0) - irs
	minute := uint32(now / time.Minute)
	age := (minute - v>>27) & 31
	if age > 2 || age > minute {
		return 0, false
	}
	count, idx := minute-age, v>>24&7
	if l.hash(f, 1, count<<8|idx)&0xffffff != v&0xffffff {
		return 0, false
	}
	return int(cookieMSS[idx]), true
}

// The low bits of the cookie SYN-ACK's timestamp carry the options that do
// not fit in the sequence number, as Linux does: 4 bits of window scale, SACK.
const cookieTSBits = 5

// Step processes a segment addressed to the listener. It returns segments to
// send and, when a handshake completes, the new connection. isn is used for a
// new half-open connection.
func (l *Listener) Step(now Time, f Flow, s *wire.TCP, isn uint32) (out []wire.TCP, done *Conn) {
	if h := l.Half[f]; h != nil {
		h.Step(now, s)
		out = h.Output()
		return out, l.settle(f, h)
	}
	switch {
	case s.Has(wire.RST):
		return nil, nil
	case s.Has(wire.ACK):
		if l.Cookies && !s.Has(wire.SYN) {
			if c := l.fromCookie(now, f, s); c != nil {
				l.CookiesAccepted++
				return c.Output(), c
			}
			// A later segment can overtake the ACK that carries the cookie;
			// resetting would kill a live handshake.
			if l.CookiesSent > 0 && now-l.cookieAt < 2*time.Minute {
				return nil, nil
			}
		}
		return []wire.TCP{{Src: f.LocalPort, Dst: f.RemotePort, Seq: s.Ack, Flags: wire.RST}}, nil
	case !s.Has(wire.SYN):
		return nil, nil
	}
	if len(l.Half) >= l.Backlog {
		if !l.Cookies {
			l.SynDropped++
			return nil, nil
		}
		l.CookiesSent++
		l.cookieAt = now
		return []wire.TCP{l.cookieReply(now, f, s)}, nil
	}
	cfg := l.conf(f, isn)
	c := newPassive(cfg, now, s)
	l.Half[f] = c
	return c.Output(), nil
}

func (l *Listener) conf(f Flow, isn uint32) Config {
	cfg := l.Config
	cfg.LocalPort, cfg.RemotePort, cfg.ISS = f.LocalPort, f.RemotePort, isn
	return cfg
}

func (l *Listener) settle(f Flow, h *Conn) *Conn {
	switch {
	case h.state == Closed:
		delete(l.Half, f)
	case h.state >= Established:
		delete(l.Half, f)
		return h
	}
	return nil
}

// Expire runs the timers of half-open connections and returns, per flow, any
// segments they produce. Flows are visited in no particular order; callers
// that need determinism sort the result.
func (l *Listener) Expire(now Time) map[Flow][]wire.TCP {
	var r map[Flow][]wire.TCP
	for f, h := range l.Half {
		if t, ok := h.NextTimer(); !ok || t > now {
			continue
		}
		h.Step(now, nil)
		if o := h.Output(); len(o) > 0 {
			if r == nil {
				r = map[Flow][]wire.TCP{}
			}
			r[f] = o
		}
		if h.state == Closed {
			delete(l.Half, f)
		}
	}
	return r
}

// NextTimer is the earliest half-open deadline.
func (l *Listener) NextTimer() (best Time, ok bool) {
	for _, h := range l.Half {
		if t, o := h.NextTimer(); o && (!ok || t < best) {
			best, ok = t, true
		}
	}
	return
}

func (l *Listener) cookieReply(now Time, f Flow, s *wire.TCP) wire.TCP {
	cfg := l.Config.withDefaults()
	idx := 0
	for i, m := range cookieMSS {
		if int(m) <= min(int(s.Opt.MSS), cfg.MSS) {
			idx = i
		}
	}
	r := wire.TCP{Src: f.LocalPort, Dst: f.RemotePort, Seq: l.cookie(f, s.Seq, uint32(now/time.Minute), idx),
		Ack: s.Seq + 1, Flags: wire.SYN | wire.ACK, Wnd: uint16(min(cfg.RcvBuf, 65535))}
	r.Opt.MSS = uint16(cfg.MSS)
	if s.Opt.HasTS && !cfg.NoTimestamps {
		ts := (cfg.TSOffset + uint32(now/time.Millisecond)) &^ (1<<cookieTSBits - 1)
		ws := uint32(15) // no scaling
		if s.Opt.HasWS && !cfg.NoScale {
			ws = uint32(min(s.Opt.WS, 14))
			r.Opt.HasWS, r.Opt.WS = true, newConn(cfg).rcvScale
		}
		ts |= ws
		if s.Opt.SACKOK && !cfg.NoSACK {
			ts |= 16
			r.Opt.SACKOK = true
		}
		if now := cfg.TSOffset + uint32(now/time.Millisecond); lt(now, ts) {
			ts -= 1 << cookieTSBits // never run ahead of the clock: PAWS
		}
		r.Opt.HasTS, r.Opt.TSval, r.Opt.TSecr = true, ts, s.Opt.TSval
	}
	return r
}

func (l *Listener) fromCookie(now Time, f Flow, s *wire.TCP) *Conn {
	mss, ok := l.checkCookie(f, s.Seq-1, s.Ack-1, now)
	if !ok {
		return nil
	}
	c := newConn(l.conf(f, s.Ack-1))
	syn := wire.TCP{Seq: s.Seq - 1, Flags: wire.SYN, Wnd: s.Wnd, Opt: wire.TCPOptions{MSS: uint16(mss)}}
	if s.Opt.HasTS {
		syn.Opt.HasTS, syn.Opt.TSval = true, s.Opt.TSval
		if ws := uint8(s.Opt.TSecr & 15); ws != 15 {
			syn.Opt.HasWS, syn.Opt.WS = true, ws
		}
		syn.Opt.SACKOK = s.Opt.TSecr&16 != 0
	}
	c.state = SynRcvd
	c.acceptSYN(now, &syn)
	c.nxt = c.iss + 1
	c.Step(now, s)
	if c.state < Established {
		return nil
	}
	return c
}
