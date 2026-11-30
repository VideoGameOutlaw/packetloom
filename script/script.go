// Package script runs packetdrill-like conformance scripts against the TCP
// engine. A script injects segments, calls the socket and asserts every
// segment the engine emits and when.
//
// Each line is "TIME ACTION", where TIME is absolute (0.1) or relative to the
// previous line (+.05), in seconds. Actions:
//
//	< [ce] FLAGS SEQ:END(LEN) [ack N] [win N] [<options>]   inject
//	> [ect] FLAGS SEQ:END(LEN) [ack N] [win N] [<options>]  expect
//	quiet                      nothing was sent since the last expectation
//	connect | listen | listen-cookies
//	write N | read N | close | abort
//	mtu N SEQ                  ICMP said packets over N bytes do not fit
//	state NAME | error TEXT | cwnd N | rcvd N | eof
//
// Sequence numbers are relative to each side's initial number. Expectations
// are exact for flags, numbers and length; window and options are checked
// when given, each option as "mss N", "sackOK", "ws N", "TS val N ecr N",
// "sack A:B ..." or "nop" (ignored). A "*" stands for any timestamp value.
// "option NAME [VALUE]" lines before the first action configure the engine.
package script

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

const (
	ourISS    = 1_000_000
	peerISS   = 5_000_000
	tolerance = 2 * time.Millisecond
)

type sent struct {
	at  time.Duration
	seg wire.TCP
}

type runner struct {
	cfg     tcp.Config
	backlog int
	now     time.Duration
	c       *tcp.Conn
	l       *tcp.Listener
	out     []sent
	rcvd    int
	ourBase uint32
}

var flow = tcp.Flow{LocalPort: 80, RemotePort: 9999}

// Run executes a script and returns the first failure.
func Run(text string) error {
	r := &runner{cfg: tcp.Config{MSS: 1000, NewCC: tcp.NewReno, ISS: ourISS, LocalPort: 80, RemotePort: 9999, NoDelay: true}, backlog: 1, ourBase: ourISS}
	r.now = time.Second // keep zero out of the way of "unset"
	base := r.now
	sc := bufio.NewScanner(strings.NewReader(text))
	for ln := 1; sc.Scan(); ln++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		var err error
		if f[0] == "option" {
			if err = r.option(f[1:]); err != nil {
				return fmt.Errorf("line %d: %w", ln, err)
			}
			continue
		}
		t, rel := strings.CutPrefix(f[0], "+")
		s, perr := strconv.ParseFloat(t, 64)
		if perr != nil || len(f) < 2 {
			return fmt.Errorf("line %d: bad line %q", ln, line)
		}
		at := time.Duration(s * 1e9)
		if rel {
			at += r.now
		} else {
			at += base
		}
		if err = r.step(at, f[1], f[2:], strings.TrimSpace(line)); err != nil {
			return fmt.Errorf("line %d at %v: %w", ln, at-base, err)
		}
	}
	if len(r.out) > 0 {
		return fmt.Errorf("at the end: unexpected %v", r.show(&r.out[0].seg))
	}
	return sc.Err()
}

func (r *runner) option(f []string) error {
	v := 0
	if len(f) > 1 {
		v, _ = strconv.Atoi(f[1])
	}
	ms := time.Duration(v) * time.Millisecond
	switch f[0] {
	case "mss":
		r.cfg.MSS = v
	case "rcvbuf":
		r.cfg.RcvBuf = v
	case "sndbuf":
		r.cfg.SndBuf = v
	case "iw":
		r.cfg.InitialWindow = v
	case "cc":
		if r.cfg.NewCC = tcp.ControllerByName(f[1]); r.cfg.NewCC == nil {
			return fmt.Errorf("unknown controller")
		}
	case "nosack":
		r.cfg.NoSACK = true
	case "nots":
		r.cfg.NoTimestamps = true
	case "nows":
		r.cfg.NoScale = true
	case "notlp":
		r.cfg.NoTLP = true
	case "nagle":
		r.cfg.NoDelay = false
	case "ecn":
		r.cfg.ECN = true
	case "timewait":
		r.cfg.TimeWait = ms
	case "keepalive":
		r.cfg.KeepAlive = ms
	case "keepinterval":
		r.cfg.KeepInterval = ms
	case "keepcount":
		r.cfg.KeepCount = v
	case "maxretries":
		r.cfg.MaxRetries = v
	case "backlog":
		r.backlog = v
	default:
		return fmt.Errorf("unknown option %q", f[0])
	}
	return nil
}

func (r *runner) collect() {
	if r.c != nil {
		for _, s := range r.c.Output() {
			r.out = append(r.out, sent{r.now, s})
		}
	}
}

// advance runs timers up to t, or until something is emitted if stop is set.
func (r *runner) advance(t time.Duration, stop bool) {
	for !(stop && len(r.out) > 0) {
		next, ok := time.Duration(0), false
		if r.c != nil {
			next, ok = r.c.NextTimer()
		} else if r.l != nil {
			next, ok = r.l.NextTimer()
		}
		if !ok || next > t {
			break
		}
		r.now = max(r.now, next)
		if r.c != nil {
			r.c.Step(r.now, nil)
		} else {
			for _, o := range r.l.Expire(r.now) {
				for _, s := range o {
					r.out = append(r.out, sent{r.now, s})
				}
			}
		}
		r.collect()
	}
}

func (r *runner) step(at time.Duration, verb string, args []string, line string) error {
	if verb == ">" {
		r.advance(at+tolerance, true)
		if len(r.out) == 0 {
			return fmt.Errorf("nothing sent, want %s", line)
		}
		o := r.out[0]
		r.out = r.out[1:]
		if d := o.at - at; d < -tolerance || d > tolerance {
			return fmt.Errorf("sent %v late: %s", d, r.show(&o.seg))
		}
		return r.match(args, &o.seg)
	}
	r.advance(at, false)
	if len(r.out) > 0 {
		return fmt.Errorf("unexpected %s at %v", r.show(&r.out[0].seg), r.out[0].at-time.Second)
	}
	r.now = max(r.now, at)
	num := func(i int) int {
		if i >= len(args) {
			return 0
		}
		n, _ := strconv.Atoi(args[i])
		return n
	}
	want := func(got, want any) error {
		if fmt.Sprint(got) != fmt.Sprint(want) {
			return fmt.Errorf("%s is %v, want %v", verb, got, want)
		}
		return nil
	}
	if r.c == nil && verb != "connect" && verb != "listen" && verb != "listen-cookies" && verb != "<" && verb != "quiet" {
		return fmt.Errorf("no connection yet")
	}
	switch verb {
	case "quiet":
	case "connect":
		r.c = tcp.NewClient(r.cfg, r.now)
	case "listen", "listen-cookies":
		cookies := verb != "listen"
		if cookies {
			r.backlog = 0
		}
		r.l = tcp.NewListener(r.cfg, r.backlog, cookies, [16]byte{7})
	case "write":
		if n := r.c.Write(r.now, make([]byte, num(0))); n != num(0) {
			return fmt.Errorf("wrote %d of %d", n, num(0))
		}
	case "read":
		n := r.c.Read(r.now, make([]byte, num(0)))
		r.rcvd += n
		if n != num(0) {
			return fmt.Errorf("read %d, want %d", n, num(0))
		}
	case "close":
		r.c.Close(r.now)
	case "abort":
		r.c.Abort(r.now)
	case "mtu":
		r.c.PathMTU(r.now, r.ourBase+uint32(num(1)), num(0)-40)
	case "state":
		return want(r.c.State(), args[0])
	case "error":
		return want(r.c.Err(), strings.Join(args, " "))
	case "cwnd":
		return want(r.c.Cwnd(), num(0))
	case "rcvd":
		return want(r.c.Readable(), num(0))
	case "eof":
		return want(r.c.EOF(), true)
	case "<":
		s, err := r.parse(args, peerISS, r.ourBase)
		if err != nil {
			return err
		}
		s.seg.Src, s.seg.Dst = 9999, 80
		if r.c != nil {
			r.c.Step(r.now, &s.seg)
		} else if r.l != nil {
			o, done := r.l.Step(r.now, flow, &s.seg, ourISS)
			for _, x := range o {
				if x.Has(wire.SYN) {
					r.ourBase = x.Seq // a cookie chooses its own
				}
				r.out = append(r.out, sent{r.now, x})
			}
			r.c = done
		}
	default:
		return fmt.Errorf("unknown action %q", verb)
	}
	r.collect()
	return nil
}

type spec struct {
	seg    wire.TCP
	hasWin bool
	hasOpt bool
	hasAck bool
	ect    bool
	anyVal bool
	anyEcr bool
}

func (r *runner) parse(args []string, seqBase, ackBase uint32) (s spec, err error) {
	bad := func(w string) (spec, error) { return s, fmt.Errorf("bad %s in %v", w, args) }
	text := strings.Join(args, " ")
	opts := ""
	if i := strings.IndexByte(text, '<'); i >= 0 {
		j := strings.IndexByte(text, '>')
		if j < i {
			return bad("options")
		}
		opts, text, s.hasOpt = text[i+1:j], text[:i], true
	}
	f := strings.Fields(text)
	if len(f) > 0 && f[0] == "[ce]" {
		s.seg.ECN = wire.CE
		f = f[1:]
	} else if len(f) > 0 && f[0] == "[ect]" {
		s.ect = true
		f = f[1:]
	}
	if len(f) < 2 {
		return bad("segment")
	}
	for _, c := range f[0] {
		i := strings.IndexRune("FSRP.UEW", c)
		if i < 0 {
			return bad("flags")
		}
		s.seg.Flags |= 1 << i
	}
	var a, b, n uint32
	if _, err := fmt.Sscanf(f[1], "%d:%d(%d)", &a, &b, &n); err != nil || a+n != b {
		return bad("sequence")
	}
	s.seg.Seq = seqBase + a
	s.seg.Payload = make([]byte, n)
	for i := 2; i+1 < len(f); i += 2 {
		v, err := strconv.Atoi(f[i+1])
		if err != nil {
			return bad(f[i])
		}
		switch f[i] {
		case "ack":
			s.seg.Ack, s.hasAck = ackBase+uint32(v), true
		case "win":
			s.seg.Wnd, s.hasWin = uint16(v), true
		default:
			return bad("field " + f[i])
		}
	}
	o := &s.seg.Opt
	for _, p := range strings.Split(opts, ",") {
		w := strings.Fields(p)
		if len(w) == 0 || w[0] == "nop" {
			continue
		}
		val := func(i int) (uint32, bool) {
			if i >= len(w) {
				return 0, false
			}
			if w[i] == "*" {
				return 0, true
			}
			v, err := strconv.ParseUint(w[i], 10, 32)
			return uint32(v), err == nil
		}
		ok := true
		switch w[0] {
		case "mss":
			v, k := val(1)
			o.MSS, ok = uint16(v), k
		case "sackOK":
			o.SACKOK = true
		case "ws":
			v, k := val(1)
			o.HasWS, o.WS, ok = true, uint8(v), k
		case "TS":
			v, k1 := val(2)
			e, k2 := val(4)
			o.HasTS, o.TSval, o.TSecr, ok = true, v, e, k1 && k2
			s.anyVal, s.anyEcr = ok && w[2] == "*", ok && w[4] == "*"
		case "sack":
			for _, x := range w[1:] {
				var a, b uint32
				if _, err := fmt.Sscanf(x, "%d:%d", &a, &b); err != nil {
					ok = false
				}
				o.SACK = append(o.SACK, wire.Range{Start: ackBase + a, End: ackBase + b})
			}
		default:
			ok = false
		}
		if !ok {
			return bad("option " + p)
		}
	}
	return s, nil
}

func (r *runner) match(args []string, got *wire.TCP) error {
	s, err := r.parse(args, r.ourBase, peerISS)
	if err != nil {
		return err
	}
	w := &s.seg
	fail := func(what string) error {
		return fmt.Errorf("%s differs: sent %s, want %s", what, r.show(got), strings.Join(args, " "))
	}
	switch {
	case got.Flags != w.Flags:
		return fail("flags")
	case got.Seq != w.Seq:
		return fail("sequence")
	case len(got.Payload) != len(w.Payload):
		return fail("length")
	case s.hasAck && got.Ack != w.Ack:
		return fail("ack")
	case s.hasWin && got.Wnd != w.Wnd:
		return fail("window")
	case s.ect && got.ECN != wire.ECT0:
		return fail("ECN")
	}
	if !s.hasOpt {
		return nil
	}
	g := got.Opt
	if s.anyVal {
		g.TSval = 0
	}
	if s.anyEcr {
		g.TSecr = 0
	}
	if fmt.Sprint(g) != fmt.Sprint(w.Opt) {
		return fail("options")
	}
	return nil
}

func (r *runner) show(s *wire.TCP) string {
	t := fmt.Sprintf("%s %d:%d(%d) ack %d win %d", wire.FlagString(s.Flags), s.Seq-r.ourBase, s.Seq-r.ourBase+uint32(len(s.Payload)), len(s.Payload), s.Ack-peerISS, s.Wnd)
	o := s.Opt
	for i := range o.SACK {
		o.SACK[i].Start -= peerISS
		o.SACK[i].End -= peerISS
	}
	return fmt.Sprintf("%s %+v ecn %d", t, o, s.ECN)
}
