// Package tcp is a TCP endpoint written as a pure state machine. A Conn is
// driven by Step with a segment or, with a nil segment, by the passage of
// time; segments to transmit accumulate until Output collects them. There are
// no goroutines, locks or clocks in this package.
package tcp

import (
	"errors"
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// Time is virtual time since an arbitrary epoch.
type Time = time.Duration

// State is a connection state from RFC 9293 section 3.3.2.
type State uint8

// Connection states. LISTEN lives in Listener.
const (
	Closed State = iota
	SynSent
	SynRcvd
	Established
	FinWait1
	FinWait2
	CloseWait
	Closing
	LastAck
	TimeWait
)

var stateNames = [...]string{"CLOSED", "SYN-SENT", "SYN-RECEIVED", "ESTABLISHED", "FIN-WAIT-1", "FIN-WAIT-2", "CLOSE-WAIT", "CLOSING", "LAST-ACK", "TIME-WAIT"}

func (s State) String() string { return stateNames[s] }

// Errors reported by Err.
var (
	ErrReset   = errors.New("tcp: connection reset by peer")
	ErrRefused = errors.New("tcp: connection refused")
	ErrTimeout = errors.New("tcp: connection timed out")
	ErrAborted = errors.New("tcp: connection aborted")
)

// Config holds the parameters of one endpoint. Zero values select defaults.
type Config struct {
	LocalPort, RemotePort uint16
	MSS                   int // largest payload the path and interface allow, before options
	RcvBuf, SndBuf        int
	ISS                   uint32
	TSOffset              uint32
	NewCC                 func() Congestion
	InitialWindow         int // segments, default 10 (RFC 6928)

	NoDelay      bool // disable Nagle
	NoSACK       bool
	NoTimestamps bool
	NoScale      bool
	NoTLP        bool
	ECN          bool
	Pacing       bool

	DelAck       time.Duration
	MinRTO       time.Duration
	MaxRTO       time.Duration
	TimeWait     time.Duration
	KeepAlive    time.Duration // idle time before the first probe; 0 disables
	KeepInterval time.Duration
	KeepCount    int
	MaxRetries   int
}

func (c Config) withDefaults() Config {
	def := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	dur := func(p *time.Duration, v time.Duration) {
		if *p == 0 {
			*p = v
		}
	}
	def(&c.MSS, 1460)
	def(&c.RcvBuf, 1<<20)
	def(&c.SndBuf, 1<<20)
	def(&c.InitialWindow, 10)
	def(&c.KeepCount, 5)
	def(&c.MaxRetries, 15)
	dur(&c.DelAck, 40*time.Millisecond)
	dur(&c.MinRTO, 200*time.Millisecond)
	dur(&c.MaxRTO, 60*time.Second)
	dur(&c.TimeWait, 60*time.Second)
	dur(&c.KeepInterval, 10*time.Second)
	if c.NewCC == nil {
		c.NewCC = NewCubic
	}
	return c
}

type timerID int

const (
	tRTO timerID = iota
	tPTO
	tReo
	tDelAck
	tPersist
	tKeep
	tTimeWait
	tPace
	numTimers
)

// sentSeg is a transmitted, not yet cumulatively acknowledged, sequence range.
type sentSeg struct {
	seq, end     uint32
	syn, fin     bool
	sacked, lost bool
	sends        int
	sentAt       Time
	// Delivery rate bookkeeping, captured at transmission.
	delivered    int64
	deliveredAt  Time
	firstSentAt  Time
	isAppLimited bool
}

func (s *sentSeg) len() int { return int(s.end - s.seq) }

// dataLen excludes the sequence numbers taken by SYN and FIN.
func (s *sentSeg) dataLen() int {
	n := s.len()
	if s.syn {
		n--
	}
	if s.fin {
		n--
	}
	return n
}

type block struct {
	seq  uint32
	data []byte
}

func (b *block) end() uint32 { return b.seq + uint32(len(b.data)) }

type caState uint8

const (
	caOpen caState = iota
	caRecovery
	caLoss
)

// Stats counts notable events on a connection.
type Stats struct {
	SegsOut, SegsIn, Retransmits, RTOs, TLPs int
	FastRecoveries, DSACKs, ChallengeACKs    int
	ECNReductions, PAWSDrops, ProbesSent     int
	DupAcks, Delivered                       int64
}

// Conn is one TCP connection.
type Conn struct {
	cfg   Config
	state State
	err   error
	out   []wire.TCP
	cc    Congestion
	Stats Stats

	// Send side.
	iss, una, nxt    uint32
	sndBuf           []byte // data from una (plus SYN) onwards
	bufSeq           uint32 // sequence number of sndBuf[0]
	sndWnd, maxWnd   uint32
	wl1, wl2         uint32
	sndScale         uint8
	mss              int // negotiated, before options
	closing, finSent bool
	queue            []sentSeg

	// Receive side.
	irs, rcvNxt uint32
	rcvAdv      uint32 // right window edge promised to the peer
	rcvBuf      []byte
	ooo         []block
	recent      []uint32 // start sequence of recently changed blocks, newest first
	dsack       *wire.Range
	finAt       uint32
	haveFin     bool
	rcvScale    uint8
	rcvMSS      int
	unacked     int // bytes received since the last ACK sent
	quick       int // remaining immediate ACKs
	ackNow      bool
	lastAckSent uint32

	sackOK, tsOK, wsOK, ecnOK bool
	tsRecent                  uint32
	tsRecentAt                Time
	cwrRcvd, eceOut           bool // receiver: echo congestion until CWR
	cwrOut                    bool // sender: announce window reduction
	ecnRecover                uint32

	// RTT and RTO (RFC 6298).
	srtt, rttvar, rto, minRTT time.Duration
	minRTTAt                  Time
	backoff, retries          int

	// Loss recovery.
	ca           caState
	recover      uint32
	dupAcks      int
	partials     int
	prrDelivered int
	prrOut       int
	prrFS        int
	prrSsthresh  int
	prrCwnd      int
	rack         rackState
	tlpActive    bool
	tlpRetrans   bool
	tlpEnd       uint32

	// Delivery rate estimation.
	delivered, lostTotal int64
	deliveredAt          Time
	firstSentAt          Time
	appLimitedUntil      int64
	nextRound            int64
	pacingNext           Time
	persistBackoff       int
	keepProbes           int
	lastRcv              Time
	challengeAt          Time
	challengeN           int
	timers               [numTimers]Time
	cwndLimited, force   bool
}

func lt(a, b uint32) bool  { return int32(a-b) < 0 }
func leq(a, b uint32) bool { return int32(a-b) <= 0 }
func maxSeq(a, b uint32) uint32 {
	if lt(a, b) {
		return b
	}
	return a
}

func newConn(cfg Config) *Conn {
	cfg = cfg.withDefaults()
	c := &Conn{cfg: cfg, cc: cfg.NewCC(), iss: cfg.ISS, una: cfg.ISS, nxt: cfg.ISS, bufSeq: cfg.ISS + 1, ecnRecover: cfg.ISS,
		mss: 536, rto: time.Second, quick: 8, rcvMSS: 536}
	c.rcvScale = 0
	if !cfg.NoScale {
		for cfg.RcvBuf>>c.rcvScale > 65535 && c.rcvScale < 14 {
			c.rcvScale++
		}
	}
	return c
}

// NewClient starts an active open. The SYN is available from Output at once.
func NewClient(cfg Config, now Time) *Conn {
	c := newConn(cfg)
	c.state = SynSent
	c.ecnOK = cfg.ECN
	c.mss = c.cfg.MSS
	c.cc.Init(c.mss, c.cfg.InitialWindow*c.mss)
	c.queue = append(c.queue, sentSeg{seq: c.iss, end: c.iss + 1, syn: true})
	c.nxt = c.iss + 1
	c.transmit(now, 0)
	return c
}

// newPassive answers a SYN.
func newPassive(cfg Config, now Time, syn *wire.TCP) *Conn {
	c := newConn(cfg)
	c.state = SynRcvd
	c.acceptSYN(now, syn)
	c.ecnOK = cfg.ECN && syn.Has(ECEandCWR)
	c.queue = append(c.queue, sentSeg{seq: c.iss, end: c.iss + 1, syn: true})
	c.nxt = c.iss + 1
	c.transmit(now, 0)
	return c
}

// ECEandCWR is the flag pair that requests ECN on a SYN.
const ECEandCWR = wire.ECE | wire.CWR

// acceptSYN records the peer's initial sequence number and options.
func (c *Conn) acceptSYN(now Time, s *wire.TCP) {
	c.irs = s.Seq
	c.rcvNxt = s.Seq + 1
	c.rcvAdv = c.rcvNxt + uint32(min(c.cfg.RcvBuf, 65535))
	c.lastAckSent = c.rcvNxt
	c.sackOK = s.Opt.SACKOK && !c.cfg.NoSACK
	if c.tsOK = s.Opt.HasTS && !c.cfg.NoTimestamps; c.tsOK {
		c.tsRecent, c.tsRecentAt = s.Opt.TSval, now
	}
	if c.wsOK = s.Opt.HasWS && !c.cfg.NoScale; c.wsOK {
		c.sndScale = min(s.Opt.WS, 14)
	} else {
		c.rcvScale = 0
	}
	peer := 536
	if s.Opt.MSS != 0 {
		peer = max(int(s.Opt.MSS), 64)
	}
	c.mss = min(c.cfg.MSS, peer)
	c.cc.Init(c.effMSS(), c.cfg.InitialWindow*c.effMSS())
	c.sndWnd = uint32(s.Wnd)
	c.maxWnd = c.sndWnd
	c.wl1, c.wl2 = s.Seq, s.Ack
	c.lastRcv = now
}

// effMSS is the payload size that fits alongside the fixed options.
func (c *Conn) effMSS() int {
	if c.tsOK {
		return c.mss - 12
	}
	return c.mss
}

// State returns the connection state.
func (c *Conn) State() State { return c.state }

// Err is the reason the connection failed, or nil.
func (c *Conn) Err() error { return c.err }

// Output returns and clears the segments waiting for transmission.
func (c *Conn) Output() []wire.TCP {
	o := c.out
	c.out = nil
	return o
}

// Cwnd is the window currently limiting transmission, in bytes.
func (c *Conn) Cwnd() int {
	if c.ca == caRecovery && c.cc.UsesPRR() {
		return c.prrCwnd
	}
	return c.cc.Cwnd()
}

// Info is a snapshot of the sender for plotting.
type Info struct {
	State                    State
	Cwnd, Ssthresh, InFlight int
	SRTT, RTO                time.Duration
	Una, Nxt, RcvNxt         uint32
	PacingRate               float64
}

// Info returns a snapshot.
func (c *Conn) Info() Info {
	return Info{c.state, c.Cwnd(), c.cc.Ssthresh(), c.pipe(), c.srtt, c.rto, c.una, c.nxt, c.rcvNxt, c.pacingRate()}
}

// SackOK reports whether SACK was negotiated.
func (c *Conn) SackOK() bool { return c.sackOK }

// ECNActive reports whether ECN was negotiated.
func (c *Conn) ECNActive() bool { return c.ecnOK && c.state >= Established }

// RTT returns the smoothed and minimum round-trip times.
func (c *Conn) RTT() (srtt, minRTT time.Duration) { return c.srtt, c.minRTT }

// Readable is the number of in-order bytes waiting for Read.
func (c *Conn) Readable() int { return len(c.rcvBuf) }

// EOF reports that the peer closed and all data has been read.
func (c *Conn) EOF() bool {
	return len(c.rcvBuf) == 0 && (c.haveFin && c.rcvNxt == c.finAt+1 || c.state == Closed)
}

// Writable is the free space in the send buffer.
func (c *Conn) Writable() int {
	if c.closing || c.state == Closed || c.state > CloseWait {
		return 0
	}
	return max(0, c.cfg.SndBuf-len(c.sndBuf))
}

// Unsent is the number of queued bytes that were never transmitted.
func (c *Conn) Unsent() int {
	return len(c.sndBuf) - int(c.dataNxt()-c.bufSeq)
}

// dataNxt is the next new data sequence number, excluding SYN and FIN.
func (c *Conn) dataNxt() uint32 {
	n := c.nxt
	if c.finSent {
		n--
	}
	return maxSeq(n, c.bufSeq)
}

// Buffered is the number of bytes not yet acknowledged.
func (c *Conn) Buffered() int { return len(c.sndBuf) }

// Write queues data and transmits what the windows allow.
func (c *Conn) Write(now Time, b []byte) int {
	n := min(len(b), c.Writable())
	c.sndBuf = append(c.sndBuf, b[:n]...)
	if n > 0 {
		c.flush(now)
	}
	return n
}

// Read takes in-order data and may emit a window update.
func (c *Conn) Read(now Time, b []byte) int {
	n := copy(b, c.rcvBuf)
	c.rcvBuf = c.rcvBuf[n:]
	if len(c.rcvBuf) == 0 {
		c.rcvBuf = nil
	}
	if n > 0 && c.state >= Established && c.state <= FinWait2 {
		// Receiver SWS avoidance: only open the window by a useful amount.
		grow := int(c.wantEdge() - c.rcvAdv)
		if grow >= min(c.cfg.RcvBuf/2, 2*c.rcvMSS) && int(c.rcvAdv-c.rcvNxt) < c.cfg.RcvBuf/2 {
			c.ackNow = true
			c.flush(now)
		}
	}
	return n
}

// Close sends FIN once queued data has been transmitted.
func (c *Conn) Close(now Time) {
	switch c.state {
	case SynSent:
		c.kill(nil)
		return
	case SynRcvd, Established, CloseWait:
		c.closing = true
		c.flush(now)
	}
}

// Abort resets the connection.
func (c *Conn) Abort(now Time) {
	if c.state > SynSent && c.state != TimeWait {
		c.emit(now, wire.TCP{Seq: c.nxt, Flags: wire.RST | wire.ACK})
	}
	c.kill(ErrAborted)
}

func (c *Conn) kill(err error) {
	c.state = Closed
	c.err = err
	c.timers = [numTimers]Time{}
	c.queue = nil
	c.sndBuf = nil
}

// NextTimer returns the earliest deadline, if any timer is armed.
func (c *Conn) NextTimer() (Time, bool) {
	var best Time
	for _, t := range c.timers {
		if t != 0 && (best == 0 || t < best) {
			best = t
		}
	}
	return best, best != 0
}

func (c *Conn) arm(id timerID, at Time) {
	if at <= 0 {
		at = 1
	}
	c.timers[id] = at
}
func (c *Conn) disarm(id timerID) { c.timers[id] = 0 }

// Step advances the connection: it processes a segment, or with seg nil only
// the timers that are due at now.
func (c *Conn) Step(now Time, seg *wire.TCP) {
	if seg != nil {
		c.Stats.SegsIn++
		c.input(now, seg)
	}
	c.expire(now)
	if c.state != Closed {
		c.flush(now)
	}
}

// PathMTU lowers the segment size after a verified Packet Too Big for a
// packet that carried sequence number seq. mss is the new payload limit
// before options.
func (c *Conn) PathMTU(now Time, seq uint32, mss int) {
	if lt(seq, c.una) || !lt(seq, c.nxt) {
		return // RFC 5927: it must refer to outstanding data
	}
	mss = max(mss, 64)
	if mss >= c.mss || c.state == Closed {
		return
	}
	c.mss = mss
	c.cc.SetMSS(c.effMSS())
	for i := 0; i < len(c.queue); i++ {
		s := &c.queue[i]
		if !s.sacked && s.len() > c.effMSS() {
			s.lost = true // both parts inherit it
			c.split(i, c.effMSS())
		}
	}
	// Not a congestion signal: repair in place without touching cwnd.
	if c.state >= Established {
		c.flush(now)
	}
}

// CanReuse reports whether a TIME-WAIT connection may be replaced by a new
// one opened with this SYN (RFC 6191, RFC 9293 section 3.10.7.4).
func (c *Conn) CanReuse(s *wire.TCP) bool {
	if c.state != TimeWait || s.Flags&(wire.SYN|wire.ACK|wire.RST) != wire.SYN {
		return false
	}
	if c.tsOK && s.Opt.HasTS && s.Opt.TSval != c.tsRecent {
		return lt(c.tsRecent, s.Opt.TSval)
	}
	return lt(c.rcvNxt, s.Seq)
}
