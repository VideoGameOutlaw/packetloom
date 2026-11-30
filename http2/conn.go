// Package http2 is an HTTP/2 connection engine (RFC 9113) with HPACK (RFC
// 7541) and extensible priorities (RFC 9218). Conn is a pure state machine:
// Step turns received bytes into events and Output yields bytes to send.
package http2

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Preface opens every client connection.
const Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Frame types.
const (
	fData uint8 = iota
	fHeaders
	fPriority
	fRST
	fSettings
	fPush
	fPing
	fGoAway
	fWindow
	fContinuation
	fPriorityUpdate = 0x10
)

const (
	flagEnd     = 1
	flagAck     = 1
	flagHeaders = 4
	flagPadded  = 8
	flagPrio    = 0x20
)

// ErrCode is an HTTP/2 error code.
type ErrCode uint32

// Error codes.
const (
	NoErr ErrCode = iota
	ProtocolError
	InternalError
	FlowControlError
	SettingsTimeout
	StreamClosed
	FrameSizeError
	RefusedStream
	Cancel
	CompressionError
	ConnectError
	EnhanceYourCalm
)

// ConnError is a connection error. The engine has queued GOAWAY.
type ConnError struct {
	Code ErrCode
	Why  string
}

func (e ConnError) Error() string { return fmt.Sprintf("http2: error %d: %s", e.Code, e.Why) }

// EventKind says what happened.
type EventKind uint8

// Event kinds.
const (
	EvHeaders EventKind = iota
	EvData
	EvReset
	EvGoAway
	EvPing
)

// Event is something the application should know. End marks the last event
// of the peer's half of a stream.
type Event struct {
	Kind    EventKind
	Stream  uint32
	Headers []Header
	Data    []byte
	End     bool
	Code    ErrCode
}

// Priority is an RFC 9218 priority. Lower urgency is served first; equal
// urgency is served by stream order, or shared if incremental.
type Priority struct {
	Urgency     int
	Incremental bool
}

// ParsePriority reads a priority field value such as "u=1, i".
func ParsePriority(s string) Priority {
	p := Priority{Urgency: 3}
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		switch {
		case f == "i" || f == "i=?1":
			p.Incremental = true
		case len(f) == 3 && f[:2] == "u=" && f[2] >= '0' && f[2] <= '7':
			p.Urgency = int(f[2] - '0')
		}
	}
	return p
}

type stream struct {
	id                      uint32
	sendWnd, recvWnd        int
	consumed                int // received bytes not yet returned to the peer's window
	out                     []byte
	endOut                  bool // END_STREAM follows out
	localClosed, peerClosed bool
	prio                    Priority
	served                  uint64
	gotHeaders              bool
	expect                  int64 // content-length, -1 if unknown
	got                     int64
}

// Config sets the limits a Conn advertises.
type Config struct {
	Window     int // initial per-stream receive window
	MaxFrame   int
	MaxStreams int
}

// Conn is one end of a connection.
type Conn struct {
	client   bool
	cfg      Config
	in       []byte
	out      []byte
	preface  bool
	settings bool // the peer's first SETTINGS arrived
	enc      *Encoder
	dec      *Decoder
	streams  map[uint32]*stream
	nextID   uint32
	lastPeer uint32

	sendWnd, recvWnd, consumed int
	peerWindow, peerFrame      int
	peerStreams                int
	early                      map[uint32]Priority // PRIORITY_UPDATE before HEADERS

	block       []byte // header block being assembled
	blockStream uint32
	blockEnd    bool
	inBlock     bool
	goneAway    bool
	peerGone    bool
	err         error
	clock       uint64
	events      []Event
	abuse       int // cheap frames received since useful work
	owed        int // replies queued since Output
}

const (
	defaultWindow = 65535
	defaultFrame  = 16384
)

func newConn(client bool, cfg Config) *Conn {
	if cfg.Window == 0 {
		cfg.Window = 1 << 20
	}
	if cfg.MaxFrame == 0 {
		cfg.MaxFrame = defaultFrame
	}
	if cfg.MaxStreams == 0 {
		cfg.MaxStreams = 100
	}
	c := &Conn{client: client, cfg: cfg, enc: NewEncoder(), dec: NewDecoder(), streams: map[uint32]*stream{}, early: map[uint32]Priority{},
		sendWnd: defaultWindow, recvWnd: defaultWindow, peerWindow: defaultWindow, peerFrame: defaultFrame, peerStreams: 100}
	var s []byte
	set := func(id uint16, v int) {
		s = binary.BigEndian.AppendUint16(s, id)
		s = binary.BigEndian.AppendUint32(s, uint32(v))
	}
	if client {
		c.out = append(c.out, Preface...)
		c.nextID = 1
		c.preface = true
		set(2, 0) // no push
	}
	set(3, cfg.MaxStreams)
	set(4, cfg.Window)
	set(5, cfg.MaxFrame)
	set(6, c.dec.MaxList)
	set(9, 1) // SETTINGS_NO_RFC7540_PRIORITIES
	c.frame(fSettings, 0, 0, s)
	if grow := cfg.Window - defaultWindow; grow > 0 {
		c.window(0, grow)
		c.recvWnd += grow
	}
	return c
}

// NewClient returns the client end.
func NewClient(cfg Config) *Conn { return newConn(true, cfg) }

// NewServer returns the server end.
func NewServer(cfg Config) *Conn { return newConn(false, cfg) }

// Output schedules queued DATA and returns the bytes to send.
func (c *Conn) Output() []byte {
	if c.err == nil {
		c.schedule()
	}
	o := c.out
	c.out, c.owed = nil, 0
	return o
}

// Err is the fatal error, if any.
func (c *Conn) Err() error { return c.err }

func (c *Conn) frame(t, flags uint8, id uint32, payload []byte) {
	n := len(payload)
	c.out = append(c.out, byte(n>>16), byte(n>>8), byte(n), t, flags)
	c.out = binary.BigEndian.AppendUint32(c.out, id)
	c.out = append(c.out, payload...)
}

func (c *Conn) window(id uint32, n int) {
	c.frame(fWindow, 0, id, binary.BigEndian.AppendUint32(nil, uint32(n)))
}

func (c *Conn) fail(code ErrCode, why string) {
	if c.err != nil {
		return
	}
	c.err = ConnError{code, why}
	b := binary.BigEndian.AppendUint32(nil, c.lastPeer)
	b = binary.BigEndian.AppendUint32(b, uint32(code))
	c.frame(fGoAway, 0, 0, append(b, why...))
}

// Reset abandons a stream.
func (c *Conn) Reset(id uint32, code ErrCode) {
	if s := c.streams[id]; s != nil {
		c.credit(s) // unread bytes return to the connection window
		delete(c.streams, id)
		c.frame(fRST, 0, id, binary.BigEndian.AppendUint32(nil, uint32(code)))
	}
}

// credit returns a closing stream's unconsumed bytes to the connection.
func (c *Conn) credit(s *stream) {
	if s.consumed > 0 {
		c.returnConn(s.consumed)
		s.consumed = 0
	}
}

// GoAway refuses new streams and lets current ones finish.
func (c *Conn) GoAway() {
	if !c.goneAway {
		c.goneAway = true
		c.frame(fGoAway, 0, 0, append(binary.BigEndian.AppendUint32(nil, c.lastPeer), 0, 0, 0, 0))
	}
}

// Ping sends a PING; the reply is an EvPing event.
func (c *Conn) Ping(data [8]byte) { c.frame(fPing, 0, 0, data[:]) }

// Open starts a request stream. It returns 0 if the peer's limits forbid it.
func (c *Conn) Open(hs []Header, end bool) uint32 {
	if !c.client || c.err != nil || c.peerGone || len(c.streams) >= c.peerStreams || c.nextID > 1<<31-1 {
		return 0
	}
	s := c.newStream(c.nextID)
	c.nextID += 2
	c.headers(s, hs, end)
	return s.id
}

func (c *Conn) newStream(id uint32) *stream {
	s := &stream{id: id, sendWnd: c.peerWindow, recvWnd: c.cfg.Window, prio: Priority{Urgency: 3}, expect: -1}
	if p, ok := c.early[id]; ok {
		s.prio = p
		delete(c.early, id)
	}
	c.streams[id] = s
	return s
}

// Respond sends a server's response headers.
func (c *Conn) Respond(id uint32, hs []Header, end bool) bool {
	s := c.streams[id]
	if s == nil || s.localClosed || c.err != nil {
		return false
	}
	for _, h := range hs {
		if h.Name == "priority" {
			s.prio = ParsePriority(h.Value) // RFC 9218 section 8
		}
	}
	c.headers(s, hs, end)
	return true
}

func (c *Conn) headers(s *stream, hs []Header, end bool) {
	if c.client {
		for _, h := range hs {
			if h.Name == "priority" {
				s.prio = ParsePriority(h.Value)
			}
		}
	}
	b := c.enc.Encode(nil, hs)
	t, fl := fHeaders, uint8(0)
	if end {
		fl = flagEnd
	}
	for first := true; first || len(b) > 0; first = false {
		n := min(len(b), c.peerFrame)
		f := uint8(0)
		if first {
			f = fl
		} else {
			t = fContinuation
		}
		if n == len(b) {
			f |= flagHeaders
		}
		c.frame(t, f, s.id, b[:n])
		b = b[n:]
	}
	if end {
		c.closeLocal(s)
	}
}

func (c *Conn) closeLocal(s *stream) {
	s.localClosed = true
	c.abuse = max(0, c.abuse-2)
	c.reap(s)
}

func (c *Conn) reap(s *stream) {
	if s.localClosed && s.peerClosed && s.consumed == 0 {
		delete(c.streams, s.id)
	}
}

// Write queues body bytes. Flow control and priority decide when they leave.
func (c *Conn) Write(id uint32, b []byte, end bool) bool {
	s := c.streams[id]
	if s == nil || s.localClosed || s.endOut || c.err != nil {
		return false
	}
	s.out = append(s.out, b...)
	s.endOut = end
	return true
}

// Queued is the number of body bytes waiting on a stream.
func (c *Conn) Queued(id uint32) int {
	if s := c.streams[id]; s != nil {
		return len(s.out)
	}
	return 0
}

// Consume tells the engine the application is done with n received bytes, so
// that flow control credit can be returned.
func (c *Conn) Consume(id uint32, n int) {
	s := c.streams[id]
	if s == nil {
		return
	}
	n = min(n, s.consumed)
	s.consumed -= n
	if !s.peerClosed {
		if s.recvWnd+s.consumed+n <= c.cfg.Window && s.recvWnd < c.cfg.Window/2 {
			give := c.cfg.Window - s.recvWnd - s.consumed
			s.recvWnd += give
			c.window(id, give)
		}
	}
	c.returnConn(n)
	c.reap(s)
}

func (c *Conn) returnConn(n int) {
	c.consumed += n
	if c.consumed >= max(c.cfg.Window, defaultWindow)/4 {
		c.window(0, c.consumed)
		c.recvWnd += c.consumed
		c.consumed = 0
	}
}

// schedule emits DATA: lowest urgency first; within an urgency the lowest
// stream number, except that incremental streams take turns.
func (c *Conn) schedule() {
	for {
		var best *stream
		for _, s := range c.streams {
			ready := len(s.out) > 0 && s.sendWnd > 0 && c.sendWnd > 0 || len(s.out) == 0 && s.endOut
			if !ready || s.localClosed {
				continue
			}
			if best == nil || before(s, best) {
				best = s
			}
		}
		if best == nil {
			return
		}
		n := min(len(best.out), c.peerFrame)
		if n > 0 {
			n = min(n, best.sendWnd, c.sendWnd)
		}
		fl := uint8(0)
		if best.endOut && n == len(best.out) {
			fl = flagEnd
		}
		c.frame(fData, fl, best.id, best.out[:n])
		best.out = best.out[n:]
		best.sendWnd -= n
		c.sendWnd -= n
		c.clock++
		best.served = c.clock
		if fl != 0 {
			best.endOut = false
			c.closeLocal(best)
		}
	}
}

func before(a, b *stream) bool {
	if a.prio.Urgency != b.prio.Urgency {
		return a.prio.Urgency < b.prio.Urgency
	}
	if a.prio.Incremental != b.prio.Incremental {
		return b.prio.Incremental // sequential responses first
	}
	if a.prio.Incremental && a.served != b.served {
		return a.served < b.served
	}
	return a.id < b.id
}
