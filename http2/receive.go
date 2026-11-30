package http2

import (
	"encoding/binary"
	"slices"
	"strings"
)

// Step consumes received bytes and returns events. After an error the engine
// only has its GOAWAY left to send.
func (c *Conn) Step(b []byte) ([]Event, error) {
	c.in = append(c.in, b...)
	if !c.preface {
		n := min(len(c.in), len(Preface))
		if string(c.in[:n]) != Preface[:n] {
			c.fail(ProtocolError, "bad preface")
			return nil, c.err
		}
		if n < len(Preface) {
			return nil, nil
		}
		c.in = c.in[n:]
		c.preface = true
	}
	for c.err == nil && len(c.in) >= 9 {
		n := int(c.in[0])<<16 | int(c.in[1])<<8 | int(c.in[2])
		if n > c.cfg.MaxFrame {
			c.fail(FrameSizeError, "frame too large")
			break
		}
		if len(c.in) < 9+n {
			break
		}
		t, fl := c.in[3], c.in[4]
		id := binary.BigEndian.Uint32(c.in[5:]) & 0x7fffffff
		p := c.in[9 : 9+n]
		c.in = c.in[9+n:]
		c.receive(t, fl, id, p)
	}
	ev := c.events
	c.events = nil
	return ev, c.err
}

func (c *Conn) event(e Event) { c.events = append(c.events, e) }

// owe counts replies the peer has provoked but not yet collected, so that a
// peer that pings without reading cannot grow our output for ever.
func (c *Conn) owe() {
	if c.owed++; c.owed > 1000 {
		c.fail(EnhanceYourCalm, "too many unread replies")
	}
}

// flood counts frames that cost us work but the peer nothing. Finished
// responses and received data pay the count back.
func (c *Conn) flood() {
	if c.abuse++; c.abuse > 1000 {
		c.fail(EnhanceYourCalm, "too many control frames")
	}
}

func (c *Conn) receive(t, fl uint8, id uint32, p []byte) {
	if !c.settings && t != fSettings {
		c.fail(ProtocolError, "first frame is not SETTINGS")
		return
	}
	if c.inBlock && (t != fContinuation || id != c.blockStream) {
		c.fail(ProtocolError, "header block interrupted")
		return
	}
	switch t {
	case fData:
		c.onData(fl, id, p)
	case fHeaders:
		c.onHeaders(fl, id, p)
	case fContinuation:
		if !c.inBlock {
			c.fail(ProtocolError, "unexpected CONTINUATION")
			return
		}
		c.block = append(c.block, p...)
		if len(c.block) > 2*c.dec.MaxList {
			c.fail(EnhanceYourCalm, "header block too large")
			return
		}
		if len(p) == 0 {
			c.flood()
		}
		if fl&flagHeaders != 0 {
			c.endBlock()
		}
	case fPriority:
		if id == 0 {
			c.fail(ProtocolError, "PRIORITY on stream 0")
		} else if len(p) != 5 {
			c.fail(FrameSizeError, "PRIORITY length")
		}
	case fRST:
		c.onReset(id, p)
	case fSettings:
		c.onSettings(fl, id, p)
	case fPush:
		c.fail(ProtocolError, "push is disabled")
	case fPing:
		switch {
		case id != 0:
			c.fail(ProtocolError, "PING on a stream")
		case len(p) != 8:
			c.fail(FrameSizeError, "PING length")
		case fl&flagAck != 0:
			c.event(Event{Kind: EvPing, Data: slices.Clone(p)})
		default:
			c.frame(fPing, flagAck, 0, p)
			c.owe()
		}
	case fGoAway:
		if id != 0 || len(p) < 8 {
			c.fail(ProtocolError, "bad GOAWAY")
			return
		}
		c.peerGone = true
		c.event(Event{Kind: EvGoAway, Stream: binary.BigEndian.Uint32(p) & 0x7fffffff, Code: ErrCode(binary.BigEndian.Uint32(p[4:]))})
	case fWindow:
		c.onWindow(id, p)
	case fPriorityUpdate:
		c.onPriorityUpdate(id, p)
	}
}

func (c *Conn) onPriorityUpdate(id uint32, p []byte) {
	if c.client || id != 0 || len(p) < 4 {
		c.fail(ProtocolError, "bad PRIORITY_UPDATE")
		return
	}
	sid := binary.BigEndian.Uint32(p) & 0x7fffffff
	pr := ParsePriority(string(p[4:]))
	if s := c.streams[sid]; s != nil {
		s.prio = pr
	} else if sid > c.lastPeer && sid&1 == 1 && len(c.early) < c.cfg.MaxStreams {
		c.early[sid] = pr
	}
}

// idle reports whether a stream was never opened.
func (c *Conn) idle(id uint32) bool {
	if c.client == (id&1 == 1) {
		return id >= c.nextID
	}
	return id > c.lastPeer
}

func unpad(fl uint8, p []byte) ([]byte, bool) {
	if fl&flagPadded == 0 {
		return p, true
	}
	if len(p) < 1 || int(p[0]) >= len(p) {
		return nil, false
	}
	return p[1 : len(p)-int(p[0])], true
}

func (c *Conn) onData(fl uint8, id uint32, p []byte) {
	if id == 0 || c.idle(id) {
		c.fail(ProtocolError, "DATA on idle stream")
		return
	}
	body, ok := unpad(fl, p)
	if !ok {
		c.fail(ProtocolError, "bad padding")
		return
	}
	if len(p) > c.recvWnd {
		c.fail(FlowControlError, "connection window exceeded")
		return
	}
	c.recvWnd -= len(p)
	s := c.streams[id]
	if s == nil || s.peerClosed {
		c.returnConn(len(p))
		if s != nil {
			c.Reset(id, StreamClosed)
		}
		c.flood() // late data on a reset stream is legal, but not without end
		return
	}
	if len(p) > s.recvWnd {
		c.returnConn(len(p))
		c.Reset(id, FlowControlError)
		c.event(Event{Kind: EvReset, Stream: id, Code: FlowControlError})
		return
	}
	s.recvWnd -= len(p)
	if pad := len(p) - len(body); pad > 0 {
		s.recvWnd += pad
		c.window(id, pad)
		c.returnConn(pad)
	}
	if len(body) == 0 && fl&flagEnd == 0 {
		c.flood()
	} else {
		c.abuse = 0
	}
	s.got += int64(len(body))
	s.consumed += len(body)
	end := fl&flagEnd != 0
	if s.expect >= 0 && (s.got > s.expect || end && s.got != s.expect) {
		c.Reset(id, ProtocolError)
		c.event(Event{Kind: EvReset, Stream: id, Code: ProtocolError})
		return
	}
	s.peerClosed = end
	c.event(Event{Kind: EvData, Stream: id, Data: slices.Clone(body), End: end})
	c.reap(s)
}

func (c *Conn) onHeaders(fl uint8, id uint32, p []byte) {
	p, ok := unpad(fl, p)
	if ok && fl&flagPrio != 0 {
		if ok = len(p) >= 5; ok {
			p = p[5:]
		}
	}
	if !ok || id == 0 || id&1 == 0 {
		c.fail(ProtocolError, "bad HEADERS")
		return
	}
	if c.client && c.idle(id) {
		c.fail(ProtocolError, "response on idle stream")
		return
	}
	c.block, c.blockStream, c.blockEnd, c.inBlock = slices.Clone(p), id, fl&flagEnd != 0, true
	if fl&flagHeaders != 0 {
		c.endBlock()
	}
}

func (c *Conn) endBlock() {
	c.inBlock = false
	hs, err := c.dec.Decode(c.block) // always, to keep the table in step
	c.block = nil
	if err != nil {
		c.fail(CompressionError, "header block")
		return
	}
	id := c.blockStream
	s := c.streams[id]
	if s == nil && !c.client {
		if id <= c.lastPeer {
			c.fail(StreamClosed, "HEADERS on a closed stream")
			return
		}
		c.lastPeer = id
		if c.goneAway || len(c.streams) >= c.cfg.MaxStreams {
			c.frame(fRST, 0, id, binary.BigEndian.AppendUint32(nil, uint32(RefusedStream)))
			c.flood()
			return
		}
		s = c.newStream(id)
	}
	if s == nil {
		return // a response to a stream we reset
	}
	if s.peerClosed {
		c.fail(StreamClosed, "HEADERS after END_STREAM")
		return
	}
	status, ok := c.validate(s, hs)
	if !ok || s.gotHeaders && !c.blockEnd {
		c.Reset(id, ProtocolError)
		c.event(Event{Kind: EvReset, Stream: id, Code: ProtocolError})
		return
	}
	interim := c.client && !s.gotHeaders && status >= 100 && status < 200
	if interim && c.blockEnd {
		c.Reset(id, ProtocolError)
		c.event(Event{Kind: EvReset, Stream: id, Code: ProtocolError})
		return
	}
	if !interim {
		s.gotHeaders = true
	}
	if c.blockEnd && s.expect > 0 && s.got != s.expect && !c.client {
		c.Reset(id, ProtocolError)
		return
	}
	s.peerClosed = c.blockEnd
	c.event(Event{Kind: EvHeaders, Stream: id, Headers: hs, End: c.blockEnd})
	c.reap(s)
}

// validate applies RFC 9113 sections 8.2 and 8.3.
func (c *Conn) validate(s *stream, hs []Header) (status int, ok bool) {
	pseudo := map[string]string{}
	regular := false
	for _, h := range hs {
		if strings.HasPrefix(h.Name, ":") {
			if _, dup := pseudo[h.Name]; dup || regular || s.gotHeaders {
				return 0, false
			}
			switch h.Name {
			case ":status":
				if !c.client {
					return 0, false
				}
			case ":method", ":scheme", ":path", ":authority":
				if c.client {
					return 0, false
				}
			default:
				return 0, false
			}
			pseudo[h.Name] = h.Value
			continue
		}
		regular = true
		if h.Name == "" || h.Name != strings.ToLower(h.Name) || strings.ContainsAny(h.Name, " :\x00\r\n") || strings.ContainsAny(h.Value, "\x00\r\n") {
			return 0, false
		}
		switch h.Name {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
			return 0, false
		case "te":
			if h.Value != "trailers" {
				return 0, false
			}
		case "content-length":
			n := int64(0)
			for _, d := range h.Value {
				if d < '0' || d > '9' || n > 1<<50 {
					return 0, false
				}
				n = n*10 + int64(d-'0')
			}
			if h.Value == "" || s.expect >= 0 && s.expect != n {
				return 0, false
			}
			s.expect = n
		case "priority":
			if !c.client {
				s.prio = ParsePriority(h.Value)
			}
		}
	}
	if s.gotHeaders {
		return 0, true // trailers
	}
	if c.client {
		v := pseudo[":status"]
		if len(v) != 3 {
			return 0, false
		}
		for _, d := range v {
			if d < '0' || d > '9' {
				return 0, false
			}
			status = status*10 + int(d-'0')
		}
		return status, status >= 100
	}
	if pseudo[":method"] == "CONNECT" {
		return 0, pseudo[":authority"] != "" && len(pseudo) == 2
	}
	return 0, pseudo[":method"] != "" && pseudo[":scheme"] != "" && pseudo[":path"] != ""
}

func (c *Conn) onReset(id uint32, p []byte) {
	if len(p) != 4 {
		c.fail(FrameSizeError, "RST_STREAM length")
		return
	}
	if id == 0 || c.idle(id) {
		c.fail(ProtocolError, "RST_STREAM on idle stream")
		return
	}
	c.flood() // rapid reset (CVE-2023-44487)
	if s := c.streams[id]; s != nil {
		c.credit(s)
		delete(c.streams, id)
		c.event(Event{Kind: EvReset, Stream: id, Code: ErrCode(binary.BigEndian.Uint32(p))})
	}
}

func (c *Conn) onSettings(fl uint8, id uint32, p []byte) {
	if id != 0 {
		c.fail(ProtocolError, "SETTINGS on a stream")
		return
	}
	if fl&flagAck != 0 {
		if len(p) != 0 {
			c.fail(FrameSizeError, "SETTINGS ack with payload")
		}
		return
	}
	if len(p)%6 != 0 {
		c.fail(FrameSizeError, "SETTINGS length")
		return
	}
	c.settings = true
	for ; len(p) > 0; p = p[6:] {
		v := int(binary.BigEndian.Uint32(p[2:]))
		switch binary.BigEndian.Uint16(p) {
		case 1:
			c.enc.SetMax(v)
		case 2:
			if v > 1 || c.client && v == 1 {
				c.fail(ProtocolError, "ENABLE_PUSH")
			}
		case 3:
			c.peerStreams = v
		case 4:
			if v > 1<<31-1 {
				c.fail(FlowControlError, "INITIAL_WINDOW_SIZE")
				return
			}
			for _, s := range c.streams {
				if s.sendWnd += v - c.peerWindow; s.sendWnd > 1<<31-1 {
					c.fail(FlowControlError, "window overflow")
				}
			}
			c.peerWindow = v
		case 5:
			if v < defaultFrame || v > 1<<24-1 {
				c.fail(ProtocolError, "MAX_FRAME_SIZE")
				return
			}
			c.peerFrame = v
		}
	}
	c.frame(fSettings, flagAck, 0, nil)
	c.owe()
}

func (c *Conn) onWindow(id uint32, p []byte) {
	if len(p) != 4 {
		c.fail(FrameSizeError, "WINDOW_UPDATE length")
		return
	}
	n := int(binary.BigEndian.Uint32(p) & 0x7fffffff)
	if id == 0 {
		if n == 0 {
			c.fail(ProtocolError, "empty WINDOW_UPDATE")
		} else if c.sendWnd += n; c.sendWnd > 1<<31-1 {
			c.fail(FlowControlError, "connection window")
		}
		return
	}
	if c.idle(id) {
		c.fail(ProtocolError, "WINDOW_UPDATE on idle stream")
		return
	}
	s := c.streams[id]
	if s == nil {
		return
	}
	if s.sendWnd += n; n == 0 || s.sendWnd > 1<<31-1 {
		code := FlowControlError
		if n == 0 {
			code = ProtocolError
		}
		c.Reset(id, code)
		c.event(Event{Kind: EvReset, Stream: id, Code: code})
	}
}
