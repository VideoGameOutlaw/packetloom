package tcp

import (
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// wantEdge is the right window edge the free buffer space allows.
func (c *Conn) wantEdge() uint32 {
	return maxSeq(c.rcvAdv, c.rcvNxt+uint32(max(0, c.cfg.RcvBuf-len(c.rcvBuf))))
}

// window computes the advertised window field and records the promise.
func (c *Conn) window(syn bool) uint16 {
	edge := c.wantEdge()
	// Receiver side silly window avoidance (RFC 9293 section 3.8.6.2.2).
	if int(edge-c.rcvAdv) < min(c.cfg.RcvBuf/2, c.rcvMSS) {
		edge = c.rcvAdv
	}
	w := edge - c.rcvNxt
	if syn {
		w = min(w, 65535)
		c.rcvAdv = maxSeq(c.rcvAdv, c.rcvNxt+w)
		return uint16(w)
	}
	f := min(w>>c.rcvScale, 65535)
	// Rounding may announce slightly less than promised; rcvAdv keeps the
	// promise, as RFC 7323 section 2.4 requires.
	c.rcvAdv = maxSeq(c.rcvAdv, c.rcvNxt+f<<c.rcvScale)
	return uint16(f)
}

func (c *Conn) tsNow(now Time) uint32 {
	return c.cfg.TSOffset + uint32(now/time.Millisecond)
}

// emit finishes a segment (ports, ACK, window, options) and queues it.
func (c *Conn) emit(now Time, s wire.TCP) {
	s.Src, s.Dst = c.cfg.LocalPort, c.cfg.RemotePort
	syn := s.Flags&wire.SYN != 0
	if s.Flags&wire.ACK != 0 {
		s.Ack = c.rcvNxt
		c.lastAckSent = c.rcvNxt
		c.unacked, c.ackNow = 0, false
		c.disarm(tDelAck)
	}
	if syn {
		s.Opt.MSS = uint16(c.cfg.MSS)
		first := s.Flags&wire.ACK == 0
		s.Opt.SACKOK = first && !c.cfg.NoSACK || !first && c.sackOK
		s.Opt.HasTS = first && !c.cfg.NoTimestamps || !first && c.tsOK
		if s.Opt.HasWS = first && !c.cfg.NoScale || !first && c.wsOK; s.Opt.HasWS {
			s.Opt.WS = c.rcvScale
		}
		if c.ecnOK {
			if first {
				s.Flags |= ECEandCWR
			} else {
				s.Flags |= wire.ECE
			}
		}
	} else {
		s.Opt.HasTS = c.tsOK
		if s.Flags&wire.ACK != 0 && s.Flags&wire.RST == 0 {
			s.Opt.SACK = c.sackBlocks()
			c.dsack = nil
			if c.ecnOK && c.eceOut {
				s.Flags |= wire.ECE
			}
		}
	}
	if s.Opt.HasTS {
		s.Opt.TSval = c.tsNow(now)
		if s.Flags&wire.ACK != 0 {
			s.Opt.TSecr = c.tsRecent
		}
	}
	if syn && s.Flags&wire.ACK == 0 {
		s.Wnd = uint16(min(c.cfg.RcvBuf, 65535))
	} else if s.Flags&wire.RST == 0 {
		s.Wnd = c.window(syn)
	}
	c.Stats.SegsOut++
	c.out = append(c.out, s)
}

// sackBlocks builds the SACK option: a D-SACK first if one is due (RFC 2883),
// then the most recently changed blocks (RFC 2018).
func (c *Conn) sackBlocks() []wire.Range {
	if !c.sackOK || (len(c.ooo) == 0 && c.dsack == nil) {
		return nil
	}
	limit := 4
	if c.tsOK {
		limit = 3
	}
	var r []wire.Range
	if c.dsack != nil {
		r = append(r, *c.dsack)
	}
	add := func(b *block) {
		n := wire.Range{Start: b.seq, End: b.end()}
		first := 0
		if c.dsack != nil {
			first = 1
		}
		for _, x := range r[first:] {
			if x == n {
				return
			}
		}
		if len(r) < limit {
			r = append(r, n)
		}
	}
	for _, seq := range c.recent {
		for i := range c.ooo {
			if b := &c.ooo[i]; leq(b.seq, seq) && lt(seq, b.end()) {
				add(b)
			}
		}
	}
	for i := len(c.ooo) - 1; i >= 0; i-- {
		add(&c.ooo[i])
	}
	return r
}

// maxPayload is the payload limit for a segment sent now, leaving room for
// the SACK blocks it will carry.
func (c *Conn) maxPayload() int {
	n := c.effMSS()
	if k := len(c.sackBlocks()); k > 0 {
		n -= 4 + 8*k
	}
	return max(n, 32)
}

// split divides queue entry i so that its first part holds n bytes.
func (c *Conn) split(i, n int) {
	s := c.queue[i]
	if s.syn || n <= 0 || n >= s.len() {
		return
	}
	a, b := s, s
	a.end = s.seq + uint32(n)
	a.fin = false
	b.seq = a.end
	c.queue = append(c.queue, sentSeg{})
	copy(c.queue[i+2:], c.queue[i+1:])
	c.queue[i], c.queue[i+1] = a, b
}

// transmit sends (or resends) queue entry i.
func (c *Conn) transmit(now Time, i int) {
	if m := c.maxPayload(); !c.queue[i].syn && c.queue[i].dataLen() > m {
		c.split(i, m)
	}
	s := &c.queue[i]
	seg := wire.TCP{Seq: s.seq, Flags: wire.ACK}
	if s.syn {
		seg.Flags = wire.SYN
		if c.state != SynSent {
			seg.Flags |= wire.ACK
		}
	}
	n := s.dataLen()
	if s.fin {
		seg.Flags |= wire.FIN
	}
	if n > 0 {
		off := int(s.seq - c.bufSeq)
		seg.Payload = append([]byte(nil), c.sndBuf[off:off+n]...)
		if off+n == len(c.sndBuf) {
			seg.Flags |= wire.PSH
		}
	}
	first := s.sends == 0
	if c.ecnOK && n > 0 && first && c.state >= Established {
		seg.ECN = wire.ECT0
		if c.cwrOut {
			seg.Flags |= wire.CWR
			c.cwrOut = false
		}
	}
	if c.pipe() == 0 || c.firstSentAt == 0 {
		c.firstSentAt, c.deliveredAt = now, now
	}
	if !first {
		c.Stats.Retransmits++
	}
	if c.ca == caRecovery {
		c.prrOut += s.len()
	}
	s.sends++
	s.lost = false
	s.sentAt = now
	s.delivered, s.deliveredAt, s.firstSentAt = c.delivered, c.deliveredAt, c.firstSentAt
	s.isAppLimited = c.delivered < c.appLimitedUntil
	c.emit(now, seg)
	if r := c.pacingRate(); r > 0 && n > 0 {
		gap := time.Duration(float64(n+52) / r * 1e9)
		c.pacingNext = max(c.pacingNext, now-2*gap) + gap
	}
	if c.timers[tRTO] == 0 {
		c.arm(tRTO, now+c.backedRTO())
	}
	c.armPTO(now)
}

// pipe is the RFC 6675 estimate of bytes in the network.
func (c *Conn) pipe() int {
	n := 0
	for i := range c.queue {
		s := &c.queue[i]
		if s.sends > 0 && !s.sacked && !s.lost {
			n += s.len()
		}
	}
	return n
}

func (c *Conn) pacingRate() float64 {
	if r := c.cc.PacingRate(); r > 0 {
		return r
	}
	if !c.cfg.Pacing || c.srtt == 0 {
		return 0
	}
	gain := 1.2
	if c.cc.Cwnd() < c.cc.Ssthresh()/2 {
		gain = 2
	}
	return gain * float64(c.Cwnd()) / c.srtt.Seconds()
}

func (c *Conn) paced(now Time) bool {
	if c.pacingNext > now && c.pacingRate() > 0 {
		c.arm(tPace, c.pacingNext)
		return true
	}
	return false
}

// flush transmits everything the windows, pacing and Nagle permit, then a
// bare ACK if one is still owed.
func (c *Conn) flush(now Time) {
	if c.state >= Established && c.state != TimeWait {
		c.sendData(now)
	}
	if c.ackNow && c.state >= Established {
		c.emit(now, wire.TCP{Seq: c.nxt, Flags: wire.ACK})
	}
}

func (c *Conn) sendData(now Time) {
	c.disarm(tPace)
	pipe := c.pipe()
	// Lost segments first.
	for i := 0; i < len(c.queue); i++ {
		if !c.queue[i].lost || c.queue[i].sacked {
			continue
		}
		if pipe > 0 && pipe+c.queue[i].len() > c.Cwnd() && !c.force && !(c.ca == caRecovery && c.prrOut == 0) {
			c.cwndLimited = true
			return
		}
		if c.paced(now) {
			return
		}
		c.force = false
		c.transmit(now, i)
		pipe += c.queue[i].len()
	}
	for {
		if c.finSent {
			return
		}
		avail := c.Unsent()
		if avail == 0 && !c.closing {
			return
		}
		wnd := int(int32(c.una + c.sndWnd - c.nxt))
		m := c.maxPayload()
		n := min(avail, m)
		if n > 0 {
			if wnd <= 0 {
				if len(c.queue) == 0 {
					c.armPersist(now)
				}
				return
			}
			n = min(n, wnd)
			room := c.Cwnd() - pipe
			if n > room {
				c.cwndLimited = true
				return
			}
			// Sender silly window avoidance and Nagle (RFC 9293 3.8.6.2.1, 3.7.4).
			last := n == avail
			if n < m {
				switch {
				case last && (c.cfg.NoDelay || c.closing || c.nxt == c.una):
				case !last && n >= int(c.maxWnd/2):
				default:
					if len(c.queue) == 0 {
						c.armPersist(now)
					}
					return
				}
			}
			if c.paced(now) {
				return
			}
		}
		fin := c.closing && n == avail && (wnd > n || n == 0)
		if n == 0 && !fin {
			return
		}
		c.disarm(tPersist)
		c.persistBackoff = 0
		if n == avail && pipe+n < c.Cwnd() {
			c.appLimitedUntil = c.delivered + int64(pipe+n)
		}
		s := sentSeg{seq: c.nxt, end: c.nxt + uint32(n), fin: fin}
		if fin {
			s.end++
			c.finSent = true
			switch c.state {
			case Established:
				c.state = FinWait1
			case CloseWait:
				c.state = LastAck
			}
		}
		c.queue = append(c.queue, s)
		c.nxt = s.end
		c.transmit(now, len(c.queue)-1)
		pipe += s.len()
		if pipe+m > c.Cwnd() {
			c.cwndLimited = true
		}
	}
}
