package tcp

import (
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

const pawsExpiry = 24 * 24 * time.Hour

// input implements RFC 9293 section 3.10.7 with the RFC 5961 and RFC 7323
// amendments.
func (c *Conn) input(now Time, s *wire.TCP) {
	switch c.state {
	case Closed:
		return
	case SynSent:
		c.inputSynSent(now, s)
		return
	}
	c.lastRcv = now
	c.keepProbes = 0

	// First: timestamps (PAWS).
	if c.tsOK && s.Opt.HasTS && s.Flags&wire.RST == 0 && lt(s.Opt.TSval, c.tsRecent) && now-c.tsRecentAt < pawsExpiry {
		c.Stats.PAWSDrops++
		c.noteOld(s)
		c.challenge(now)
		return
	}

	// A retransmitted SYN in SYN-RECEIVED is answered with our SYN-ACK; a SYN
	// crossing ours completes a simultaneous open.
	if c.state == SynRcvd && s.Has(wire.SYN) && s.Seq == c.irs {
		if s.Has(wire.ACK) && s.Ack == c.iss+1 {
			c.establish(now, s)
		} else if !s.Has(wire.ACK) && len(c.queue) > 0 {
			c.transmit(now, 0)
		}
		return
	}

	if !c.acceptable(s) {
		if s.Flags&wire.RST == 0 {
			c.noteOld(s)
			if lt(s.Seq, c.rcvNxt) && len(s.Payload) > 0 {
				// RFC 7323 rejects duplicates before recording their timestamp,
				// but then the ACK of a retransmission echoes the original and
				// the sender measures its own timeout as round-trip time.
				c.updateTS(now, s)
			}
			if c.state == TimeWait && s.Has(wire.FIN) {
				c.arm(tTimeWait, now+c.cfg.TimeWait)
			}
			if c.state == SynRcvd {
				return
			}
			c.challenge(now)
			// RFC 9293 section 3.10.7.4: with a closed window, or for an old
			// duplicate, the ACK field is still honoured.
			closed := c.rcvAdv == c.rcvNxt && s.Seq-c.rcvNxt <= uint32(c.cfg.RcvBuf)
			old := lt(s.Seq, c.rcvNxt) && lt(c.una, s.Ack) && c.rcvNxt-s.Seq <= uint32(c.cfg.RcvBuf)
			if s.Has(wire.ACK) && s.Flags&wire.SYN == 0 && (closed || old) && leq(c.una, s.Ack) && leq(s.Ack, c.nxt) {
				c.processAck(now, s)
			}
		}
		return
	}
	if s.Has(wire.RST) {
		if c.state == TimeWait {
			return // RFC 1337
		}
		if s.Seq == c.rcvNxt {
			if c.state == SynRcvd {
				c.kill(ErrRefused)
			} else {
				c.kill(ErrReset)
			}
		} else {
			c.challenge(now)
		}
		return
	}
	if s.Has(wire.SYN) {
		c.challenge(now)
		return
	}
	if !s.Has(wire.ACK) {
		return
	}
	if c.state == SynRcvd {
		if !lt(c.una, s.Ack) || lt(c.nxt, s.Ack) {
			c.emit(now, wire.TCP{Seq: s.Ack, Flags: wire.RST})
			return
		}
		c.establish(now, s)
	} else if lt(c.nxt, s.Ack) || lt(s.Ack, c.una-c.maxWnd) {
		c.challenge(now) // RFC 5961 section 5
		return
	}

	c.updateTS(now, s)
	c.processAck(now, s)
	if c.state == Closed {
		return
	}
	c.processData(now, s)
}

// updateTS records TS.Recent from a segment that spans the last ACK sent
// (RFC 7323 section 4.3).
func (c *Conn) updateTS(now Time, s *wire.TCP) {
	if c.tsOK && s.Opt.HasTS && leq(s.Seq, c.lastAckSent) && leq(c.tsRecent, s.Opt.TSval) {
		c.tsRecent, c.tsRecentAt = s.Opt.TSval, now
	}
}

func (c *Conn) inputSynSent(now Time, s *wire.TCP) {
	if s.Has(wire.ACK) && (leq(s.Ack, c.iss) || lt(c.nxt, s.Ack)) {
		if s.Flags&wire.RST == 0 {
			c.emit(now, wire.TCP{Seq: s.Ack, Flags: wire.RST})
		}
		return
	}
	if s.Has(wire.RST) {
		if s.Has(wire.ACK) {
			c.kill(ErrRefused)
		}
		return
	}
	if !s.Has(wire.SYN) {
		return
	}
	c.acceptSYN(now, s)
	if s.Has(wire.ACK) {
		c.ecnOK = c.ecnOK && s.Flags&ECEandCWR == wire.ECE
		c.establish(now, s)
		return
	}
	// Simultaneous open.
	c.state = SynRcvd
	c.ecnOK = c.ecnOK && s.Has(ECEandCWR)
	c.disarm(tRTO)
	c.transmit(now, 0)
}

// establish completes the handshake with a segment acknowledging our SYN.
func (c *Conn) establish(now Time, s *wire.TCP) {
	c.state = Established
	if len(c.queue) > 0 && c.queue[0].syn {
		q := c.queue[0]
		if q.sends == 1 {
			c.sampleRTT(now, now-q.sentAt)
		}
		c.queue = c.queue[1:]
	}
	c.una = c.iss + 1
	c.backoff, c.retries = 0, 0
	c.disarm(tRTO)
	c.disarm(tPTO)
	c.sndWnd = uint32(s.Wnd)
	if s.Flags&wire.SYN == 0 {
		c.sndWnd <<= c.sndScale
	}
	c.maxWnd = max(c.maxWnd, c.sndWnd)
	c.wl1, c.wl2 = s.Seq, s.Ack
	if c.cfg.KeepAlive > 0 {
		c.arm(tKeep, now+c.cfg.KeepAlive)
	}
	if s.Has(wire.SYN) {
		c.ackNow = true
	}
}

// acceptable is the sequence number test of RFC 9293 section 3.10.7.4.
func (c *Conn) acceptable(s *wire.TCP) bool {
	wnd := c.rcvAdv - c.rcvNxt
	n := s.Len()
	inWnd := func(q uint32) bool { return leq(c.rcvNxt, q) && lt(q, c.rcvNxt+wnd) }
	switch {
	case n == 0 && wnd == 0:
		return s.Seq == c.rcvNxt
	case n == 0:
		return inWnd(s.Seq)
	case wnd == 0:
		return false
	}
	return inWnd(s.Seq) || inWnd(s.Seq+n-1)
}

// challenge sends a rate-limited ACK (RFC 5961 section 7).
func (c *Conn) challenge(now Time) {
	if now-c.challengeAt >= time.Second || c.challengeN == 0 {
		c.challengeAt, c.challengeN = now, 0
	}
	if c.challengeN++; c.challengeN > 100 {
		return
	}
	c.Stats.ChallengeACKs++
	c.emit(now, wire.TCP{Seq: c.nxt, Flags: wire.ACK})
}

// noteDup remembers a duplicate range for D-SACK.
func (c *Conn) noteDup(a, b uint32) {
	if c.sackOK && lt(a, b) {
		c.dsack = &wire.Range{Start: a, End: b}
	}
}

// noteOld reports the part of an unacceptable segment that was received before.
func (c *Conn) noteOld(s *wire.TCP) {
	end := s.Seq + uint32(len(s.Payload))
	if lt(c.rcvNxt, end) {
		end = c.rcvNxt
	}
	c.noteDup(s.Seq, end)
}

func (c *Conn) processData(now Time, s *wire.TCP) {
	switch c.state {
	case Established, FinWait1, FinWait2:
	default:
		return
	}
	// ECN receiver (RFC 3168 section 6.1.3).
	if c.ecnOK {
		if s.Has(wire.CWR) {
			c.eceOut = false
		}
		if s.ECN == wire.CE {
			if !c.eceOut {
				c.ackNow = true
			}
			c.eceOut = true
		}
	}
	seq, data, fin := s.Seq, s.Payload, s.Has(wire.FIN)
	if len(data) == 0 && !fin {
		return
	}
	if len(data) > c.rcvMSS {
		c.rcvMSS = min(len(data), c.cfg.MSS)
	}
	end := seq + uint32(len(data))
	if fin && leq(end, c.rcvAdv) {
		if !c.haveFin {
			c.haveFin, c.finAt = true, end
			c.truncate(end)
		}
	}
	if c.haveFin && lt(c.finAt, end) {
		end = c.finAt // data past the end of the stream is a peer error
		if lt(end, seq) {
			return
		}
		data = data[:end-seq]
	}
	// Trim to the window.
	if lt(seq, c.rcvNxt) {
		d := min(c.rcvNxt-seq, uint32(len(data)))
		if d > 0 {
			c.noteDup(seq, seq+d)
			c.ackNow = true
		}
		data = data[d:]
		seq += d
	}
	if lt(c.rcvAdv, end) {
		if over := end - c.rcvAdv; over <= uint32(len(data)) {
			data = data[:uint32(len(data))-over]
		} else {
			data = nil
		}
	}
	if len(data) > 0 {
		if seq == c.rcvNxt && len(c.ooo) == 0 {
			c.rcvBuf = append(c.rcvBuf, data...)
			c.rcvNxt += uint32(len(data))
			c.unacked += len(data)
			c.Stats.Delivered += int64(len(data))
		} else {
			c.insert(seq, data)
			c.ackNow = true
		}
	} else if len(s.Payload) > 0 || fin {
		c.ackNow = true
	}
	if c.haveFin && c.rcvNxt == c.finAt {
		c.rcvNxt++
		c.ackNow = true
		switch c.state {
		case Established:
			c.state = CloseWait
		case FinWait1:
			c.state = Closing
		case FinWait2:
			c.enterTimeWait(now)
		}
	}
	if c.unacked > 0 && !c.ackNow {
		if c.unacked >= 2*c.rcvMSS || c.quick > 0 {
			if c.quick > 0 {
				c.quick--
			}
			c.ackNow = true
		} else if c.timers[tDelAck] == 0 {
			c.arm(tDelAck, now+c.cfg.DelAck)
		}
	}
}

// truncate discards buffered data at or past the end of the stream, which
// only a faulty peer sends.
func (c *Conn) truncate(end uint32) {
	for i, b := range c.ooo {
		if lt(end, b.end()) {
			if lt(b.seq, end) {
				c.ooo[i].data = b.data[:end-b.seq]
				i++
			}
			c.ooo = c.ooo[:i]
			return
		}
	}
}

// insert merges an out-of-order range into the reassembly queue and delivers
// whatever became contiguous.
func (c *Conn) insert(seq uint32, data []byte) {
	end := seq + uint32(len(data))
	nb := block{seq, append([]byte(nil), data...)}
	var out []block
	placed := false
	for _, b := range c.ooo {
		switch {
		case lt(b.end(), nb.seq):
			out = append(out, b)
		case lt(nb.end(), b.seq):
			if !placed {
				out = append(out, nb)
				placed = true
			}
			out = append(out, b)
		default: // overlapping or adjacent: merge, keeping the first copy
			lo, hi := b.seq, b.end()
			if os, oe := maxSeq(lo, seq), hi; lt(os, end) && lt(os, oe) {
				if lt(end, oe) {
					oe = end
				}
				c.noteDup(os, oe)
			}
			if lt(nb.seq, lo) {
				pre := append([]byte(nil), nb.data[:lo-nb.seq]...)
				b = block{nb.seq, append(pre, b.data...)}
			}
			if lt(b.end(), nb.end()) {
				b.data = append(b.data, nb.data[b.end()-nb.seq:]...)
			}
			nb = b
		}
	}
	if !placed {
		out = append(out, nb)
	}
	c.ooo = out
	if c.ooo[0].seq == c.rcvNxt {
		b := c.ooo[0]
		c.rcvBuf = append(c.rcvBuf, b.data...)
		c.rcvNxt = b.end()
		c.unacked += len(b.data)
		c.Stats.Delivered += int64(len(b.data))
		c.ooo = c.ooo[1:]
	}
	r := []uint32{nb.seq}
	for _, q := range c.recent {
		if q != nb.seq && lt(c.rcvNxt, q) && len(r) < 8 {
			r = append(r, q)
		}
	}
	c.recent = r
}

func (c *Conn) enterTimeWait(now Time) {
	c.state = TimeWait
	for i := range c.timers {
		c.disarm(timerID(i))
	}
	c.arm(tTimeWait, now+c.cfg.TimeWait)
}
