package tcp

import (
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// rackState holds the RFC 8985 variables.
type rackState struct {
	xmit      Time
	end       uint32
	rtt       time.Duration
	fack      uint32
	haveFack  bool
	reordered bool
	mult      int
	dsackEnd  uint32
	dsackSeen bool
	persist   int
	valid     bool
}

func (c *Conn) sampleRTT(now Time, r time.Duration) {
	if r <= 0 {
		r = time.Microsecond
	}
	if c.minRTT == 0 || r <= c.minRTT || now-c.minRTTAt > 10*time.Second {
		c.minRTT, c.minRTTAt = r, now
	}
	if c.srtt == 0 {
		c.srtt, c.rttvar = r, r/2
	} else {
		d := c.srtt - r
		if d < 0 {
			d = -d
		}
		c.rttvar = (3*c.rttvar + d) / 4
		c.srtt = (7*c.srtt + r) / 8
	}
	// RFC 6298 clamps the sum; clamping the variance term instead, as Linux
	// does, keeps the timer clear of a growing queue on long paths.
	c.rto = min(c.srtt+max(4*c.rttvar, c.cfg.MinRTO), c.cfg.MaxRTO)
}

func (c *Conn) backedRTO() time.Duration {
	return min(c.rto<<min(c.backoff, 16), c.cfg.MaxRTO)
}

// sentAfter orders transmissions by time, then sequence.
func sentAfter(t1 Time, s1 uint32, t2 Time, s2 uint32) bool {
	return t1 > t2 || t1 == t2 && lt(s2, s1)
}

// processAck handles the acknowledgment, SACK, ECN and window fields.
func (c *Conn) processAck(now Time, s *wire.TCP) {
	priorUna, priorPipe := c.una, c.pipe()
	dsack := c.checkDSACK(s)
	var (
		acked, newlyAcked   int
		rtt                 time.Duration
		newest              sentSeg
		haveNewest          bool
		rtoProgress, resent bool
	)
	credit := func(q *sentSeg) {
		newlyAcked += q.len()
		if q.sends == 1 {
			rtt = now - q.sentAt
		} else {
			resent = true
		}
		if !haveNewest || sentAfter(q.sentAt, q.end, newest.sentAt, newest.end) {
			newest, haveNewest = *q, true
		}
		c.rackUpdate(now, q, s)
	}

	if lt(c.una, s.Ack) && leq(s.Ack, c.nxt) {
		acked = int(s.Ack - c.una)
		for len(c.queue) > 0 && lt(c.queue[0].seq, s.Ack) {
			q := &c.queue[0]
			if lt(s.Ack, q.end) { // partial
				part := *q
				part.end, part.fin = s.Ack, false
				if !part.sacked {
					credit(&part)
				}
				q.seq = s.Ack
				q.syn = false
				break
			}
			if !q.sacked {
				credit(q)
			}
			c.queue = c.queue[1:]
		}
		c.una = s.Ack
		if d := int(c.una - c.bufSeq); d > 0 {
			d = min(d, len(c.sndBuf))
			c.sndBuf = c.sndBuf[d:]
			c.bufSeq += uint32(d)
		}
		rtoProgress = true
	}
	for _, r := range s.Opt.SACK {
		if !c.sackOK || !lt(r.Start, r.End) || lt(r.Start, c.una) || lt(c.nxt, r.End) {
			continue
		}
		for i := range c.queue {
			q := &c.queue[i]
			if leq(r.Start, q.seq) && leq(q.end, r.End) && !q.sacked {
				credit(q)
				q.sacked, q.lost = true, false
			}
		}
	}
	c.delivered += int64(newlyAcked)
	if newlyAcked > 0 {
		c.deliveredAt = now
	}

	// Duplicate ACK (RFC 5681 section 2), used without SACK.
	if acked == 0 && len(s.Payload) == 0 && len(c.queue) > 0 && s.Ack == c.una && s.Flags&(wire.SYN|wire.FIN) == 0 &&
		uint32(s.Wnd)<<c.sndScale == c.sndWnd {
		c.dupAcks++
		c.Stats.DupAcks++
	} else if acked > 0 {
		c.dupAcks = 0
	}

	// Window update (RFC 9293 section 3.10.7.4). An ACK that advances always
	// counts: a retransmission can carry the newest ACK on an old sequence
	// number, and keeping the old window would overrun the peer.
	if leq(c.una, s.Ack) && (acked > 0 || lt(c.wl1, s.Seq) || c.wl1 == s.Seq && leq(c.wl2, s.Ack)) {
		c.sndWnd = uint32(s.Wnd) << c.sndScale
		c.maxWnd = max(c.maxWnd, c.sndWnd)
		c.wl1, c.wl2 = s.Seq, s.Ack
		if c.sndWnd > 0 {
			c.disarm(tPersist)
			c.persistBackoff = 0
		} else {
			c.retries = 0 // the peer is alive and merely closed its window
		}
	}

	if resent {
		rtt = 0 // segments behind the repaired hole arrived long ago
	}
	if rtt > 0 {
		c.sampleRTT(now, rtt)
	} else if acked > 0 && c.tsOK && s.Opt.HasTS && s.Opt.TSecr != 0 {
		// Karn's problem does not arise with timestamps (RFC 7323 section 4).
		if d := c.tsNow(now) - s.Opt.TSecr; int32(d) >= 0 && d < 1<<20 {
			c.sampleRTT(now, time.Duration(d)*time.Millisecond+500*time.Microsecond)
		}
	}
	if rtoProgress {
		c.backoff, c.retries = 0, 0
	}

	c.tlpOnAck(now, s, acked, dsack)
	lostBytes := 0
	if len(c.queue) > 0 {
		if c.sackOK {
			lostBytes = c.rackDetect(now)
		} else {
			lostBytes = c.newRenoDetect(acked)
		}
	} else {
		c.disarm(tReo)
	}

	// ECN echo: one reduction per window of data.
	echo := c.ecnOK && s.Has(wire.ECE) && s.Flags&wire.SYN == 0
	if echo && c.ca == caOpen && lt(c.ecnRecover, c.una) {
		c.cc.OnLoss(now, priorPipe)
		c.cc.SetCwnd(c.cc.Ssthresh())
		c.ecnRecover = c.nxt
		c.cwrOut = true
		c.Stats.ECNReductions++
	}

	c.recoveryOnAck(now, priorPipe, newlyAcked, lostBytes, lt(priorUna, c.una))

	if newlyAcked > 0 {
		c.congestionSample(now, newest, haveNewest, newlyAcked, acked, lostBytes, priorPipe, rtt, echo)
	}

	// Retransmission timer (RFC 6298 section 5).
	if len(c.queue) == 0 {
		c.disarm(tRTO)
		c.disarm(tPTO)
	} else if rtoProgress {
		// Without SACK only the first partial ACK restarts the timer, so that
		// many holes end in a timeout rather than one repair per round trip
		// (the Impatient variant of RFC 6582).
		if c.sackOK || c.ca != caRecovery || c.partials == 0 {
			c.arm(tRTO, now+c.backedRTO())
		}
		c.partials++
		c.armPTO(now)
	} else if newlyAcked > 0 {
		c.armPTO(now)
	}

	// Our FIN acknowledged.
	if c.finSent && c.una == c.nxt {
		switch c.state {
		case FinWait1:
			c.state = FinWait2
		case Closing:
			c.enterTimeWait(now)
		case LastAck:
			c.kill(nil)
		}
	}
}

func (c *Conn) congestionSample(now Time, newest sentSeg, have bool, newly, acked, lost, prior int, rtt time.Duration, echo bool) {
	a := AckSample{Now: now, Acked: acked, Delivered: newly, Lost: lost, PriorFlight: prior, Flight: c.pipe(), RTT: rtt, MinRTT: c.minRTT,
		SRTT: c.srtt, CwndLimited: c.cwndLimited, InRecovery: c.ca != caOpen, Recovering: c.ca == caRecovery || echo}
	if have {
		a.AppLimited = newest.isAppLimited
		snd, ack := newest.sentAt-newest.firstSentAt, now-newest.deliveredAt
		c.firstSentAt = newest.sentAt
		if iv := max(snd, ack); iv > 0 && iv >= c.minRTT {
			// Shorter intervals come from ACK compression and overstate the rate.
			a.Rate = float64(c.delivered-newest.delivered) / iv.Seconds()
		}
		if newest.delivered >= c.nextRound {
			c.nextRound = c.delivered
			a.RoundStart = true
		}
	}
	a.TotalDelivered = c.delivered
	c.cwndLimited = false
	c.cc.OnAck(a)
}

// checkDSACK recognises a duplicate report in the first SACK block (RFC 2883)
// and widens the RACK reordering window (RFC 8985 section 6.2 step 4).
func (c *Conn) checkDSACK(s *wire.TCP) *wire.Range {
	b := s.Opt.SACK
	if !c.sackOK || len(b) == 0 || !lt(b[0].Start, b[0].End) {
		return nil
	}
	old := lt(b[0].Start, s.Ack)
	inside := len(b) > 1 && leq(b[1].Start, b[0].Start) && leq(b[0].End, b[1].End)
	if !old && !inside {
		return nil
	}
	c.Stats.DSACKs++
	r := &c.rack
	if !r.dsackSeen || !lt(s.Ack, r.dsackEnd) {
		r.dsackSeen, r.dsackEnd = true, c.nxt
		r.mult = min(r.mult+1, 8)
		r.persist = 16
	}
	return &b[0]
}

// rackUpdate is RFC 8985 section 6.2 steps 1 to 3.
func (c *Conn) rackUpdate(now Time, q *sentSeg, s *wire.TCP) {
	r := &c.rack
	rtt := now - q.sentAt
	if q.sends > 1 {
		// An ACK for an out-of-order segment echoes an older timestamp, so the
		// echo only disambiguates cumulatively acknowledged data.
		if c.tsOK && s.Opt.HasTS && leq(q.end, s.Ack) && lt(s.Opt.TSecr, c.tsNow(q.sentAt)) {
			return
		}
		if rtt < c.minRTT {
			return
		}
	}
	if !r.haveFack || lt(r.fack, q.end) {
		r.fack, r.haveFack = q.end, true
	} else if q.sends == 1 && lt(q.end, r.fack) {
		r.reordered = true
	}
	if !r.valid || sentAfter(q.sentAt, q.end, r.xmit, r.end) {
		r.valid, r.xmit, r.end, r.rtt = true, q.sentAt, q.end, rtt
	}
}

func (c *Conn) reoWindow() time.Duration {
	if !c.rack.reordered {
		if c.ca != caOpen {
			return 0
		}
		n := 0
		for i := range c.queue {
			if c.queue[i].sacked {
				n++
			}
		}
		if n >= 3 {
			return 0
		}
	}
	return min(time.Duration(c.rack.mult+1)*c.minRTT/4, c.srtt)
}

// rackDetect marks segments lost by transmission time (RFC 8985 section 6.2
// step 5) and returns the number of newly lost bytes.
func (c *Conn) rackDetect(now Time) int {
	r := &c.rack
	c.disarm(tReo)
	if !r.valid {
		return 0
	}
	wnd := c.reoWindow()
	lost := 0
	var wait time.Duration
	for i := range c.queue {
		q := &c.queue[i]
		if q.sacked || q.lost || q.sends == 0 || !sentAfter(r.xmit, r.end, q.sentAt, q.end) {
			continue
		}
		rem := q.sentAt + r.rtt + wnd - now
		if rem <= 0 {
			q.lost = true
			lost += q.len()
		} else {
			wait = max(wait, rem)
		}
	}
	if wait > 0 {
		c.arm(tReo, now+wait)
	}
	return lost
}

// newRenoDetect is the RFC 6582 fallback when SACK is off.
func (c *Conn) newRenoDetect(acked int) int {
	q := &c.queue[0]
	if q.lost {
		return 0
	}
	if c.ca == caOpen && c.dupAcks == 3 || c.ca == caRecovery && acked > 0 && lt(c.una, c.recover) {
		q.lost = true
		c.force = true // RFC 6582: resend at once, whatever the window says
		return q.len()
	}
	return 0
}

// recoveryOnAck enters, advances and leaves loss recovery, with proportional
// rate reduction (RFC 9937) sizing the window meanwhile.
func (c *Conn) recoveryOnAck(now Time, priorPipe, newly, lost int, advanced bool) {
	if c.ca != caOpen && !lt(c.una, c.recover) {
		if c.ca == caRecovery && c.cc.UsesPRR() {
			c.cc.SetCwnd(c.cc.Ssthresh())
		}
		if c.ca == caRecovery {
			c.cc.OnExitRecovery(now)
		}
		c.ca = caOpen
		c.dupAcks = 0
		if c.rack.persist > 0 {
			if c.rack.persist--; c.rack.persist == 0 {
				c.rack.mult = 0
			}
		}
	}
	if c.ca == caOpen && lost > 0 {
		c.enterRecovery(now, priorPipe)
	}
	if c.ca != caRecovery || newly == 0 && c.sackOK {
		return
	}
	if !c.sackOK && newly == 0 && c.dupAcks > 0 {
		newly = c.effMSS() // each duplicate ACK means one segment left
	}
	mss := c.effMSS()
	pipe := c.pipe()
	if !c.sackOK {
		pipe = max(0, pipe-c.dupAcks*mss)
	}
	c.prrDelivered += newly
	var n int
	if pipe > c.prrSsthresh {
		n = (c.prrDelivered*c.prrSsthresh+c.prrFS-1)/c.prrFS - c.prrOut
	} else {
		limit := c.prrDelivered - c.prrOut
		if advanced && lost == 0 {
			limit = max(limit, newly) + mss
		}
		n = min(c.prrSsthresh-pipe, limit)
	}
	if c.prrOut == 0 {
		n = max(n, mss)
	}
	c.prrCwnd = c.pipe() + max(n, 0)
}

func (c *Conn) enterRecovery(now Time, priorPipe int) {
	c.Stats.FastRecoveries++
	c.ca = caRecovery
	c.recover = c.nxt
	c.cc.OnLoss(now, priorPipe)
	c.prrDelivered, c.prrOut, c.partials = 0, 0, 0
	c.prrFS = max(priorPipe, c.effMSS())
	c.prrSsthresh = c.cc.Ssthresh()
	c.prrCwnd = c.pipe() + c.effMSS()
	c.cwrOut = c.ecnOK
	c.disarm(tPTO)
}

// tlpOnAck is RFC 8985 section 7.4.
func (c *Conn) tlpOnAck(now Time, s *wire.TCP, acked int, dsack *wire.Range) {
	if !c.tlpActive || lt(s.Ack, c.tlpEnd) {
		return
	}
	switch {
	case !c.tlpRetrans, dsack != nil && dsack.End == c.tlpEnd:
		c.tlpActive = false
	case lt(c.tlpEnd, s.Ack):
		c.tlpActive = false
		if c.ca == caOpen { // the probe repaired a loss nobody else noticed
			c.cc.OnLoss(now, c.pipe()+acked)
			c.cc.SetCwnd(c.cc.Ssthresh())
		}
	case acked == 0 && len(s.Payload) == 0:
		c.tlpActive = false
	}
}
