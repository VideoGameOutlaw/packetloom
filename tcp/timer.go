package tcp

import (
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// expire runs every timer due at now.
func (c *Conn) expire(now Time) {
	due := func(id timerID) bool {
		if t := c.timers[id]; t != 0 && t <= now && c.state != Closed {
			c.disarm(id)
			return true
		}
		return false
	}
	if due(tTimeWait) {
		c.kill(nil)
		return
	}
	if due(tDelAck) {
		c.ackNow = true
	}
	if due(tReo) && len(c.queue) > 0 {
		prior := c.pipe()
		if lost := c.rackDetect(now); lost > 0 && c.ca == caOpen {
			c.enterRecovery(now, prior)
		}
	}
	if due(tPTO) {
		c.onPTO(now)
	}
	if due(tRTO) {
		c.onRTO(now)
	}
	if due(tPersist) {
		c.onPersist(now)
	}
	if due(tKeep) {
		c.onKeep(now)
	}
	due(tPace) // flush follows
}

// armPTO schedules a tail loss probe (RFC 8985 section 7.2).
func (c *Conn) armPTO(now Time) {
	if c.cfg.NoTLP || !c.sackOK || c.state < Established || c.ca != caOpen || c.srtt == 0 || c.tlpActive || len(c.queue) == 0 {
		return
	}
	for i := range c.queue {
		if c.queue[i].sacked {
			return
		}
	}
	pto := 2 * c.srtt
	if len(c.queue) == 1 {
		pto += 200 * time.Millisecond // the peer's worst delayed ACK
	} else {
		pto += 2 * time.Millisecond
	}
	at := now + pto
	if t := c.timers[tRTO]; t != 0 {
		at = min(at, t)
	}
	c.arm(tPTO, at)
}

func (c *Conn) onPTO(now Time) {
	if len(c.queue) == 0 || c.tlpActive || c.ca != caOpen {
		return
	}
	c.Stats.TLPs++
	before := c.nxt
	if c.Unsent() > 0 && int32(c.una+c.sndWnd-c.nxt) >= int32(min(c.Unsent(), c.maxPayload())) {
		n := min(c.Unsent(), c.maxPayload())
		c.queue = append(c.queue, sentSeg{seq: c.nxt, end: c.nxt + uint32(n)})
		c.nxt += uint32(n)
		c.transmit(now, len(c.queue)-1)
	} else {
		c.transmit(now, len(c.queue)-1)
	}
	c.tlpActive, c.tlpRetrans, c.tlpEnd = true, c.nxt == before, c.nxt
	c.disarm(tPTO)
	c.arm(tRTO, now+c.backedRTO())
}

func (c *Conn) onRTO(now Time) {
	if len(c.queue) == 0 {
		return
	}
	c.Stats.RTOs++
	if c.retries++; c.retries > c.cfg.MaxRetries {
		c.kill(ErrTimeout)
		return
	}
	c.backoff++
	c.disarm(tPTO)
	c.disarm(tReo)
	c.tlpActive = false
	if c.state < Established {
		c.transmit(now, 0)
		c.arm(tRTO, now+c.backedRTO())
		return
	}
	prior := c.pipe()
	// RFC 6675 reneging: if the first segment was SACKed yet never
	// acknowledged, the receiver discarded its queue.
	if c.queue[0].sacked {
		for i := range c.queue {
			c.queue[i].sacked = false
		}
	}
	for i := range c.queue {
		if !c.queue[i].sacked {
			c.queue[i].lost = true
		}
	}
	if c.ca != caLoss || !lt(c.una, c.recover) {
		c.cc.OnRTO(now, prior, c.retries == 1)
	}
	c.ca = caLoss
	c.recover = c.nxt
	c.dupAcks = 0
	c.cwrOut = c.ecnOK
	c.pacingNext = now
	c.cwndLimited = true
	c.transmit(now, 0)
	c.arm(tRTO, now+c.backedRTO())
}

// probe sends an empty segment just left of the window, which obliges the
// peer to answer with an ACK carrying its current window.
func (c *Conn) probe(now Time) {
	c.Stats.ProbesSent++
	c.emit(now, wire.TCP{Seq: c.una - 1, Flags: wire.ACK})
}

func (c *Conn) armPersist(now Time) {
	if c.timers[tPersist] == 0 {
		c.arm(tPersist, now+min(c.rto<<min(c.persistBackoff, 16), c.cfg.MaxRTO))
	}
}

func (c *Conn) onPersist(now Time) {
	if len(c.queue) > 0 || c.Unsent() == 0 {
		return
	}
	// Sender SWS avoidance override (RFC 9293 section 3.8.6.2.1): send what
	// fits rather than wait for ever for a larger window.
	if wnd := int(int32(c.una + c.sndWnd - c.nxt)); wnd > 0 {
		n := min(wnd, c.Unsent(), c.maxPayload())
		c.queue = append(c.queue, sentSeg{seq: c.nxt, end: c.nxt + uint32(n)})
		c.nxt += uint32(n)
		c.transmit(now, len(c.queue)-1)
		return
	}
	c.probe(now)
	c.persistBackoff++
	c.armPersist(now)
}

func (c *Conn) onKeep(now Time) {
	switch c.state {
	case Established, CloseWait, FinWait2:
	default:
		return
	}
	idle := now - c.lastRcv
	if idle < c.cfg.KeepAlive && c.keepProbes == 0 {
		c.arm(tKeep, c.lastRcv+c.cfg.KeepAlive)
		return
	}
	if c.keepProbes >= c.cfg.KeepCount {
		c.Abort(now)
		c.err = ErrTimeout
		return
	}
	c.keepProbes++
	c.probe(now)
	c.arm(tKeep, now+c.cfg.KeepInterval)
}
