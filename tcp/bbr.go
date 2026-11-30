package tcp

import "time"

// BBR is a model-based controller in the style of BBRv1 with a loss-bounded
// startup: it paces at the estimated bottleneck bandwidth and caps data in
// flight at a multiple of the estimated bandwidth-delay product.
type BBR struct {
	mss, cwnd, initial int
	mode               bbrMode
	bw                 [10]float64 // max filter over ten rounds
	round              int
	minRTT             time.Duration
	minRTTAt           Time
	fullBW             float64
	fullCount          int
	lossRounds         int
	roundLost          int
	roundDelivered     int
	full               bool
	cycle              int
	cycleAt            Time
	probeDone          Time
	pacingGain         float64
	cwndGain           float64
	seed               int
	prior              int
}

type bbrMode uint8

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const bbrHigh = 2.885 // 2/ln 2

var bbrCycle = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// NewBBR returns a BBR-style controller.
func NewBBR() Congestion { return &BBR{} }

// Name implements Congestion.
func (b *BBR) Name() string { return "bbr" }

// Init implements Congestion.
func (b *BBR) Init(mss, cwnd int) {
	b.mss, b.cwnd, b.initial = mss, cwnd, cwnd
	b.pacingGain, b.cwndGain = bbrHigh, bbrHigh
}

// SetMSS implements Congestion.
func (b *BBR) SetMSS(m int) { b.mss = m }

// Mode names the current phase.
func (b *BBR) Mode() string {
	return [...]string{"startup", "drain", "probe-bw", "probe-rtt"}[b.mode]
}

// Bandwidth is the filtered bottleneck estimate in bytes per second.
func (b *BBR) Bandwidth() float64 {
	m := 0.0
	for _, v := range b.bw {
		m = max(m, v)
	}
	return m
}

func (b *BBR) bdp(gain float64) int {
	bw := b.Bandwidth()
	if bw == 0 || b.minRTT == 0 {
		return b.initial
	}
	return int(gain * bw * b.minRTT.Seconds())
}

// OnAck implements Congestion.
func (b *BBR) OnAck(a AckSample) {
	if a.RoundStart {
		b.round++
		b.bw[b.round%len(b.bw)] = 0
		if b.roundLost*50 > b.roundDelivered+b.roundLost { // more than 2% lost
			b.lossRounds++
		} else {
			b.lossRounds = 0
		}
		b.roundLost, b.roundDelivered = 0, 0
	}
	b.roundLost += a.Lost
	b.roundDelivered += a.Delivered
	if a.Rate > 0 && (!a.AppLimited || a.Rate > b.Bandwidth()) {
		slot := &b.bw[b.round%len(b.bw)]
		*slot = max(*slot, a.Rate)
	}
	expired := b.minRTTAt != 0 && a.Now-b.minRTTAt > 10*time.Second
	if a.RTT > 0 && (b.minRTT == 0 || a.RTT <= b.minRTT || expired) {
		b.minRTT, b.minRTTAt = a.RTT, a.Now
	}
	b.advance(a, expired)

	target := b.bdp(b.cwndGain)
	if b.mode == bbrProbeRTT {
		b.cwnd = min(b.cwnd, b.probeRTTCwnd())
		return
	}
	target += 3 * b.mss
	if b.full {
		b.cwnd = min(b.cwnd+a.Delivered, target)
	} else if b.cwnd < target || a.TotalDelivered < int64(b.initial) {
		b.cwnd += a.Delivered
	}
	b.cwnd = max(b.cwnd, 4*b.mss)
}

func (b *BBR) probeRTTCwnd() int { return max(4*b.mss, b.bdp(0.5)) }

func (b *BBR) advance(a AckSample, expired bool) {
	if b.mode == bbrStartup && a.RoundStart && !a.AppLimited {
		if bw := b.Bandwidth(); bw >= b.fullBW*1.25 {
			b.fullBW, b.fullCount = bw, 0
		} else if b.fullCount++; b.fullCount >= 3 {
			b.full = true
		}
		if b.lossRounds >= 2 {
			b.full = true
		}
		if b.full {
			b.mode, b.pacingGain, b.cwndGain = bbrDrain, 1/bbrHigh, bbrHigh
		}
	}
	if b.mode == bbrDrain && a.Flight <= b.bdp(1) {
		b.enterProbeBW(a.Now)
	}
	if b.mode == bbrProbeBW {
		el := a.Now - b.cycleAt
		next := el > b.minRTT
		switch b.cycle {
		case 0:
			next = next && (a.Lost > 0 || a.PriorFlight >= b.bdp(1.25))
		case 1:
			next = next || a.PriorFlight <= b.bdp(1)
		}
		if next {
			b.cycle = (b.cycle + 1) % 8
			b.cycleAt = a.Now
			b.pacingGain = bbrCycle[b.cycle]
		}
	}
	if expired && b.mode != bbrProbeRTT {
		b.prior = b.cwnd
		b.mode, b.pacingGain, b.cwndGain = bbrProbeRTT, 1, 1
		b.probeDone = 0
	}
	if b.mode == bbrProbeRTT {
		if b.probeDone == 0 && a.Flight <= b.probeRTTCwnd() {
			b.probeDone = a.Now + max(200*time.Millisecond, a.SRTT)
		} else if b.probeDone != 0 && a.Now >= b.probeDone {
			b.minRTTAt = a.Now
			b.cwnd = max(b.cwnd, b.prior)
			if b.full {
				b.enterProbeBW(a.Now)
			} else {
				b.mode, b.pacingGain, b.cwndGain = bbrStartup, bbrHigh, bbrHigh
			}
		}
	}
}

func (b *BBR) enterProbeBW(now Time) {
	b.mode, b.cwndGain = bbrProbeBW, 2
	b.seed = (b.seed*5 + 3) % 7
	b.cycle = 2 + b.seed%6 // any phase but the draining one
	b.cycleAt = now
	b.pacingGain = bbrCycle[b.cycle]
}

// OnLoss implements Congestion. Loss is not itself a signal after startup.
func (b *BBR) OnLoss(Time, int) {}

// OnRTO implements Congestion.
func (b *BBR) OnRTO(Time, int, bool) { b.cwnd = max(4*b.mss, b.bdp(1)/2) }

// OnExitRecovery implements Congestion.
func (b *BBR) OnExitRecovery(Time) {}

// Cwnd implements Congestion.
func (b *BBR) Cwnd() int { return b.cwnd }

// SetCwnd implements Congestion.
func (b *BBR) SetCwnd(n int) { b.cwnd = max(n, 4*b.mss) }

// Ssthresh implements Congestion.
func (b *BBR) Ssthresh() int { return b.cwnd }

// PacingRate implements Congestion.
func (b *BBR) PacingRate() float64 {
	if b.minRTT == 0 || b.Bandwidth() == 0 {
		return 0
	}
	return b.pacingGain * b.Bandwidth()
}

// UsesPRR implements Congestion.
func (b *BBR) UsesPRR() bool { return false }
