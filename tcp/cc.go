package tcp

import (
	"math"
	"time"
)

// AckSample describes one acknowledgment to a congestion controller.
type AckSample struct {
	Now                    Time
	Acked                  int // cumulatively acknowledged
	Delivered              int // newly acknowledged or selectively acknowledged
	Lost                   int
	PriorFlight, Flight    int
	RTT, MinRTT, SRTT      time.Duration // RTT is 0 when no sample was taken
	Rate                   float64       // delivery rate, bytes per second
	AppLimited, RoundStart bool
	CwndLimited            bool
	InRecovery             bool // any loss recovery
	Recovering             bool // fast recovery or an ECN echo: the window must not grow
	TotalDelivered         int64
}

// Congestion is a pluggable congestion controller. All windows are in bytes.
type Congestion interface {
	Name() string
	Init(mss, cwnd int)
	SetMSS(mss int)
	OnAck(AckSample)
	OnLoss(now Time, flight int)            // first loss or ECN mark of a window
	OnRTO(now Time, flight int, first bool) // first is false on backed-off repeats
	OnExitRecovery(now Time)
	Cwnd() int
	SetCwnd(int)
	Ssthresh() int
	PacingRate() float64 // bytes per second, 0 for none
	UsesPRR() bool
}

const infinite = 1 << 30

// window holds the state shared by the window-based controllers.
type window struct {
	mss, cwnd, ssthresh int
	credit              int
}

func (w *window) Init(mss, cwnd int) { w.mss, w.cwnd, w.ssthresh = mss, cwnd, infinite }
func (w *window) SetMSS(mss int) {
	w.cwnd = max(w.cwnd, mss)
	w.mss = mss
}
func (w *window) Cwnd() int           { return w.cwnd }
func (w *window) SetCwnd(n int)       { w.cwnd = max(n, w.mss) }
func (w *window) Ssthresh() int       { return w.ssthresh }
func (w *window) PacingRate() float64 { return 0 }
func (w *window) UsesPRR() bool       { return true }
func (w *window) OnExitRecovery(Time) {}
func (w *window) inSlowStart() bool   { return w.cwnd < w.ssthresh }
func (w *window) slowStart(n int) int { // returns bytes left after ssthresh
	g := min(n, w.ssthresh-w.cwnd)
	w.cwnd += g
	return n - g
}

// additive grows the window by one MSS per window acknowledged.
func (w *window) additive(n int) {
	w.credit += n
	for w.credit >= w.cwnd {
		w.credit -= w.cwnd
		w.cwnd += w.mss
	}
}

// Reno is RFC 5681 with appropriate byte counting.
type Reno struct{ window }

// NewReno returns a Reno controller.
func NewReno() Congestion { return &Reno{} }

// Name implements Congestion.
func (r *Reno) Name() string { return "reno" }

// OnAck implements Congestion.
func (r *Reno) OnAck(a AckSample) {
	if a.Recovering || !a.CwndLimited {
		return
	}
	n := a.Acked
	if r.inSlowStart() {
		n = r.slowStart(n)
	}
	if n > 0 && !r.inSlowStart() {
		r.additive(n)
	}
}

// OnLoss implements Congestion.
func (r *Reno) OnLoss(_ Time, flight int) {
	r.ssthresh = max(flight/2, 2*r.mss)
	r.credit = 0
}

// OnRTO implements Congestion.
func (r *Reno) OnRTO(now Time, flight int, first bool) {
	if first {
		r.OnLoss(now, flight)
	}
	r.cwnd = r.mss
}

// Cubic is RFC 9438.
type Cubic struct {
	window
	wMax, k, epochCwnd float64 // segments, seconds
	wEst               float64
	epoch              Time
	hasEpoch           bool
}

const (
	cubicC    = 0.4
	cubicBeta = 0.7
)

// NewCubic returns a CUBIC controller.
func NewCubic() Congestion { return &Cubic{} }

// Name implements Congestion.
func (c *Cubic) Name() string { return "cubic" }

// CubicWindow is W_cubic(t) in segments (RFC 9438 equation 1).
func CubicWindow(t, k, wMax float64) float64 { return cubicC*math.Pow(t-k, 3) + wMax }

// OnAck implements Congestion.
func (c *Cubic) OnAck(a AckSample) {
	if a.Recovering || !a.CwndLimited {
		if !a.CwndLimited && !a.Recovering {
			c.hasEpoch = false // do not grow through idle periods
		}
		return
	}
	n := a.Acked
	if c.inSlowStart() {
		n = c.slowStart(n)
	}
	if n == 0 || c.inSlowStart() {
		return
	}
	w := float64(c.cwnd) / float64(c.mss)
	if !c.hasEpoch {
		c.hasEpoch = true
		c.epoch = a.Now
		c.epochCwnd = w
		c.wEst = w
		if c.wMax < w {
			c.wMax = w
		}
		c.k = math.Cbrt((c.wMax - w) / cubicC)
	}
	t := (a.Now - c.epoch).Seconds()
	target := CubicWindow(t+a.SRTT.Seconds(), c.k, c.wMax)
	target = min(max(target, w), 1.5*w)
	seg := float64(n) / float64(c.mss)
	// Reno-friendly region (RFC 9438 section 4.3).
	alpha := 3 * (1 - cubicBeta) / (1 + cubicBeta)
	if c.wEst >= c.wMax {
		alpha = 1
	}
	c.wEst += alpha * seg / w
	if CubicWindow(t, c.k, c.wMax) < c.wEst {
		c.cwnd = max(c.cwnd, int(c.wEst*float64(c.mss)))
		return
	}
	c.cwnd += int((target - w) / w * float64(n))
}

// OnLoss implements Congestion.
func (c *Cubic) OnLoss(_ Time, flight int) {
	w := float64(c.cwnd) / float64(c.mss)
	if w < c.wMax { // fast convergence
		c.wMax = w * (1 + cubicBeta) / 2
	} else {
		c.wMax = w
	}
	c.ssthresh = max(int(float64(flight)*cubicBeta), 2*c.mss)
	c.hasEpoch = false
}

// OnRTO implements Congestion.
func (c *Cubic) OnRTO(now Time, flight int, first bool) {
	if first {
		c.OnLoss(now, flight)
	}
	c.cwnd = c.mss
	c.hasEpoch = false
}

// Vegas is the delay-based controller of Brakmo and Peterson.
type Vegas struct {
	window
	base, minRTT time.Duration
	samples      int
	even         bool
}

const vegasAlpha, vegasBeta, vegasGamma = 2, 4, 1

// NewVegas returns a Vegas controller.
func NewVegas() Congestion { return &Vegas{} }

// Name implements Congestion.
func (v *Vegas) Name() string { return "vegas" }

// OnAck implements Congestion.
func (v *Vegas) OnAck(a AckSample) {
	if a.RTT > 0 {
		if v.base == 0 || a.RTT < v.base {
			v.base = a.RTT
		}
		if v.minRTT == 0 || a.RTT < v.minRTT {
			v.minRTT = a.RTT
		}
		v.samples++
	}
	if a.Recovering {
		return
	}
	if !a.RoundStart {
		if v.inSlowStart() && v.even && a.CwndLimited {
			v.slowStart(a.Acked)
		}
		return
	}
	if v.samples < 2 {
		v.minRTT, v.samples = 0, 0
		return
	}
	// Segments queued in the network: cwnd * (rtt - base) / rtt.
	w := float64(v.cwnd) / float64(v.mss)
	diff := w * float64(v.minRTT-v.base) / float64(v.minRTT)
	switch {
	case v.inSlowStart():
		v.even = !v.even
		if diff > vegasGamma {
			v.cwnd = max(min(v.cwnd, int(w*float64(v.base)/float64(v.minRTT))*v.mss+v.mss), 2*v.mss)
			v.ssthresh = min(v.ssthresh, v.cwnd-1)
		}
	case diff > vegasBeta:
		v.cwnd = max(v.cwnd-v.mss, 2*v.mss)
	case diff < vegasAlpha && a.CwndLimited:
		v.cwnd += v.mss
	}
	v.minRTT, v.samples = 0, 0
}

// OnLoss implements Congestion.
func (v *Vegas) OnLoss(_ Time, flight int) { v.ssthresh = max(flight/2, 2*v.mss) }

// OnRTO implements Congestion.
func (v *Vegas) OnRTO(now Time, flight int, first bool) {
	if first {
		v.OnLoss(now, flight)
	}
	v.cwnd = v.mss
}

// ControllerByName returns a constructor, or nil for an unknown name.
func ControllerByName(name string) func() Congestion {
	return map[string]func() Congestion{"reno": NewReno, "cubic": NewCubic, "bbr": NewBBR, "vegas": NewVegas}[name]
}
