// Package lab runs the demonstration scenarios and renders them as one
// self-contained web page.
package lab

import (
	"bytes"
	"compress/flate"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/packetloom/pcap"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

const snap = 110 // bytes of each frame kept: enough for every header

// Series is one plotted line. Points are sampled on a fixed grid; NaN means
// no value yet.
type Series struct {
	Name  string    `json:"name"`
	Panel int       `json:"panel"`
	Color int       `json:"color"`
	Dash  bool      `json:"dash,omitempty"`
	V     []float64 `json:"v"`
}

// Panel is one chart.
type Panel struct {
	Title string `json:"title"`
	Unit  string `json:"unit"`
}

// Fact is a measured result shown beside the scenario.
type Fact struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Unit  string `json:"unit"`
}

// Run is one variant of a scenario, fully recorded.
type Run struct {
	Name     string   `json:"name"`
	Topology string   `json:"topology"`
	Duration float64  `json:"duration"` // seconds
	Focus    float64  `json:"focus"`    // where the scrubber starts
	Span     float64  `json:"span"`     // initial width of the loom, seconds
	Lanes    []string `json:"lanes"`
	Flows    []string `json:"flows"`
	Panels   []Panel  `json:"panels"`
	Step     float64  `json:"step"`
	Series   []Series `json:"series"`
	Facts    []Fact   `json:"facts"`
	Count    int      `json:"count"`
	Data     string   `json:"data"` // deflated packet records, base64

	records []sim.Record
	names   []string
	flow    func([]byte) int
}

// Scenario is a demonstration.
type Scenario struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Text  string `json:"text"`
	Runs  []*Run `json:"runs"`
}

// sample evaluates a function on the run's grid.
func (r *Run) sample(n *sim.Net, name string, panel, color int, dash bool, f func() float64) {
	steps := int(r.Duration/r.Step) + 1
	v := make([]float64, steps)
	for i := range v {
		at := time.Duration(float64(i) * r.Step * 1e9)
		n.At(at, func() { v[i] = f() })
	}
	r.Series = append(r.Series, Series{name, panel, color, dash, v})
}

// record keeps every frame that crosses a link.
func (r *Run) record(n *sim.Net) {
	r.names = n.Names
	n.Trace = func(x sim.Record) {
		if x.Sent.Seconds() > r.Duration {
			return
		}
		r.records = append(r.records, x)
	}
}

func (r *Run) fact(label string, unit string, format string, v ...any) {
	r.Facts = append(r.Facts, Fact{label, fmt.Sprintf(format, v...), unit})
}

// pack serialises records in columns, which deflate well: for each record
// sent, transmitted and arrival times in microseconds (first delta coded),
// the two lanes, fate, flow, wire length and header length; then all headers.
func (r *Run) pack() {
	lane := map[string]int{}
	for i, l := range r.Lanes {
		lane[l] = i
	}
	var cols [9][]byte
	var heads bytes.Buffer
	prev := uint32(0)
	le := binary.LittleEndian
	for _, x := range r.records {
		a, ok1 := lane[r.names[x.From]]
		b, ok2 := lane[r.names[x.To]]
		if !ok1 || !ok2 {
			continue
		}
		us := func(t sim.Time) uint32 { return uint32(t / time.Microsecond) }
		fate := byte(x.Fate)
		if x.CE {
			fate |= 0x80
		}
		h := headerLen(x.Frame)
		cols[0] = le.AppendUint32(cols[0], us(x.Sent)-prev)
		prev = us(x.Sent)
		cols[1] = le.AppendUint32(cols[1], us(x.Out)-us(x.Sent))
		cols[2] = le.AppendUint32(cols[2], us(x.Arrive)-us(x.Out))
		cols[3] = append(cols[3], byte(a))
		cols[4] = append(cols[4], byte(b))
		cols[5] = append(cols[5], fate)
		cols[6] = append(cols[6], byte(r.flow(x.Frame)))
		cols[7] = le.AppendUint16(cols[7], uint16(len(x.Frame)))
		cols[8] = append(cols[8], byte(h))
		heads.Write(x.Frame[:h])
		r.Count++
	}
	var out bytes.Buffer
	w, _ := flate.NewWriter(&out, flate.BestCompression)
	for _, c := range cols {
		w.Write(c)
	}
	w.Write(heads.Bytes())
	w.Close()
	r.Data = base64.StdEncoding.EncodeToString(out.Bytes())
}

// headerLen is how much of a frame the page needs: all headers, no payload.
func headerLen(f []byte) int {
	end := 14
	for _, x := range wire.Dissect(f) {
		end = max(end, (x.Off+x.Len+7)/8)
	}
	return min(end, len(f), snap)
}

// WritePcap saves the run as a capture.
func (r *Run) WritePcap(w io.Writer) error { return WriteCapture(w, r.records) }

// WriteCapture saves records as pcapng with one interface per link, stamped
// when each frame finished transmission.
func WriteCapture(w io.Writer, recs []sim.Record) error {
	p := pcap.NewWriter(w)
	ids := map[*sim.Link]int{}
	for _, x := range recs {
		if x.Fate == sim.Duplicate {
			continue
		}
		id, ok := ids[x.Link]
		if !ok {
			var err error
			if id, err = p.AddInterface(x.Link.Name); err != nil {
				return err
			}
			ids[x.Link] = id
		}
		c := ""
		if x.Fate != sim.Delivered {
			c = x.Fate.String()
		}
		if err := p.Write(pcap.Packet{If: id, Time: x.Out, Data: x.Frame, Comment: c}); err != nil {
			return err
		}
	}
	return nil
}

//go:embed page/page.html
var pageHTML string

//go:embed page/style.css
var pageCSS string

//go:embed page/dissect.js
var dissectJS string

//go:embed page/lab.js
var labJS string

// Page renders scenarios as a single HTML file.
func Page(sc []*Scenario) ([]byte, error) {
	for _, s := range sc {
		for _, r := range s.Runs {
			for i := range r.Series {
				for k, v := range r.Series[i].V {
					if math.IsNaN(v) || math.IsInf(v, 0) {
						r.Series[i].V[k] = 0
					}
					r.Series[i].V[k] = math.Round(r.Series[i].V[k]*100) / 100
				}
			}
		}
	}
	j, err := json.Marshal(sc)
	if err != nil {
		return nil, err
	}
	js := strings.ReplaceAll(string(j), "</", `<\/`)
	out := strings.NewReplacer("/*STYLE*/", pageCSS, "/*DISSECT*/", dissectJS, "/*LAB*/", labJS, "/*DATA*/null", js).Replace(pageHTML)
	return []byte(out), nil
}

// All runs every scenario.
func All() ([]*Scenario, error) {
	var out []*Scenario
	for _, f := range []func() (*Scenario, error){bufferbloat, fairness, incast, wifi, synFlood, convergence} {
		s, err := f()
		if err != nil {
			return nil, err
		}
		for _, r := range s.Runs {
			r.pack()
		}
		out = append(out, s)
	}
	return out, nil
}
