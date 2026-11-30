// Package dns holds a DNS message codec (RFC 1035), an authoritative server
// and an iterative caching resolver, the last two as pure state machines.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Record types and classes.
const (
	A     = 1
	NS    = 2
	CNAME = 5
	SOA   = 6
	PTR   = 12
	MX    = 15
	TXT   = 16
	AAAA  = 28
	OPT   = 41
	ANY   = 255
	IN    = 1
)

// Response codes.
const (
	NoError  = 0
	FormErr  = 1
	ServFail = 2
	NXDomain = 3
	NotImp   = 4
	Refused  = 5
)

// ErrFormat reports an undecodable message.
var ErrFormat = errors.New("dns: malformed message")

// Question asks for records. Names are lower case, without a final dot; the
// root is the empty string.
type Question struct {
	Name        string
	Type, Class uint16
}

// SOAData is the RDATA of a SOA record.
type SOAData struct {
	MName, RName                            string
	Serial, Refresh, Retry, Expire, Minimum uint32
}

// RR is a resource record. The field matching Type is set; Raw holds types
// without one.
type RR struct {
	Name        string
	Type, Class uint16
	TTL         uint32
	Addr        netip.Addr // A, AAAA
	Target      string     // NS, CNAME, PTR, MX
	Pref        uint16     // MX
	Text        []string   // TXT
	SOA         SOAData
	Raw         []byte
}

// Message is a DNS message.
type Message struct {
	ID                                   uint16
	Response, Authoritative, Truncated   bool
	RecursionDesired, RecursionAvailable bool
	Opcode, RCode                        uint8
	Question                             []Question
	Answer, Authority, Additional        []RR
}

var be = binary.BigEndian

// Canonical lower-cases a name and strips the final dot.
func Canonical(n string) string { return strings.ToLower(strings.TrimSuffix(n, ".")) }

type packer struct {
	b     []byte
	names map[string]int
	err   error
}

func (p *packer) u16(v uint16) { p.b = be.AppendUint16(p.b, v) }
func (p *packer) u32(v uint32) { p.b = be.AppendUint32(p.b, v) }

func (p *packer) name(n string, compress bool) {
	if len(n) > 253 {
		p.err = fmt.Errorf("dns: name too long")
		return
	}
	for n != "" {
		if off, ok := p.names[n]; ok && compress {
			p.u16(0xc000 | uint16(off))
			return
		}
		if len(p.b) < 0x4000 {
			p.names[n] = len(p.b)
		}
		label, rest, _ := strings.Cut(n, ".")
		if label == "" || len(label) > 63 {
			p.err = fmt.Errorf("dns: bad label in %q", n)
			return
		}
		p.b = append(p.b, byte(len(label)))
		p.b = append(p.b, label...)
		n = rest
	}
	p.b = append(p.b, 0)
}

func (p *packer) rr(r RR) {
	p.name(r.Name, true)
	p.u16(r.Type)
	p.u16(r.Class)
	p.u32(r.TTL)
	at := len(p.b)
	p.u16(0)
	switch r.Type {
	case A, AAAA:
		p.b = append(p.b, r.Addr.AsSlice()...)
	case NS, CNAME, PTR:
		p.name(r.Target, true)
	case MX:
		p.u16(r.Pref)
		p.name(r.Target, true)
	case TXT:
		for _, s := range r.Text {
			if len(s) > 255 {
				p.err = fmt.Errorf("dns: TXT string too long")
				return
			}
			p.b = append(p.b, byte(len(s)))
			p.b = append(p.b, s...)
		}
	case SOA:
		p.name(r.SOA.MName, true)
		p.name(r.SOA.RName, true)
		for _, v := range []uint32{r.SOA.Serial, r.SOA.Refresh, r.SOA.Retry, r.SOA.Expire, r.SOA.Minimum} {
			p.u32(v)
		}
	default:
		p.b = append(p.b, r.Raw...)
	}
	be.PutUint16(p.b[at:], uint16(len(p.b)-at-2))
}

// Pack encodes the message with name compression.
func (m *Message) Pack() ([]byte, error) {
	p := &packer{names: map[string]int{}}
	p.u16(m.ID)
	var f uint16
	for i, set := range []bool{15: m.Response, 10: m.Authoritative, 9: m.Truncated, 8: m.RecursionDesired, 7: m.RecursionAvailable} {
		if set {
			f |= 1 << i
		}
	}
	p.u16(f | uint16(m.Opcode&15)<<11 | uint16(m.RCode&15))
	secs := [][]RR{m.Answer, m.Authority, m.Additional}
	p.u16(uint16(len(m.Question)))
	for _, s := range secs {
		p.u16(uint16(len(s)))
	}
	for _, q := range m.Question {
		p.name(q.Name, true)
		p.u16(q.Type)
		p.u16(q.Class)
	}
	for _, s := range secs {
		for _, r := range s {
			p.rr(r)
		}
	}
	if p.err == nil && len(p.b) > 65535 {
		p.err = fmt.Errorf("dns: message too long")
	}
	return p.b, p.err
}

type parser struct {
	b   []byte
	off int
	err error
}

func (p *parser) need(n int) bool {
	if p.err != nil || p.off+n > len(p.b) {
		p.err = ErrFormat
		return false
	}
	return true
}

func (p *parser) u16() uint16 {
	if !p.need(2) {
		return 0
	}
	v := be.Uint16(p.b[p.off:])
	p.off += 2
	return v
}

func (p *parser) u32() uint32 { return uint32(p.u16())<<16 | uint32(p.u16()) }

// name decodes a possibly compressed name. Pointers must go strictly
// backwards, which bounds the work.
func (p *parser) name() string {
	var sb strings.Builder
	off, jumped, limit := p.off, false, len(p.b)
	for {
		if p.err != nil || off >= len(p.b) {
			p.err = ErrFormat
			return ""
		}
		c := int(p.b[off])
		switch c & 0xc0 {
		case 0:
			off++
			if c == 0 {
				if !jumped {
					p.off = off
				}
				return sb.String()
			}
			if off+c > len(p.b) || sb.Len()+c+1 > 254 {
				p.err = ErrFormat
				return ""
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			for _, x := range p.b[off : off+c] {
				if x == '.' {
					p.err = ErrFormat // unrepresentable here
					return ""
				}
				if 'A' <= x && x <= 'Z' {
					x += 32
				}
				sb.WriteByte(x)
			}
			off += c
		case 0xc0:
			if off+1 >= len(p.b) {
				p.err = ErrFormat
				return ""
			}
			to := c&0x3f<<8 | int(p.b[off+1])
			if !jumped {
				p.off = off + 2
				limit = off
			}
			if to >= limit {
				p.err = ErrFormat
				return ""
			}
			off, limit, jumped = to, to, true
		default:
			p.err = ErrFormat
			return ""
		}
	}
}

func (p *parser) rr() (r RR) {
	r.Name = p.name()
	r.Type, r.Class, r.TTL = p.u16(), p.u16(), p.u32()
	n := int(p.u16())
	if !p.need(n) {
		return
	}
	end := p.off + n
	switch r.Type {
	case A, AAAA:
		a, ok := netip.AddrFromSlice(p.b[p.off:end])
		if !ok || a.Is4() != (r.Type == A) {
			p.err = ErrFormat
		}
		r.Addr = a
		p.off = end
	case NS, CNAME, PTR:
		r.Target = p.name()
	case MX:
		r.Pref = p.u16()
		r.Target = p.name()
	case TXT:
		for p.off < end {
			l := int(p.b[p.off])
			if p.off+1+l > end {
				p.err = ErrFormat
				return
			}
			r.Text = append(r.Text, string(p.b[p.off+1:p.off+1+l]))
			p.off += 1 + l
		}
	case SOA:
		r.SOA.MName, r.SOA.RName = p.name(), p.name()
		for _, v := range []*uint32{&r.SOA.Serial, &r.SOA.Refresh, &r.SOA.Retry, &r.SOA.Expire, &r.SOA.Minimum} {
			*v = p.u32()
		}
	default:
		r.Raw = append([]byte(nil), p.b[p.off:end]...)
		p.off = end
	}
	if p.off != end {
		p.err = ErrFormat
	}
	return
}

// Parse decodes a message.
func Parse(b []byte) (*Message, error) {
	p := &parser{b: b}
	m := &Message{ID: p.u16()}
	f := p.u16()
	m.Response, m.Authoritative, m.Truncated = f>>15&1 == 1, f>>10&1 == 1, f>>9&1 == 1
	m.RecursionDesired, m.RecursionAvailable = f>>8&1 == 1, f>>7&1 == 1
	m.Opcode, m.RCode = uint8(f>>11&15), uint8(f&15)
	var n [4]int
	for i := range n {
		n[i] = int(p.u16())
	}
	for i := 0; i < n[0] && p.err == nil; i++ {
		m.Question = append(m.Question, Question{p.name(), p.u16(), p.u16()})
	}
	for i, s := range []*[]RR{&m.Answer, &m.Authority, &m.Additional} {
		for k := 0; k < n[i+1] && p.err == nil; k++ {
			*s = append(*s, p.rr())
		}
	}
	if p.err != nil {
		return nil, p.err
	}
	return m, nil
}
