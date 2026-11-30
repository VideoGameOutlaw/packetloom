package wire

import (
	"fmt"
	"net/netip"
	"strings"
)

// TCP header flags.
const (
	FIN = 1 << iota
	SYN
	RST
	PSH
	ACK
	URG
	ECE
	CWR
)

// Range is a half-open sequence range [Start, End), as in a SACK block.
type Range struct{ Start, End uint32 }

// TCPOptions are the options the stack understands.
type TCPOptions struct {
	MSS    uint16 // 0 if absent
	HasWS  bool
	WS     uint8
	SACKOK bool
	HasTS  bool
	TSval  uint32
	TSecr  uint32
	SACK   []Range
}

// TCP is a TCP segment (RFC 9293). ECN carries the IP codepoint alongside.
type TCP struct {
	Src, Dst uint16
	Seq, Ack uint32
	Flags    uint8
	Wnd      uint16
	Urg      uint16
	Opt      TCPOptions
	Payload  []byte
	ECN      uint8
}

// Len is the sequence space the segment occupies.
func (t *TCP) Len() uint32 {
	n := uint32(len(t.Payload))
	if t.Flags&SYN != 0 {
		n++
	}
	if t.Flags&FIN != 0 {
		n++
	}
	return n
}

// Has reports whether all flags in f are set.
func (t *TCP) Has(f uint8) bool { return t.Flags&f == f }

// FlagString renders flags the way tcpdump does.
func FlagString(f uint8) string {
	var b strings.Builder
	for i, c := range "FSRP.UEW" {
		if f&(1<<i) != 0 {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func (t *TCP) String() string {
	s := fmt.Sprintf("%s %d:%d(%d) ack %d win %d", FlagString(t.Flags), t.Seq, t.Seq+uint32(len(t.Payload)), len(t.Payload), t.Ack, t.Wnd)
	if len(t.Opt.SACK) > 0 {
		s += fmt.Sprintf(" sack %v", t.Opt.SACK)
	}
	return s
}

// ParseTCP decodes and verifies a segment.
func ParseTCP(src, dst netip.Addr, b []byte) (t TCP, err error) {
	if len(b) < 20 {
		return t, ErrShort
	}
	if Fold(Sum(PseudoSum(src, dst, ProtoTCP, len(b)), b)) != 0 {
		return t, ErrChecksum
	}
	hl := int(b[12]>>4) * 4
	if hl < 20 || hl > len(b) {
		return t, ErrFormat
	}
	t = TCP{
		Src: be.Uint16(b), Dst: be.Uint16(b[2:]), Seq: be.Uint32(b[4:]), Ack: be.Uint32(b[8:]),
		Flags: b[13], Wnd: be.Uint16(b[14:]), Urg: be.Uint16(b[18:]), Payload: b[hl:],
	}
	t.Opt, err = parseTCPOptions(b[20:hl])
	return t, err
}

func parseTCPOptions(o []byte) (r TCPOptions, err error) {
	for len(o) > 0 {
		switch o[0] {
		case 0:
			return r, nil
		case 1:
			o = o[1:]
			continue
		}
		if len(o) < 2 || o[1] < 2 || int(o[1]) > len(o) {
			return r, ErrFormat
		}
		l := int(o[1])
		v := o[2:l]
		switch {
		case o[0] == 2 && l == 4:
			r.MSS = be.Uint16(v)
		case o[0] == 3 && l == 3:
			r.HasWS, r.WS = true, v[0]
		case o[0] == 4 && l == 2:
			r.SACKOK = true
		case o[0] == 5 && (l-2)%8 == 0:
			for len(v) > 0 {
				r.SACK = append(r.SACK, Range{be.Uint32(v), be.Uint32(v[4:])})
				v = v[8:]
			}
		case o[0] == 8 && l == 10:
			r.HasTS, r.TSval, r.TSecr = true, be.Uint32(v), be.Uint32(v[4:])
		}
		o = o[l:]
	}
	return r, nil
}

func (o TCPOptions) marshal() []byte {
	var b []byte
	if o.MSS != 0 {
		b = append(b, 2, 4, byte(o.MSS>>8), byte(o.MSS))
	}
	if o.SACKOK {
		if o.HasTS {
			b = append(b, 4, 2)
		} else {
			b = append(b, 1, 1, 4, 2)
		}
	}
	if o.HasTS {
		if !o.SACKOK {
			b = append(b, 1, 1)
		}
		b = append(b, 8, 10)
		b = be.AppendUint32(b, o.TSval)
		b = be.AppendUint32(b, o.TSecr)
	}
	if o.HasWS {
		b = append(b, 1, 3, 3, o.WS)
	}
	if n := min(len(o.SACK), (40-len(b)-4)/8); n > 0 {
		b = append(b, 1, 1, 5, byte(2+8*n))
		for _, r := range o.SACK[:n] {
			b = be.AppendUint32(b, r.Start)
			b = be.AppendUint32(b, r.End)
		}
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// Marshal encodes the segment with its checksum.
func (t *TCP) Marshal(src, dst netip.Addr) []byte {
	o := t.Opt.marshal()
	hl := 20 + len(o)
	b := make([]byte, hl+len(t.Payload))
	be.PutUint16(b, t.Src)
	be.PutUint16(b[2:], t.Dst)
	be.PutUint32(b[4:], t.Seq)
	be.PutUint32(b[8:], t.Ack)
	b[12] = uint8(hl/4) << 4
	b[13] = t.Flags
	be.PutUint16(b[14:], t.Wnd)
	be.PutUint16(b[18:], t.Urg)
	copy(b[20:], o)
	copy(b[hl:], t.Payload)
	be.PutUint16(b[16:], Fold(Sum(PseudoSum(src, dst, ProtoTCP, len(b)), b)))
	return b
}
