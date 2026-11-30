package wire

import "net/netip"

// IPv4 is an IPv4 packet (RFC 791).
type IPv4 struct {
	TOS      uint8
	ID       uint16
	DF, MF   bool
	FragOff  int // bytes
	TTL      uint8
	Proto    uint8
	Src, Dst netip.Addr
	Options  []byte
	Payload  []byte
}

// ParseIPv4 decodes and verifies a packet.
func ParseIPv4(b []byte) (p IPv4, err error) {
	if len(b) < 20 {
		return p, ErrShort
	}
	hl := int(b[0]&15) * 4
	n := int(be.Uint16(b[2:]))
	if b[0]>>4 != 4 || hl < 20 || n < hl {
		return p, ErrFormat
	}
	if n > len(b) {
		return p, ErrShort
	}
	if Checksum(b[:hl]) != 0 {
		return p, ErrChecksum
	}
	fr := be.Uint16(b[6:])
	p = IPv4{
		TOS: b[1], ID: be.Uint16(b[4:]), DF: fr&0x4000 != 0, MF: fr&0x2000 != 0,
		FragOff: int(fr&0x1fff) * 8, TTL: b[8], Proto: b[9],
		Src: netip.AddrFrom4([4]byte(b[12:16])), Dst: netip.AddrFrom4([4]byte(b[16:20])),
		Payload: b[hl:n],
	}
	if hl > 20 {
		p.Options = b[20:hl]
	}
	return p, nil
}

// Marshal encodes the packet. Options are padded to a 32-bit boundary.
func (p IPv4) Marshal() []byte {
	hl := 20 + (len(p.Options)+3)/4*4
	b := make([]byte, hl+len(p.Payload))
	b[0] = 4<<4 | uint8(hl/4)
	b[1] = p.TOS
	be.PutUint16(b[2:], uint16(len(b)))
	be.PutUint16(b[4:], p.ID)
	fr := uint16(p.FragOff / 8)
	if p.DF {
		fr |= 0x4000
	}
	if p.MF {
		fr |= 0x2000
	}
	be.PutUint16(b[6:], fr)
	b[8], b[9] = p.TTL, p.Proto
	copy(b[12:], p.Src.AsSlice())
	copy(b[16:], p.Dst.AsSlice())
	copy(b[20:], p.Options)
	be.PutUint16(b[10:], Checksum(b[:hl]))
	copy(b[hl:], p.Payload)
	return b
}

// Fragment splits the packet for the given MTU. It returns nil if the packet
// does not fit and may not be fragmented.
func (p IPv4) Fragment(mtu int) []IPv4 {
	hl := 20 + (len(p.Options)+3)/4*4
	if hl+len(p.Payload) <= mtu {
		return []IPv4{p}
	}
	step := (mtu - hl) / 8 * 8
	if p.DF || step <= 0 {
		return nil
	}
	var out []IPv4
	for off := 0; off < len(p.Payload); off += step {
		f := p
		end := min(off+step, len(p.Payload))
		f.Payload = p.Payload[off:end]
		f.FragOff = p.FragOff + off
		f.MF = p.MF || end < len(p.Payload)
		out = append(out, f)
	}
	return out
}

// ExtHeader is one IPv6 extension header other than Fragment. Body excludes
// the next-header and length octets.
type ExtHeader struct {
	Proto uint8
	Body  []byte
}

// IPv6 is an IPv6 packet (RFC 8200) with its extension header chain.
type IPv6 struct {
	TC       uint8
	Flow     uint32
	Hop      uint8
	Src, Dst netip.Addr
	Ext      []ExtHeader
	Frag     bool
	FragID   uint32
	FragOff  int
	MF       bool
	Proto    uint8 // upper layer protocol
	Payload  []byte
}

// ParseIPv6 decodes a packet and walks its extension headers. At most eight
// headers are accepted; Hop-by-Hop is only allowed first.
func ParseIPv6(b []byte) (p IPv6, err error) {
	if len(b) < 40 {
		return p, ErrShort
	}
	if b[0]>>4 != 6 {
		return p, ErrFormat
	}
	n := int(be.Uint16(b[4:]))
	if 40+n > len(b) {
		return p, ErrShort
	}
	p.TC = b[0]<<4 | b[1]>>4
	p.Flow = be.Uint32(b) & 0xfffff
	p.Hop = b[7]
	p.Src = netip.AddrFrom16([16]byte(b[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
	next := b[6]
	rest := b[40 : 40+n]
	for i := 0; ; i++ {
		switch next {
		case ProtoHopByHop, ProtoRouting, ProtoDestOpts:
			if i >= 8 || (next == ProtoHopByHop && i > 0) {
				return p, ErrFormat
			}
			if len(rest) < 8 {
				return p, ErrShort
			}
			hl := (int(rest[1]) + 1) * 8
			if hl > len(rest) {
				return p, ErrShort
			}
			p.Ext = append(p.Ext, ExtHeader{next, rest[2:hl]})
			next, rest = rest[0], rest[hl:]
		case ProtoFragment:
			if p.Frag {
				return p, ErrFormat
			}
			if len(rest) < 8 {
				return p, ErrShort
			}
			v := be.Uint16(rest[2:])
			p.Frag, p.FragOff, p.MF = true, int(v&^7), v&1 != 0
			p.FragID = be.Uint32(rest[4:])
			next, rest = rest[0], rest[8:]
			if p.FragOff > 0 {
				p.Proto, p.Payload = next, rest
				return p, nil
			}
		default:
			p.Proto, p.Payload = next, rest
			return p, nil
		}
	}
}

// Marshal encodes the packet. Extension headers keep their order; a Fragment
// header, when present, follows them. Bodies are padded to 8n+6 octets.
func (p IPv6) Marshal() []byte {
	b := make([]byte, 40, 48+len(p.Payload))
	be.PutUint32(b, 6<<28|uint32(p.TC)<<20|p.Flow&0xfffff)
	b[7] = p.Hop
	s, d := p.Src.As16(), p.Dst.As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	nextPos := 6
	for _, e := range p.Ext {
		b[nextPos] = e.Proto
		nextPos = len(b)
		n := (len(e.Body) + 2 + 7) / 8 * 8
		h := make([]byte, n)
		h[1] = uint8(n/8 - 1)
		copy(h[2:], e.Body)
		if pad := n - 2 - len(e.Body); pad > 0 && e.Proto != ProtoRouting {
			putPad(h[2+len(e.Body):])
		}
		b = append(b, h...)
	}
	if p.Frag {
		b[nextPos] = ProtoFragment
		nextPos = len(b)
		var h [8]byte
		v := uint16(p.FragOff) &^ 7
		if p.MF {
			v |= 1
		}
		be.PutUint16(h[2:], v)
		be.PutUint32(h[4:], p.FragID)
		b = append(b, h[:]...)
	}
	b[nextPos] = p.Proto
	b = append(b, p.Payload...)
	be.PutUint16(b[4:], uint16(len(b)-40))
	return b
}

func putPad(b []byte) {
	if len(b) >= 2 {
		b[0], b[1] = 1, uint8(len(b)-2)
	}
}

// CheckOptions walks a Hop-by-Hop or Destination Options body. It returns
// the octet offset of the first unknown option whose type demands discard
// and the option's action bits (RFC 8200 section 4.2). ok is true if the
// packet may be processed.
func CheckOptions(body []byte) (action uint8, off int, ok bool) {
	for i := 0; i < len(body); {
		t := body[i]
		if t == 0 {
			i++
			continue
		}
		if i+1 >= len(body) || i+2+int(body[i+1]) > len(body) {
			return 1, i, false
		}
		if t != 1 && t != 5 && t>>6 != 0 { // Pad1, PadN, Router Alert are known
			return t >> 6, i, false
		}
		i += 2 + int(body[i+1])
	}
	return 0, 0, true
}

// Fragment splits the packet for the MTU using the given identification.
func (p IPv6) Fragment(mtu int, id uint32) []IPv6 {
	hl := len(IPv6{Src: p.Src, Dst: p.Dst, Ext: p.Ext}.Marshal())
	if hl+len(p.Payload) <= mtu {
		return []IPv6{p}
	}
	step := (mtu - hl - 8) / 8 * 8
	if step <= 0 || p.Frag {
		return nil
	}
	var out []IPv6
	for off := 0; off < len(p.Payload); off += step {
		f := p
		end := min(off+step, len(p.Payload))
		f.Frag, f.FragID, f.FragOff, f.MF = true, id, off, end < len(p.Payload)
		f.Payload = p.Payload[off:end]
		out = append(out, f)
	}
	return out
}
