package wire

import "encoding/hex"

// Field is one header field located to the bit.
type Field struct {
	Layer, Name string
	Off, Len    int    // bits from the start of the frame
	Hex         string // the value, right-aligned
}

type dissector struct {
	b     []byte
	layer string
	base  int // bytes
	out   []Field
}

// Bits extracts n bits starting at bit off, right-aligned in bytes.
func Bits(b []byte, off, n int) []byte {
	r := make([]byte, (n+7)/8)
	for i := range n {
		p := off + n - 1 - i
		if b[p/8]>>(7-p%8)&1 == 1 {
			r[len(r)-1-i/8] |= 1 << (i % 8)
		}
	}
	return r
}

func (d *dissector) add(name string, off, n int) bool {
	abs := d.base*8 + off
	if abs+n > len(d.b)*8 || n <= 0 {
		return false
	}
	d.out = append(d.out, Field{d.layer, name, abs, n, hex.EncodeToString(Bits(d.b, abs, n))})
	return true
}

type fieldSpec struct {
	name string
	n    int
}

func (d *dissector) all(fs ...fieldSpec) bool {
	at := 0
	for _, f := range fs {
		if !d.add(f.name, at, f.n) {
			return false
		}
		at += f.n
	}
	return true
}

// Dissect lists every header field of an Ethernet frame. Payload is omitted;
// a truncated frame yields the fields that are present.
func Dissect(b []byte) []Field {
	d := &dissector{b: b, layer: "Ethernet"}
	if !d.all(fieldSpec{"destination", 48}, fieldSpec{"source", 48}, fieldSpec{"type", 16}) {
		return d.out
	}
	d.base = 14
	switch be.Uint16(b[12:]) {
	case EtherARP:
		d.layer = "ARP"
		d.all(fieldSpec{"hardware type", 16}, fieldSpec{"protocol type", 16}, fieldSpec{"hardware length", 8}, fieldSpec{"protocol length", 8},
			fieldSpec{"operation", 16}, fieldSpec{"sender MAC", 48}, fieldSpec{"sender address", 32}, fieldSpec{"target MAC", 48}, fieldSpec{"target address", 32})
	case EtherIPv4:
		d.ipv4()
	case EtherIPv6:
		d.ipv6()
	}
	return d.out
}

func (d *dissector) ipv4() {
	d.layer = "IPv4"
	if !d.all(fieldSpec{"version", 4}, fieldSpec{"header length", 4}, fieldSpec{"DSCP", 6}, fieldSpec{"ECN", 2}, fieldSpec{"total length", 16},
		fieldSpec{"identification", 16}, fieldSpec{"reserved", 1}, fieldSpec{"DF", 1}, fieldSpec{"MF", 1}, fieldSpec{"fragment offset", 13},
		fieldSpec{"TTL", 8}, fieldSpec{"protocol", 8}, fieldSpec{"header checksum", 16}, fieldSpec{"source", 32}, fieldSpec{"destination", 32}) {
		return
	}
	hl := int(d.b[d.base]&15) * 4
	if hl > 20 && !d.add("options", 160, (hl-20)*8) || hl < 20 {
		return
	}
	proto, frag := d.b[d.base+9], be.Uint16(d.b[d.base+6:])&0x1fff
	d.base += hl
	if frag == 0 {
		d.transport(proto)
	}
}

func (d *dissector) ipv6() {
	d.layer = "IPv6"
	if !d.all(fieldSpec{"version", 4}, fieldSpec{"DSCP", 6}, fieldSpec{"ECN", 2}, fieldSpec{"flow label", 20}, fieldSpec{"payload length", 16},
		fieldSpec{"next header", 8}, fieldSpec{"hop limit", 8}, fieldSpec{"source", 128}, fieldSpec{"destination", 128}) {
		return
	}
	next := d.b[d.base+6]
	d.base += 40
	for range 8 {
		switch next {
		case ProtoHopByHop, ProtoRouting, ProtoDestOpts:
			d.layer = "IPv6 extension"
			if !d.all(fieldSpec{"next header", 8}, fieldSpec{"length", 8}) {
				return
			}
			n := (int(d.b[d.base+1]) + 1) * 8
			if !d.add("data", 16, n*8-16) {
				return
			}
			next = d.b[d.base]
			d.base += n
		case ProtoFragment:
			d.layer = "IPv6 fragment"
			if !d.all(fieldSpec{"next header", 8}, fieldSpec{"reserved", 8}, fieldSpec{"fragment offset", 13}, fieldSpec{"reserved 2", 2}, fieldSpec{"MF", 1}, fieldSpec{"identification", 32}) {
				return
			}
			next = d.b[d.base]
			if be.Uint16(d.b[d.base+2:])&^7 != 0 {
				return
			}
			d.base += 8
		default:
			d.transport(next)
			return
		}
	}
}

func (d *dissector) transport(proto uint8) {
	switch proto {
	case ProtoTCP:
		d.layer = "TCP"
		if !d.all(fieldSpec{"source port", 16}, fieldSpec{"destination port", 16}, fieldSpec{"sequence", 32}, fieldSpec{"acknowledgment", 32},
			fieldSpec{"data offset", 4}, fieldSpec{"reserved", 4}, fieldSpec{"CWR", 1}, fieldSpec{"ECE", 1}, fieldSpec{"URG", 1}, fieldSpec{"ACK", 1},
			fieldSpec{"PSH", 1}, fieldSpec{"RST", 1}, fieldSpec{"SYN", 1}, fieldSpec{"FIN", 1}, fieldSpec{"window", 16}, fieldSpec{"checksum", 16}, fieldSpec{"urgent pointer", 16}) {
			return
		}
		d.tcpOptions(int(d.b[d.base+12]>>4) * 4)
	case ProtoUDP:
		d.layer = "UDP"
		d.all(fieldSpec{"source port", 16}, fieldSpec{"destination port", 16}, fieldSpec{"length", 16}, fieldSpec{"checksum", 16})
	case ProtoICMP, ProtoICMPv6:
		d.layer = "ICMP"
		if proto == ProtoICMPv6 {
			d.layer = "ICMPv6"
		}
		if !d.all(fieldSpec{"type", 8}, fieldSpec{"code", 8}, fieldSpec{"checksum", 16}) {
			return
		}
		t := d.b[d.base]
		echo := proto == ProtoICMP && (t == ICMPEcho || t == ICMPEchoReply) || proto == ProtoICMPv6 && (t == ICMP6Echo || t == ICMP6EchoReply)
		if echo {
			d.add("identifier", 32, 16)
			d.add("sequence", 48, 16)
			return
		}
		d.add("rest of header", 32, 32)
		if proto == ProtoICMPv6 && (t == ICMP6NeighborSol || t == ICMP6NeighborAdv) {
			d.add("target address", 64, 128)
		}
	}
}

func (d *dissector) tcpOptions(hl int) {
	for at := 20; at < hl; {
		p := d.base + at
		if p >= len(d.b) {
			return
		}
		k := d.b[p]
		if k <= 1 {
			if !d.add([]string{"end of options", "no-op"}[k], at*8, 8) || k == 0 {
				return
			}
			at++
			continue
		}
		if p+1 >= len(d.b) {
			return
		}
		n := int(d.b[p+1])
		if n < 2 || at+n > hl || p+n > len(d.b) {
			return
		}
		name := map[byte]string{2: "MSS", 3: "window scale", 4: "SACK permitted", 5: "SACK", 8: "timestamps"}[k]
		if name == "" {
			name = "option"
		}
		d.add(name+" kind", at*8, 8)
		d.add(name+" length", at*8+8, 8)
		switch {
		case k == 2 && n == 4:
			d.add("MSS", at*8+16, 16)
		case k == 3 && n == 3:
			d.add("shift", at*8+16, 8)
		case k == 8 && n == 10:
			d.add("TSval", at*8+16, 32)
			d.add("TSecr", at*8+48, 32)
		case k == 5:
			for i := 2; i+8 <= n; i += 8 {
				d.add("left edge", (at+i)*8, 32)
				d.add("right edge", (at+i+4)*8, 32)
			}
		default:
			d.add(name+" data", at*8+16, (n-2)*8)
		}
		at += n
	}
}
