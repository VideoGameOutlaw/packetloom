package wire

import "net/netip"

// ICMPv4 types.
const (
	ICMPEchoReply    = 0
	ICMPUnreachable  = 3
	ICMPEcho         = 8
	ICMPTimeExceeded = 11
)

// ICMPv6 types.
const (
	ICMP6Unreachable  = 1
	ICMP6TooBig       = 2
	ICMP6TimeExceeded = 3
	ICMP6ParamProblem = 4
	ICMP6Echo         = 128
	ICMP6EchoReply    = 129
	ICMP6RouterSol    = 133
	ICMP6RouterAdv    = 134
	ICMP6NeighborSol  = 135
	ICMP6NeighborAdv  = 136
)

// ICMP is an ICMP or ICMPv6 message. Rest is the second header word: echo
// id/sequence, MTU, pointer, or ND flags.
type ICMP struct {
	Type, Code uint8
	Rest       uint32
	Payload    []byte
}

// ParseICMP decodes and verifies an ICMPv4 message.
func ParseICMP(b []byte) (m ICMP, err error) {
	if len(b) < 8 {
		return m, ErrShort
	}
	if Checksum(b) != 0 {
		return m, ErrChecksum
	}
	return ICMP{b[0], b[1], be.Uint32(b[4:]), b[8:]}, nil
}

// ParseICMP6 decodes and verifies an ICMPv6 message.
func ParseICMP6(src, dst netip.Addr, b []byte) (m ICMP, err error) {
	if len(b) < 8 {
		return m, ErrShort
	}
	if Fold(Sum(PseudoSum(src, dst, ProtoICMPv6, len(b)), b)) != 0 {
		return m, ErrChecksum
	}
	return ICMP{b[0], b[1], be.Uint32(b[4:]), b[8:]}, nil
}

func (m ICMP) bytes() []byte {
	b := make([]byte, 8+len(m.Payload))
	b[0], b[1] = m.Type, m.Code
	be.PutUint32(b[4:], m.Rest)
	copy(b[8:], m.Payload)
	return b
}

// Marshal encodes an ICMPv4 message.
func (m ICMP) Marshal() []byte {
	b := m.bytes()
	be.PutUint16(b[2:], Checksum(b))
	return b
}

// Marshal6 encodes an ICMPv6 message.
func (m ICMP) Marshal6(src, dst netip.Addr) []byte {
	b := m.bytes()
	be.PutUint16(b[2:], Fold(Sum(PseudoSum(src, dst, ProtoICMPv6, len(b)), b)))
	return b
}

// ND option types.
const (
	NDSourceLL = 1
	NDTargetLL = 2
	NDPrefix   = 3
)

// ND is a neighbour solicitation or advertisement body (RFC 4861).
type ND struct {
	Target netip.Addr
	LL     MAC
	HasLL  bool
}

// ParseND decodes the body following the ICMPv6 header of an NS or NA.
func ParseND(b []byte, opt uint8) (n ND, err error) {
	if len(b) < 16 {
		return n, ErrShort
	}
	n.Target = netip.AddrFrom16([16]byte(b[:16]))
	opts := b[16:]
	for len(opts) > 0 {
		if len(opts) < 2 || opts[1] == 0 || int(opts[1])*8 > len(opts) {
			return n, ErrFormat
		}
		l := int(opts[1]) * 8
		if opts[0] == opt && l == 8 {
			copy(n.LL[:], opts[2:8])
			n.HasLL = true
		}
		opts = opts[l:]
	}
	return n, nil
}

// Marshal encodes the body, adding the link-layer option if present.
func (n ND) Marshal(opt uint8) []byte {
	t := n.Target.As16()
	b := append([]byte(nil), t[:]...)
	if n.HasLL {
		b = append(b, opt, 1)
		b = append(b, n.LL[:]...)
	}
	return b
}

// SolicitedNode maps a unicast address to its solicited-node group.
func SolicitedNode(a netip.Addr) netip.Addr {
	x := a.As16()
	return netip.AddrFrom16([16]byte{0xff, 2, 10: 0, 11: 1, 12: 0xff, 13: x[13], 14: x[14], 15: x[15]})
}

// MulticastMAC maps an IP multicast group to its Ethernet address.
func MulticastMAC(a netip.Addr) MAC {
	if a.Is4() {
		x := a.As4()
		return MAC{1, 0, 0x5e, x[1] & 0x7f, x[2], x[3]}
	}
	x := a.As16()
	return MAC{0x33, 0x33, x[12], x[13], x[14], x[15]}
}

// LinkLocal derives the EUI-64 link-local address of m.
func LinkLocal(m MAC) netip.Addr {
	return netip.AddrFrom16([16]byte{0xfe, 0x80, 8: m[0] ^ 2, 9: m[1], 10: m[2], 11: 0xff, 12: 0xfe, 13: m[3], 14: m[4], 15: m[5]})
}
