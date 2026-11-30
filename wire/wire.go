// Package wire encodes and decodes the packet formats used by the stack:
// Ethernet, ARP, IPv4, IPv6, ICMP, ICMPv6, UDP and TCP. Parsers never panic
// on hostile input and never retain more than a slice of the input.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// EtherTypes.
const (
	EtherIPv4 = 0x0800
	EtherARP  = 0x0806
	EtherIPv6 = 0x86dd
)

// IP protocol numbers.
const (
	ProtoHopByHop = 0
	ProtoICMP     = 1
	ProtoTCP      = 6
	ProtoUDP      = 17
	ProtoRouting  = 43
	ProtoFragment = 44
	ProtoICMPv6   = 58
	ProtoNoNext   = 59
	ProtoDestOpts = 60
)

// ECN codepoints, the low two bits of the traffic class.
const (
	NotECT = 0
	ECT1   = 1
	ECT0   = 2
	CE     = 3
)

// Errors shared by the parsers.
var (
	ErrShort    = errors.New("wire: packet too short")
	ErrChecksum = errors.New("wire: bad checksum")
	ErrFormat   = errors.New("wire: malformed packet")
)

var be = binary.BigEndian

// MAC is an Ethernet address.
type MAC [6]byte

// Broadcast is the Ethernet broadcast address.
var Broadcast = MAC{255, 255, 255, 255, 255, 255}

// Multicast reports whether the group bit is set. Broadcast counts.
func (m MAC) Multicast() bool { return m[0]&1 == 1 }

func (m MAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// Sum adds b to a running one's complement sum (RFC 1071).
func Sum(sum uint32, b []byte) uint32 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		if sum >= 1<<31 {
			sum = sum&0xffff + sum>>16
		}
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

// Fold completes a one's complement sum.
func Fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// Checksum is the Internet checksum of b.
func Checksum(b []byte) uint16 { return Fold(Sum(0, b)) }

// PseudoSum starts a transport checksum with the IPv4 or IPv6 pseudo header.
func PseudoSum(src, dst netip.Addr, proto uint8, n int) uint32 {
	s := Sum(0, src.AsSlice())
	s = Sum(s, dst.AsSlice())
	return s + uint32(proto) + uint32(n)&0xffff + uint32(n)>>16
}

// UpdateChecksum applies RFC 1624 equation 3 for a 16-bit field change.
func UpdateChecksum(sum, old, new uint16) uint16 {
	s := uint32(^sum) + uint32(^old) + uint32(new)
	return Fold(s)
}

// Ethernet is a DIX Ethernet II frame without FCS.
type Ethernet struct {
	Dst, Src MAC
	Type     uint16
	Payload  []byte
}

// ParseEthernet decodes a frame.
func ParseEthernet(b []byte) (e Ethernet, err error) {
	if len(b) < 14 {
		return e, ErrShort
	}
	copy(e.Dst[:], b)
	copy(e.Src[:], b[6:])
	e.Type = be.Uint16(b[12:])
	e.Payload = b[14:]
	return e, nil
}

// Marshal encodes the frame.
func (e Ethernet) Marshal() []byte {
	b := make([]byte, 14+len(e.Payload))
	copy(b, e.Dst[:])
	copy(b[6:], e.Src[:])
	be.PutUint16(b[12:], e.Type)
	copy(b[14:], e.Payload)
	return b
}

// ARP operations.
const (
	ARPRequest = 1
	ARPReply   = 2
)

// ARP is an Ethernet/IPv4 ARP message (RFC 826).
type ARP struct {
	Op         uint16
	SenderMAC  MAC
	SenderAddr netip.Addr
	TargetMAC  MAC
	TargetAddr netip.Addr
}

// ParseARP decodes an ARP message.
func ParseARP(b []byte) (a ARP, err error) {
	if len(b) < 28 {
		return a, ErrShort
	}
	if be.Uint16(b) != 1 || be.Uint16(b[2:]) != EtherIPv4 || b[4] != 6 || b[5] != 4 {
		return a, ErrFormat
	}
	a.Op = be.Uint16(b[6:])
	copy(a.SenderMAC[:], b[8:])
	a.SenderAddr = netip.AddrFrom4([4]byte(b[14:18]))
	copy(a.TargetMAC[:], b[18:])
	a.TargetAddr = netip.AddrFrom4([4]byte(b[24:28]))
	return a, nil
}

// Marshal encodes the message.
func (a ARP) Marshal() []byte {
	b := make([]byte, 28)
	be.PutUint16(b, 1)
	be.PutUint16(b[2:], EtherIPv4)
	b[4], b[5] = 6, 4
	be.PutUint16(b[6:], a.Op)
	copy(b[8:], a.SenderMAC[:])
	copy(b[14:], a.SenderAddr.AsSlice())
	copy(b[18:], a.TargetMAC[:])
	copy(b[24:], a.TargetAddr.AsSlice())
	return b
}

// UDP is a UDP datagram (RFC 768).
type UDP struct {
	Src, Dst uint16
	Payload  []byte
}

// ParseUDP decodes and verifies a datagram.
func ParseUDP(src, dst netip.Addr, b []byte) (u UDP, err error) {
	if len(b) < 8 {
		return u, ErrShort
	}
	n := int(be.Uint16(b[4:]))
	if n < 8 || n > len(b) {
		return u, ErrFormat
	}
	b = b[:n]
	if be.Uint16(b[6:]) == 0 {
		if src.Is6() {
			return u, ErrChecksum // RFC 8200 section 8.1
		}
	} else if Fold(Sum(PseudoSum(src, dst, ProtoUDP, n), b)) != 0 {
		return u, ErrChecksum
	}
	return UDP{be.Uint16(b), be.Uint16(b[2:]), b[8:]}, nil
}

// Marshal encodes the datagram with its checksum.
func (u UDP) Marshal(src, dst netip.Addr) []byte {
	n := 8 + len(u.Payload)
	b := make([]byte, n)
	be.PutUint16(b, u.Src)
	be.PutUint16(b[2:], u.Dst)
	be.PutUint16(b[4:], uint16(n))
	copy(b[8:], u.Payload)
	c := Fold(Sum(PseudoSum(src, dst, ProtoUDP, n), b))
	if c == 0 {
		c = 0xffff
	}
	be.PutUint16(b[6:], c)
	return b
}
