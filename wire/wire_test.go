package wire

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// TestChecksumRFC1071 is the numerical example of RFC 1071 section 3, whose
// one's complement sum is ddf2.
func TestChecksumRFC1071(t *testing.T) {
	if got := Checksum(unhex("0001 f203 f4f5 f6f7")); got != ^uint16(0xddf2) {
		t.Fatalf("%04x", got)
	}
}

// TestChecksumProperties checks the sum against a direct definition, its byte
// order independence and the RFC 1624 incremental update.
func TestChecksumProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	for range 20000 {
		b := make([]byte, 2+r.IntN(200))
		for i := range b {
			b[i] = byte(r.IntN(4) * 85)
		}
		var slow uint64
		for i, x := range b {
			slow += uint64(x) << (8 * (1 - i%2))
		}
		for slow > 0xffff {
			slow = slow%0x10000 + slow/0x10000
		}
		if got := Checksum(b); got != ^uint16(slow) {
			t.Fatalf("%x: %04x want %04x", b, got, ^uint16(slow))
		}
		if len(b)%2 == 0 { // incremental: change a word, compare
			c := Checksum(b)
			at := r.IntN(len(b)/2) * 2
			old := be.Uint16(b[at:])
			v := uint16(r.Uint32())
			be.PutUint16(b[at:], v)
			got, want := UpdateChecksum(c, old, v), Checksum(b)
			if got != want && got^want != 0xffff { // 0000 and ffff are the same number
				t.Fatalf("incremental %04x, full %04x", got, want)
			}
		}
	}
}

// TestKnownIPv4Header is a widely published worked example with checksum b861.
func TestKnownIPv4Header(t *testing.T) {
	raw := unhex("4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7" + strings.Repeat("00", 0x73-20))
	p, err := ParseIPv4(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !p.DF || p.TTL != 64 || p.Proto != 17 || p.Src.String() != "192.168.0.1" || p.Dst.String() != "192.168.0.199" {
		t.Fatalf("%+v", p)
	}
	if !bytes.Equal(p.Marshal(), raw) {
		t.Fatalf("%x", p.Marshal()[:20])
	}
	raw[8]--
	if _, err := ParseIPv4(raw); err != ErrChecksum {
		t.Fatalf("a damaged header gave %v", err)
	}
}

// TestEveryBitFlipIsCaught: a one's complement sum detects any single bit
// error in a TCP or UDP segment.
func TestEveryBitFlipIsCaught(t *testing.T) {
	src, dst := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::2")
	for _, pair := range [][2]netip.Addr{{src, src}, {dst, dst}} {
		s := TCP{Src: 1, Dst: 2, Seq: 3, Ack: 4, Flags: ACK, Wnd: 5, Opt: TCPOptions{HasTS: true, TSval: 6}, Payload: []byte("thread")}
		b := s.Marshal(pair[0], pair[1])
		u := UDP{7, 8, []byte("weft")}.Marshal(pair[0], pair[1])
		for i := range len(b) * 8 {
			b[i/8] ^= 1 << (i % 8)
			if _, err := ParseTCP(pair[0], pair[1], b); err == nil {
				t.Fatalf("TCP bit %d", i)
			}
			b[i/8] ^= 1 << (i % 8)
		}
		for i := range len(u) * 8 {
			u[i/8] ^= 1 << (i % 8)
			got, err := ParseUDP(pair[0], pair[1], u)
			if err == nil && string(got.Payload) == "weft" && got.Src == 7 && got.Dst == 8 {
				t.Fatalf("UDP bit %d", i)
			}
			u[i/8] ^= 1 << (i % 8)
		}
	}
}

func TestIPv6ExtensionHeaders(t *testing.T) {
	a, b := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	p := IPv6{TC: 0xab, Flow: 0x12345, Hop: 9, Src: a, Dst: b, Proto: ProtoUDP, Payload: []byte("payload!"),
		Ext:  []ExtHeader{{ProtoHopByHop, []byte{5, 2, 0, 0, 1, 0}}, {ProtoDestOpts, []byte{1, 4, 0, 0, 0, 0}}, {ProtoRouting, []byte{4, 0, 0, 0, 0, 0}}},
		Frag: true, FragID: 77, FragOff: 0, MF: true}
	got, err := ParseIPv6(p.Marshal())
	if err != nil || !reflect.DeepEqual(got, p) {
		t.Fatalf("%v\n%+v\n%+v", err, got, p)
	}
	raw := unhex("60000000 0010 00 40" + strings.Repeat("00", 32) + "11 00 0104 00000000" + "0001 0002 0008 0000")
	if got, err = ParseIPv6(raw); err != nil || got.Proto != ProtoUDP || len(got.Ext) != 1 || len(got.Payload) != 8 {
		t.Fatalf("%v %+v", err, got)
	}
	raw[6], raw[40] = ProtoDestOpts, ProtoHopByHop // hop-by-hop out of place
	if _, err = ParseIPv6(raw); err == nil {
		t.Fatal("misplaced hop-by-hop accepted")
	}
	for _, c := range []struct {
		body string
		act  uint8
		ok   bool
	}{{"01020000 0000", 0, true}, {"3e02 0000 0000", 0, true}, {"7e02 0000 0000", 1, false}, {"be02 0000 0000", 2, false}, {"c202 0000 0000", 3, false}, {"01ff 0000", 1, false}} {
		if act, _, ok := CheckOptions(unhex(c.body)); ok != c.ok || !ok && act != c.act {
			t.Errorf("%s: action %d ok %v", c.body, act, ok)
		}
	}
}

func TestFragmentsTile(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.1")
	for size := 1; size < 4000; size += 37 {
		for _, mtu := range []int{68, 576, 1499, 1500} {
			p := IPv4{TTL: 1, Src: a, Dst: a, Payload: make([]byte, size)}
			at := 0
			fr := p.Fragment(mtu)
			for i, f := range fr {
				if len(f.Marshal()) > mtu || f.FragOff != at || f.FragOff%8 != 0 || f.MF != (i < len(fr)-1) {
					t.Fatalf("size %d mtu %d piece %d: %+v", size, mtu, i, f)
				}
				at += len(f.Payload)
			}
			if at != size {
				t.Fatalf("pieces cover %d of %d", at, size)
			}
		}
	}
	if (IPv4{DF: true, Src: a, Dst: a, Payload: make([]byte, 2000)}).Fragment(1500) != nil {
		t.Fatal("DF ignored")
	}
}

func TestKnownMulticastMappings(t *testing.T) {
	if m := SolicitedNode(netip.MustParseAddr("4037::01:800:200e:8c6c")); m != netip.MustParseAddr("ff02::1:ff0e:8c6c") { // RFC 4291 2.7.1
		t.Error(m)
	}
	if m := MulticastMAC(netip.MustParseAddr("224.128.64.32")); m != (MAC{1, 0, 0x5e, 0, 64, 32}) {
		t.Error(m)
	}
	if a := LinkLocal(MAC{0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde}); a != netip.MustParseAddr("fe80::3656:78ff:fe9a:bcde") { // RFC 2464 section 4
		t.Error(a)
	}
}

func FuzzTCP(f *testing.F) {
	src, dst := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	for _, o := range []TCPOptions{{}, {MSS: 1460, SACKOK: true, HasTS: true, HasWS: true, WS: 7}, {HasTS: true, SACK: []Range{{1, 2}, {3, 4}, {5, 6}}}} {
		s := TCP{Src: 1, Dst: 2, Flags: SYN, Opt: o, Payload: []byte("x")}
		f.Add(s.Marshal(src, dst))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < 20 {
			ParseTCP(src, dst, b)
			return
		}
		b = bytes.Clone(b) // repair the checksum so that the fuzzer reaches the options
		b[16], b[17] = 0, 0
		be.PutUint16(b[16:], Fold(Sum(PseudoSum(src, dst, ProtoTCP, len(b)), b)))
		s, err := ParseTCP(src, dst, b)
		if err != nil {
			return
		}
		if o := s.Opt; o.HasTS && len(o.SACK) > 3 || len(o.SACK) > 4 || o.SACKOK && len(o.SACK) > 0 || o.HasWS || len(o.SACK) == 0 && o.SACK != nil {
			return // more than fits beside our own options
		}
		s2, err := ParseTCP(src, dst, s.Marshal(src, dst))
		if err != nil || len(s2.Payload) != len(s.Payload) || !reflect.DeepEqual(s.Opt, s2.Opt) && s.Opt.MSS == 0 {
			t.Fatalf("%v\n%+v\n%+v", err, s, s2)
		}
	})
}

func FuzzIPv4(f *testing.F) {
	a := netip.MustParseAddr("10.0.0.1")
	f.Add(IPv4{TTL: 1, Src: a, Dst: a, Options: []byte{1, 1, 1, 0}, Payload: []byte("abc")}.Marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 20 {
			b = bytes.Clone(b)
			if hl := int(b[0]&15) * 4; hl >= 20 && hl <= len(b) {
				b[10], b[11] = 0, 0
				be.PutUint16(b[10:], Checksum(b[:hl]))
			}
		}
		p, err := ParseIPv4(b)
		if err != nil {
			return
		}
		b[6] &^= 0x80 // the reserved bit is not represented
		hl := int(b[0]&15) * 4
		b[10], b[11] = 0, 0
		be.PutUint16(b[10:], Checksum(b[:hl]))
		if n := int(be.Uint16(b[2:])); !bytes.Equal(p.Marshal(), b[:n]) {
			t.Fatalf("%x\n%x", p.Marshal(), b[:n])
		}
	})
}

func FuzzIPv6(f *testing.F) {
	a := netip.MustParseAddr("fd00::1")
	f.Add(IPv6{Src: a, Dst: a, Proto: 17, Payload: []byte("abc"), Ext: []ExtHeader{{0, []byte{1, 4, 0, 0, 0, 0}}}, Frag: true}.Marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseIPv6(b)
		if err != nil {
			return
		}
		for _, e := range p.Ext {
			CheckOptions(e.Body)
		}
		p2, err := ParseIPv6(p.Marshal())
		if err != nil || p2.Proto != p.Proto && !p.Frag || len(p2.Payload) != len(p.Payload) && !p.Frag {
			t.Fatalf("%v\n%+v\n%+v", err, p, p2)
		}
	})
}

func FuzzSmallParsers(f *testing.F) {
	a := netip.MustParseAddr("fd00::1")
	f.Add(ARP{Op: 1, SenderAddr: netip.MustParseAddr("1.2.3.4"), TargetAddr: netip.MustParseAddr("1.2.3.5")}.Marshal())
	f.Add(ND{Target: a, HasLL: true}.Marshal(1))
	f.Add(UDP{1, 2, []byte("x")}.Marshal(a, a))
	f.Fuzz(func(t *testing.T, b []byte) {
		if x, err := ParseARP(b); err == nil && !bytes.Equal(x.Marshal(), b[:28]) {
			t.Fatal("ARP round trip")
		}
		if n, err := ParseND(b, 1); err == nil {
			if n2, err := ParseND(n.Marshal(1), 1); err != nil || n2 != n {
				t.Fatal("ND round trip")
			}
		}
		if u, err := ParseUDP(a, a, b); err == nil {
			if u2, err := ParseUDP(a, a, u.Marshal(a, a)); err != nil || !bytes.Equal(u.Payload, u2.Payload) {
				t.Fatal("UDP round trip")
			}
		}
		ParseEthernet(b)
		ParseICMP(b)
		ParseICMP6(a, a, b)
	})
}
