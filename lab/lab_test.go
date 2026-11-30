package lab

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/VideoGameOutlaw/packetloom/pcap"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

func scenarios(t *testing.T) map[string]*Scenario {
	t.Helper()
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]*Scenario{}
	for _, s := range all {
		m[s.ID] = s
	}
	return m
}

// TestScenariosShowWhatTheySay holds the page's captions to the measurements,
// and the published page to the code.
func TestScenariosShowWhatTheySay(t *testing.T) {
	m := scenarios(t)
	num := func(id string, run, fact int) (v float64) {
		if err := json.Unmarshal([]byte(m[id].Runs[run].Facts[fact].Value), &v); err != nil {
			t.Fatal(err)
		}
		return
	}
	if bad, good := num("bufferbloat", 0, 0), num("bufferbloat", 1, 0); bad < 10*good || good > 45 {
		t.Errorf("ping %v ms bloated, %v ms with FQ-CoDel", bad, good)
	}
	if num("bufferbloat", 1, 2) < 0.9*num("bufferbloat", 0, 2) {
		t.Error("FQ-CoDel cost throughput")
	}
	if num("fairness", 0, 1) < num("fairness", 0, 0) || num("fairness", 1, 1) > num("fairness", 1, 0) {
		t.Error("the buffer should decide who wins")
	}
	if num("incast", 1, 1) > num("incast", 0, 1)/2 || num("incast", 1, 3) == 0 {
		t.Error("marking should prevent most drops")
	}
	if num("wifi", 0, 0) < 1.5*num("wifi", 1, 0) {
		t.Error("SACK should clearly help")
	}
	if m["synflood"].Runs[0].Facts[0].Value != "yes" || m["synflood"].Runs[1].Facts[0].Value != "no" {
		t.Error("cookies should decide whether the patron is served")
	}
	if num("routing", 0, 0) > 5 || num("routing", 1, 0) < 2*num("routing", 0, 0) {
		t.Error("link state should heal much faster")
	}
	page, err := Page([]*Scenario{m["bufferbloat"], m["fairness"], m["incast"], m["wifi"], m["synflood"], m["routing"]})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../docs/index.html")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{labJS, dissectJS, pageCSS}
	if runtime.GOARCH == "amd64" { // others may fuse floating-point operations
		for _, s := range m {
			for _, r := range s.Runs {
				j, _ := json.Marshal(r.Facts)
				want = append(want, string(j))
			}
		}
	}
	for _, w := range want {
		if !bytes.Contains(got, []byte(w)) {
			t.Fatalf("docs/index.html is stale (go run ./cmd/packetloom lab): it lacks %.80q", w)
		}
	}
	for _, x := range []string{"http://", "src=", "<link"} {
		if bytes.Contains(page[:20000], []byte(x)) {
			t.Errorf("page refers to %q", x)
		}
	}
}

func TestCaptureRoundTrip(t *testing.T) {
	s, err := incast()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := s.Runs[0].WritePcap(&b); err != nil {
		t.Fatal(err)
	}
	f, err := pcap.Read(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	for _, r := range s.Runs[0].records {
		if r.Fate == sim.Duplicate {
			continue
		}
		p := f.Packets[i]
		if !bytes.Equal(p.Data, r.Frame) || p.Time != r.Out || f.Interfaces[p.If] != r.Link.Name || (p.Comment == "") != (r.Fate == sim.Delivered) {
			t.Fatalf("packet %d differs", i)
		}
		i++
	}
	if i != len(f.Packets) {
		t.Fatalf("%d of %d", i, len(f.Packets))
	}
}

// TestTcpdumpAgrees reads a capture with tcpdump, when there is one, which
// recomputes every IP and TCP checksum.
func TestTcpdumpAgrees(t *testing.T) {
	bin, err := exec.LookPath("tcpdump")
	if err != nil {
		t.Skip("tcpdump is not installed")
	}
	s, err := wifi()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "x.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Runs[0].WritePcap(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	out, err := exec.Command(bin, "-vvnr", path).Output()
	if err != nil {
		t.Skipf("tcpdump cannot read here: %v", err)
	}
	good, bad := bytes.Count(out, []byte("(correct)")), bytes.Count(out, []byte("incorrect"))
	t.Logf("%d TCP checksums correct, %d incorrect", good, bad)
	if good < len(s.Runs[0].records)/2 || bad > 0 {
		t.Errorf("%d correct, %d incorrect of %d packets", good, bad, len(s.Runs[0].records))
	}
}

// vectors are frames that exercise every layer the decoder knows.
func vectors() [][]byte {
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	c, d := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	eth := func(t uint16, p []byte) []byte {
		return wire.Ethernet{Dst: wire.MAC{1, 2, 3, 4, 5, 6}, Src: wire.MAC{7, 8, 9, 10, 11, 12}, Type: t, Payload: p}.Marshal()
	}
	syn := wire.TCP{Src: 1, Dst: 2, Seq: 3, Flags: wire.SYN | wire.ECE | wire.CWR, Wnd: 4, Opt: wire.TCPOptions{MSS: 1460, SACKOK: true, HasTS: true, TSval: 5, HasWS: true, WS: 7}}
	sack := wire.TCP{Src: 1, Dst: 2, Ack: 9, Flags: wire.ACK, Opt: wire.TCPOptions{HasTS: true, SACK: []wire.Range{{Start: 1, End: 2}, {Start: 3, End: 4}}}, Payload: []byte("abc")}
	v4 := func(proto uint8, pl []byte) []byte {
		return eth(wire.EtherIPv4, wire.IPv4{TOS: 0xb9, ID: 7, DF: true, TTL: 9, Proto: proto, Src: a, Dst: b, Payload: pl}.Marshal())
	}
	v6 := func(proto uint8, pl []byte) wire.IPv6 {
		return wire.IPv6{TC: 0xb9, Flow: 0xabcde, Hop: 255, Src: c, Dst: d, Proto: proto, Payload: pl}
	}
	ext := v6(wire.ProtoTCP, syn.Marshal(c, d))
	ext.Ext = []wire.ExtHeader{{Proto: 0, Body: []byte{1, 4, 0, 0, 0, 0}}, {Proto: 43, Body: []byte{4, 0, 0, 0, 0, 0}}}
	ext.Frag, ext.FragID, ext.MF = true, 99, true
	ns := wire.ICMP{Type: wire.ICMP6NeighborSol, Payload: wire.ND{Target: d, LL: wire.MAC{1}, HasLL: true}.Marshal(1)}
	out := [][]byte{
		v4(wire.ProtoTCP, syn.Marshal(a, b)), v4(wire.ProtoTCP, sack.Marshal(a, b)), v4(wire.ProtoUDP, wire.UDP{Src: 5, Dst: 6}.Marshal(a, b)),
		v4(wire.ProtoICMP, wire.ICMP{Type: 8, Rest: 0x10002}.Marshal()), v4(wire.ProtoICMP, wire.ICMP{Type: 3, Code: 4, Rest: 1300}.Marshal()),
		eth(wire.EtherARP, wire.ARP{Op: 1, SenderAddr: a, TargetAddr: b}.Marshal()), eth(wire.EtherIPv6, ext.Marshal()),
		eth(wire.EtherIPv6, v6(wire.ProtoICMPv6, ns.Marshal6(c, d)).Marshal()), eth(0x9999, []byte("other")),
		eth(wire.EtherIPv4, wire.IPv4{TTL: 1, FragOff: 80, Proto: 6, Src: a, Dst: b, Options: []byte{1, 1, 1, 0}, Payload: []byte("later fragment")}.Marshal()),
	}
	for _, f := range out[:len(out):len(out)] { // truncations must agree too
		for n := 0; n < len(f); n += 9 {
			out = append(out, f[:n])
		}
	}
	return out
}

// TestDissectorsAgree runs the page's decoder under Node, when there is one,
// against the Go decoder.
func TestDissectorsAgree(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	vs := vectors()
	hx := make([]string, len(vs))
	for i, v := range vs {
		hx[i] = hex.EncodeToString(v)
	}
	in, _ := json.Marshal(hx)
	js, _ := filepath.Abs("page/dissect.js")
	cmd := exec.Command(node, "-e", `const {dissect}=require(process.argv[1]);let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.stringify(JSON.parse(s).map(h=>dissect(Uint8Array.from(Buffer.from(h,"hex"))).map(f=>({Layer:f.layer,Name:f.name,Off:f.off,Len:f.len,Hex:f.hex}))))))`, js)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var got [][]wire.Field
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	n := 0
	for i, v := range vs {
		want := wire.Dissect(v)
		n += len(want)
		if len(got[i])+len(want) > 0 && !reflect.DeepEqual(got[i], want) {
			t.Errorf("vector %d\nGo %v\nJS %v", i, want, got[i])
		}
	}
	t.Logf("%d frames, %d fields", len(vs), n)
}

// TestDissectTilesHeaders: without gaps the fields of a frame must cover every
// header bit exactly once.
func TestDissectTilesHeaders(t *testing.T) {
	for i, v := range vectors() {
		at := 0
		for _, f := range wire.Dissect(v) {
			if f.Off != at {
				t.Fatalf("vector %d: %s %s starts at bit %d, expected %d", i, f.Layer, f.Name, f.Off, at)
			}
			at += f.Len
		}
	}
}
