package pcap

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"testing"
	"time"
)

func sample() []byte {
	var b bytes.Buffer
	w := NewWriter(&b)
	w.AddInterface("a-b")
	w.AddInterface("b-c")
	w.Write(Packet{If: 0, Time: 1500 * time.Millisecond, Data: []byte("hello")})
	w.Write(Packet{If: 1, Time: 3*time.Hour + 7, Data: []byte("truncated"), OrigLen: 1500, Comment: "lost"})
	return b.Bytes()
}

func TestRoundTrip(t *testing.T) {
	f, err := Read(sample())
	want := &File{Interfaces: []string{"a-b", "b-c"}, Packets: []Packet{
		{If: 0, Time: 1500 * time.Millisecond, Data: []byte("hello"), OrigLen: 5},
		{If: 1, Time: 3*time.Hour + 7, Data: []byte("truncated"), OrigLen: 1500, Comment: "lost"}}}
	if err != nil || !reflect.DeepEqual(f, want) {
		t.Fatalf("%v\n%+v\n%+v", err, f, want)
	}
}

// TestKnownBytes pins the layout of the first blocks against the pcapng draft.
func TestKnownBytes(t *testing.T) {
	got := hex.EncodeToString(sample()[:48])
	want := "0a0d0d0a" + "30000000" + "4d3c2b1a" + "0100" + "0000" + "ffffffffffffffff" + // SHB
		"0400" + "0a00" + "7061636b65746c6f6f6d" + "0000" + "00000000" + "30000000"
	if got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
}

// TestBigEndianMicroseconds reads a section written by a big-endian machine
// with the default microsecond resolution and a simple packet block.
func TestBigEndianMicroseconds(t *testing.T) {
	be := binary.BigEndian
	blk := func(ty uint32, body []byte) []byte {
		b := be.AppendUint32(nil, ty)
		b = be.AppendUint32(b, uint32(len(body)+12))
		return be.AppendUint32(append(b, body...), uint32(len(body)+12))
	}
	u := func(v ...uint32) (b []byte) {
		for _, x := range v {
			b = be.AppendUint32(b, x)
		}
		return
	}
	in := blk(blockSHB, append(u(magic), u(0x00010000, 0xffffffff, 0xffffffff)...))
	in = append(in, blk(blockIDB, u(0x00010000, 65535))...)
	in = append(in, blk(99, u(1))...) // unknown: skipped
	in = append(in, blk(blockEPB, append(u(0, 0, 2_000_001, 4, 4), "abcd"...))...)
	in = append(in, blk(blockSPB, append(u(3), "xyz\x00"...))...)
	f, err := Read(in)
	if err != nil || len(f.Packets) != 2 || f.Packets[0].Time != 2*time.Second+time.Microsecond || string(f.Packets[0].Data) != "abcd" || string(f.Packets[1].Data) != "xyz" {
		t.Fatalf("%v %+v", err, f)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(sample())
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Read(b)
		if err != nil || len(r.Interfaces) == 0 {
			return
		}
		var out bytes.Buffer
		w := NewWriter(&out)
		for _, n := range r.Interfaces {
			w.AddInterface(n)
		}
		for _, p := range r.Packets {
			if err := w.Write(p); err != nil {
				t.Fatal(err)
			}
		}
		r2, err := Read(out.Bytes())
		if err != nil || len(r2.Packets) != len(r.Packets) {
			t.Fatalf("%v: %d packets became %d", err, len(r.Packets), len(r2.Packets))
		}
	})
}
