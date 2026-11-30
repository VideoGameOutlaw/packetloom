// Package pcap writes and reads pcapng capture files.
package pcap

import (
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const (
	blockSHB = 0x0a0d0d0a
	blockIDB = 1
	blockSPB = 3
	blockEPB = 6
	magic    = 0x1a2b3c4d
	// LinkEthernet is LINKTYPE_ETHERNET.
	LinkEthernet = 1
	snapLen      = 262144 // some readers do not accept 0 for no limit
)

// ErrFormat reports a damaged file.
var ErrFormat = errors.New("pcap: malformed pcapng")

// Packet is one captured frame.
type Packet struct {
	If      int
	Time    time.Duration
	Data    []byte
	OrigLen int
	Comment string
}

// Writer writes a little-endian pcapng section with nanosecond timestamps.
type Writer struct {
	w     io.Writer
	err   error
	ifs   int
	first bool
}

// NewWriter returns a writer; the header is written with the first block.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w, first: true} }

var le = binary.LittleEndian

func pad4(n int) int { return (n + 3) &^ 3 }

func option(b []byte, code uint16, v []byte) []byte {
	b = le.AppendUint16(b, code)
	b = le.AppendUint16(b, uint16(len(v)))
	b = append(b, v...)
	return append(b, make([]byte, pad4(len(v))-len(v))...)
}

func (w *Writer) block(t uint32, body []byte) error {
	if w.err != nil {
		return w.err
	}
	n := uint32(len(body) + 12)
	b := le.AppendUint32(nil, t)
	b = le.AppendUint32(b, n)
	b = append(b, body...)
	b = le.AppendUint32(b, n)
	_, w.err = w.w.Write(b)
	return w.err
}

// AddInterface declares an interface and returns its index.
func (w *Writer) AddInterface(name string) (int, error) {
	if w.first {
		w.first = false
		b := le.AppendUint32(nil, magic)
		b = le.AppendUint16(b, 1)
		b = le.AppendUint16(b, 0)
		b = le.AppendUint64(b, ^uint64(0))
		b = option(b, 4, []byte("packetloom"))
		b = le.AppendUint32(b, 0)
		w.block(blockSHB, b)
	}
	b := le.AppendUint16(nil, LinkEthernet)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, snapLen)
	b = option(b, 2, []byte(name))
	b = option(b, 9, []byte{9}) // nanoseconds
	b = le.AppendUint32(b, 0)
	w.ifs++
	return w.ifs - 1, w.block(blockIDB, b)
}

// Write appends a packet.
func (w *Writer) Write(p Packet) error {
	if p.If < 0 || p.If >= w.ifs {
		return errors.New("pcap: undeclared interface")
	}
	orig := max(p.OrigLen, len(p.Data))
	b := le.AppendUint32(nil, uint32(p.If))
	b = le.AppendUint32(b, uint32(uint64(p.Time)>>32))
	b = le.AppendUint32(b, uint32(p.Time))
	b = le.AppendUint32(b, uint32(len(p.Data)))
	b = le.AppendUint32(b, uint32(orig))
	b = append(b, p.Data...)
	b = append(b, make([]byte, pad4(len(p.Data))-len(p.Data))...)
	if p.Comment != "" {
		b = option(b, 1, []byte(p.Comment))
		b = le.AppendUint32(b, 0)
	}
	return w.block(blockEPB, b)
}

// File is a decoded capture.
type File struct {
	Interfaces []string
	Packets    []Packet
}

// Read decodes a pcapng file of either byte order. Unknown blocks are skipped.
func Read(data []byte) (*File, error) {
	f := &File{}
	var bo binary.ByteOrder = le
	type iface struct{ perSec uint64 }
	var ifs []iface
	base := 0
	for off := 0; off < len(data); {
		b := data[off:]
		if len(b) < 12 {
			return f, ErrFormat
		}
		t := bo.Uint32(b)
		if t == blockSHB {
			switch {
			case le.Uint32(b[8:]) == magic:
				bo = le
			case binary.BigEndian.Uint32(b[8:]) == magic:
				bo = binary.BigEndian
			default:
				return f, ErrFormat
			}
			base = len(f.Interfaces)
		} else if off == 0 {
			return f, ErrFormat
		}
		n := int(bo.Uint32(b[4:]))
		if n < 12 || n%4 != 0 || n > len(b) || int(bo.Uint32(b[n-4:])) != n {
			return f, ErrFormat
		}
		body := b[8 : n-4]
		switch t {
		case blockIDB:
			if len(body) < 8 {
				return f, ErrFormat
			}
			name, res := "", uint64(1e6)
			walkOptions(bo, body[8:], func(code uint16, v []byte) {
				switch {
				case code == 2:
					name = string(v)
				case code == 9 && len(v) == 1 && v[0]&0x80 == 0 && v[0] <= 18:
					res = 1
					for range v[0] {
						res *= 10
					}
				case code == 9 && len(v) == 1 && v[0]&0x7f < 63:
					res = 1 << (v[0] & 0x7f)
				}
			})
			f.Interfaces = append(f.Interfaces, name)
			ifs = append(ifs, iface{res})
		case blockEPB:
			if len(body) < 20 {
				return f, ErrFormat
			}
			id := base + int(bo.Uint32(body))
			cl := int(bo.Uint32(body[12:]))
			if id < base || id >= len(ifs) || cl < 0 || cl > len(body)-20 {
				return f, ErrFormat
			}
			ts := uint64(bo.Uint32(body[4:]))<<32 | uint64(bo.Uint32(body[8:]))
			res := ifs[id].perSec
			d := time.Duration(ts/res) * time.Second
			d += time.Duration(float64(ts%res) / float64(res) * 1e9)
			if res == 1e9 {
				d = time.Duration(ts)
			}
			p := Packet{If: id, Time: d, Data: body[20 : 20+cl], OrigLen: int(bo.Uint32(body[16:]))}
			if e := 20 + pad4(cl); e <= len(body) {
				walkOptions(bo, body[e:], func(code uint16, v []byte) {
					if code == 1 {
						p.Comment = string(v)
					}
				})
			}
			f.Packets = append(f.Packets, p)
		case blockSPB:
			if len(body) < 4 || base >= len(ifs) {
				return f, ErrFormat
			}
			orig := int(bo.Uint32(body))
			f.Packets = append(f.Packets, Packet{If: base, Data: body[4:min(len(body), 4+max(orig, 0))], OrigLen: orig})
		}
		off += n
	}
	return f, nil
}

func walkOptions(bo binary.ByteOrder, b []byte, f func(uint16, []byte)) {
	for len(b) >= 4 {
		code, n := bo.Uint16(b), int(bo.Uint16(b[2:]))
		if code == 0 || 4+n > len(b) {
			return
		}
		f(code, b[4:4+n])
		b = b[min(len(b), 4+pad4(n)):]
	}
}
