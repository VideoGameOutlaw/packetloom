package http2

import (
	"errors"
	"strings"
)

// Header is one header field. Names are lower case.
type Header struct{ Name, Value string }

// Sensitive fields are encoded so that intermediaries never index them.
func sensitive(n string) bool { return n == "authorization" || n == "cookie" || n == "set-cookie" }

// ErrCompression is a decoding failure, fatal to the connection.
var ErrCompression = errors.New("http2: header compression error")

func (h Header) size() int { return len(h.Name) + len(h.Value) + 32 }

// table is the dynamic table of RFC 7541 section 2.3.2, newest first.
type table struct {
	ents []Header
	size int
	max  int
}

func (t *table) add(h Header) {
	t.ents = append([]Header{h}, t.ents...)
	t.size += h.size()
	t.evict()
}

func (t *table) evict() {
	for t.size > t.max {
		last := t.ents[len(t.ents)-1]
		t.ents = t.ents[:len(t.ents)-1]
		t.size -= last.size()
	}
}

func (t *table) at(i int) (Header, bool) {
	switch {
	case i >= 1 && i <= 61:
		return staticTable[i-1], true
	case i > 61 && i-62 < len(t.ents):
		return t.ents[i-62], true
	}
	return Header{}, false
}

var staticIndex, staticName = func() (map[Header]int, map[string]int) {
	a, b := map[Header]int{}, map[string]int{}
	for i, h := range staticTable {
		a[h] = i + 1
		if b[h.Name] == 0 {
			b[h.Name] = i + 1
		}
	}
	return a, b
}()

// find returns the index of an exact match, or of a name match.
func (t *table) find(h Header) (exact, name int) {
	if i := staticIndex[h]; i != 0 {
		return i, i
	}
	name = staticName[h.Name]
	for i, e := range t.ents {
		if e == h {
			return i + 62, i + 62
		}
		if name == 0 && e.Name == h.Name {
			name = i + 62
		}
	}
	return 0, name
}

func appendInt(b []byte, first byte, bits uint, v int) []byte {
	limit := 1<<bits - 1
	if v < limit {
		return append(b, first|byte(v))
	}
	b = append(b, first|byte(limit))
	for v -= limit; v >= 128; v >>= 7 {
		b = append(b, byte(v)|0x80)
	}
	return append(b, byte(v))
}

func readInt(b []byte, bits uint) (v int, rest []byte, err error) {
	if len(b) == 0 {
		return 0, nil, ErrCompression
	}
	limit := 1<<bits - 1
	v = int(b[0]) & limit
	b = b[1:]
	if v < limit {
		return v, b, nil
	}
	for shift := uint(0); ; shift += 7 {
		if len(b) == 0 || shift > 28 {
			return 0, nil, ErrCompression
		}
		c := b[0]
		b = b[1:]
		v += int(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, b, nil
		}
	}
}

func huffmanLen(s string) int {
	n := 0
	for i := range len(s) {
		n += int(huffLen[s[i]])
	}
	return (n + 7) / 8
}

func appendHuffman(b []byte, s string) []byte {
	var acc uint64
	var n uint
	for i := range len(s) {
		l := uint(huffLen[s[i]])
		acc = acc<<l | uint64(huffCode[s[i]])
		n += l
		for n >= 8 {
			n -= 8
			b = append(b, byte(acc>>n))
		}
	}
	if n > 0 {
		b = append(b, byte(acc<<(8-n))|byte(0xff>>n))
	}
	return b
}

type huffNode struct {
	next [2]*huffNode
	sym  int
}

var huffRoot = func() *huffNode {
	root := &huffNode{sym: -1}
	for s := range 257 {
		code, l := uint32(0x3fffffff), 30 // EOS
		if s < 256 {
			code, l = huffCode[s], int(huffLen[s])
		}
		n := root
		for i := l - 1; i >= 0; i-- {
			bit := code >> i & 1
			if n.next[bit] == nil {
				n.next[bit] = &huffNode{sym: -1}
			}
			n = n.next[bit]
		}
		n.sym = s
	}
	return root
}()

func decodeHuffman(b []byte, limit int) (string, error) {
	var sb strings.Builder
	n := huffRoot
	depth, ones := 0, true
	for _, c := range b {
		for i := 7; i >= 0; i-- {
			bit := c >> i & 1
			n = n.next[bit]
			if n == nil {
				return "", ErrCompression
			}
			depth++
			ones = ones && bit == 1
			if n.sym >= 0 {
				if n.sym == 256 || sb.Len() >= limit {
					return "", ErrCompression
				}
				sb.WriteByte(byte(n.sym))
				n, depth, ones = huffRoot, 0, true
			}
		}
	}
	if depth > 7 || !ones { // padding must be a short prefix of EOS
		return "", ErrCompression
	}
	return sb.String(), nil
}

func appendString(b []byte, s string) []byte {
	if n := huffmanLen(s); n < len(s) {
		return appendHuffman(appendInt(b, 0x80, 7, n), s)
	}
	return append(appendInt(b, 0, 7, len(s)), s...)
}

func readString(b []byte, limit int) (string, []byte, error) {
	if len(b) == 0 {
		return "", nil, ErrCompression
	}
	huff := b[0]&0x80 != 0
	n, b, err := readInt(b, 7)
	if err != nil || n > len(b) {
		return "", nil, ErrCompression
	}
	if huff {
		s, err := decodeHuffman(b[:n], limit)
		return s, b[n:], err
	}
	if n > limit {
		return "", nil, ErrCompression
	}
	return string(b[:n]), b[n:], nil
}

// Encoder compresses header lists.
type Encoder struct {
	t       table
	pending bool // announce a table size change
	low     int
}

// NewEncoder returns an encoder with the default 4096 octet table.
func NewEncoder() *Encoder { return &Encoder{t: table{max: 4096}} }

// SetMax changes the table limit; the change is announced in the next block.
func (e *Encoder) SetMax(n int) {
	n = min(n, 4096)
	if !e.pending || n < e.low {
		e.low = n
	}
	e.pending = true
	e.t.max = n
	e.t.evict()
}

// Encode appends a header block.
func (e *Encoder) Encode(b []byte, hs []Header) []byte {
	if e.pending {
		e.pending = false
		if e.low < e.t.max {
			b = appendInt(b, 0x20, 5, e.low)
		}
		b = appendInt(b, 0x20, 5, e.t.max)
	}
	for _, h := range hs {
		exact, name := e.t.find(h)
		if exact != 0 {
			b = appendInt(b, 0x80, 7, exact)
			continue
		}
		index := !sensitive(h.Name) && h.size() <= e.t.max*3/4
		switch {
		case index:
			b = appendInt(b, 0x40, 6, name)
		case sensitive(h.Name):
			b = appendInt(b, 0x10, 4, name)
		default:
			b = appendInt(b, 0, 4, name)
		}
		if name == 0 {
			b = appendString(b, h.Name)
		}
		b = appendString(b, h.Value)
		if index {
			e.t.add(h)
		}
	}
	return b
}

// Decoder expands header blocks.
type Decoder struct {
	t       table
	allowed int
	MaxList int // limit on the decoded list size
}

// NewDecoder returns a decoder with the default 4096 octet table.
func NewDecoder() *Decoder {
	return &Decoder{t: table{max: 4096}, allowed: 4096, MaxList: 64 << 10}
}

// Decode expands one complete block.
func (d *Decoder) Decode(b []byte) (hs []Header, err error) {
	total := 0
	for first := true; len(b) > 0; first = false {
		c := b[0]
		var h Header
		var i int
		switch {
		case c&0x80 != 0:
			if i, b, err = readInt(b, 7); err != nil {
				return nil, err
			}
			var ok bool
			if h, ok = d.t.at(i); !ok {
				return nil, ErrCompression
			}
		case c&0xe0 == 0x20:
			if i, b, err = readInt(b, 5); err != nil || i > d.allowed || !first && len(hs) > 0 {
				return nil, ErrCompression
			}
			d.t.max = i
			d.t.evict()
			continue
		default:
			bits := uint(4)
			if c&0xc0 == 0x40 {
				bits = 6
			}
			if i, b, err = readInt(b, bits); err != nil {
				return nil, err
			}
			if i != 0 {
				n, ok := d.t.at(i)
				if !ok {
					return nil, ErrCompression
				}
				h.Name = n.Name
			} else if h.Name, b, err = readString(b, d.MaxList); err != nil {
				return nil, err
			}
			if h.Value, b, err = readString(b, d.MaxList); err != nil {
				return nil, err
			}
			if bits == 6 {
				if h.size() > d.t.max {
					d.t.ents, d.t.size = nil, 0
				} else {
					d.t.add(h)
				}
			}
		}
		if total += h.size(); total > d.MaxList {
			return nil, ErrCompression
		}
		hs = append(hs, h)
	}
	return hs, nil
}
