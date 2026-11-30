// Package http1 is an HTTP/1.1 message engine (RFC 9112) as a pure state
// machine: bytes in, messages out. It rejects the ambiguities that enable
// request smuggling instead of repairing them.
package http1

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Header is an ordered list of fields.
type Header []Field

// Field is one header field.
type Field struct{ Name, Value string }

// Get returns the first value of a field, ignoring case.
func (h Header) Get(name string) string {
	for _, f := range h {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

func (h Header) all(name string) (v []string) {
	for _, f := range h {
		if strings.EqualFold(f.Name, name) {
			v = append(v, f.Value)
		}
	}
	return
}

// Message is a request or a response.
type Message struct {
	Method, Target string // requests
	Status         int    // responses
	Reason         string
	Minor          int // HTTP/1.Minor
	Header         Header
	Trailer        Header
	Body           []byte
	Close          bool // the connection ends after this message

	noBody bool // a response to HEAD
}

// Parse errors. All are fatal to the connection.
var (
	ErrLine      = errors.New("http1: malformed start line")
	ErrHeader    = errors.New("http1: malformed header")
	ErrLength    = errors.New("http1: ambiguous or invalid body length")
	ErrChunk     = errors.New("http1: malformed chunk")
	ErrTooLarge  = errors.New("http1: message too large")
	ErrTruncated = errors.New("http1: connection closed inside a message")
)

type phase uint8

const (
	start phase = iota
	fields
	body
	untilClose
	chunkSize
	chunkData
	chunkEnd
	trailers
	dead
)

// Parser decodes a stream of messages.
type Parser struct {
	MaxHeader, MaxBody int

	client  bool
	methods []string // methods of outstanding requests, for response framing
	buf     []byte
	ph      phase
	m       *Message
	need    int
	used    int
	err     error
	skipped bool
}

// NewRequestParser decodes requests, for a server.
func NewRequestParser() *Parser { return &Parser{MaxHeader: 64 << 10, MaxBody: 16 << 20} }

// NewResponseParser decodes responses, for a client.
func NewResponseParser() *Parser {
	return &Parser{MaxHeader: 64 << 10, MaxBody: 64 << 20, client: true}
}

// Expect records the method of a request sent, so that its response is framed
// correctly.
func (p *Parser) Expect(method string) { p.methods = append(p.methods, method) }

// Step consumes bytes and returns the messages completed by them.
func (p *Parser) Step(b []byte) ([]*Message, error) {
	p.buf = append(p.buf, b...)
	var out []*Message
	for p.err == nil {
		m, more := p.next()
		if m != nil {
			out = append(out, m)
		}
		if !more {
			break
		}
	}
	return out, p.err
}

// EOF tells the parser that the stream ended. A response framed by the end of
// the connection completes here.
func (p *Parser) EOF() (*Message, error) {
	if p.err != nil {
		return nil, p.err
	}
	if p.ph == untilClose {
		m := p.m
		m.Body = p.buf
		p.buf, p.m, p.ph = nil, nil, dead
		return m, nil
	}
	if p.ph != start && p.ph != dead || len(p.buf) > 0 && p.ph == start {
		p.err = ErrTruncated
	}
	return nil, p.err
}

func (p *Parser) fail(e error) (*Message, bool) {
	p.err = e
	p.ph = dead
	return nil, false
}

// line takes one CRLF-terminated line. Bare LF is an error.
func (p *Parser) line() (string, bool) {
	i := bytes.IndexByte(p.buf, '\n')
	if i < 0 {
		if p.used+len(p.buf) > p.MaxHeader {
			p.err = ErrTooLarge
		}
		return "", false
	}
	if p.used += i + 1; p.used > p.MaxHeader {
		p.err = ErrTooLarge
		return "", false
	}
	if i == 0 || p.buf[i-1] != '\r' {
		p.err = ErrLine
		return "", false
	}
	s := string(p.buf[:i-1])
	p.buf = p.buf[i+1:]
	return s, true
}

func (p *Parser) next() (*Message, bool) {
	switch p.ph {
	case start:
		p.used = 0
		if !p.client && !p.skipped && bytes.HasPrefix(p.buf, []byte("\r\n")) {
			p.buf = p.buf[2:] // RFC 9112 section 2.2: one empty line
			p.skipped = true
		}
		s, ok := p.line()
		if !ok {
			return nil, false
		}
		p.m = &Message{}
		if err := p.startLine(s); err != nil {
			return p.fail(err)
		}
		p.ph = fields
	case fields, trailers:
		s, ok := p.line()
		if !ok {
			return nil, false
		}
		if s == "" {
			if p.ph == trailers {
				return p.finish()
			}
			return p.framing()
		}
		f, err := field(s)
		if err != nil {
			return p.fail(err)
		}
		if p.ph == trailers {
			p.m.Trailer = append(p.m.Trailer, f)
		} else {
			p.m.Header = append(p.m.Header, f)
		}
	case body:
		n := min(p.need, len(p.buf))
		p.m.Body = append(p.m.Body, p.buf[:n]...)
		p.buf = p.buf[n:]
		if p.need -= n; p.need == 0 {
			return p.finish()
		}
		return nil, false
	case chunkSize:
		s, ok := p.line()
		if !ok {
			return nil, false
		}
		s, _, _ = strings.Cut(s, ";")
		s = strings.TrimRight(s, " \t")
		n, err := strconv.ParseUint(s, 16, 31)
		if err != nil || strings.HasPrefix(s, "+") {
			return p.fail(ErrChunk)
		}
		if len(p.m.Body)+int(n) > p.MaxBody {
			return p.fail(ErrTooLarge)
		}
		p.need, p.used = int(n), 0
		p.ph = chunkData
		if n == 0 {
			p.ph = trailers
		}
	case chunkData:
		n := min(p.need, len(p.buf))
		p.m.Body = append(p.m.Body, p.buf[:n]...)
		p.buf = p.buf[n:]
		if p.need -= n; p.need > 0 {
			return nil, false
		}
		p.ph = chunkEnd
	case chunkEnd:
		if len(p.buf) < 2 {
			return nil, false
		}
		if p.buf[0] != '\r' || p.buf[1] != '\n' {
			return p.fail(ErrChunk)
		}
		p.buf = p.buf[2:]
		p.ph = chunkSize
	case untilClose:
		if len(p.buf) > p.MaxBody {
			return p.fail(ErrTooLarge)
		}
		return nil, false
	case dead:
		p.buf = nil
		return nil, false
	}
	return nil, true
}

func token(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' || c|32 >= 'a' && c|32 <= 'z' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 {
			continue
		}
		return false
	}
	return s != ""
}

func (p *Parser) startLine(s string) error {
	version := func(v string) bool {
		if len(v) != 8 || v[:7] != "HTTP/1." || v[7] < '0' || v[7] > '9' {
			return false
		}
		p.m.Minor = int(v[7] - '0')
		return true
	}
	a, rest, ok1 := strings.Cut(s, " ")
	b, c, ok2 := strings.Cut(rest, " ")
	if p.client {
		if !ok1 || !version(a) || len(b) != 3 {
			return ErrLine
		}
		n, err := strconv.Atoi(b)
		if err != nil || n < 100 {
			return ErrLine
		}
		p.m.Status, p.m.Reason = n, c
		return nil
	}
	if !ok1 || !ok2 || !token(a) || b == "" || !version(c) {
		return ErrLine
	}
	for i := range len(b) {
		if b[i] <= ' ' || b[i] == 127 {
			return ErrLine
		}
	}
	p.m.Method, p.m.Target = a, b
	return nil
}

func field(s string) (Field, error) {
	n, v, ok := strings.Cut(s, ":")
	if !ok || !token(n) { // also rejects obsolete folding and space before colon
		return Field{}, ErrHeader
	}
	v = strings.Trim(v, " \t")
	for i := range len(v) {
		if v[i] < ' ' && v[i] != '\t' || v[i] == 127 {
			return Field{}, ErrHeader
		}
	}
	return Field{n, v}, nil
}

// framing decides how the body ends (RFC 9112 section 6.3).
func (p *Parser) framing() (*Message, bool) {
	m := p.m
	for _, v := range m.Header.all("Connection") {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "close") {
				m.Close = true
			}
		}
	}
	if m.Minor == 0 && !strings.EqualFold(m.Header.Get("Connection"), "keep-alive") {
		m.Close = true
	}
	te, cl := m.Header.all("Transfer-Encoding"), m.Header.all("Content-Length")
	if p.client {
		method := ""
		if len(p.methods) > 0 {
			method = p.methods[0]
		}
		if m.Status >= 200 && len(p.methods) > 0 {
			p.methods = p.methods[1:]
		}
		if method == "HEAD" || m.Status < 200 || m.Status == 204 || m.Status == 304 {
			return p.finish()
		}
	} else if m.Minor >= 1 && len(m.Header.all("Host")) != 1 {
		return p.fail(ErrHeader)
	}
	switch {
	case len(te) > 0:
		if len(cl) > 0 || len(te) > 1 || !strings.EqualFold(te[0], "chunked") || m.Minor == 0 {
			return p.fail(ErrLength)
		}
		p.ph, p.used = chunkSize, 0
	case len(cl) > 0:
		for _, c := range cl {
			if c != cl[0] {
				return p.fail(ErrLength)
			}
		}
		n, err := strconv.ParseUint(cl[0], 10, 31)
		if err != nil || strings.HasPrefix(cl[0], "+") {
			return p.fail(ErrLength)
		}
		if int(n) > p.MaxBody {
			return p.fail(ErrTooLarge)
		}
		p.need, p.ph = int(n), body
		if n == 0 {
			return p.finish()
		}
	case p.client:
		p.ph, m.Close = untilClose, true
	default:
		return p.finish()
	}
	return nil, true
}

func (p *Parser) finish() (*Message, bool) {
	m := p.m
	p.m, p.ph, p.skipped = nil, start, false
	if m.Close && (!p.client || m.Status >= 200) {
		p.ph = dead // later bytes are not messages
	}
	return m, true
}

// Append encodes a message. A body without Transfer-Encoding is sent with
// Content-Length; with "Transfer-Encoding: chunked" it is chunked.
func (m *Message) Append(b []byte) []byte {
	if m.Method != "" {
		b = fmt.Appendf(b, "%s %s HTTP/1.1\r\n", m.Method, m.Target)
	} else {
		b = fmt.Appendf(b, "HTTP/1.1 %d %s\r\n", m.Status, m.Reason)
	}
	for _, f := range m.Header {
		b = fmt.Appendf(b, "%s: %s\r\n", f.Name, f.Value)
	}
	if m.Close && m.Header.Get("Connection") == "" {
		b = append(b, "Connection: close\r\n"...)
	}
	chunked := strings.EqualFold(m.Header.Get("Transfer-Encoding"), "chunked")
	bodiless := m.Status != 0 && (m.Status < 200 || m.Status == 204 || m.Status == 304)
	if !chunked && m.Header.Get("Content-Length") == "" && !bodiless && (len(m.Body) > 0 || m.Method == "") {
		b = fmt.Appendf(b, "Content-Length: %d\r\n", len(m.Body))
	}
	b = append(b, "\r\n"...)
	if bodiless || m.noBody {
		return b
	}
	if !chunked {
		return append(b, m.Body...)
	}
	for rest := m.Body; len(rest) > 0; {
		n := min(len(rest), 4096)
		b = fmt.Appendf(b, "%x\r\n%s\r\n", n, rest[:n])
		rest = rest[n:]
	}
	b = append(b, "0\r\n"...)
	for _, f := range m.Trailer {
		b = fmt.Appendf(b, "%s: %s\r\n", f.Name, f.Value)
	}
	return append(b, "\r\n"...)
}

// Server answers a stream of requests.
type Server struct {
	Handler func(*Message) *Message
	Closed  bool

	p         *Parser
	continued bool
}

// NewServer returns a server connection.
func NewServer(h func(*Message) *Message) *Server { return &Server{Handler: h, p: NewRequestParser()} }

// Step consumes bytes from the client and returns bytes to send. After it
// sets Closed the connection must be closed once they are written.
func (s *Server) Step(b []byte) []byte {
	if s.Closed {
		return nil
	}
	ms, err := s.p.Step(b)
	var out []byte
	for _, m := range ms {
		s.continued = false
		r := s.Handler(m)
		r.Close = r.Close || m.Close
		if m.Method == "HEAD" {
			c := *r
			c.noBody = true
			r = &c
		}
		out = r.Append(out)
		if r.Close {
			s.Closed = true
			return out
		}
	}
	if m := s.p.m; m != nil && err == nil && s.p.ph >= body && !s.continued && strings.EqualFold(m.Header.Get("Expect"), "100-continue") {
		s.continued = true
		out = append(out, "HTTP/1.1 100 Continue\r\n\r\n"...)
	}
	if err != nil {
		code, why := 400, "Bad Request"
		if err == ErrTooLarge {
			code, why = 413, "Content Too Large"
		}
		out = (&Message{Status: code, Reason: why, Close: true}).Append(out)
		s.Closed = true
	}
	return out
}

// Client issues requests, possibly pipelined, and matches their responses.
type Client struct{ p *Parser }

// NewClient returns a client connection.
func NewClient() *Client { return &Client{p: NewResponseParser()} }

// Send encodes a request.
func (c *Client) Send(m *Message) []byte {
	c.p.Expect(m.Method)
	return m.Append(nil)
}

// Step consumes bytes and returns final responses in request order.
func (c *Client) Step(b []byte) (out []*Message, err error) {
	ms, err := c.p.Step(b)
	for _, m := range ms {
		if m.Status >= 200 {
			out = append(out, m)
		}
	}
	return out, err
}

// EOF reports the end of the stream.
func (c *Client) EOF() (*Message, error) { return c.p.EOF() }
