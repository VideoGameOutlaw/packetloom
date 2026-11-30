// Package sock adapts a stack.Host to the blocking net.Conn and net.Listener
// interfaces. It is the only package with goroutines: one lock guards the
// host, one goroutine runs its timers, and frames leave through a function.
package sock

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/tcp"
)

// Net runs a host in real time.
type Net struct {
	mu    sync.Mutex
	cond  *sync.Cond
	h     *stack.Host
	start time.Time
	send  func([]byte)
	timer *time.Timer
	done  bool
	conns map[*Conn]struct{}
}

// New starts a host. send transmits a frame from interface 0; it is called
// with the lock held and must not block or call back.
func New(h *stack.Host, send func([]byte)) *Net {
	n := &Net{h: h, start: time.Now().Add(-time.Second), send: send, conns: map[*Conn]struct{}{}}
	n.cond = sync.NewCond(&n.mu)
	n.timer = time.AfterFunc(time.Hour, n.tick)
	n.mu.Lock()
	n.pump(nil)
	n.mu.Unlock()
	return n
}

func (n *Net) now() stack.Time { return time.Since(n.start) }

func (n *Net) tick() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.done {
		n.pump(nil)
	}
}

// pump advances the host, transmits, re-arms the timer and wakes waiters. The
// lock must be held.
func (n *Net) pump(frame []byte) {
	for _, o := range n.h.Step(n.now(), 0, frame) {
		n.send(o.Frame)
	}
	for c := range n.conns { // keep discarding what nobody will read
		if c.closed {
			c.drain()
		}
	}
	n.arm()
	n.cond.Broadcast()
}

func (n *Net) flush() {
	for _, o := range n.h.Drain(n.now()) {
		n.send(o.Frame)
	}
	n.arm()
}

func (n *Net) arm() {
	if n.done {
		return
	}
	d := time.Hour
	if t, ok := n.h.NextTimer(); ok {
		d = max(t-n.now(), 0)
	}
	n.timer.Reset(d)
}

// Input delivers a received frame.
func (n *Net) Input(frame []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.done {
		n.pump(frame)
	}
}

// Close stops the host. Open connections fail.
func (n *Net) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.done = true
	n.timer.Stop()
	n.cond.Broadcast()
}

// Conn is a TCP connection.
type Conn struct {
	n             *Net
	c             *tcp.Conn
	local, remote net.Addr
	closed        bool
	rd, wr        deadline
}

type deadline struct {
	at time.Time
	t  *time.Timer
}

func (d *deadline) passed() bool { return !d.at.IsZero() && !time.Now().Before(d.at) }

func (d *deadline) set(n *Net, at time.Time) {
	if d.t != nil {
		d.t.Stop()
		d.t = nil
	}
	d.at = at
	if !at.IsZero() {
		d.t = time.AfterFunc(time.Until(at), func() {
			n.mu.Lock()
			n.cond.Broadcast()
			n.mu.Unlock()
		})
	}
	n.cond.Broadcast()
}

func (n *Net) wrap(c *tcp.Conn, local, remote netip.AddrPort) *Conn {
	w := &Conn{n: n, c: c, local: net.TCPAddrFromAddrPort(local), remote: net.TCPAddrFromAddrPort(remote)}
	n.conns[w] = struct{}{}
	return w
}

// Dial opens a connection, waiting up to the timeout.
func (n *Net) Dial(dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.h.Dial(n.now(), dst)
	if c == nil {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
	}
	w := n.wrap(c, n.h.LocalAddr(c), dst)
	n.flush()
	var d deadline
	if timeout > 0 {
		d.set(n, time.Now().Add(timeout))
		defer d.set(n, time.Time{})
	}
	for c.State() == tcp.SynSent || c.State() == tcp.SynRcvd {
		if n.done || d.passed() {
			c.Abort(n.now())
			delete(n.conns, w)
			err := error(os.ErrDeadlineExceeded)
			if n.done {
				err = net.ErrClosed
			}
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: err}
		}
		n.cond.Wait()
	}
	if c.Err() != nil {
		delete(n.conns, w)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: c.Err()}
	}
	return w, nil
}

func (c *Conn) opErr(op string, err error) error {
	return &net.OpError{Op: op, Net: "tcp", Source: c.local, Addr: c.remote, Err: err}
}

// Read implements net.Conn.
func (c *Conn) Read(b []byte) (int, error) {
	n := c.n
	n.mu.Lock()
	defer n.mu.Unlock()
	for {
		switch {
		case c.closed || n.done:
			return 0, c.opErr("read", net.ErrClosed)
		case c.rd.passed():
			return 0, c.opErr("read", os.ErrDeadlineExceeded)
		case len(b) == 0:
			return 0, nil
		case c.c.Readable() > 0:
			k := c.c.Read(n.now(), b)
			n.flush()
			return k, nil
		case c.c.Err() != nil:
			return 0, c.opErr("read", c.c.Err())
		case c.c.EOF():
			return 0, io.EOF
		}
		n.cond.Wait()
	}
}

// Write implements net.Conn.
func (c *Conn) Write(b []byte) (int, error) {
	n := c.n
	n.mu.Lock()
	defer n.mu.Unlock()
	done := 0
	for {
		switch {
		case c.closed || n.done:
			return done, c.opErr("write", net.ErrClosed)
		case c.wr.passed():
			return done, c.opErr("write", os.ErrDeadlineExceeded)
		case c.c.Err() != nil:
			return done, c.opErr("write", c.c.Err())
		case c.c.State() != tcp.Established && c.c.State() != tcp.CloseWait:
			return done, c.opErr("write", io.ErrClosedPipe)
		}
		if done == len(b) {
			return done, nil
		}
		if k := c.c.Write(n.now(), b[done:]); k > 0 {
			done += k
			n.flush()
			continue
		}
		n.cond.Wait()
	}
}

func (c *Conn) drain() {
	var buf [4096]byte
	for c.c.Readable() > 0 {
		c.c.Read(c.n.now(), buf[:])
	}
	if c.c.State() == tcp.Closed {
		delete(c.n.conns, c)
	}
}

// Close implements net.Conn. Data already written is still delivered.
func (c *Conn) Close() error {
	n := c.n
	n.mu.Lock()
	defer n.mu.Unlock()
	if c.closed {
		return c.opErr("close", net.ErrClosed)
	}
	c.closed = true
	c.c.Close(n.now())
	c.drain()
	n.flush()
	n.cond.Broadcast()
	return nil
}

// CloseWrite sends FIN and leaves the read side open.
func (c *Conn) CloseWrite() error {
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	c.c.Close(c.n.now())
	c.n.flush()
	return nil
}

// LocalAddr implements net.Conn.
func (c *Conn) LocalAddr() net.Addr { return c.local }

// RemoteAddr implements net.Conn.
func (c *Conn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline implements net.Conn.
func (c *Conn) SetDeadline(t time.Time) error {
	c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

// SetReadDeadline implements net.Conn.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	c.rd.set(c.n, t)
	return nil
}

// SetWriteDeadline implements net.Conn.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	c.wr.set(c.n, t)
	return nil
}

// Listener implements net.Listener.
type Listener struct {
	n      *Net
	port   uint16
	closed bool
}

// Listen accepts connections on a port.
func (n *Net) Listen(port uint16, cfg tcp.Config, backlog int) *Listener {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.h.Listen(port, cfg, backlog, true)
	return &Listener{n: n, port: port}
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	n := l.n
	n.mu.Lock()
	defer n.mu.Unlock()
	for {
		if l.closed || n.done {
			return nil, &net.OpError{Op: "accept", Net: "tcp", Err: net.ErrClosed}
		}
		if c := n.h.Accept(l.port); c != nil {
			return n.wrap(c, n.h.LocalAddr(c), n.h.RemoteAddr(c)), nil
		}
		n.cond.Wait()
	}
}

// Close implements net.Listener.
func (l *Listener) Close() error {
	l.n.mu.Lock()
	defer l.n.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	l.closed = true
	l.n.h.Unlisten(l.n.now(), l.port)
	l.n.flush()
	l.n.cond.Broadcast()
	return nil
}

// Addr implements net.Listener.
func (l *Listener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(l.n.h.Addr(), l.port))
}
