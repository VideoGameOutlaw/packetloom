package sock

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/stack"
	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

func host(i byte) *stack.Host {
	h := stack.New(fmt.Sprint("h", i), uint64(i)+99)
	h.AddIface(wire.MAC{2, 0, 0, 0, 0, i}, 1400, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, i}), 24),
		netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 15: i}), 64))
	return h
}

// wirePair joins two hosts in this process with an asynchronous lossy wire.
func wirePair(t *testing.T, loss float64) (a, b *Net) {
	ca, cb := make(chan []byte, 1<<14), make(chan []byte, 1<<14)
	var mu sync.Mutex
	r := rand.New(rand.NewPCG(1, 9))
	put := func(c chan []byte) func([]byte) {
		return func(f []byte) {
			mu.Lock()
			drop := r.Float64() < loss
			mu.Unlock()
			if !drop {
				select {
				case c <- f:
				default:
				}
			}
		}
	}
	a, b = New(host(1), put(cb)), New(host(2), put(ca))
	stop := make(chan struct{})
	run := func(n *Net, c chan []byte) {
		for {
			select {
			case f := <-c:
				n.Input(f)
			case <-stop:
				return
			}
		}
	}
	go run(a, ca)
	go run(b, cb)
	t.Cleanup(func() { a.Close(); b.Close(); close(stop) })
	return
}

func handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s := sha256.Sum256(b)
		w.Write(s[:])
		w.Write(bytes.Repeat([]byte(r.URL.Path), 20000))
	})
}

func httpRound(n *Net, addr string, rounds int) error {
	tr := &http.Transport{Dial: func(string, string) (net.Conn, error) {
		return n.Dial(netip.MustParseAddrPort(addr), 10*time.Second)
	}}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, Timeout: 60 * time.Second}
	var wg sync.WaitGroup
	errs := make(chan error, rounds)
	for i := range rounds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := bytes.Repeat([]byte{byte(i)}, 50000*i)
			r, err := c.Post(fmt.Sprintf("http://loom/r%d", i), "x/y", bytes.NewReader(body))
			if err != nil {
				errs <- err
				return
			}
			got, err := io.ReadAll(r.Body)
			r.Body.Close()
			s := sha256.Sum256(body)
			want := append(s[:], bytes.Repeat(fmt.Appendf(nil, "/r%d", i), 20000)...)
			if err != nil || !bytes.Equal(got, want) {
				errs <- fmt.Errorf("round %d: %v, %d bytes", i, err, len(got))
			}
		}()
	}
	wg.Wait()
	close(errs)
	return <-errs
}

// TestNetHTTPOverPacketloom runs the standard library's HTTP stack, unaware,
// on top of this one.
func TestNetHTTPOverPacketloom(t *testing.T) {
	for _, loss := range []float64{0, 0.02} {
		a, b := wirePair(t, loss)
		srv := &http.Server{Handler: handler()}
		go srv.Serve(b.Listen(80, tcp.Config{}, 16))
		for _, addr := range []string{"10.0.0.2:80", "[fd00::2]:80"} {
			if err := httpRound(a, addr, 6); err != nil {
				t.Fatalf("loss %v %s: %v", loss, addr, err)
			}
		}
		srv.Close()
	}
}

func TestConnSemantics(t *testing.T) {
	a, b := wirePair(t, 0)
	l := b.Listen(7, tcp.Config{RcvBuf: 4096}, 4)
	c, err := a.Dial(netip.MustParseAddrPort("10.0.0.2:7"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if c.LocalAddr().String() != s.RemoteAddr().String() || c.RemoteAddr().String() != "10.0.0.2:7" {
		t.Errorf("addresses %v %v", c.LocalAddr(), s.RemoteAddr())
	}
	timeout := func(err error) bool {
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout() && errors.Is(err, os.ErrDeadlineExceeded)
	}
	s.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err := s.Read(make([]byte, 1)); !timeout(err) {
		t.Errorf("read deadline gave %v", err)
	}
	s.SetReadDeadline(time.Time{})
	c.SetWriteDeadline(time.Now().Add(80 * time.Millisecond)) // the peer does not read
	n, err := c.Write(make([]byte, 8<<20))
	if !timeout(err) || n == 0 || n == 8<<20 {
		t.Errorf("write deadline gave %d %v", n, err)
	}
	c.SetDeadline(time.Time{})
	if err := c.(*Conn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(s)
	if err != nil || len(got) != n {
		t.Errorf("read %d of %d, %v", len(got), n, err)
	}
	if _, err := s.Write([]byte("half open")); err != nil { // the other half still works
		t.Error(err)
	}
	s.Close()
	if got, err := io.ReadAll(c); string(got) != "half open" || err != nil {
		t.Errorf("%q %v", got, err)
	}
	c.Close()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("read after close: %v", err)
	}
	if _, err := a.Dial(netip.MustParseAddrPort("10.0.0.2:99"), time.Second); !errors.Is(err, tcp.ErrRefused) {
		t.Errorf("closed port gave %v", err)
	}
	if _, err := a.Dial(netip.MustParseAddrPort("10.0.0.77:1"), 50*time.Millisecond); !timeout(err) {
		t.Errorf("silent host gave %v", err)
	}
	go func() { time.Sleep(10 * time.Millisecond); l.Close() }()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("accept after close: %v", err)
	}
}

// udpNet runs a host whose frames travel inside UDP on the loopback address.
func udpNet(i byte, local, remote string) (*Net, *net.UDPConn, error) {
	la, err := net.ResolveUDPAddr("udp4", local)
	if err != nil {
		return nil, nil, err
	}
	u, err := net.ListenUDP("udp4", la)
	if err != nil {
		return nil, nil, err
	}
	u.SetReadBuffer(1 << 20)
	var peer netip.AddrPort
	var mu sync.Mutex
	if remote != "" {
		peer = netip.MustParseAddrPort(remote)
	}
	n := New(host(i), func(f []byte) {
		mu.Lock()
		defer mu.Unlock()
		if peer.IsValid() {
			u.WriteToUDPAddrPort(f, peer)
		}
	})
	go func() {
		b := make([]byte, 2000)
		for {
			k, from, err := u.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			mu.Lock()
			peer = from
			mu.Unlock()
			n.Input(bytes.Clone(b[:k]))
		}
	}()
	return n, u, nil
}

// TestHelperServer is the second process of TestTwoProcesses.
func TestHelperServer(t *testing.T) {
	if os.Getenv("PACKETLOOM_HELPER") != "1" {
		t.Skip("helper process")
	}
	n, u, err := udpNet(2, "127.0.0.1:0", "")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler()}
	go srv.Serve(n.Listen(80, tcp.Config{}, 16)) // the port is open before the address is announced
	fmt.Printf("LISTEN %s\n", u.LocalAddr())
	io.Copy(io.Discard, os.Stdin) // until the parent goes away
	os.Exit(0)
}

// TestTwoProcesses checks interoperability between two processes that share
// nothing but UDP datagrams on 127.0.0.1.
func TestTwoProcesses(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperServer$")
	cmd.Env = append(os.Environ(), "PACKETLOOM_HELPER=1")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	buf := make([]byte, 200)
	k, err := out.Read(buf)
	addr, ok := strings.CutPrefix(strings.TrimSpace(string(buf[:k])), "LISTEN ")
	if !ok {
		t.Fatalf("helper said %q %v", buf[:k], err)
	}
	n, u, err := udpNet(1, "127.0.0.1:0", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	defer n.Close()
	for _, dst := range []string{"10.0.0.2:80", "[fd00::2]:80"} {
		if err := httpRound(n, dst, 5); err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
	}
}
