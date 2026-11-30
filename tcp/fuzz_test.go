package tcp

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/packetloom/wire"
)

// FuzzConn feeds an arbitrary segment stream to a connection and checks the
// invariants that must survive any peer.
func FuzzConn(f *testing.F) {
	f.Add([]byte{0x10, 0, 0, 0, 1, 10, 5, 0x12, 1, 0, 0, 0, 3, 9}, false)
	f.Add([]byte{0x11, 0, 0, 0, 1, 10, 5, 0x04, 1, 0, 0, 0, 3, 9, 0x18, 2, 200, 0, 3, 9, 1}, true)
	f.Fuzz(func(t *testing.T, in []byte, sack bool) {
		now := Time(time.Second)
		c := NewClient(Config{MSS: 500, RcvBuf: 4000, ISS: 1000, NoTimestamps: true, NoSACK: !sack, ECN: sack}, now)
		c.Output()
		const peer = 0xfffffe00
		c.Step(now, &wire.TCP{Seq: peer, Ack: 1001, Flags: wire.SYN | wire.ACK, Wnd: 9000, Opt: wire.TCPOptions{MSS: 500, SACKOK: true}})
		c.Output()
		edge := c.rcvAdv
		for len(in) >= 7 && c.State() != Closed {
			now += time.Duration(in[5]) * time.Millisecond
			s := wire.TCP{Flags: in[0], Seq: peer + 1 + uint32(int16(binary.BigEndian.Uint16(in[1:]))), Ack: 1001 + uint32(in[3])*50 + uint32(in[4])%7, Wnd: uint16(in[4]) * 50, Payload: make([]byte, int(in[6])*2)}
			if in[5]%3 == 0 {
				s.Opt.SACK = []wire.Range{{Start: c.una + uint32(in[6])*10, End: c.una + uint32(in[6])*10 + uint32(in[4])*9}}
			}
			c.Write(now, make([]byte, int(in[6])))
			c.Step(now, &s)
			if in[5]&1 == 1 {
				var b [100]byte
				c.Read(now, b[:])
			}
			in = in[7:]
			for _, o := range c.Output() {
				if o.Flags&wire.RST == 0 && int32(o.Ack+uint32(o.Wnd)-edge) < 0 {
					t.Fatalf("window shrank from %d to %d", edge, o.Ack+uint32(o.Wnd))
				}
				if o.Flags&wire.RST == 0 {
					edge = maxSeq(edge, o.Ack+uint32(o.Wnd))
				}
				if len(o.Payload) > 500 {
					t.Fatalf("segment of %d bytes", len(o.Payload))
				}
			}
			if c.State() == Closed {
				break
			}
			if lt(c.nxt, c.una) || len(c.rcvBuf) > 4000+500 {
				t.Fatalf("una %d nxt %d buffered %d", c.una, c.nxt, len(c.rcvBuf))
			}
			want := c.una
			for i := range c.queue { // the queue tiles [una, nxt)
				if c.queue[i].seq != want {
					t.Fatalf("queue hole at %d", i)
				}
				want = c.queue[i].end
			}
			if len(c.queue) > 0 && want != c.nxt || c.pipe() < 0 || c.Cwnd() <= 0 {
				t.Fatalf("queue ends at %d, nxt %d, cwnd %d", want, c.nxt, c.Cwnd())
			}
			if at, ok := c.NextTimer(); len(c.queue) > 0 && !ok {
				t.Fatalf("data in flight and no timer (%v)", at)
			}
		}
	})
}
