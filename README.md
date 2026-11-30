# Packetloom

Packetloom is a userspace network stack in Go, from Ethernet to HTTP/2, with a deterministic network simulator and a page that shows every packet bit by bit.

[Open the live demo](https://videogameoutlaw.github.io/packetloom/)

![The lab: a time-sequence diagram, congestion charts and a decoded packet](docs/hero.png)

> Built by Claude Opus 5.5, published as an experiment.

It uses only the Go standard library. It opens no raw sockets and needs no privileges. Packets exist in memory, or inside UDP datagrams on the loopback address in one test.

## What is in it

| Layer | Package | Contents |
| --- | --- | --- |
| Formats | `wire` | Ethernet, ARP, IPv4, IPv6 with extension headers, ICMP, ICMPv6, UDP, TCP; a dissector |
| Host | `stack` | ARP, neighbour discovery, fragmentation and reassembly, routing, ICMP errors, path MTU discovery |
| TCP | `tcp` | See below; Reno, CUBIC, Vegas and a BBR-style controller |
| Names and leases | `dns`, `dhcp` | Codec, authoritative server, iterative caching resolver; DHCP client and test server |
| Web | `http1`, `http2` | Message engines for both sides; HPACK, flow control, RFC 9218 priorities |
| Network | `bridge`, `routing`, `nat` | Learning switch with 802.1D spanning tree; RIPv2 and a link-state router; NAT44 and a stateful firewall |
| Simulator | `sim` | Links, queues, loss models, a topology language |
| Captures | `pcap` | pcapng writer and reader |
| Adapter | `sock` | `net.Conn` and `net.Listener` on top of a host |
| Checks | `refmodel`, `script` | Reference model, wire monitor, conformance scripts |

TCP covers the RFC 9293 state machine including simultaneous open and close, window scaling, timestamps and PAWS, SACK and D-SACK, RACK-TLP, the RFC 6298 timer, proportional rate reduction, NewReno without SACK, Nagle, delayed ACKs, silly window avoidance, zero-window probes, keep-alive, TIME-WAIT reuse, challenge ACKs, SYN cookies, ECN, path MTU discovery and pacing.

## How it works

![Architecture](docs/architecture.svg)

**Engines are functions of time and input.** A TCP connection is a struct with `Step(now, segment)`. A nil segment means only time has passed. Segments to send collect in `Output()`, and `NextTimer()` says when to call again. DNS, DHCP, HTTP, the switch and the routers have the same shape. None of them starts a goroutine, takes a lock or reads a clock, so the same engine runs in the simulator, in a fuzzer, in a script and under real time. Only `sock` uses goroutines, to turn a host into blocking `net.Conn` calls.

**The simulator is one event heap.** Every frame is queued, serialised at the link rate, then delayed, lost, reordered, duplicated or corrupted by a seeded generator. Events at the same nanosecond run in the order they were scheduled. Two runs with one seed on one architecture produce identical bytes; a test hashes them. Processors that fuse multiply and add may round a delay differently.

**Loss detection is by time, not by counting.** Each transmission records when it was sent. When something sent later is delivered, anything sent earlier by more than a reordering window is marked lost (RACK). The window starts at a quarter of the minimum RTT, grows when a D-SACK shows that a retransmission was unnecessary, and is zero until reordering has been seen if three segments were already delivered. If a flight falls silent, the last segment is sent again after two RTTs (TLP) so that its acknowledgment exposes the holes. During recovery, PRR lets out new segments in proportion to what has been delivered.

**The BBR-style controller keeps a model.** It tracks the largest delivery rate over ten rounds and the smallest RTT over ten seconds, paces at the first and caps the data in flight at a multiple of their product. It follows BBR version 1 with a startup that also stops after two rounds of more than 2% loss.

**SYN cookies** hold a minute counter, an MSS index and a keyed hash in the sequence number. Window scale and SACK travel in the low bits of the timestamp.

## Run it

Go 1.25 or newer.

```
go run ./cmd/packetloom lab                         # rebuild docs/index.html
go run ./cmd/packetloom run -t 20s -cc bbr examples/wifi.loom
go run ./cmd/packetloom run -t 5s -pcap out.pcapng examples/wifi.loom
go run ./cmd/packetloom dump out.pcapng             # every field of every header
go run ./cmd/packetloom capture incast 1 incast.pcapng
go run ./cmd/packetloom script script/testdata/*.pkt
```

A topology is a few lines of text; the grammar is documented on `sim.Topology`.

```
host a
router r
host b
link a=10.0.1.2/24 r=10.0.1.1/24 rate 100mbit delay 1ms
link r=10.0.2.1/24 b=10.0.2.2/24 rate 2mbit delay 15ms loss 0.01 queue fqcodel 200000 ecn
route a 0.0.0.0/0 via 10.0.1.1
route b 0.0.0.0/0 via 10.0.2.1
at 5s down r b
```

In the lab, drag the charts to move through time, drag the loom to pan, and scroll to zoom. Click a thread to decode it. Arrow keys on the loom step from packet to packet.

## How it is checked

```
go test ./...                 # about a minute
go test -race -short ./...
go test ./tcp -fuzz FuzzConn  # eleven fuzz targets, with corpora in testdata
```

- **Reference receiver.** One million random sequences, about 9.5 million segments that overlap, repeat, reorder, leave the window and contradict each other, are fed to a connection and to a receiver that is only a map from sequence numbers to bytes. Streams, ACK numbers, SACK claims, window edges and end of stream must agree. `go test ./refmodel -seqs N` runs more.
- **Wire monitor.** 6000 connections between two endpoints with random options, buffers, controllers and applications run over a network that loses up to a quarter of the segments. A monitor checks that nothing unsent is acknowledged, no window shrinks beyond RFC 7323 rounding, no data leaves the window and retransmissions repeat the same bytes. Both streams must arrive exactly once, in order.
- **Conformance.** 59 scripts in a packetdrill-like language, each citing its RFC section, check every segment sent and its time to 2 ms.
- **Theory.** Reno under random loss follows the Mathis formula within 11% from p = 0.0005 to 0.01. CUBIC's window stays within 0.1% of its curve. On a 20 Mbit/s bottleneck CoDel holds the median queue at 7.6 ms against a 5 ms target, where drop-tail holds about 315 ms; with ECN nothing is retransmitted.
- **Oracles.** Go's `net/http` client and server against both HTTP engines over in-memory pipes; Go's DNS resolver against the authoritative server; RFC 7541 appendix C and RFC 1035 section 4.1.4 byte for byte; tcpdump, when installed, against the captures; the page's JavaScript decoder against the Go one.
- **Interoperability.** Two processes exchange frames in UDP on 127.0.0.1, with `net/http` running over the stack on IPv4 and IPv6.

## Limitations

- It has only talked to itself and to the oracles above. It has not been run against another TCP implementation.
- There is no urgent data, TCP Fast Open, F-RTO, or undo of a spurious congestion reduction. The zero-window probe is an empty segment left of the window, as in Linux, rather than a byte of new data.
- The receive buffer is fixed. There is no autotuning, and FIN-WAIT-2 has no timeout.
- Three choices depart from an RFC's letter, each with a comment in the code: the RTO floor applies to the variance term, duplicates may update TS.Recent, and invalid ACKs are dropped silently while SYN cookies are in use.
- Without SACK, a timeout resends everything not yet acknowledged.
- BBR is version 1 in spirit. It beats CUBIC in a shallow buffer and yields to it in a deep one, as the lab shows.
- The link-state router uses its own encoding and one area; it is not OSPF. Spanning tree sends topology change notifications once, without acknowledgment.
- NAT does not translate fragments or hairpin. IPv6 has no router advertisements, address configuration or duplicate address detection of its own.
- DNS runs over UDP in the simulator and has no DNSSEC. The resolver does not retry truncated answers over TCP.
- HTTP bodies are held in memory. There is no TLS, so HTTP/2 is the cleartext prior-knowledge kind.
- The published page keeps headers only, not payloads.

## License

MIT
