// Command packetloom runs topologies, scenarios and conformance scripts in
// the simulator, reads captures and builds the visual lab.
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/packetloom/app"
	"github.com/VideoGameOutlaw/packetloom/lab"
	"github.com/VideoGameOutlaw/packetloom/pcap"
	"github.com/VideoGameOutlaw/packetloom/script"
	"github.com/VideoGameOutlaw/packetloom/sim"
	"github.com/VideoGameOutlaw/packetloom/tcp"
	"github.com/VideoGameOutlaw/packetloom/wire"
)

const usage = `usage:
  packetloom lab [-o docs/index.html]            build the visual lab
  packetloom capture SCENARIO RUN FILE.pcapng    save a lab scenario (run 0 or 1)
  packetloom run [flags] TOPOLOGY                simulate a bulk transfer
  packetloom script FILE...                      run conformance scripts
  packetloom dump FILE.pcapng                    decode a capture
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "lab":
		err = runLab(args)
	case "capture":
		err = capture(args)
	case "run":
		err = run(args)
	case "script":
		err = scripts(args)
	case "dump":
		err = dump(args)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "packetloom:", err)
		os.Exit(1)
	}
}

func runLab(args []string) error {
	fs := flag.NewFlagSet("lab", flag.ExitOnError)
	out := fs.String("o", "docs/index.html", "output file")
	fs.Parse(args)
	sc, err := lab.All()
	if err != nil {
		return err
	}
	for _, s := range sc {
		for _, r := range s.Runs {
			fmt.Printf("%-24s %-18s %6d packets ", s.Title, r.Name, r.Count)
			for _, f := range r.Facts {
				fmt.Printf("  %s %s %s;", f.Label, f.Value, f.Unit)
			}
			fmt.Println()
		}
	}
	b, err := lab.Page(sc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return err
	}
	fmt.Printf("wrote %s, %d bytes\n", *out, len(b))
	return os.WriteFile(*out, b, 0o644)
}

func capture(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("want SCENARIO RUN FILE")
	}
	sc, err := lab.All()
	if err != nil {
		return err
	}
	var ids []string
	for _, s := range sc {
		ids = append(ids, s.ID)
		if s.ID != args[0] {
			continue
		}
		i, err := strconv.Atoi(args[1])
		if err != nil || i < 0 || i >= len(s.Runs) {
			return fmt.Errorf("run %s does not exist", args[1])
		}
		f, err := os.Create(args[2])
		if err != nil {
			return err
		}
		if err := s.Runs[i].WritePcap(f); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	return fmt.Errorf("unknown scenario %q; have %s", args[0], strings.Join(ids, ", "))
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	from := fs.String("from", "a", "sending host")
	to := fs.String("to", "b", "receiving host")
	cc := fs.String("cc", "cubic", "reno, cubic, bbr or vegas")
	dur := fs.Duration("t", 10*time.Second, "simulated time")
	total := fs.Int64("bytes", 0, "bytes to send, 0 for as many as fit")
	out := fs.String("pcap", "", "write a capture")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("want one topology file")
	}
	text, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	t, err := sim.Build(string(text))
	if err != nil {
		return err
	}
	src, dst, ctl := t.Hosts[*from], t.Hosts[*to], tcp.ControllerByName(*cc)
	if src == nil || dst == nil || ctl == nil {
		return fmt.Errorf("unknown host or controller")
	}
	var recs []sim.Record
	drops := map[sim.Fate]int{}
	t.Trace = func(r sim.Record) {
		drops[r.Fate]++
		if *out != "" {
			recs = append(recs, r)
		}
	}
	dst.Listen(80, tcp.Config{RcvBuf: 8 << 20, ECN: true}, 16, true)
	k := &app.Sink{Port: 80}
	dst.Apps = append(dst.Apps, k)
	b := &app.Bulk{Dst: netip.AddrPortFrom(dst.Addr(), 80), Total: *total, NewCC: ctl, ECN: true}
	src.Apps = append(src.Apps, b)
	t.Run(*dur)
	if b.Conn == nil {
		return fmt.Errorf("no route from %s to %s", *from, *to)
	}
	end := *dur
	if b.Done > 0 {
		end = b.Done
	}
	s := b.Conn.Stats
	srtt, rmin := b.Conn.RTT()
	fmt.Printf("received %d bytes in %v: %.3f Mbit/s\n", k.Received, end.Round(time.Millisecond), float64(k.Received)*8/end.Seconds()/1e6)
	fmt.Printf("srtt %v  min %v  cwnd %d  retransmits %d  timeouts %d  tail probes %d  recoveries %d  ECN reductions %d\n",
		srtt.Round(time.Microsecond), rmin.Round(time.Microsecond), b.Conn.Cwnd(), s.Retransmits, s.RTOs, s.TLPs, s.FastRecoveries, s.ECNReductions)
	for f := sim.Delivered; f <= sim.Duplicate; f++ {
		if drops[f] > 0 {
			fmt.Printf("%s %d  ", f, drops[f])
		}
	}
	fmt.Println()
	if *out == "" {
		return nil
	}
	return save(*out, recs)
}

func save(path string, recs []sim.Record) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := lab.WriteCapture(f, recs); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func scripts(args []string) error {
	bad := 0
	for _, p := range args {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := script.Run(string(b)); err != nil {
			fmt.Printf("FAIL %s: %v\n", p, err)
			bad++
		} else {
			fmt.Printf("ok   %s\n", p)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d scripts failed", bad, len(args))
	}
	return nil
}

func dump(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("want one capture")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	f, err := pcap.Read(b)
	if err != nil {
		return err
	}
	for i, p := range f.Packets {
		fmt.Printf("#%d  %v  %s  %d bytes %s\n", i, p.Time, f.Interfaces[p.If], p.OrigLen, p.Comment)
		for _, x := range wire.Dissect(p.Data) {
			fmt.Printf("    %-14s %-18s bit %4d +%-3d 0x%s\n", x.Layer, x.Name, x.Off, x.Len, x.Hex)
		}
	}
	return nil
}
