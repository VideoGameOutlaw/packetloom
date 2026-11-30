package script

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestConformance runs every script in testdata. Each names the section it
// checks.
func TestConformance(t *testing.T) {
	files, _ := filepath.Glob("testdata/*.pkt")
	if len(files) < 40 {
		t.Fatalf("only %d scripts", len(files))
	}
	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".pkt"), func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(b), "# RFC") {
				t.Error("script does not cite its RFC")
			}
			if err := Run(string(b)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestRunnerNoticesFailures guards against a runner that passes everything.
func TestRunnerNoticesFailures(t *testing.T) {
	const open = "0 connect\n+0 > S 0:0(0)\n+.1 < S. 0:0(0) ack 1 win 1000 <mss 1000>\n"
	for name, s := range map[string]string{
		"wrong flags":   "0 connect\n+0 > S. 0:0(0)\n",
		"wrong time":    open + "+.05 > . 1:1(0) ack 1\n",
		"wrong length":  open + "+0 > . 1:1(0) ack 1\n+0 write 10\n+0 > P. 1:12(11) ack 1\n",
		"wrong ack":     open + "+0 > . 1:1(0) ack 2\n",
		"unmatched":     open,
		"missing":       open + "+0 > . 1:1(0) ack 1\n+0 > . 1:1(0) ack 1\n",
		"wrong state":   open + "+0 > . 1:1(0) ack 1\n+0 state CLOSED\n",
		"wrong options": "0 connect\n+0 > S 0:0(0) <mss 999>\n",
		"bad syntax":    "0 fly\n",
	} {
		if Run(s) == nil {
			t.Errorf("%s: not detected", name)
		}
	}
}
