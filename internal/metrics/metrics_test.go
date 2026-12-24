package metrics

import (
	"runtime"
	"strings"
	"testing"
)

func TestCheckListen(t *testing.T) {
	for a, ok := range map[string]bool{"127.0.0.1:9100": true, "[::1]:9100": true, "localhost:1": true, "0.0.0.0:9100": false, ":9100": false, "10.0.0.1:1": false} {
		if (CheckListen(a) == nil) != ok {
			t.Errorf("%s: want ok=%v", a, ok)
		}
	}
}

func TestRender(t *testing.T) {
	Register(Gauge{Name: "paqet_test", Help: "h", Labels: `session="1"`, Value: func() float64 { return 3 }})
	var b strings.Builder
	Render(&b)
	for _, want := range []string{"paqet_kcp_retrans_segs", "paqet_goroutines", `paqet_test{session="1"} 3`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}

func TestSnake(t *testing.T) {
	for in, want := range map[string]string{"InErrs": "in_errs", "KCPInErrors": "kcp_in_errors", "FECErrs": "fec_errs", "RetransSegs": "retrans_segs", "MaxConn": "max_conn", "OOBPackets": "oob_packets"} {
		if got := snake(in); got != want {
			t.Errorf("snake(%q)=%q want %q", in, got, want)
		}
	}
}

func TestRenderTypesAndProcess(t *testing.T) {
	Register(Gauge{Name: "paqet_x_total", Help: "h", Value: func() float64 { return 1 }})
	var b strings.Builder
	Render(&b)
	wants := []string{"# TYPE paqet_x_total counter", "paqet_gc_cycles_total", "paqet_kcp_kcp_in_errors"}
	if runtime.GOOS != "windows" {
		wants = append(wants, "paqet_process_cpu_seconds_total")
	}
	for _, want := range wants {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}
