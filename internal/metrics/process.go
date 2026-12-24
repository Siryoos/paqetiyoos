package metrics

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var started = time.Now()

// renderProcess emits process-level resource metrics (CPU, RSS, fds, uptime) without
// extra dependencies. RSS and fds come from /proc and are skipped where it is absent.
func renderProcess(w *strings.Builder) {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) == nil {
		cpu := float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 + float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
		fmt.Fprintf(w, "# TYPE paqet_process_cpu_seconds_total counter\npaqet_process_cpu_seconds_total %g\n", cpu)
	}
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 1 {
			if pages, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				fmt.Fprintf(w, "# TYPE paqet_process_resident_memory_bytes gauge\npaqet_process_resident_memory_bytes %d\n", pages*int64(os.Getpagesize()))
			}
		}
	}
	if d, err := os.ReadDir("/proc/self/fd"); err == nil {
		fmt.Fprintf(w, "# TYPE paqet_process_open_fds gauge\npaqet_process_open_fds %d\n", len(d))
	}
	fmt.Fprintf(w, "# TYPE paqet_process_uptime_seconds gauge\npaqet_process_uptime_seconds %g\n", time.Since(started).Seconds())
}
