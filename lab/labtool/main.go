// labtool is a load generator / sink used only by the network laboratory.
//
//	labtool serve -listen :7000
//	labtool fetch -socks 127.0.0.1:1080 -target 10.9.0.2:7000 -dir up|down -size 64M -conns 4 [-repeat N]
//	labtool rr    -socks ... -target ... -dur 30s -interval 200ms   (small request/response latency)
//
// Every transfer is sha256-verified end to end; output is one JSON object per run.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: labtool serve|fetch|rr")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	listen := fs.String("listen", ":7000", "serve: listen addr")
	socks := fs.String("socks", "127.0.0.1:1080", "socks5 addr")
	target := fs.String("target", "10.9.0.2:7000", "target host:port")
	dir := fs.String("dir", "down", "up|down")
	size := fs.Int64("size", 64<<20, "bytes per connection per repeat")
	conns := fs.Int("conns", 1, "parallel connections")
	repeat := fs.Int("repeat", 1, "sequential transfers per connection (0 = until -dur)")
	dur := fs.Duration("dur", 0, "run for this long (fetch repeat loop / rr)")
	interval := fs.Duration("interval", 200*time.Millisecond, "rr interval")
	duty := fs.Float64("duty", 0.4, "burn: total CPU cores worth of busy loop")
	memMB := fs.Int("mem", 400, "burn: MB of resident memory to hold")
	procs := fs.Int("procs", 2, "burn: goroutines")
	udpN := fs.Int("n", 20000, "udpgen: datagrams to send")
	udpSize := fs.Int("usize", 1200, "udpgen: datagram size (0 = random 64..1200)")
	udpPPS := fs.Int("pps", 2000, "udpgen: packets per second")
	fs.Parse(os.Args[2:])
	switch cmd {
	case "serve":
		serve(*listen)
	case "fetch":
		fetch(*socks, *target, *dir, *size, *conns, *repeat, *dur)
	case "rr":
		rr(*socks, *target, *dur, *interval)
	case "burn":
		burn(*duty, *memMB, *procs)
	case "udpecho":
		udpEcho(*listen)
	case "udpgen":
		udpGen(*target, *udpN, *udpSize, *udpPPS, *dur)
	}
}

// protocol: client sends [cmd 1B][size 8B]; 'D' => server sends size bytes + sha256; 'U' => client sends size bytes, server replies sha256; 'E' echo 1B.
func serve(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer c.Close()
			var h [9]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				return
			}
			n := int64(binary.BigEndian.Uint64(h[1:]))
			switch h[0] {
			case 'D':
				sum := sha256.New()
				stream(io.MultiWriter(c, sum), n, time.Now().UnixNano())
				c.Write(sum.Sum(nil))
			case 'U':
				sum := sha256.New()
				if m, _ := io.CopyN(sum, c, n); m == n {
					c.Write(sum.Sum(nil))
				}
			case 'E':
				b := make([]byte, 1)
				io.ReadFull(c, b)
				c.Write(b)
			}
		}()
	}
}

func stream(w io.Writer, n int64, seed int64) {
	r := rand.New(rand.NewSource(seed))
	buf := make([]byte, 64<<10)
	r.Read(buf) // content need not be unique per block; incompressible enough
	for n > 0 {
		m := int64(len(buf))
		if n < m {
			m = n
		}
		if _, err := w.Write(buf[:m]); err != nil {
			return
		}
		buf[0]++ // vary data cheaply
		n -= m
	}
}

func dialSocks(socks, target string, hdr []byte) (net.Conn, time.Duration, error) {
	t0 := time.Now()
	if socks == "direct" { // no proxy: dial the target itself (used to run TCP inside a WireGuard tunnel)
		c, err := net.DialTimeout("tcp", target, 10*time.Second)
		if err != nil {
			return nil, 0, err
		}
		lat := time.Since(t0)
		if hdr != nil {
			c.Write(hdr)
		}
		return c, lat, nil
	}
	c, err := net.DialTimeout("tcp", socks, 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	c.Write([]byte{5, 1, 0})
	var r [2]byte
	if _, err := io.ReadFull(c, r[:]); err != nil || r[1] != 0 {
		c.Close()
		return nil, 0, fmt.Errorf("socks greeting: %v", err)
	}
	host, port, _ := net.SplitHostPort(target)
	var p int
	fmt.Sscanf(port, "%d", &p)
	ip := net.ParseIP(host).To4()
	req := append([]byte{5, 1, 0, 1}, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(p))
	c.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		c.Close()
		return nil, 0, fmt.Errorf("socks connect failed: %v rep=%v", err, rep[1])
	}
	lat := time.Since(t0)
	c.SetDeadline(time.Time{})
	if hdr != nil {
		c.Write(hdr)
	}
	return c, lat, nil
}

type result struct {
	Dir         string  `json:"dir"`
	Conns       int     `json:"conns"`
	Ok          int64   `json:"ok"`
	Fail        int64   `json:"fail"`
	Bytes       int64   `json:"bytes"`
	Seconds     float64 `json:"seconds"`
	GoodputMbps float64 `json:"goodput_mbps"`
	SetupP50ms  float64 `json:"setup_p50_ms"`
	SetupP99ms  float64 `json:"setup_p99_ms"`
}

func fetch(socks, target, dir string, size int64, conns, repeat int, dur time.Duration) {
	var ok, fail, bytes atomic.Int64
	var mu sync.Mutex
	var setups []float64
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; repeat == 0 || k < repeat; k++ {
				if dur > 0 && time.Since(start) > dur {
					return
				}
				if one(socks, target, dir, size, &bytes, &mu, &setups) {
					ok.Add(1)
				} else {
					fail.Add(1)
					time.Sleep(200 * time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
	el := time.Since(start).Seconds()
	sort.Float64s(setups)
	q := func(p float64) float64 {
		if len(setups) == 0 {
			return 0
		}
		return setups[int(p*float64(len(setups)-1))]
	}
	json.NewEncoder(os.Stdout).Encode(result{dir, conns, ok.Load(), fail.Load(), bytes.Load(), el,
		float64(bytes.Load()) * 8 / el / 1e6, q(0.5), q(0.99)})
}

func one(socks, target, dir string, size int64, tot *atomic.Int64, mu *sync.Mutex, setups *[]float64) bool {
	cmd := byte('D')
	if dir == "up" {
		cmd = 'U'
	}
	hdr := binary.BigEndian.AppendUint64([]byte{cmd}, uint64(size))
	c, lat, err := dialSocks(socks, target, hdr)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(opTimeout(size)))
	mu.Lock()
	*setups = append(*setups, float64(lat.Microseconds())/1000)
	mu.Unlock()
	want := sha256.New()
	if dir == "up" {
		stream(io.MultiWriter(c, want), size, 1)
		var got [32]byte
		if _, err := io.ReadFull(c, got[:]); err != nil {
			return false
		}
		tot.Add(size)
		return string(got[:]) == string(want.Sum(nil))
	}
	n, err := io.CopyN(want, c, size)
	tot.Add(n)
	var got [32]byte
	if err != nil {
		return false
	}
	if _, err := io.ReadFull(c, got[:]); err != nil {
		return false
	}
	return string(got[:]) == string(want.Sum(nil))
}

// opTimeout bounds one transfer so blackholes show up as failures instead of hangs.
func opTimeout(size int64) time.Duration {
	return 45*time.Second + time.Duration(size/(64<<10))*time.Second/4
}

func rr(socks, target string, dur, interval time.Duration) {
	var lats []float64
	var fail int
	end := time.Now().Add(dur)
	for time.Now().Before(end) {
		t0 := time.Now()
		hdr := binary.BigEndian.AppendUint64([]byte{'E'}, 1)
		c, _, err := dialSocks(socks, target, append(hdr, 'x'))
		if err == nil {
			b := make([]byte, 1)
			c.SetReadDeadline(time.Now().Add(30 * time.Second))
			_, err = io.ReadFull(c, b)
			c.Close()
		}
		if err != nil {
			fail++
		} else {
			lats = append(lats, float64(time.Since(t0).Microseconds())/1000)
		}
		if os.Getenv("TIMELINE") != "" { // one line per probe: seconds since start, ok, latency ms
			fmt.Fprintf(os.Stderr, "T %.2f %v %.1f\n", time.Since(end.Add(-dur)).Seconds(), err == nil, float64(time.Since(t0).Microseconds())/1000)
		}
		time.Sleep(interval)
	}
	sort.Float64s(lats)
	q := func(p float64) float64 {
		if len(lats) == 0 {
			return 0
		}
		return lats[int(p*float64(len(lats)-1))]
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"rr_ok": len(lats), "rr_fail": fail, "p50_ms": q(.5), "p95_ms": q(.95), "p99_ms": q(.99), "max_ms": q(1)})
}

// burn emulates competing production workloads on a shared host: it holds
// memory and consumes `duty` CPU cores in 100ms duty cycles.
func burn(duty float64, memMB, procs int) {
	mem := make([]byte, memMB<<20)
	for i := 0; i < len(mem); i += 4096 {
		mem[i] = 1
	}
	per := duty / float64(procs)
	for i := 0; i < procs; i++ {
		go func() {
			for {
				t0 := time.Now()
				for time.Since(t0) < time.Duration(per*float64(100*time.Millisecond)) {
				}
				time.Sleep(time.Duration((1 - per) * float64(100*time.Millisecond)))
			}
		}()
	}
	for {
		time.Sleep(time.Second)
		mem[rand.Intn(len(mem))]++
	}
}

// UDP datagram-semantics probe: [magic u32][seq u64][len u16][sendNs i64][pattern...]. The echo server returns each
// datagram unchanged; the generator checks 1:1 boundaries, ordering, loss, duplication and per-packet RTT.
const udpMagic = 0x50415131

func udpEcho(addr string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		panic(err)
	}
	buf := make([]byte, 65536)
	for {
		n, a, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		pc.WriteTo(buf[:n], a)
	}
}

func udpGen(target string, n, size, pps int, dur time.Duration) {
	conn, err := net.Dial("udp", target)
	if err != nil {
		panic(err)
	}
	type rec struct{ rtt float64 }
	var mu sync.Mutex
	var rtts []float64
	var got, dup, reord, bad, big int64
	seen := make(map[uint64]bool, n)
	var maxSeq int64 = -1
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 65536)
		for {
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			m, err := conn.Read(buf)
			if err != nil {
				close(done)
				return
			}
			now := time.Now().UnixNano()
			if m < 22 || binary.BigEndian.Uint32(buf[0:4]) != udpMagic {
				mu.Lock()
				bad++
				mu.Unlock()
				continue
			}
			seq := binary.BigEndian.Uint64(buf[4:12])
			l := int(binary.BigEndian.Uint16(buf[12:14]))
			ts := int64(binary.BigEndian.Uint64(buf[14:22]))
			mu.Lock()
			if l != m {
				bad++ // datagram boundary violated (merged or split)
			} else if seen[seq] {
				dup++
			} else {
				seen[seq] = true
				got++
				if int64(seq) < maxSeq {
					reord++
				} else {
					maxSeq = int64(seq)
				}
				rtts = append(rtts, float64(now-ts)/1e6)
			}
			mu.Unlock()
		}
	}()
	rng := rand.New(rand.NewSource(7))
	start := time.Now()
	gap := time.Second / time.Duration(pps)
	next := start
	sent := 0
	for i := 0; i < n || (dur > 0 && time.Since(start) < dur); i++ {
		if dur > 0 && time.Since(start) >= dur {
			break
		}
		sz := size
		if sz == 0 {
			sz = 64 + rng.Intn(1137)
		}
		if sz < 22 {
			sz = 22
		}
		if sz > 65000 {
			big++
			sz = 65000
		}
		b := make([]byte, sz)
		binary.BigEndian.PutUint32(b[0:4], udpMagic)
		binary.BigEndian.PutUint64(b[4:12], uint64(i))
		binary.BigEndian.PutUint16(b[12:14], uint16(sz))
		binary.BigEndian.PutUint64(b[14:22], uint64(time.Now().UnixNano()))
		for j := 22; j < sz; j++ {
			b[j] = byte(i + j)
		}
		if _, err := conn.Write(b); err == nil {
			sent++
		}
		next = next.Add(gap)
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
	}
	<-done
	mu.Lock()
	defer mu.Unlock()
	var jit float64 // mean |rtt[i]-rtt[i-1]| in arrival order (RFC 3550 style, unsmoothed)
	if len(rtts) > 1 {
		var s float64
		for i := 1; i < len(rtts); i++ {
			s += math.Abs(rtts[i] - rtts[i-1])
		}
		jit = s / float64(len(rtts)-1)
	}
	sort.Float64s(rtts)
	q := func(p float64) float64 {
		if len(rtts) == 0 {
			return 0
		}
		return rtts[int(p*float64(len(rtts)-1))]
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"sent": sent, "received": got, "loss_pct": 100 * float64(int64(sent)-got) / float64(max(sent, 1)),
		"dup": dup, "reordered": reord, "boundary_violations": bad, "rtt_p50_ms": q(.5), "rtt_p95_ms": q(.95), "rtt_p99_ms": q(.99), "rtt_max_ms": q(1), "jitter_ms": jit,
		"seconds": time.Since(start).Seconds()})
}
