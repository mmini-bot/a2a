package acceptance

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const probeIntervalSec = 60 // probe.IntervalSec, the fixed probe schedule (SPEC 3)

// forwarder relays TCP from a loopback port to another; it stands for "the
// network path to A's listener is back". 127.0.0.1 only.
func startForwarder(t *testing.T, from, to string) func() {
	t.Helper()
	ln, err := net.Listen("tcp", from)
	if err != nil {
		t.Fatalf("forwarder listen %s: %v", from, err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				d, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer d.Close()
				go io.Copy(d, c)
				io.Copy(c, d)
			}()
		}
	}()
	stop := func() { ln.Close() }
	t.Cleanup(stop)
	return stop
}

// blackHole accepts TCP on addr, completes TLS with A's own certificate (so
// the caller's SPKI pin matches), reads the HTTP request and never answers.
func blackHole(t *testing.T, addr, certFile string) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certFile, certFile)
	if err != nil {
		t.Fatalf("load A's TLS cert: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("black hole listen %s: %v", addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
				if tc.Handshake() != nil {
					return
				}
				io.Copy(io.Discard, tc) // swallow the request; never write a byte
			}()
		}
	}()
}

func modeOf(t *testing.T, h *Host) string {
	t.Helper()
	var ps []PathInfo
	h.MustJSON(&ps, "peers")
	if len(ps) != 1 {
		t.Fatalf("%s: %d peers", h.Name, len(ps))
	}
	return ps[0].Mode
}

// Defect 1: once the listening side is reachable again, the pair returns to
// DUPLEX within three probe intervals, without a restart or a command.
func TestPathRecoveryDuplex(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{DetourA: true, ListenB: true})
	// Phase 1: A's advertised port refuses; B's probe fails at the socket.
	if err := dialProbe(b.A.Advertised); err == nil {
		t.Fatalf("A's advertised port %s is reachable before the test opened it", b.A.Advertised)
	}
	waitMode(t, b.A, "b", "I_DIAL", 70*time.Second)
	waitMode(t, b.B, "a", "THEY_DIAL", 70*time.Second)
	refused := b.B.LogLines(`"msg":"probe failed"`, `"peer":"a"`, "connection refused")
	if len(refused) == 0 {
		t.Fatal("B's probe of A did not fail at the socket level")
	}
	// Phase 2: the path returns.
	startForwarder(t, b.A.Advertised, b.A.Listen)
	back := time.Now()
	if err := dialProbe(b.A.Advertised); err != nil {
		t.Fatalf("path did not come back: %v", err)
	}
	bound := time.Duration(3*probeIntervalSec) * time.Second
	var aAt, bAt time.Duration
	for {
		el := time.Since(back)
		if aAt == 0 && modeOf(t, b.A) == "DUPLEX" {
			aAt = el
		}
		if bAt == 0 && modeOf(t, b.B) == "DUPLEX" {
			bAt = el
		}
		if aAt > 0 && bAt > 0 {
			break
		}
		if el > bound+10*time.Second {
			t.Fatalf("pair not DUPLEX %s after the path returned (bound 3 probe intervals = %s): a=%s b=%s\n%s\n%s",
				el.Round(time.Second), bound, modeOf(t, b.A), modeOf(t, b.B), b.A.LogTail(8), b.B.LogTail(8))
		}
		time.Sleep(200 * time.Millisecond)
	}
	worst := aAt
	if bAt > worst {
		worst = bAt
	}
	if worst > bound {
		t.Fatalf("recovered in %s, over the bound of 3 probe intervals (%s)", worst, bound)
	}
	for _, h := range []*Host{b.A, b.B} {
		if n := len(h.LogLines(`"msg":"daemon started"`)); n != 1 {
			t.Fatalf("%s started %d times; recovery must not need a restart", h.Name, n)
		}
	}
	modeB := b.B.LogLines(`"msg":"pair mode change"`, `"peer":"a"`)
	modeA := b.A.LogLines(`"msg":"pair mode change"`, `"peer":"b"`)
	t.Logf("log b %s", refused[0])
	t.Logf("log b %s", modeB[len(modeB)-1])
	t.Logf("log a %s", modeA[len(modeA)-1])
	t.Logf("RECOVERY PASS: path to A restored at %s; b reached DUPLEX after %s, a after %s; bound 3 x %ds probe interval = %s; "+
		"no restart, no command (probe schedule: default %ds)", back.UTC().Format("15:04:05.000"),
		bAt.Round(time.Millisecond), aAt.Round(time.Millisecond), probeIntervalSec, bound, probeIntervalSec)
}

// Defect 2: an exchange that hangs and then fails leaves one WARN on the side
// that gave up, with the peer, direction, hang time and error; repeats are
// counted, not logged again.
func TestHungExchangeWarned(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{DetourA: true, ListenB: true})
	blackHole(t, b.A.Advertised, filepath.Join(b.A.Dir, "keys", "tls.pem"))
	// Wait until B has given up on at least two hung probes.
	var hung []string
	for end := time.Now().Add(4 * time.Minute); ; time.Sleep(time.Second) {
		hung = b.B.LogLines(`"msg":"probe failed"`, `"peer":"a"`, "Client.Timeout")
		if len(hung) >= 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("B saw %d hung probes in 4 min\n%s", len(hung), b.B.LogTail(15))
		}
	}
	warns := b.B.LogLines(`"level":"WARN"`, `"msg":"peer exchange failed"`, `"peer":"a"`)
	var probeWarns []string
	for _, w := range warns {
		if strings.Contains(w, `"exchange":"probe"`) {
			probeWarns = append(probeWarns, w)
		}
	}
	if len(probeWarns) == 0 {
		t.Fatalf("no WARN \"peer exchange failed\" for the hung probes on B; WARN lines on b:\n  %s",
			strings.Join(b.B.LogLines(`"level":"WARN"`), "\n  "))
	}
	if len(probeWarns) != 1 {
		t.Fatalf("%d hung probes produced %d WARN lines; want exactly 1 (repeats counted, not repeated):\n  %s",
			len(hung), len(probeWarns), strings.Join(probeWarns, "\n  "))
	}
	var w struct {
		Peer      string  `json:"peer"`
		Direction string  `json:"direction"`
		Exchange  string  `json:"exchange"`
		HungS     float64 `json:"hung_s"`
		Err       string  `json:"err"`
	}
	if err := json.Unmarshal([]byte(probeWarns[0]), &w); err != nil {
		t.Fatal(err)
	}
	if w.Peer != "a" || w.Direction != "outbound" || w.HungS < 15 || !strings.Contains(w.Err, "Client.Timeout") {
		t.Fatalf("WARN lacks peer/direction/hang time/error: %+v", w)
	}
	t.Logf("log b %s", probeWarns[0])
	for _, l := range hung {
		t.Logf("log b %s", l)
	}
	t.Logf("HUNG EXCHANGE PASS: B's probe of A hung (TLS done, request never answered) %d times; exactly 1 WARN for the probe "+
		"exchange: peer=%s direction=%s hung_s=%.1f err=%q", len(hung), w.Peer, w.Direction, w.HungS, w.Err)
}
