//go:build linux

package acceptance

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// startOSConnMonitor on Linux samples the kernel's TCP table, an observation
// independent of the daemons' own connection records.
func startOSConnMonitor(ports ...int) (osMonitor, string, error) {
	m, err := StartConnMonitor(ports...)
	if err != nil {
		return nil, "", err
	}
	return m, "kernel /proc/net/tcp sampling every 200 ms", nil
}

// ConnMonitor samples established TCP connections touching the given ports
// and records how long each one stays open (T8: none longer than 30 s).
type ConnMonitor struct {
	ports map[int]bool
	mu    sync.Mutex
	first map[string]time.Time
	last  map[string]time.Time
	stop  chan struct{}
	done  chan struct{}
}

// StartConnMonitor begins sampling every 200 ms.
func StartConnMonitor(ports ...int) (*ConnMonitor, error) {
	m := &ConnMonitor{ports: map[int]bool{}, first: map[string]time.Time{}, last: map[string]time.Time{},
		stop: make(chan struct{}), done: make(chan struct{})}
	for _, p := range ports {
		m.ports[p] = true
	}
	if _, err := m.sample(); err != nil {
		return nil, err
	}
	go func() {
		defer close(m.done)
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-t.C:
				m.sample()
			}
		}
	}()
	return m, nil
}

func (m *ConnMonitor) sample() (int, error) {
	now := time.Now()
	seen := 0
	read := 0
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		read++
		sc := bufio.NewScanner(fh)
		sc.Scan() // header
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 10 || fs[3] != "01" { // 01 = ESTABLISHED
				continue
			}
			lp, rp := port(fs[1]), port(fs[2])
			if !m.ports[lp] && !m.ports[rp] {
				continue
			}
			key := fs[1] + ">" + fs[2] + "#" + fs[9] // addresses + inode
			m.mu.Lock()
			if _, ok := m.first[key]; !ok {
				m.first[key] = now
			}
			m.last[key] = now
			m.mu.Unlock()
			seen++
		}
		fh.Close()
	}
	if read == 0 {
		return 0, errors.New("cannot read /proc/net/tcp")
	}
	return seen, nil
}

func port(hexAddr string) int {
	i := strings.LastIndex(hexAddr, ":")
	p, _ := strconv.ParseInt(hexAddr[i+1:], 16, 32)
	return int(p)
}

// Stop ends sampling and returns the number of connections seen and the
// longest observed lifetime.
func (m *ConnMonitor) Stop() (int, time.Duration) {
	close(m.stop)
	<-m.done
	m.mu.Lock()
	defer m.mu.Unlock()
	var max time.Duration
	for k, f := range m.first {
		if d := m.last[k].Sub(f); d > max {
			max = d
		}
	}
	return len(m.first), max
}
