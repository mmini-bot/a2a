package daemon

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
)

// connTracker records every peer connection this daemon accepts or dials,
// with the instant it was established and the instant it was closed. SPEC 10
// T8 asserts no connection stays open longer than 30 s; the record is exposed
// at GET /local/v1/conns. OS-independent: it wraps net.Conn.
type connTracker struct {
	mu     sync.Mutex
	nextID int64
	recs   map[int64]*ConnRecord
	// log, if set, gets one line per connection opened and closed, so the
	// full connection list survives the process (T5 attributes client ports
	// in a packet capture from these lines).
	log *slog.Logger
}

// ConnRecord is one peer connection.
type ConnRecord struct {
	ID        int64   `json:"id"`
	Dir       string  `json:"dir"` // inbound | outbound
	Local     string  `json:"local"`
	Remote    string  `json:"remote"`
	Opened    string  `json:"opened"`
	Closed    string  `json:"closed,omitempty"`
	DurationS float64 `json:"duration_s"` // to close, or to now if still open
	Open      bool    `json:"open"`
	// Bytes read from and written to the socket (TLS records, i.e. what
	// crossed the wire above TCP), updated atomically.
	BytesIn  int64 `json:"bytes_in"`
	BytesOut int64 `json:"bytes_out"`
	opened   time.Time
	closed   time.Time
}

func newConnTracker() *connTracker { return &connTracker{recs: map[int64]*ConnRecord{}} }

func (t *connTracker) track(c net.Conn, dir string) net.Conn {
	t.mu.Lock()
	t.nextID++
	now := time.Now()
	r := &ConnRecord{ID: t.nextID, Dir: dir, Local: c.LocalAddr().String(), Remote: c.RemoteAddr().String(),
		Opened: ids.Format(now), Open: true, opened: now}
	t.recs[r.ID] = r
	t.mu.Unlock()
	if t.log != nil {
		t.log.Info("peer connection opened", "conn", r.ID, "dir", dir, "local", r.Local, "remote", r.Remote)
	}
	return &trackedConn{Conn: c, t: t, r: r}
}

func (t *connTracker) closed(r *ConnRecord) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.Open {
		r.Open, r.closed = false, time.Now()
		r.Closed = ids.Format(r.closed)
		if t.log != nil {
			t.log.Info("peer connection closed", "conn", r.ID, "dir", r.Dir, "local", r.Local, "remote", r.Remote,
				"duration_s", r.closed.Sub(r.opened).Seconds(),
				"bytes_in", atomic.LoadInt64(&r.BytesIn), "bytes_out", atomic.LoadInt64(&r.BytesOut))
		}
	}
}

// OpenCount returns the number of peer connections currently open.
func (t *connTracker) OpenCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, r := range t.recs {
		if r.Open {
			n++
		}
	}
	return n
}

// Snapshot returns copies of all records with durations filled in.
func (t *connTracker) Snapshot() []ConnRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	res := make([]ConnRecord, 0, len(t.recs))
	for id := int64(1); id <= t.nextID; id++ {
		r, ok := t.recs[id]
		if !ok {
			continue
		}
		c := ConnRecord{ID: r.ID, Dir: r.Dir, Local: r.Local, Remote: r.Remote, Opened: r.Opened, Closed: r.Closed,
			Open: r.Open, opened: r.opened, closed: r.closed,
			BytesIn: atomic.LoadInt64(&r.BytesIn), BytesOut: atomic.LoadInt64(&r.BytesOut)}
		end := now
		if !c.Open {
			end = c.closed
		}
		c.DurationS = end.Sub(c.opened).Seconds()
		res = append(res, c)
	}
	return res
}

type trackedConn struct {
	net.Conn
	t    *connTracker
	r    *ConnRecord
	once atomic.Bool
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	atomic.AddInt64(&c.r.BytesIn, int64(n))
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	atomic.AddInt64(&c.r.BytesOut, int64(n))
	return n, err
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	if c.once.CompareAndSwap(false, true) {
		c.t.closed(c.r)
	}
	return err
}

type trackedListener struct {
	net.Listener
	t *connTracker
}

func (l *trackedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.t.track(c, "inbound"), nil
}

func (t *connTracker) dialer(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return t.track(c, "outbound"), nil
	}
}
