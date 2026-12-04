package daemon

import (
	"net"
	"net/http"
	"testing"
	"time"
)

// The server must record the close it performs itself on an idle keep-alive
// connection, and the client its own dial, with real durations.
func TestConnTrackerRecordsIdleClose(t *testing.T) {
	srvT, cliT := newConnTracker(), newConnTracker()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), IdleTimeout: 300 * time.Millisecond}
	go srv.Serve(&trackedListener{Listener: ln, t: srvT})
	defer srv.Close()
	tr := &http.Transport{DialContext: cliT.dialer(&net.Dialer{}), IdleConnTimeout: time.Minute}
	resp, err := (&http.Client{Transport: tr}).Get("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	time.Sleep(time.Second)
	s := srvT.Snapshot()
	if len(s) != 1 || s[0].Open || s[0].Dir != "inbound" || s[0].DurationS < 0.25 || s[0].DurationS > 0.9 {
		t.Fatalf("server record = %+v", s)
	}
	c := cliT.Snapshot()
	if len(c) != 1 || c[0].Dir != "outbound" {
		t.Fatalf("client record = %+v", c)
	}
	tr.CloseIdleConnections()
	time.Sleep(50 * time.Millisecond)
	if c = cliT.Snapshot(); c[0].Open {
		t.Fatalf("client close not recorded: %+v", c)
	}
}
