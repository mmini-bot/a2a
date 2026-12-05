package daemon

// Batch twenty-nine, the start and the record: nothing says a start succeeded
// before both listeners are bound, the readiness signal is published after the
// bind, the local API says which process answered, and a refused configuration
// removes the restart marker and leaves its reason where `service status` reads
// it.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/service"
)

// batch29Node initialises a data directory that `daemon.Run` accepts: config,
// keys, and a first roster signed by the routine pair, all in one directory.
func batch29Node(t *testing.T, listen string) string {
	t.Helper()
	k := newRotKeys(t)
	dir := t.TempDir()
	cfg := &config.Config{
		NodeID: "n1", Listen: listen, Advertise: "https://" + listen, APIAddr: "127.0.0.1:0",
		CoordinatorKey: k.capPub, MateKey: k.matePub, RecoveryKey: k.recPub,
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Init(dir, "n1")
	if err != nil {
		t.Fatal(err)
	}
	pub := keys.Public()
	entry := roster.Node{ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI,
		Listen: []string{"https://" + listen}}
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{entry}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(raw, nil); err != nil || !ok {
		t.Fatalf("install base roster: ok=%v err=%v", ok, err)
	}
	return dir
}

// runningDaemon is one daemon started by a test, with a stop that can be
// called twice (explicitly, and from the cleanup).
type runningDaemon struct {
	cancel func()
	exit   chan error
	t      *testing.T
}

func startDaemonForTest(t *testing.T, dir string) *runningDaemon {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	d := &runningDaemon{cancel: cancel, exit: make(chan error, 1), t: t}
	go func() { d.exit <- Run(ctx, dir, "test", io.Discard) }()
	t.Cleanup(func() { d.stop() })
	return d
}

// stop asks the daemon to stop and waits, at most once.
func (d *runningDaemon) stop() error {
	if d.cancel == nil {
		return nil
	}
	d.cancel()
	d.cancel = nil
	select {
	case err := <-d.exit:
		return err
	case <-time.After(10 * time.Second):
		d.t.Fatal("the daemon did not stop within 10 s")
		return nil
	}
}

// waitForFile waits until path exists, or fails naming what the daemon did.
func (d *runningDaemon) waitForFile(path string, within time.Duration) {
	d.t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case err := <-d.exit:
			d.cancel = nil
			d.t.Fatalf("%s never appeared; the daemon exited: %v", path, err)
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	d.t.Fatalf("%s did not appear within %s", path, within)
}

// A start that cannot bind the peer listener must not replace the previous
// start's record: the "binary that is running" evidence belongs to the daemon
// that is running, not to a launch that never served. And it must not leave
// run files behind, which describe a live process (batch twenty-nine, item 5).
func TestAFailedPeerBindLeavesTheStartRecordsOfTheRunningDaemon(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	dir := batch29Node(t, taken.Addr().String())

	prev := []byte(`{"version":"previous","at":"2026-12-01T00:00:00Z","pid":123,"roster_seq":1}`)
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", "start.json"), prev, 0o600); err != nil {
		t.Fatal(err)
	}

	err = Run(context.Background(), dir, "current", io.Discard)
	if err == nil {
		t.Fatal("a daemon whose peer listener cannot bind reported a successful start")
	}
	if !strings.Contains(err.Error(), "peer listener") {
		t.Fatalf("the failure does not name the peer listener: %v", err)
	}
	b, rerr := os.ReadFile(filepath.Join(dir, "state", "start.json"))
	if rerr != nil {
		t.Fatalf("the previous start record is gone: %v", rerr)
	}
	if string(b) != string(prev) {
		t.Fatalf("a start that never bound replaced the running daemon's record with %s", b)
	}
	for _, name := range []string{"instance.json", "api.addr", "data_dir", ReadyName} {
		if _, err := os.Stat(filepath.Join(dir, "run", name)); err == nil {
			t.Fatalf("a start that never served left run/%s behind: it describes a live daemon", name)
		}
	}
}

// The readiness signal is published only when both listeners are bound, names
// the process that wrote it, and is gone after a clean stop (batch twenty-nine,
// item 6).
func TestReadinessIsPublishedWithBothListenersBound(t *testing.T) {
	listen := freeAddr(t)
	dir := batch29Node(t, listen)
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)

	b, err := os.ReadFile(ReadyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		PID     int    `json:"pid"`
		Started string `json:"started"`
		APIAddr string `json:"api_addr"`
		Listen  string `json:"listen"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("run/ready.json is not a readiness record: %v", err)
	}
	if rec.PID != os.Getpid() {
		t.Fatalf("the readiness signal names pid %d, want this process (%d)", rec.PID, os.Getpid())
	}
	start, serr := service.ProcessStart(os.Getpid())
	if serr != nil {
		t.Fatal(serr)
	}
	if want := start.UTC().Format(time.RFC3339); rec.Started != want {
		t.Fatalf("the readiness signal names start time %q, want %q", rec.Started, want)
	}
	if rec.Listen != listen {
		t.Fatalf("the readiness signal names listener %q, want %q", rec.Listen, listen)
	}
	// The claim it makes must be true at the moment it exists: the peer
	// listener accepts a connection.
	conn, err := net.DialTimeout("tcp", listen, time.Second)
	if err != nil {
		t.Fatalf("readiness was published but the peer listener does not accept: %v", err)
	}
	conn.Close()

	if err := d.stop(); err != nil {
		t.Fatalf("the daemon did not stop cleanly: %v", err)
	}
	if _, err := os.Stat(ReadyPath(dir)); err == nil {
		t.Fatal("the readiness signal stayed after a clean stop: it says both listeners are up")
	}
	if _, err := os.Stat(service.RunMarkerPath(dir)); err == nil {
		t.Fatal("the restart marker stayed after a clean stop: the supervisor would restart it")
	}
}

// Every local API response says which process answered (batch twenty-nine, item
// 7): a reader must be able to tell the daemon it supervises from a replacement
// that answers the same directory.
func TestLocalAPIReportsWhichProcessAnswered(t *testing.T) {
	dir := batch29Node(t, freeAddr(t))
	d := startDaemonForTest(t, dir)
	d.waitForFile(filepath.Join(dir, "run", "api.addr"), 10*time.Second)

	cl, err := localapi.NewClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP.Timeout = 5 * time.Second
	hdr, err := cl.DoResponse("GET", "/local/v1/peers", nil, nil)
	if err != nil {
		t.Fatalf("GET /local/v1/peers: %v", err)
	}
	if got := hdr.Get(localapi.HeaderPID); got != strconv.Itoa(os.Getpid()) {
		t.Fatalf("%s = %q, want this process's pid %d", localapi.HeaderPID, got, os.Getpid())
	}
	start, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if got := hdr.Get(localapi.HeaderStarted); got != start.UTC().Format(time.RFC3339) {
		t.Fatalf("%s = %q, want %q", localapi.HeaderStarted, got, start.UTC().Format(time.RFC3339))
	}
}

// A configuration refusal is terminal for the supervisor, and says why: the
// restart marker the unit watches is removed and the reason is recorded where
// `service status` reads it (batch twenty-nine, item 1).
func TestAConfigurationRefusalRemovesTheRestartMarkerAndRecordsWhy(t *testing.T) {
	// A data directory with no roster: the start refuses as a configuration
	// error, before any listener exists.
	k := newRotKeys(t)
	dir := t.TempDir()
	cfg := &config.Config{NodeID: "n1", APIAddr: "127.0.0.1:0",
		CoordinatorKey: k.capPub, MateKey: k.matePub, RecoveryKey: k.recPub}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Init(dir, "n1"); err != nil {
		t.Fatal(err)
	}
	// `service install` writes the marker before the first bootstrap.
	if err := service.TouchRunMarker(dir); err != nil {
		t.Fatal(err)
	}

	err := Run(context.Background(), dir, "test", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no roster installed") {
		t.Fatalf("a node with no roster did not refuse: %v", err)
	}
	if _, serr := os.Stat(service.RunMarkerPath(dir)); serr == nil {
		t.Fatal("a configuration refusal left the restart marker: launchd would restart it for ever")
	}
	reason := service.ReadConfigRefusal(dir)
	if reason == "" || !strings.Contains(reason, "no roster installed") {
		t.Fatalf("the refusal was not recorded with its reason: %q", reason)
	}
	var rec struct {
		Exit int `json:"exit"`
		PID  int `json:"pid"`
	}
	b, _ := os.ReadFile(service.ConfigRefusalPath(dir))
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("run/config_refusal.json is not a record: %v", err)
	}
	if rec.Exit != service.ExitConfigError || rec.PID != os.Getpid() {
		t.Fatalf("refusal record = exit %d pid %d, want exit %d and pid %d", rec.Exit, rec.PID, service.ExitConfigError, os.Getpid())
	}

	// A start that gets past its configuration clears the record and restores
	// the marker.
	listen := freeAddr(t)
	good := batch29Node(t, listen)
	if err := service.TouchRunMarker(good); err != nil {
		t.Fatal(err)
	}
	d := startDaemonForTest(t, good)
	d.waitForFile(ReadyPath(good), 10*time.Second)
	if err := d.stop(); err != nil {
		t.Fatalf("the daemon that started cleanly did not stop cleanly: %v", err)
	}
	if _, serr := os.Stat(ReadyPath(good)); serr == nil {
		t.Fatal("the readiness signal stayed after a clean stop")
	}
}

// A fatal after the start was published is a crash, not a refusal: the
// supervisor must restart it, and no reason may be invented for it. A lock held
// by a running daemon is not a refusal either (item 1).
func TestAFatalAfterServingIsNotAConfigurationRefusal(t *testing.T) {
	if shouldRecordRefusal(cfgErr(fmt.Errorf("peer listener: broken")), true) {
		t.Fatal("a fatal after serving was recorded as a configuration refusal")
	}
	if shouldRecordRefusal(cfgErr(fmt.Errorf("no roster installed")), false) != true {
		t.Fatal("a start that refused its configuration was not recorded as one")
	}
	if shouldRecordRefusal(cfgErr(config.ErrLocked), false) {
		t.Fatal("a lock held by a running daemon was recorded as a configuration refusal")
	}
	if shouldRecordRefusal(nil, false) {
		t.Fatal("a requested stop was recorded as a configuration refusal")
	}
}

// The refusal record is what status speaks from: a unit whose last start was
// refused is not "not running", it is stopped for a reason.
func TestRefusalNoteIsTheStatusSentence(t *testing.T) {
	note := service.RefusalNote("no roster installed")
	if !strings.HasPrefix(note, "stopped after configuration refusal: ") || !strings.Contains(note, "no roster installed") {
		t.Fatalf("the refusal sentence is %q", note)
	}
	_ = fmt.Sprintf("%s", note)
}
