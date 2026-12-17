package cli

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

// doctorFixture is a node that is healthy apart from the things a test breaks.
type doctorFixture struct {
	dd           string
	out          roster.Node // this node's entry, with its listen address filled in
	other        roster.Node
	raw          []byte // the signed roster the node holds
	captainSK    ed25519.PrivateKey
	mateSK       ed25519.PrivateKey
	stopEndpoint func()
}

// tlsEndpoint serves the node's own certificate so the SPKI pin can match. It
// answers no request: a completed handshake is the reachability evidence.
func tlsEndpoint(t *testing.T, cert tls.Certificate) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(done)
				return
			}
			go func() {
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				time.Sleep(200 * time.Millisecond)
				c.Close()
			}()
		}
	}()
	return "https://" + ln.Addr().String(), func() { ln.Close(); <-done }
}

func buildDoctorFixture(t *testing.T) *doctorFixture {
	t.Helper()
	captainPub, captainSK := signKey(t)
	matePub, mateSK := signKey(t)
	dd := t.TempDir()
	var out, errb bytes.Buffer
	if code := Run([]string{"init", "--data-dir", dd, "--node", "a",
		"--api", freeAPIAddr(t),
		"--coordinator-key", "ed25519:" + hexOf(captainPub),
		"--mate-key", "ed25519:" + hexOf(matePub)}, &out, &errb); code != ExitOK {
		t.Fatalf("init: exit %d, stderr %q", code, errb.String())
	}
	// A send names its sender (ARCH-383): give the fixture an agent bearer.
	if _, err := agenttok.Mint(dd, agenttok.Scope{Kind: agenttok.KindAgent, ID: "a/cli"}); err != nil {
		t.Fatalf("mint cli agent bearer: %v", err)
	}
	var self roster.Node
	if err := json.Unmarshal(out.Bytes(), &self); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Load(dd)
	if err != nil {
		t.Fatal(err)
	}
	url, stop := tlsEndpoint(t, keys.TLS)
	t.Cleanup(stop)
	self.Listen = []string{url}
	self.Agents = []string{"cli"}

	other := roster.Node{ID: "b", SignKey: "ed25519:" + hexOf(pubOf(t)), EncKey: encKeyString(t), Listen: []string{}}
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{self, other}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: captainSK}, {KeyID: roster.KeyMate, Key: mateSK}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rf := filepath.Join(dd, "roster.json")
	if err := os.WriteFile(rf, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := Run([]string{"roster", "install", rf, "--data-dir", dd}, &out, &errb); code != ExitOK {
		t.Fatalf("roster install: exit %d, stdout %q stderr %q", code, out.String(), errb.String())
	}
	return &doctorFixture{dd: dd, out: self, other: other, raw: raw,
		captainSK: captainSK, mateSK: mateSK, stopEndpoint: stop}
}

func pubOf(t *testing.T) ed25519.PublicKey {
	t.Helper()
	p, _ := signKey(t)
	return p
}

func writeStartRecord(t *testing.T, dd, version string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"version": version, "at": time.Now().UTC().Format(time.RFC3339)})
	if err := os.WriteFile(filepath.Join(dd, "state", "start.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

type doctorReport struct {
	Checks []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"checks"`
	Fail int `json:"fail"`
}

func runDoctorJSON(t *testing.T, dd string) (doctorReport, int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run([]string{"doctor", "--data-dir", dd, "--json"}, &out, &errb)
	var rep doctorReport
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("doctor --json is not JSON: %v\n%s", err, out.String())
		}
	}
	return rep, code, errb.String()
}

func statusOf(rep doctorReport, name string) (string, string, bool) {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c.Status, c.Detail, true
		}
	}
	return "", "", false
}

// A healthy node answers every question with pass, and the command exits 0 so a
// deployment script may proceed.
func TestDoctorPassesOnAHealthyNode(t *testing.T) {
	f := buildDoctorFixture(t)
	writeStartRecord(t, f.dd, Version)
	rep, code, stderr := runDoctorJSON(t, f.dd)
	for _, c := range rep.Checks {
		t.Logf("%s %s: %s", c.Status, c.Name, c.Detail)
	}
	if code != ExitOK {
		t.Fatalf("doctor on a healthy node: exit %d, stderr %q", code, stderr)
	}
	for _, name := range []string{"config", "pinned_keys", "node_identity", "roster_chain", "endpoints", "durability", "store_index", "disk", "binary_version"} {
		st, det, ok := statusOf(rep, name)
		if !ok {
			t.Errorf("no %q check in the report: %+v", name, rep.Checks)
			continue
		}
		if st != "pass" {
			t.Errorf("%s = %s (%s), want pass", name, st, det)
		}
	}
	if rep.Fail != 0 {
		t.Errorf("fail count = %d, want 0", rep.Fail)
	}

	// The terminal form is one line per check, status first.
	var out, errb bytes.Buffer
	if code := Run([]string{"doctor", "--data-dir", f.dd}, &out, &errb); code != ExitOK {
		t.Fatalf("doctor: exit %d, stderr %q", code, errb.String())
	}
	text := out.String()
	t.Logf("a2a doctor:\n%s", text)
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) < 8 {
		t.Fatalf("want one line per check, got:\n%s", text)
	}
	for _, ln := range lines {
		if !strings.HasPrefix(ln, "PASS ") && !strings.HasPrefix(ln, "WARN ") &&
			!strings.HasPrefix(ln, "FAIL ") && !strings.HasPrefix(ln, "UNKNOWN ") {
			t.Errorf("a line does not start with its status: %q", ln)
		}
	}
}

// A version that differs from the last successful start is a failed check: the
// point of the gate is to catch the deployment that installed one binary and
// ran another.
func TestDoctorFailsWhenTheBinaryIsNotTheOneThatStarted(t *testing.T) {
	f := buildDoctorFixture(t)
	writeStartRecord(t, f.dd, "0.0.0-previous")
	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code == ExitOK {
		t.Fatalf("doctor accepted a binary that differs from the recorded one; stderr %q", stderr)
	}
	st, det, _ := statusOf(rep, "binary_version")
	if st != "fail" {
		t.Errorf("binary_version = %s (%s), want fail", st, det)
	}
}

// With no start recorded, doctor says unknown - never pass. A doctor that
// reassures you falsely is worse than no doctor.
func TestDoctorSaysUnknownWhenItCannotKnow(t *testing.T) {
	f := buildDoctorFixture(t)
	rep, code, _ := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Errorf("an unknown check failed the gate: exit %d", code)
	}
	st, det, ok := statusOf(rep, "binary_version")
	if !ok || st != "unknown" {
		t.Errorf("binary_version = %q (%s), want unknown", st, det)
	}
	// An operator reading unknown must be told what to do about it, or it
	// reads like harmless noise.
	if !strings.Contains(det, "restart the daemon") {
		t.Errorf("binary_version detail = %q; want it to say to restart the daemon with this binary", det)
	}
}

// A roster that no longer verifies is a failed check, and the gate closes.
func TestDoctorFailsOnARosterThePinsReject(t *testing.T) {
	f := buildDoctorFixture(t)
	p := filepath.Join(f.dd, "roster", "current.json")
	var doc map[string]any
	if err := json.Unmarshal(mustRead(t, p), &doc); err != nil {
		t.Fatal(err)
	}
	sigs, _ := doc["sigs"].([]any)
	if len(sigs) == 0 {
		t.Fatal("the fixture roster carries no v2 signature to corrupt")
	}
	first := sigs[0].(map[string]any)
	raw, err := base64.StdEncoding.DecodeString(first["sig"].(string))
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff
	first["sig"] = base64.StdEncoding.EncodeToString(raw)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code, stderr := runDoctorJSON(t, f.dd)
	for _, c := range rep.Checks {
		t.Logf("%s %s: %s", c.Status, c.Name, c.Detail)
	}
	if code == ExitOK {
		t.Fatalf("doctor passed a roster the pins reject; stderr %q", stderr)
	}
	if st, _, ok := statusOf(rep, "pinned_keys"); !ok || st != "fail" {
		t.Errorf("pinned_keys = %q, want fail", st)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An advertised endpoint that is not reachable is not automatically a failed
// check any more (batch thirty-two): with no evidence that this node ever
// reached the peer, it is a warning that says so and still names the endpoint.
// The FAIL case - a peer that answered before - is TestEndpointsPreviously
// ReachableGoingDarkIsAFailure; a check nobody on a NAT'd node can pass is a
// check nobody reads.
func TestDoctorFailsOnAnUnreachableEndpoint(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	f.stopEndpoint() // the listener is gone; the roster still advertises it
	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor failed on a peer it has no evidence of ever reaching: exit %d, stderr %q", code, stderr)
	}
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "warn" {
		t.Fatalf("endpoints = %q (%s), want warn", st, det)
	}
	if !strings.Contains(det, f.out.Listen[0]) {
		t.Fatalf("the warning does not name the unreachable endpoint: %s", det)
	}
	if rep.Fail != 0 {
		t.Fatalf("a warning-only endpoints row counted %d failure(s)", rep.Fail)
	}
}

// No current roster is a failed check and a clean exit code, not a crash: a
// deployment gate that panics tells an operator nothing about what is wrong.
func TestDoctorFailsWithoutACurrentRoster(t *testing.T) {
	f := buildDoctorFixture(t)
	if err := os.Remove(filepath.Join(f.dd, "roster", "current.json")); err != nil {
		t.Fatal(err)
	}
	rep, code, stderr := runDoctorJSON(t, f.dd)
	if strings.Contains(stderr, "panic") {
		t.Fatalf("doctor panicked: %s", stderr)
	}
	if code == ExitOK {
		t.Fatalf("doctor passed with no roster installed; stderr %q", stderr)
	}
	if st, _, ok := statusOf(rep, "pinned_keys"); !ok || st != "fail" {
		t.Errorf("pinned_keys = %q, want fail", st)
	}
}

// reSign installs the next roster version, with this node's entry changed by
// mutate. The roster is signed by the routine pair, as the fixture's is.
func (f *doctorFixture) reSign(t *testing.T, mutate func(n *roster.Node)) {
	t.Helper()
	self := f.out
	mutate(&self)
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{self, f.other}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: f.captainSK}, {KeyID: roster.KeyMate, Key: f.mateSK}},
		f.raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	rf := filepath.Join(f.dd, "roster-next.json")
	if err := os.WriteFile(rf, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Run([]string{"roster", "install", rf, "--data-dir", f.dd}, &out, &errb); code != ExitOK {
		t.Fatalf("roster install: exit %d, stdout %q stderr %q", code, out.String(), errb.String())
	}
	f.raw, f.out = raw, self
}

// daemonRefusal runs the daemon for the fixture and returns the error it
// refused to start with, failing the test if it did not refuse.
func daemonRefusal(t *testing.T, dd string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := daemon.Run(ctx, dd, "test", io.Discard)
	if err == nil {
		t.Fatal("the daemon started although doctor says the node is not fit to start")
	}
	if !errors.Is(err, daemon.ErrConfig) {
		t.Fatalf("the daemon failed with %v; want a configuration error (the unit must not restart it)", err)
	}
	return err
}

// A key retired past the window is a refused start for the daemon and a failed
// check for doctor, in the same words: doctor no longer warns where the daemon
// refuses (batch eleven, item 6).
func TestDoctorAndDaemonBothRefuseAKeyRetiredPastTheWindow(t *testing.T) {
	f := buildDoctorFixture(t)
	writeStartRecord(t, f.dd, Version)
	keys, err := identity.Load(f.dd)
	if err != nil {
		t.Fatal(err)
	}
	old, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := enckeys.Open(f.dd, keys.Enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Retain(old, time.Now().Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.reSign(t, func(n *roster.Node) { n.EncKey = identity.EncKeyString(old.PublicKey()) })

	rep, code, _ := runDoctorJSON(t, f.dd)
	st, det, ok := statusOf(rep, "node_identity")
	if !ok || st != "fail" {
		t.Fatalf("node_identity = %q (%s); want fail: a key retired 25h ago is a refused start", st, det)
	}
	if code == ExitOK {
		t.Fatal("doctor passed a node the daemon refuses to start")
	}
	if !strings.Contains(det, "past it") || !strings.Contains(det, "24h0m") {
		t.Fatalf("node_identity detail = %q; want it to name the window that has run out", det)
	}

	// The daemon's own words, and the same sentence.
	err = daemonRefusal(t, f.dd)
	if !strings.Contains(err.Error(), det) {
		t.Fatalf("the daemon refuses in different words than doctor reports:\n doctor: %s\n daemon: %v", det, err)
	}
}

// Inside the window the same mismatch is a warning for both: doctor warns (it
// does not close the gate) and says what the daemon says.
func TestDoctorWarnsWhereTheDaemonIsOnlyPending(t *testing.T) {
	f := buildDoctorFixture(t)
	writeStartRecord(t, f.dd, Version)
	keys, err := identity.Load(f.dd)
	if err != nil {
		t.Fatal(err)
	}
	old, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := enckeys.Open(f.dd, keys.Enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Retain(old, time.Now().Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.reSign(t, func(n *roster.Node) { n.EncKey = identity.EncKeyString(old.PublicKey()) })

	rep, code, stderr := runDoctorJSON(t, f.dd)
	st, det, ok := statusOf(rep, "node_identity")
	if !ok || st != "warn" {
		t.Fatalf("node_identity = %q (%s); want warn inside the window", st, det)
	}
	if code != ExitOK {
		t.Fatalf("a pending rotation closed the gate: exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(det, "rotation has not reached the roster yet") {
		t.Fatalf("node_identity detail = %q; want the daemon's warning", det)
	}
}

// A local bearer token scoped to an agent the roster does not give this node is
// a refused start for the daemon; doctor must fail it too, and say the same
// thing.
func TestDoctorAndDaemonBothRefuseABearerOutsideTheRoster(t *testing.T) {
	f := buildDoctorFixture(t)
	writeStartRecord(t, f.dd, Version)
	dir := filepath.Join(f.dd, "run", "agents")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ops.token"), []byte(strings.Repeat("k", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, code, _ := runDoctorJSON(t, f.dd)
	st, det, ok := statusOf(rep, "bearer_scope")
	if !ok || st != "fail" {
		t.Fatalf("bearer_scope = %q (%s); want fail: the daemon refuses this node", st, det)
	}
	if code == ExitOK {
		t.Fatal("doctor passed a node whose bearer is scoped outside the roster")
	}
	if !strings.Contains(det, `"ops"`) {
		t.Fatalf("bearer_scope detail = %q; want it to name the agent", det)
	}

	err := daemonRefusal(t, f.dd)
	if !strings.Contains(err.Error(), det) {
		t.Fatalf("the daemon refuses in different words than doctor reports:\n doctor: %s\n daemon: %v", det, err)
	}
}
