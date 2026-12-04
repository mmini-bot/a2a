package cli

// Part 1 of SPEC 1/2 through the command an operator runs: the Mate signs a
// roster while the Captain is unavailable, and the note it writes is checked
// rather than trusted.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"a2a/internal/localapi"
	"a2a/internal/roster"
)

// failoverFixture is a node whose current roster designates b as the active
// host (the Captain) and a as the node running the command.
func failoverFixture(t *testing.T) *chainFixture {
	t.Helper()
	f := buildChainFixture(t)
	f.nodes[1].Role = captainRole
	raw, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, f.routinePair(), nil, nil)
	if err != nil {
		t.Fatalf("sign current roster: %v", err)
	}
	writeChain(t, f.dd, raw)
	return f
}

func unsignedDoc(t *testing.T, f *chainFixture, failover *roster.Failover) string {
	t.Helper()
	raw, err := json.Marshal(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...), Failover: failover})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "doc.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func failoverSignArgs(t *testing.T, f *chainFixture, dir, doc, out string) []string {
	t.Helper()
	capKey := filepath.Join(dir, "captain.key")
	mateKey := filepath.Join(dir, "mate.key")
	writePrivKey(t, capKey, f.cap)
	writePrivKey(t, mateKey, f.mate)
	return []string{"roster", "sign", "--in", doc, "--out", out,
		"--key", capKey, "--mate-key", mateKey, "--data-dir", f.dd}
}

func TestFailoverNoteIsSignedAndSurvivesVerify(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	args := append(failoverSignArgs(t, f, dir, doc, out),
		"--failover", "--reason", "captain unreachable since the rack move",
		"--captain-last-seen", "2026-12-04T10:11:12Z", "--unverified-contact")

	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != ExitOK {
		t.Fatalf("failover sign: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Verify(raw, f.keyring())
	if err != nil {
		t.Fatalf("the failover roster does not verify: %v", err)
	}
	if r.Failover == nil {
		t.Fatal("the signed document carries no failover note")
	}
	if r.Failover.SignedOn != "a" {
		t.Errorf("signed_on = %q, want this node id \"a\"", r.Failover.SignedOn)
	}
	if r.Failover.CaptainLastSeen != "2026-12-04T10:11:12Z" {
		t.Errorf("captain_last_seen = %q, want the RFC3339 time given", r.Failover.CaptainLastSeen)
	}
	if r.Failover.Reason != "captain unreachable since the rack move" {
		t.Errorf("reason = %q", r.Failover.Reason)
	}
}

func TestFailoverWithoutReasonIsAUsageError(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	args := append(failoverSignArgs(t, f, dir, doc, out), "--failover", "--captain-last-seen", "2026-12-04T10:11:12Z")

	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	if code != ExitUsage {
		t.Fatalf("--failover without --reason: exit %d, want %d (stderr %q)", code, ExitUsage, stderr.String())
	}
	if !strings.Contains(stderr.String(), "--reason") {
		t.Errorf("refusal does not name --reason: %q", stderr.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a roster was written without a reason")
	}
}

func TestFailoverIsRefusedWhileTheActiveHostIsUp(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "b", Mode: "DUPLEX", Verdict: "UP", Reason: "my dials succeed and the peer dialled me recently",
	}})
	args := append(failoverSignArgs(t, f, dir, doc, out),
		"--failover", "--reason", "the rack is down", "--captain-last-seen", "2026-12-04T10:11:12Z")

	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	if code == ExitOK {
		t.Fatalf("failover signed while the Captain was UP: stdout %q", stdout.String())
	}
	msg := stderr.String() + stdout.String()
	if !strings.Contains(msg, "UP") || !strings.Contains(msg, `"b"`) {
		t.Errorf("refusal does not name the reachable active host: %q", msg)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a roster was written while the Captain was UP")
	}
}

func TestNormalSignClearsTheFailoverNote(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, &roster.Failover{SignedOn: "a", CaptainLastSeen: "2026-01-01T00:00:00Z", Reason: "stale note"})
	out := filepath.Join(dir, "roster.json")
	args := failoverSignArgs(t, f, dir, doc, out)

	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != ExitOK {
		t.Fatalf("normal sign: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Verify(raw, f.keyring())
	if err != nil {
		t.Fatalf("the signed roster does not verify: %v", err)
	}
	if r.Failover != nil {
		t.Fatalf("a normal sign kept the failover note: %+v", r.Failover)
	}
}

func TestFailoverLastSeenDefaultsToTheStoredContact(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "b", Mode: "NO_PATH_MEASURED", Verdict: "SILENT",
		LastContact: "2026-12-03T08:09:10Z", LastDialOK: "2026-12-02T01:02:03Z",
	}})
	args := append(failoverSignArgs(t, f, dir, doc, out), "--failover", "--reason", "Captain silent")

	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != ExitOK {
		t.Fatalf("failover sign: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Failover == nil || r.Failover.CaptainLastSeen != "2026-12-03T08:09:10Z" {
		t.Fatalf("captain_last_seen = %+v, want the newest stored contact", r.Failover)
	}
}

func TestFailoverRefusesWhenNoNodeIsTheActiveHost(t *testing.T) {
	f := buildChainFixture(t) // neither node carries role captain
	raw, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, f.routinePair(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeChain(t, f.dd, raw)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	args := append(failoverSignArgs(t, f, dir, doc, out),
		"--failover", "--reason", "no captain marker", "--captain-last-seen", "2026-12-04T10:11:12Z")

	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	if code == ExitOK {
		t.Fatal("a failover roster was signed without a designated active host")
	}
	if msg := stderr.String() + stdout.String(); !strings.Contains(msg, captainRole) {
		t.Errorf("refusal does not say which role is missing: %q", msg)
	}
}

func TestFailoverRefusesWithoutAMeasuredVerdict(t *testing.T) {
	f := failoverFixture(t) // no fakePeers: nothing answers on the local API
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	args := append(failoverSignArgs(t, f, dir, doc, out),
		"--failover", "--reason", "Captain silent", "--captain-last-seen", "2026-12-04T10:11:12Z")

	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	if code == ExitOK {
		t.Fatal("failover was signed on an unmeasured view: a reachable Captain cannot be ruled out")
	}
	if msg := stderr.String() + stdout.String(); !strings.Contains(msg, "--unverified-contact") {
		t.Errorf("refusal does not name the escape hatch: %q", msg)
	}
}

func TestFailoverSignsUnmeasuredOnlyWhenTheOperatorSaysSo(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	args := append(failoverSignArgs(t, f, dir, doc, out),
		"--failover", "--reason", "Captain silent", "--captain-last-seen", "2026-12-04T10:11:12Z",
		"--unverified-contact")

	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != ExitOK {
		t.Fatalf("--unverified-contact sign: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Failover == nil || r.Failover.CaptainLastSeen != "2026-12-04T10:11:12Z" {
		t.Fatalf("failover note = %+v, want the supplied time", r.Failover)
	}
}
