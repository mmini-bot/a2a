package cli

// Part 1 of SPEC 1/2 through the command an operator runs: the Mate signs a
// roster while the Captain is unavailable, and the note it writes is checked
// rather than trusted.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/roster"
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
	// No daemon answered, so the note rests on the store, and the signed
	// reason has to say so (the marker is part of the signed document).
	if want := "captain unreachable since the rack move" + unverifiedMarker; r.Failover.Reason != want {
		t.Errorf("reason = %q, want %q", r.Failover.Reason, want)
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

// unsignedDocV is unsignedDoc with the envelope version the document declares,
// for the v1 case.
func unsignedDocV(t *testing.T, f *chainFixture, version int) string {
	t.Helper()
	raw, err := json.Marshal(&roster.Roster{RosterV: version, Nodes: append([]roster.Node(nil), f.nodes...)})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "doc.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeFailoverChain lays a current roster that carries note, so the next sign
// supersedes a failover document.
func writeFailoverChain(t *testing.T, f *chainFixture, note *roster.Failover) {
	t.Helper()
	f.nodes[1].Role = captainRole
	raw, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...), Failover: note}, f.routinePair(), nil, note)
	if err != nil {
		t.Fatalf("sign current roster with a failover note: %v", err)
	}
	writeChain(t, f.dd, raw)
}

// Only a verdict that says the Captain is gone may sign a failover roster. UP
// is refused; STALE, an empty verdict and an unknown one are unmeasured and
// need --unverified-contact; SILENT and EXPECTED_AWAY sign on their own.
func TestFailoverSignsOnlyOnAMeasuredSilence(t *testing.T) {
	cases := []struct {
		verdict    string
		unverified bool
		want       int
	}{
		{string(probe.Silent), false, ExitOK},
		{string(probe.ExpectedAway), false, ExitOK},
		{string(probe.Up), false, ExitRejected},
		{string(probe.Up), true, ExitRejected}, // the flag never turns UP into a failover
		{string(probe.Stale), false, ExitRejected},
		{string(probe.Stale), true, ExitOK},
		{"", false, ExitRejected},
		{"", true, ExitOK},
		{"MEASURING_NOW", false, ExitRejected},
	}
	for _, c := range cases {
		name := c.verdict
		if name == "" {
			name = "no-verdict"
		}
		if c.unverified {
			name += "+unverified"
		}
		t.Run(name, func(t *testing.T) {
			f := failoverFixture(t)
			dir := t.TempDir()
			doc := unsignedDoc(t, f, nil)
			out := filepath.Join(dir, "roster.json")
			fakePeers(t, f.dd, []localapi.PathInfo{{
				Peer: "b", Mode: "NO_PATH_MEASURED", Verdict: c.verdict, Reason: "test verdict",
			}})
			args := append(failoverSignArgs(t, f, dir, doc, out),
				"--failover", "--reason", "captain gone", "--captain-last-seen", "2026-12-04T10:11:12Z")
			if c.unverified {
				args = append(args, "--unverified-contact")
			}

			var stdout, stderr bytes.Buffer
			code := Run(args, &stdout, &stderr)
			if code != c.want {
				t.Fatalf("verdict %q (unverified=%v): exit %d, want %d (stdout %q, stderr %q)",
					c.verdict, c.unverified, code, c.want, stdout.String(), stderr.String())
			}
			if c.want != ExitOK {
				if _, err := os.Stat(out); err == nil {
					t.Fatal("a failover roster was written on a verdict that does not say the Captain is gone")
				}
				return
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := roster.Verify(raw, f.keyring()); err != nil {
				t.Fatalf("the failover roster does not verify: %v", err)
			}
		})
	}
}

// The unmeasured fact has to be inside the signed document: without the marker
// an audit cannot tell a measured silence from an assertion over the store. A
// reason that already carries the marker is not marked twice.
func TestUnverifiedContactLeavesTheMarkerInTheSignedReason(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")

	signReason := func(t *testing.T, reason string, extra ...string) string {
		t.Helper()
		args := append(failoverSignArgs(t, f, dir, doc, out),
			"--failover", "--reason", reason, "--captain-last-seen", "2026-12-04T10:11:12Z")
		args = append(args, extra...)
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
		if r.Failover == nil {
			t.Fatal("no failover note in the signed document")
		}
		return r.Failover.Reason
	}

	// No daemon answered: unverified, and the reason says so.
	if got, want := signReason(t, "captain gone", "--unverified-contact"), "captain gone"+unverifiedMarker; got != want {
		t.Errorf("reason = %q, want %q", got, want)
	}
	// The operator already typed the marker: it is not repeated.
	if got, want := signReason(t, "captain gone"+unverifiedMarker, "--unverified-contact"), "captain gone"+unverifiedMarker; got != want {
		t.Errorf("reason = %q, want the marker once: %q", got, want)
	}
	// A measured silence carries no marker, with or without the flag.
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "b", Mode: "NO_PATH_MEASURED", Verdict: string(probe.Silent), Reason: "peer silent",
	}})
	if got := signReason(t, "captain gone"); strings.Contains(got, "unverified") {
		t.Errorf("a measured SILENT verdict wrote the unverified marker into the reason: %q", got)
	}
	if got := signReason(t, "captain gone", "--unverified-contact"); got != "captain gone" {
		t.Errorf("the flag marked a reason whose verdict was measured: %q", got)
	}
}

// SPEC 1: the stand-by copy of the coordinator key is loaded only by
// `roster sign --failover`. An encrypted signer file, or a passphrase supplied
// for one, needs that flag; a plaintext pair does not.
func TestAnEncryptedSignerKeyNeedsFailover(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	passPath := filepath.Join(dir, "pass")
	if err := os.WriteFile(passPath, []byte("open sesame\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	capPath := filepath.Join(dir, "captain.key")
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"roster", "keygen", "--out", capPath, "--passphrase-file", passPath}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("encrypted keygen: exit %d, stderr %q", code, stderr.String())
	}
	capPub, err := identity.ParseSignKey(strings.TrimSpace(stdout.String()))
	if err != nil {
		t.Fatal(err)
	}
	matePath := filepath.Join(dir, "mate.key")
	writePrivKey(t, matePath, f.mate)
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")
	base := []string{"roster", "sign", "--in", doc, "--out", out,
		"--key", capPath, "--key-passphrase-file", passPath, "--mate-key", matePath, "--data-dir", f.dd}

	// Without --failover: refused, naming the file and the rule.
	stdout.Reset()
	stderr.Reset()
	code := Run(base, &stdout, &stderr)
	if code != ExitRejected {
		t.Fatalf("encrypted key without --failover: exit %d, want %d (stderr %q)", code, ExitRejected, stderr.String())
	}
	msg := stderr.String() + stdout.String()
	if !strings.Contains(msg, capPath) || !strings.Contains(msg, "SPEC 1") || !strings.Contains(msg, "--failover") {
		t.Errorf("the refusal does not name the file and the rule: %q", msg)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a roster was signed with the stand-by copy outside --failover")
	}

	// With --failover: accepted, and the roster the encrypted key signed
	// verifies under the key that file holds.
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "b", Mode: "NO_PATH_MEASURED", Verdict: string(probe.Silent), Reason: "peer silent",
	}})
	stdout.Reset()
	stderr.Reset()
	code = Run(append(base, "--failover", "--reason", "captain silent", "--captain-last-seen", "2026-12-04T10:11:12Z"), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("encrypted key with --failover: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	kr := roster.Keyring{Captain: capPub, Mate: f.mate.Public().(ed25519.PublicKey)}
	if _, err := roster.Verify(raw, kr); err != nil {
		t.Fatalf("the failover roster signed from the encrypted key does not verify: %v", err)
	}
}

// A normal sign over a roster that carries a failover note clears it, and says
// so once, naming the fields and the SPEC 2 rule.
func TestNormalSignOverAFailoverRosterWarnsAndClearsTheNote(t *testing.T) {
	f := failoverFixture(t)
	writeFailoverChain(t, f, &roster.Failover{
		SignedOn: "a", CaptainLastSeen: "2026-12-04T10:11:12Z", Reason: "captain gone",
	})
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")

	var stdout, stderr bytes.Buffer
	if code := Run(failoverSignArgs(t, f, dir, doc, out), &stdout, &stderr); code != ExitOK {
		t.Fatalf("normal sign: exit %d, stderr %q", code, stderr.String())
	}
	msg := stderr.String()
	for _, want := range []string{"failover note", "signed_on a", "captain_last_seen 2026-12-04T10:11:12Z", "SPEC 2"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the warning does not say %q: %q", want, msg)
		}
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Failover != nil {
		t.Fatalf("the normal sign kept the note: %+v", r.Failover)
	}
}

// A failover note in a document that is signed with one key would be written
// into a v1 envelope, where every node holding a v2 roster refuses to read it:
// refused, with the version the document declares named.
func TestFailoverRefusesADocumentThatDeclaresV1(t *testing.T) {
	f := failoverFixture(t)
	dir := t.TempDir()
	doc := unsignedDocV(t, f, roster.RosterV1)
	out := filepath.Join(dir, "roster.json")
	capKey := filepath.Join(dir, "captain.key")
	writePrivKey(t, capKey, f.cap)
	args := []string{"roster", "sign", "--in", doc, "--out", out,
		"--key", capKey, "--data-dir", f.dd,
		"--failover", "--reason", "captain gone", "--captain-last-seen", "2026-12-04T10:11:12Z"}

	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	if code == ExitOK {
		t.Fatal("a failover note was written into a document that declares roster_v 1")
	}
	if msg := stderr.String() + stdout.String(); !strings.Contains(msg, "roster_v 1") {
		t.Errorf("the refusal does not name the declared version: %q", msg)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a roster was written")
	}
}

// A re-baseline is not a failover sign: it clears the note, and says so with the
// same SPEC 2 reminder `roster sign` gives.
func TestRebaselineClearsTheFailoverNoteAndWarns(t *testing.T) {
	f := buildChainFixture(t)
	pair := f.routinePair()
	// v2 was signed against a v1 that is not the one on disk: the join does not
	// link, which is the shape a re-baseline exists for.
	altNodes := append([]roster.Node(nil), f.nodes...)
	altNodes[1].ID = "zz"
	alt := mustSign(t, &roster.Roster{Nodes: altNodes}, pair, nil)
	v1 := mustSign(t, &roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, pair, nil)
	v2 := mustSign(t, &roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, pair, alt)
	note := &roster.Failover{SignedOn: "a", CaptainLastSeen: "2026-12-04T10:11:12Z", Reason: "captain gone"}
	v3, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...), Failover: note}, pair, v2, note)
	if err != nil {
		t.Fatal(err)
	}
	writeChain(t, f.dd, v1, v2, v3)

	keyDir := t.TempDir()
	capPath := filepath.Join(keyDir, "captain.key")
	matePath := filepath.Join(keyDir, "mate.key")
	writePrivKey(t, capPath, f.cap)
	writePrivKey(t, matePath, f.mate)

	var out, stderr bytes.Buffer
	code := Run([]string{"roster", "rebaseline", "--data-dir", f.dd, "--key", capPath,
		"--mate-key", matePath, "--why", "the signed form changed with this build"}, &out, &stderr)
	if code != ExitOK {
		t.Fatalf("rebaseline: exit %d\nstdout: %s\nstderr: %s", code, out.String(), stderr.String())
	}
	for _, want := range []string{"failover note", "signed_on a", "captain_last_seen 2026-12-04T10:11:12Z", "SPEC 2"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("the warning does not say %q: %q", want, stderr.String())
		}
	}
	raw, err := os.ReadFile(filepath.Join(f.dd, "roster", "current.json"))
	if err != nil {
		t.Fatal(err)
	}
	cur, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Failover != nil {
		t.Fatalf("the re-baseline kept the failover note: %+v", cur.Failover)
	}
}

// A peer-seq check that did not run is not a check that found nothing: the
// skipped check says so, and the sign still succeeds.
func TestPeerSeqCheckSaysWhenItWasSkipped(t *testing.T) {
	f := failoverFixture(t) // no fakePeers: nothing answers on the local API
	dir := t.TempDir()
	doc := unsignedDoc(t, f, nil)
	out := filepath.Join(dir, "roster.json")

	var stdout, stderr bytes.Buffer
	if code := Run(failoverSignArgs(t, f, dir, doc, out), &stdout, &stderr); code != ExitOK {
		t.Fatalf("sign with no daemon: exit %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "peer-seq check was skipped") {
		t.Errorf("the skipped peer-seq check is silent: %q", stderr.String())
	}

	// A daemon that answers runs the check, and then there is nothing to say.
	fakePeers(t, f.dd, nil)
	stdout.Reset()
	stderr.Reset()
	if code := Run(failoverSignArgs(t, f, dir, doc, out), &stdout, &stderr); code != ExitOK {
		t.Fatalf("sign with a daemon: exit %d, stderr %q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "peer-seq check was skipped") {
		t.Errorf("the check ran, but the skipped-check warning still printed: %q", stderr.String())
	}
}
