package cli

// Batch twenty-two, items 1, 3 and 15, through the command an operator runs.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
)

// fakePeers answers /local/v1/peers for the data directory, so doctor's
// "already reported" evidence is under the test's control.
func fakePeers(t *testing.T, dd string, peers []localapi.PathInfo) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/v1/peers" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(peers)
	}))
	t.Cleanup(srv.Close)
	if err := os.MkdirAll(filepath.Join(dd, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.addr"), []byte(strings.TrimPrefix(srv.URL, "http://")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.token"), []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A prior failure - even with a backoff the daemon still holds - is not
// evidence about the certificate an endpoint presents now. A changed identity
// fails the gate every run (item 1).
func TestDoctorFailsOnAChangedCertificateEvenWithAKnownFailure(t *testing.T) {
	f := buildDoctorFixture(t)
	// A second node's certificate, served at the address the roster will pin
	// for this node: the pin and the certificate disagree.
	other := t.TempDir()
	keys, err := identity.Init(other, "impostor")
	if err != nil {
		t.Fatal(err)
	}
	wrongURL, stopWrong := tlsEndpoint(t, keys.TLS)
	t.Cleanup(stopWrong)
	f.reSign(t, func(n *roster.Node) { n.Listen = []string{wrongURL} })

	// The daemon already reports this endpoint as failing, with a backoff.
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "b",
		Endpoints: []localapi.EndpointInfo{{
			Endpoint: wrongURL, Failures: 3, LastError: "dial tcp 127.0.0.1: connection refused",
			BackoffUntil: "2026-12-01T05:00:00Z",
		}},
	}})

	rep, code, _ := runDoctorJSON(t, f.dd)
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "fail" {
		t.Fatalf("endpoints = %q (%s), want fail: a changed certificate is not a known transport failure", st, det)
	}
	if code == ExitOK {
		t.Fatal("doctor closed its eyes on a changed certificate because an earlier failure was on record")
	}
	if !strings.Contains(det, "does not match the roster pin") {
		t.Fatalf("the failure does not name the identity: %s", det)
	}
}

// And when the endpoint cannot be reached at all, the detail must say that
// identity was not checked, not that it matched.
func TestDoctorSaysIdentityWasNotCheckedWhenItCouldNotDial(t *testing.T) {
	f := buildDoctorFixture(t)
	f.stopEndpoint()
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "b",
		Endpoints: []localapi.EndpointInfo{{
			Endpoint: f.out.Listen[0], Failures: 2, LastError: "dial tcp 127.0.0.1: connection refused",
			BackoffUntil: "2026-12-01T05:00:00Z",
		}},
	}})
	rep, code, _ := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("an endpoint the daemon already reports as down closed the gate: exit %d", code)
	}
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "warn" {
		t.Fatalf("endpoints = %q (%s), want warn", st, det)
	}
	if !strings.Contains(det, "NOT checked") {
		t.Fatalf("the warning does not say identity was not checked: %s", det)
	}
}

// node_identity must not claim to have compared an encryption key the roster
// does not pin (item 3).
func TestNodeIdentityClaimsOnlyWhatItCompared(t *testing.T) {
	f := buildDoctorFixture(t)
	f.reSign(t, func(n *roster.Node) { n.EncKey = "" })
	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor: exit %d, stderr %q", code, stderr)
	}
	st, det, ok := statusOf(rep, "node_identity")
	if !ok || st != "pass" {
		t.Fatalf("node_identity = %q (%s), want pass", st, det)
	}
	if strings.Contains(det, "encryption key match") {
		t.Fatalf("the pass claims the encryption key matched; the roster pins none: %s", det)
	}
	if !strings.Contains(det, "pins no encryption key") {
		t.Fatalf("the pass does not say the key was not compared: %s", det)
	}
}

// durability names the verdict this platform provides and never claims more
// than that (batch twenty-two item 3, restated by batch thirty-one: the check
// reports what the platform can promise, and on a platform that can sync a
// directory that is "full").
func TestDurabilityPassReportsWhatItSaw(t *testing.T) {
	f := buildDoctorFixture(t)
	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor: exit %d, stderr %q", code, stderr)
	}
	st, det, ok := statusOf(rep, "durability")
	if !ok {
		t.Fatal("no durability check")
	}
	if st != "pass" || !strings.Contains(det, "full") {
		t.Fatalf("durability = %q (%s); want a pass naming the full durability this host has", st, det)
	}
	if strings.Contains(det, "journal-only") {
		t.Fatalf("durability claims a journal-only platform on a host that syncs directories: %q", det)
	}
}

// With a re-baseline on record, roster_chain may only vouch for the versions
// above it (item 3).
func TestRosterChainScopesItsClaimToWhatItWalked(t *testing.T) {
	f := buildDoctorFixture(t)
	signers := []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: f.captainSK},
		{KeyID: roster.KeyMate, Key: f.mateSK},
	}
	// A history whose join does not link: seq 2 was signed against a seq 1
	// this node does not hold (what a canonical-form change looks like).
	alt, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{f.out, f.other, {ID: "alt"}}}, signers, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seq2, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{f.out, f.other}}, signers, alt, nil)
	if err != nil {
		t.Fatal(err)
	}
	hist := filepath.Join(f.dd, "roster", "history")
	if err := os.MkdirAll(hist, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hist, "000002.json"), seq2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dd, "roster", "current.json"), seq2, 0o644); err != nil {
		t.Fatal(err)
	}
	kr := roster.Keyring{
		Captain: f.captainSK.Public().(ed25519.PublicKey),
		Mate:    f.mateSK.Public().(ed25519.PublicKey),
	}
	rs, err := roster.OpenStore(f.dd, kr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Rebaseline(signers, "batch twenty-two fixture: the chain below the baseline does not link"); err != nil {
		t.Fatal(err)
	}

	rep, _, _ := runDoctorJSON(t, f.dd)
	_, det, ok := statusOf(rep, "roster_chain")
	if !ok {
		t.Fatal("no roster_chain check")
	}
	if !strings.Contains(det, "above the recorded baseline") || !strings.Contains(det, "below it is not verified") {
		t.Fatalf("roster_chain claims more than the walk covered: %s", det)
	}
}

// roster show prints the document it verified and says what it verified; a
// document whose bytes do not verify is not shown as the roster at all (item
// 15).
func TestRosterShowRefusesADocumentThatDoesNotVerify(t *testing.T) {
	f := buildDoctorFixture(t)
	var out, errb bytes.Buffer
	if code := Run([]string{"roster", "show", "--data-dir", f.dd}, &out, &errb); code != ExitOK {
		t.Fatalf("roster show on a healthy fixture: exit %d, stderr %q", code, errb.String())
	}
	if !strings.Contains(errb.String(), "verified: seq 1") {
		t.Fatalf("roster show does not say what it verified: %q", errb.String())
	}

	// Corrupt one signature: the bytes are still a roster-shaped document,
	// and they are not the installed roster.
	p := filepath.Join(f.dd, "roster", "current.json")
	var doc map[string]any
	if err := json.Unmarshal(mustRead(t, p), &doc); err != nil {
		t.Fatal(err)
	}
	sigs := doc["sigs"].([]any)
	first := sigs[0].(map[string]any)
	first["sig"] = strings.Repeat("A", len(first["sig"].(string)))
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	code := Run([]string{"roster", "show", "--data-dir", f.dd}, &out, &errb)
	if code == ExitOK {
		t.Fatal("roster show printed a document that does not verify as if it were the roster")
	}
	if out.Len() != 0 {
		t.Fatalf("roster show printed the unverified bytes on stdout: %q", out.String())
	}
	if !strings.Contains(errb.String(), "does not verify") {
		t.Fatalf("the refusal does not say the document does not verify: %q", errb.String())
	}
}
