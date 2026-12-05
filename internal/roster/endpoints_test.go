package roster

// Tests for the endpoint part of review finding 12. A roster is signed by the
// coordinator and trusted for who the hosts are, but the addresses in it
// decide where signed requests are sent. A cleartext or malformed address must
// be refused when a roster is verified or installed, whatever its signature
// says, because the TLS pin only protects https connections.
//
// The rosters here are signed by a helper that does no validation of its own,
// so these tests exercise the verifier, not the signing tool.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
)

// signUnchecked signs a roster with the coordinator key and no checks at all,
// the way a hostile or careless signer could.
func signUnchecked(t *testing.T, r *Roster, sk ed25519.PrivateKey, prevRaw []byte) []byte {
	t.Helper()
	r.Schema, r.Seq, r.Prev = 1, 1, ""
	if prevRaw != nil {
		p, err := Parse(prevRaw)
		if err != nil {
			t.Fatal(err)
		}
		if r.Prev, err = Hash(prevRaw); err != nil {
			t.Fatal(err)
		}
		r.Seq = p.Seq + 1
	}
	r.IssuedAt = "2026-01-01T00:00:00Z"
	for i := range r.Nodes {
		if r.Nodes[i].Listen == nil {
			r.Nodes[i].Listen = []string{}
		}
	}
	r.Sig = ""
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	c, err := envelope.CanonicalRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func keyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, sk
}

// Every address that is not a plain https origin with a host is refused, and
// the error names the offending address.
//
// Expected to fail on the current code: Verify (roster.go, func Verify) checks
// only that the document parses and carries a valid coordinator signature, and
// never looks at the listen addresses.
func TestVerifyRejectsEndpointsThatAreNotHTTPSOrigins(t *testing.T) {
	pub, sk := keyPair(t)
	bad := []string{
		"http://10.0.0.5:9443",
		"HTTP://10.0.0.5:9443",
		"ftp://10.0.0.5:9443",
		"https://",
		"10.0.0.5:9443",
		"//10.0.0.5:9443",
		"https://user:secret@10.0.0.5:9443",
	}
	for _, endpoint := range bad {
		endpoint := endpoint
		t.Run(endpoint, func(t *testing.T) {
			raw := signUnchecked(t, &Roster{Nodes: []Node{
				{ID: "a"},
				{ID: "b", Listen: []string{"https://10.0.0.6:9443", endpoint}}, // a good one beside the bad one
			}}, sk, nil)
			_, err := Verify(raw, Keyring{Captain: pub})
			if err == nil {
				t.Fatalf("a roster with the endpoint %q verified", endpoint)
			}
			if !strings.Contains(err.Error(), endpoint) {
				t.Errorf("the error does not name the offending endpoint %q: %v", endpoint, err)
			}
		})
	}
}

// Install refuses such a roster too, and leaves the store exactly as it was:
// nothing becomes current and nothing is written to history.
//
// Expected to fail on the current code for the same reason: Install calls
// Verify first (roster.go, func Install) and the bad roster passes it.
func TestInstallRejectsAnHTTPEndpointAndChangesNothing(t *testing.T) {
	pub, sk := keyPair(t)
	good := signUnchecked(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "b", Listen: []string{"https://10.0.0.6:9443"}}}}, sk, nil)
	bad := signUnchecked(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "b", Listen: []string{"http://10.0.0.6:9443"}}}}, sk, good)

	t.Run("as the first roster", func(t *testing.T) {
		s, err := OpenStore(t.TempDir(), Keyring{Captain: pub})
		if err != nil {
			t.Fatal(err)
		}
		ok, err := s.Install(bad, nil)
		if ok || err == nil || !strings.Contains(err.Error(), "http://10.0.0.6:9443") {
			t.Fatalf("Install = %v, %v; want a refusal that names the endpoint", ok, err)
		}
		if cur, _ := s.Current(); cur != nil {
			t.Errorf("a refused roster became current (seq %d)", cur.Seq)
		}
		entries, _ := os.ReadDir(filepath.Join(s.dir, "history"))
		if len(entries) != 0 {
			t.Errorf("a refused roster left %d history file(s)", len(entries))
		}
	})

	t.Run("on top of a good one", func(t *testing.T) {
		s := seedStore(t, t.TempDir(), Keyring{Captain: pub}, good)
		ok, err := s.Install(bad, nil)
		if ok || err == nil || !strings.Contains(err.Error(), "http://10.0.0.6:9443") {
			t.Fatalf("Install = %v, %v; want a refusal that names the endpoint", ok, err)
		}
		if s.Seq() != 1 {
			t.Errorf("current moved to seq %d", s.Seq())
		}
		if historyFileExists(s, 2) {
			t.Errorf("the refused roster is in history")
		}
		if s.Fork() != nil {
			t.Errorf("a refused roster raised a fork record")
		}
	})
}

// A segment carried over the sync path is checked the same way, since it
// reaches the same verifier.
//
// Expected to fail on the current code for the same reason as above.
func TestInstallSegmentRejectsAnHTTPEndpoint(t *testing.T) {
	pub, sk := keyPair(t)
	good := signUnchecked(t, &Roster{Nodes: []Node{{ID: "a"}}}, sk, nil)
	bad := signUnchecked(t, &Roster{Nodes: []Node{{ID: "a", Listen: []string{"http://10.0.0.6:9443"}}}}, sk, good)
	s := seedStore(t, t.TempDir(), Keyring{Captain: pub}, good)
	n, err := s.InstallSegment([][]byte{bad})
	if n != 0 || err == nil || !strings.Contains(err.Error(), "http://10.0.0.6:9443") {
		t.Fatalf("InstallSegment = %d, %v; want a refusal that names the endpoint", n, err)
	}
	if s.Seq() != 1 {
		t.Errorf("current moved to seq %d", s.Seq())
	}
}

// What must keep working: https origins with or without a port or a trailing
// slash, and a node with no listen addresses at all (a host that only dials
// out is valid).
//
// Expected to PASS on the current code and must keep passing.
func TestVerifyStillAcceptsHTTPSOriginsAndNonListeningNodes(t *testing.T) {
	pub, sk := keyPair(t)
	raw := signUnchecked(t, &Roster{Nodes: []Node{
		{ID: "a"}, // no listen addresses
		{ID: "b", Listen: []string{"https://10.0.0.6:9443"}},
		{ID: "c", Listen: []string{"https://c.example.net", "https://10.0.0.7:9443/"}},
		{ID: "d", Listen: []string{}},
	}}, sk, nil)
	if _, err := Verify(raw, Keyring{Captain: pub}); err != nil {
		t.Fatalf("a roster with https endpoints and a non-listening node was refused: %v", err)
	}
	// Install, on top of an existing deployment: the same roster as its
	// successor, so the v1 transition rule (a fresh node refuses v1) does not
	// get in the way of what this test is about.
	base := signUnchecked(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}}, sk, nil)
	next := signUnchecked(t, &Roster{Nodes: []Node{
		{ID: "a"},
		{ID: "b", Listen: []string{"https://10.0.0.6:9443"}},
		{ID: "c", Listen: []string{"https://c.example.net", "https://10.0.0.7:9443/"}},
		{ID: "d", Listen: []string{}},
	}}, sk, base)
	s := seedStore(t, t.TempDir(), Keyring{Captain: pub}, base)
	if ok, err := s.Install(next, nil); !ok || err != nil {
		t.Fatalf("Install = %v, %v", ok, err)
	}
}
