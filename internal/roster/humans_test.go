package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
)

// The pre-principals v2 roster kept as a fixture: it carries no "humans"
// member at all, and it must keep parsing and verifying exactly as it did when
// it was signed. The keys come from fixed seeds so the fixture can be checked
// without the generator that produced it.
func TestV2FixtureWithoutHumansStillVerifies(t *testing.T) {
	seed := func(b byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
	}
	kr := Keyring{
		Captain:  seed(0x11).Public().(ed25519.PublicKey),
		Mate:     seed(0x22).Public().(ed25519.PublicKey),
		Recovery: seed(0x33).Public().(ed25519.PublicKey),
	}
	raw, err := os.ReadFile("testdata/v2-no-humans.json")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"humans"`)) {
		t.Fatal("the fixture has a humans member; it is meant to be an old roster")
	}
	r, err := Verify(raw, kr)
	if err != nil {
		t.Fatalf("an old v2 roster without humans no longer verifies: %v", err)
	}
	if r.RosterV != RosterV2 || len(r.Nodes) != 2 || len(r.Humans) != 0 {
		t.Fatalf("parsed roster_v=%d nodes=%d humans=%d, want v2, 2 nodes, no humans", r.RosterV, len(r.Nodes), len(r.Humans))
	}
}

// A roster that names people is signed with them, survives a JSON round trip,
// and still verifies: the humans section is inside the signature, not beside it.
func TestHumansAreSignedAndSurviveRoundTrip(t *testing.T) {
	k := newV2Keys(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &Roster{
		Nodes: []Node{{ID: "a", Listen: []string{}}, {ID: "b", Listen: []string{}}},
		Humans: []Human{
			{ID: "alice", Display: "Alice", Home: "a", SignKey: identity.SignKeyString(pub)},
			{ID: "ops", Home: "b"},
		},
	}
	raw := signV2(t, k, r, []string{KeyCaptain, KeyMate}, nil)
	if !bytes.Contains(raw, []byte(`"humans"`)) {
		t.Fatal("the signed document does not carry the humans section")
	}
	parsed, err := Verify(raw, k.kr)
	if err != nil {
		t.Fatalf("a roster with humans does not verify: %v", err)
	}
	if len(parsed.Humans) != 2 || parsed.Humans[0].ID != "alice" || parsed.Humans[0].SignKey != identity.SignKeyString(pub) {
		t.Fatalf("humans did not survive parsing: %+v", parsed.Humans)
	}
	// The document a node stores and reads back is re-encoded; the signatures
	// cover the canonical form, so the round trip must still verify.
	again, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	back, err := Verify(again, k.kr)
	if err != nil {
		t.Fatalf("the round-tripped roster no longer verifies: %v", err)
	}
	if len(back.Humans) != 2 {
		t.Fatalf("round trip lost humans: %+v", back.Humans)
	}
	// The section is omission-free for an empty entry: an unenrolled person is
	// an id and nothing else.
	empty, _ := json.Marshal(Human{ID: "solo"})
	if string(empty) != `{"id":"solo"}` {
		t.Fatalf("an empty human encodes as %s", empty)
	}
}

func TestParseHumanSignKeyAcceptsBothForms(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want := identity.SignKeyString(pub)
	for _, form := range []string{want, base64.StdEncoding.EncodeToString(pub)} {
		got, err := ParseHumanSignKey(form)
		if err != nil {
			t.Fatalf("ParseHumanSignKey(%q): %v", form, err)
		}
		if identity.SignKeyString(got) != want {
			t.Fatalf("ParseHumanSignKey(%q) = %s, want %s", form, identity.SignKeyString(got), want)
		}
	}
	for _, bad := range []string{"", "ed25519:00", "not-a-key", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := ParseHumanSignKey(bad); err == nil {
			t.Errorf("ParseHumanSignKey(%q) accepted a non-key", bad)
		}
	}
}

func TestCheckHumansRefusals(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	good := Human{ID: "alice", Home: "a", SignKey: identity.SignKeyString(pub)}
	cases := []struct {
		name   string
		humans []Human
		want   string
	}{
		{"uppercase id", []Human{{ID: "Alice", Home: "a"}}, "not a short lowercase id"},
		{"one character", []Human{{ID: "a", Home: "a"}}, "not a short lowercase id"},
		{"punctuation", []Human{{ID: "alice!", Home: "a"}}, "not a short lowercase id"},
		{"too long", []Human{{ID: strings.Repeat("m", 33), Home: "a"}}, "not a short lowercase id"},
		{"empty id", []Human{{ID: "", Home: "a"}}, "not a short lowercase id"},
		{"duplicate", []Human{good, {ID: "alice"}}, "listed twice"},
		{"home is not a node", []Human{{ID: "alice", Home: "zzz"}}, "not a node of this roster"},
		{"sign key is not a key", []Human{{ID: "alice", SignKey: "ed25519:00"}}, "bad human sign_key"},
	}
	for _, c := range cases {
		r := &Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}, Humans: c.humans}
		if err := CheckHumans(r); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to name %q", c.name, err, c.want)
		}
	}
	// Signing refuses the same documents: nothing invalid reaches a signature.
	k := newV2Keys(t)
	bad := &Roster{Nodes: []Node{{ID: "a"}}, Humans: []Human{{ID: "Alice"}}}
	if _, err := Sign(bad, k.signers(KeyCaptain, KeyMate), nil, nil); err == nil {
		t.Fatal("Sign accepted an invalid human id")
	}
	// An empty section is legal and signs.
	ok := &Roster{Nodes: []Node{{ID: "a"}}, Humans: []Human{}}
	if _, err := Sign(ok, k.signers(KeyCaptain, KeyMate), nil, nil); err != nil {
		t.Fatalf("Sign refused an empty humans section: %v", err)
	}
}
