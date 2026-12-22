package delegationprotection

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var key = ed25519.NewKeyFromSeed(make([]byte, 32))
var pub = key.Public().(ed25519.PublicKey)

func genesis() *Change {
	return &Change{1, ChangeType, "example", "node", 1, GenesisDigest, RequiredFresh, []Rule{}, "2026-12-01T12:00:00.000Z", identity.Fingerprint(pub), ""}
}

func rule(s State) Rule { return Rule{"send.text", "msg.text", "alice", "bob", s} }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

func signed(t *testing.T, c *Change) []byte {
	t.Helper()
	raw, err := Sign(c, key)
	must(t, err)
	return raw
}

func next(t *testing.T, c *Change) *Change {
	t.Helper()
	n := *c
	n.Revision++
	d, err := c.Digest()
	must(t, err)
	n.PrevDigest = d
	n.DefaultState = Observe
	return &n
}

func TestWire(t *testing.T) {
	c := genesis()
	c.Rules = []Rule{rule(Observe)}
	c.Sig = "replace"
	raw := signed(t, c)
	parsed, err := Verify(raw, pub)
	must(t, err)
	if parsed.Sig != c.Sig {
		t.Fatal("signature")
	}
	body, err := jcs.Marshal(c)
	must(t, err)
	if !bytes.Equal(raw, body) {
		t.Fatal("noncanonical")
	}
	for _, pair := range [][2]string{
		{`"v":1`, `"v":1,"v":1`},
		{`"v":1`, `"V":1`},
		{`"v":1`, `"v":"1"`},
		{`"v":1`, `"v":1.0`},
		{`"v":1`, `"v":1,"x":2`},
		{`"domain":"example",`, ""},
		{`"domain":"example"`, `"domain":null`},
		{`"operation"`, `"Operation"`},
		{`"state":"observe"`, `"state":null`},
		{`"state":"observe"`, `"state":"observe","state":"observe"`},
		{c.Sig, c.Sig + "\\n"},
		{c.Sig, "!"},
		{"{", " {"},
	} {
		bad := strings.Replace(string(raw), pair[0], pair[1], 1)
		if bad == string(raw) {
			t.Fatal(pair)
		}
		_, err := Parse([]byte(bad))
		want(t, err, ErrInvalid)
	}
	_, err = Parse(make([]byte, MaxChangeBytes+1))
	want(t, err, ErrInvalid)
	_, err = Verify(bytes.Replace(raw, []byte("alice"), []byte("carol"), 1), pub)
	want(t, err, ErrInvalid)
	_, err = Verify(raw, make([]byte, 32))
	want(t, err, ErrInvalid)
	badKey := bytes.Clone(key)
	badKey[63] ^= 1
	_, err = Sign(c, badKey)
	want(t, err, ErrInvalid)
}

func TestInvalidBodies(t *testing.T) {
	for i, mutate := range []func(*Change){
		func(c *Change) { c.V++ },
		func(c *Change) { c.Type = "other" },
		func(c *Change) { c.Domain = "bad domain" },
		func(c *Change) { c.Domain = strings.Repeat("d", 129) },
		func(c *Change) { c.ReceiverNode = "!" },
		func(c *Change) { c.Revision = 0 },
		func(c *Change) { c.Revision = 1 << 53 },
		func(c *Change) { c.Revision = 2 },
		func(c *Change) { c.PrevDigest = "sha256:" + strings.Repeat("0", 64) },
		func(c *Change) { c.DefaultState = "bad" },
		func(c *Change) { c.Rules = nil },
		func(c *Change) { c.Rules = append(c.Rules, rule(Disabled)) },
		func(c *Change) { c.Rules[0].MessageKind = "msg.task" },
		func(c *Change) { c.Rules[0].RepresentedAgent = "" },
		func(c *Change) { c.Rules[0].DestinationAgent = "!" },
		func(c *Change) { c.Rules[0].State = "bad" },
		func(c *Change) { c.IssuedAt = "2026-12-01T12:00:00Z" },
		func(c *Change) { c.IssuedAt = "0001-01-01T00:00:00.000Z" },
		func(c *Change) { c.KeyID = "sha256:" + strings.Repeat("0", 32) },
	} {
		c := genesis()
		c.Rules = []Rule{rule(Observe)}
		mutate(c)
		if _, err := Sign(c, key); !errors.Is(err, ErrInvalid) {
			t.Fatalf("mutation %d", i)
		}
	}
	c := genesis()
	for _, mutate := range []func(*Change){
		func(n *Change) { n.Domain = "other" },
		func(n *Change) { n.ReceiverNode = "other" },
		func(n *Change) { n.KeyID = "sha256:" + strings.Repeat("1", 32) },
		func(n *Change) { n.Revision++ },
		func(n *Change) { n.PrevDigest = "sha256:" + strings.Repeat("1", 64) },
	} {
		n := next(t, c)
		must(t, CheckSuccessor(c, n))
		mutate(n)
		want(t, CheckSuccessor(c, n), ErrSuccessor)
	}
}

func TestSelection(t *testing.T) {
	for _, state := range []State{Disabled, Observe, RequiredFresh, RequiredBounded} {
		enforced := state == RequiredFresh || state == RequiredBounded
		if IsEnforced(state) != enforced || ClaimsEnforcement(state) != enforced || AllowsProtectedOnly(state) != enforced || IsObservation(state) != (state == Observe) {
			t.Fatal(state)
		}
		for op, kind := range kinds {
			c := genesis()
			c.DefaultState = Disabled
			c.Rules = []Rule{{op, kind, "alice", "bob", state}}
			v, err := Resolve(c, op, kind, "alice", "bob")
			if state == RequiredBounded && op != "send.text" {
				want(t, err, ErrInvalid)
				_, err = Sign(c, key)
				want(t, err, ErrInvalid)
				c.Rules = []Rule{}
				c.DefaultState = state
				_, err = Resolve(c, op, kind, "alice", "bob")
				want(t, err, ErrInvalid)
				continue
			}
			must(t, err)
			if v != state {
				t.Fatal(v)
			}
			v, err = Resolve(c, op, kind, "bob", "alice")
			must(t, err)
			if v != Disabled {
				t.Fatal(v)
			}
		}
	}
	for _, a := range [][4]string{
		{"", "", "alice", "bob"},
		{"send.text", "msg.task", "alice", "bob"},
		{"other", "msg.text", "alice", "bob"},
		{"send.task", "msg.task", "", "bob"},
		{"send.reply", "msg.reply", "alice", "!"},
	} {
		_, err := Resolve(genesis(), a[0], a[1], a[2], a[3])
		want(t, err, ErrInvalid)
	}
}

func TestDowngradeMatrix(t *testing.T) {
	states := []State{Disabled, Observe, RequiredBounded, RequiredFresh}
	for i, from := range states {
		for j, to := range states {
			for mode := 0; mode < 4; mode++ {
				a, b := genesis(), genesis()
				b.Revision = 2
				switch mode {
				case 0:
					a.DefaultState = from
					b.DefaultState = to
				case 1:
					a.Rules = []Rule{rule(from)}
					b.Rules = []Rule{rule(to)}
				case 2:
					a.DefaultState = from
					b.DefaultState = from
					b.Rules = []Rule{rule(to)}
				case 3:
					a.DefaultState = to
					b.DefaultState = to
					a.Rules = []Rule{rule(from)}
				}
				d := Downgrade(a, b)
				if i <= j {
					if d != nil {
						t.Fatal(d)
					}
					continue
				}
				if d == nil || d.Revision != 2 || len(d.Changes) != 1 {
					t.Fatal(from, to, mode)
				}
				w := d.Changes[0]
				if w.From != from || w.To != to || w.Default != (mode == 0) || mode != 0 && w.Tuple != rule(from).tuple() {
					t.Fatal(w)
				}
			}
		}
	}
}

// Check the wire preimages independently of the package's unsigned structs.
func TestSignedBodies(t *testing.T) {
	s := fresh(t)
	var digest string
	for _, path := range []string{s.file.Name(), s.checkpointPath} {
		raw := bytes.TrimSuffix(read(t, path), []byte("\n"))
		decoded, err := jcs.Decode(raw)
		must(t, err)
		fields := decoded.(map[string]any)
		sig, err := base64.StdEncoding.Strict().DecodeString(fields["sig"].(string))
		must(t, err)
		delete(fields, "sig")
		body, err := jcs.Encode(fields)
		must(t, err)
		if !ed25519.Verify(pub, body, sig) {
			t.Fatal("signature does not cover all unsigned fields")
		}
		if path == s.file.Name() {
			if len(fields) != 10 || fields["prev_digest"] != fmt.Sprintf("sha256:%x", sha256.Sum256(nil)) {
				t.Fatal(fields)
			}
			digest = fmt.Sprintf("sha256:%x", sha256.Sum256(body))
		} else if len(fields) != 4 || fields["digest"] != digest || fields["key_id"] != identity.Fingerprint(pub) || fields["v"] == nil || fields["revision"] == nil {
			t.Fatal(fields)
		}
	}
}

func TestDowngradeUnavailableOutcomes(t *testing.T) {
	clone := func(c *Change) *Change { n := *c; n.Rules = append([]Rule{}, c.Rules...); return &n }
	bounded := clone(genesis())
	bounded.DefaultState = RequiredBounded
	task := Rule{"send.task", "msg.task", "alice", "bob", RequiredFresh}
	withRule, without := clone(bounded), clone(bounded)
	withRule.Revision, without.Revision = 2, 2
	withRule.Rules = []Rule{task}
	without.Rules = []Rule{}
	if d := Downgrade(without, withRule); d != nil {
		t.Fatalf("adding fresh task rule reported downgrade: %+v", d)
	}
	if d := Downgrade(withRule, without); d != nil {
		t.Fatalf("removing fresh task rule reported bogus bounded weakening: %+v", d)
	}
	// An unavailable task becoming ordinary is a real downgrade.
	disabledRule := Rule{"send.task", "msg.task", "alice", "bob", Disabled}
	enabled := clone(bounded)
	enabled.Revision = 2
	enabled.Rules = []Rule{disabledRule}
	d := Downgrade(bounded, enabled)
	if d == nil || len(d.Changes) != 1 || !d.Changes[0].FromUnavailable || d.Changes[0].To != Disabled {
		t.Fatalf("unavailable -> disabled not reported: %+v", d)
	}
	// Removing the fresh rule under a disabled default falls back to ordinary.
	disabledDefault := clone(genesis())
	disabledDefault.DefaultState = Disabled
	freshTask := clone(disabledDefault)
	freshTask.Revision = 2
	freshTask.Rules = []Rule{task}
	removed := clone(freshTask)
	removed.Revision = 3
	removed.Rules = []Rule{}
	d = Downgrade(freshTask, removed)
	if d == nil || len(d.Changes) != 1 || d.Changes[0].Default || d.Changes[0].From != RequiredFresh || d.Changes[0].To != Disabled {
		t.Fatalf("fresh task removal under disabled default: %+v", d)
	}
}
