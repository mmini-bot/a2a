package credential

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func storeV1(t *testing.T, id string) (Credential, []byte) {
	t.Helper()
	_, priv := fixtureV2(t)
	c := Credential{
		ID: id, Issuer: "node-a", SubjectNode: "node-b", SubjectAgent: "worker",
		Scope: []string{"message:read"}, RosterSeq: 4,
	}
	raw, err := Sign(&c, priv, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return c, raw
}

func TestStoreListsBothVersions(t *testing.T) {
	v2, raw2 := signedFixtureV2(t)
	// A shorter id sorts before its extension by id but after it by filename.
	for _, tc := range []struct {
		id      string
		v1First bool
	}{
		{"0192f1a0", true}, {"z-last", false},
	} {
		t.Run(tc.id, func(t *testing.T) {
			st := openStore(t)
			v1, raw1 := storeV1(t, tc.id)
			for _, raw := range [][]byte{raw2, raw1} {
				if err := st.Put(raw); err != nil {
					t.Fatal(err)
				}
			}
			if got, ok := st.Get(v2.ID); !ok || !bytes.Equal(got, raw2) {
				t.Fatal("Get did not return the original v2 bytes")
			}
			if err := st.Revoke(v2.ID, time.Now()); err != nil {
				t.Fatal(err)
			}
			v1.Sig = ""
			if got, err := st.List(); err != nil || !reflect.DeepEqual(got, []Credential{v1}) {
				t.Fatalf("List = %+v, %v", got, err)
			}
			want := []Summary{
				{V: 1, ID: v1.ID, Issuer: v1.Issuer, SubjectNode: v1.SubjectNode, SubjectAgent: v1.SubjectAgent,
					Scope: v1.Scope, NotBefore: v1.NotBefore, NotAfter: v1.NotAfter},
				{V: 2, ID: v2.ID, Issuer: v2.Issuer, SubjectNode: v2.SubjectNode, SubjectAgent: v2.SubjectAgent,
					Scope: v2.Scope, NotBefore: v2.NotBefore, NotAfter: v2.NotAfter, Revoked: true,
					AudienceNode: v2.AudienceNode, DestinationNode: v2.DestinationNode, DestinationAgent: v2.DestinationAgent,
					Operation: v2.Operation, RequestID: v2.RequestID},
			}
			if !tc.v1First {
				want[0], want[1] = want[1], want[0]
			}
			if got, err := st.ListAll(); err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("ListAll = %+v, %v, want %+v", got, err, want)
			}
		})
	}
}

func TestStoreRejectsInvalidDocumentsBeforeWriting(t *testing.T) {
	_, raw2 := signedFixtureV2(t)
	for _, tc := range []struct{ name, raw string }{
		{"missing", `{"id":"ok"}`},
		{"nested only", `{"id":"ok","other":{"v":1}}`},
		{"null", `{"id":"ok","v":null}`},
		{"string", `{"id":"ok","v":"2"}`},
		{"unknown", `{"id":"ok","v":3}`},
		{"duplicate", `{"id":"ok","v":1,"v":1}`},
		{"downgrade", `{"id":"ok","v":2,"v":1}`},
		{"escaped duplicate", `{"id":"ok","v":2,"\u0076":1}`},
		{"case alias", `{"id":"ok","v":1,"V":2}`},
		{"trailing", `{"id":"ok","v":1} {}`},
		{"fraction", strings.Replace(string(raw2), `"v":2`, `"v":2.0`, 1)},
		{"exponent", strings.Replace(string(raw2), `"v":2`, `"v":2e0`, 1)},
		{"unsigned v2", unsignedV2},
		{"invalid v2 body", strings.Replace(string(raw2), `"depth":0`, `"depth":1`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openStore(t)
			if err := st.Put([]byte(tc.raw)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Put error = %v, want ErrInvalid", err)
			}
			if files, err := os.ReadDir(st.dir); err != nil || len(files) != 0 {
				t.Fatalf("directory after rejection = %v, %v", files, err)
			}
		})
	}
}

func TestStoreIDReuse(t *testing.T) {
	c, v2 := signedFixtureV2(t)
	_, v1 := storeV1(t, c.ID)
	for _, tc := range []struct {
		name         string
		first, other []byte
	}{
		{"v1 then v2", v1, v2}, {"v2 then v1", v2, v1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openStore(t)
			if err := st.Put(tc.first); err != nil {
				t.Fatal(err)
			}
			if err := st.Put(tc.other); !errors.Is(err, ErrInvalid) {
				t.Fatalf("cross-version Put error = %v", err)
			}
			if got, ok := st.Get(c.ID); !ok || !bytes.Equal(got, tc.first) {
				t.Fatal("cross-version Put changed the original")
			}
			replacement := append([]byte(" "), tc.first...)
			if err := st.Put(replacement); err != nil {
				t.Fatal(err)
			}
			if got, ok := st.Get(c.ID); !ok || !bytes.Equal(got, replacement) {
				t.Fatal("same-version Put did not replace the original")
			}
		})
	}
}

func TestStoreSharedRevocation(t *testing.T) {
	c, v2 := signedFixtureV2(t)
	_, v1 := storeV1(t, c.ID)
	for name, raw := range map[string][]byte{"v1": v1, "v2": v2} {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			if err := st.Put(raw); err != nil {
				t.Fatal(err)
			}
			if revoked, err := st.RevocationState(c.ID); err != nil || revoked {
				t.Fatalf("initial state = %v, %v", revoked, err)
			}
			for i := 0; i < 2; i++ {
				if err := st.Revoke(c.ID, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			if revoked, err := st.RevocationState(c.ID); err != nil || !revoked || !st.Revoked(c.ID) {
				t.Fatalf("revoked state = %v, %v", revoked, err)
			}
			if all, err := st.ListAll(); err != nil || len(all) != 1 || !all[0].Revoked {
				t.Fatalf("ListAll = %+v, %v", all, err)
			}
			if err := st.Put(raw); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Put after Revoke = %v", err)
			}
		})
	}
}

func TestStoreDanglingRevocationMarker(t *testing.T) {
	st := openStore(t)
	if err := os.Symlink("missing", st.path("legacy")+".revoked"); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if revoked, err := st.RevocationState("legacy"); err != nil || !revoked {
		t.Fatalf("RevocationState = %v, %v, want true, nil", revoked, err)
	}
}

func TestStoreUnreadableRevocation(t *testing.T) {
	st := openStore(t)
	legacy, v1 := storeV1(t, "legacy")
	c, v2 := signedFixtureV2(t)
	for _, raw := range [][]byte{v1, v2} {
		if err := st.Put(raw); err != nil {
			t.Fatal(err)
		}
	}
	legacy.Sig = ""
	for _, tc := range []struct {
		name, id string
		raw      []byte
	}{
		{"v1", legacy.ID, v1}, {"v2", c.ID, v2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := statRevocation
			statRevocation = func(path string) (os.FileInfo, error) {
				if path == st.path(tc.id)+".revoked" {
					return nil, os.ErrPermission
				}
				return prev(path)
			}
			t.Cleanup(func() { statRevocation = prev })
			if _, err := st.RevocationState(tc.id); !errors.Is(err, os.ErrPermission) || st.Revoked(tc.id) {
				t.Fatalf("revocation lookup error = %v", err)
			}
			if err := st.Put(tc.raw); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("Put error = %v", err)
			}
			if d := st.Check(tc.id, "", "", "", nil, nil, time.Now()); d.Allow || d.Code != CodeUnavailable {
				t.Fatalf("Check = %+v", d)
			}
			if got, err := st.List(); err != nil || !reflect.DeepEqual(got, []Credential{legacy}) {
				t.Fatalf("List = %+v, %v", got, err)
			}
			if got, err := st.ListAll(); !errors.Is(err, os.ErrPermission) || got != nil {
				t.Fatalf("ListAll = %+v, %v", got, err)
			}
		})
	}
}

func TestStoreExistingV1Directory(t *testing.T) {
	_, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct{ suffix, code string }{
		{"", CodeAllow}, {".json.revoked", CodeRevoked},
	} {
		t.Run(tc.code+tc.suffix, func(t *testing.T) {
			dir := t.TempDir()
			c, raw := storeV1(t, "legacy")
			if err := os.WriteFile(filepath.Join(dir, "legacy.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.suffix != "" {
				marker := []byte(`{"id":"legacy","revoked_at":"2023-11-14T22:13:20.000Z"}`)
				if err := os.WriteFile(filepath.Join(dir, "legacy"+tc.suffix), marker, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := st.Get(c.ID); !ok || !bytes.Equal(got, raw) {
				t.Fatal("Get changed the legacy document")
			}
			c.Sig = ""
			if got, err := st.List(); err != nil || !reflect.DeepEqual(got, []Credential{c}) {
				t.Fatalf("List = %+v, %v", got, err)
			}
			d := st.Check(c.ID, c.Issuer, c.SubjectNode, c.SubjectAgent, c.Scope, pub, now)
			if d.Code != tc.code || d.Allow != (tc.code == CodeAllow) || st.Revoked(c.ID) != (tc.code == CodeRevoked) {
				t.Fatalf("Check = %+v, revoked = %v", d, st.Revoked(c.ID))
			}
		})
	}
}

func TestStoreListAllFailsWithoutPartialResults(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"unreadable", ""}, {"malformed", "{"}, {"invalid v1", `{"v":1,"id":"z","scope":false}`},
		{"invalid v2", unsignedV2}, {"unknown version", `{"v":3,"id":"z"}`},
		{"mismatched id", `{"v":1,"id":"other"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openStore(t)
			_, raw := storeV1(t, "a")
			if err := st.Put(raw); err != nil {
				t.Fatal(err)
			}
			path := st.path("z")
			if tc.body == "" {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := st.ListAll(); err == nil || got != nil {
				t.Fatalf("ListAll = %+v, %v", got, err)
			}
			want := 1
			if tc.name == "mismatched id" {
				want++ // List historically returns the decoded v1 id.
			}
			if got, err := st.List(); err != nil || len(got) != want || got[0].ID != "a" {
				t.Fatalf("legacy List = %+v, %v", got, err)
			}
		})
	}
}

func TestStoreCheckDocumentCodes(t *testing.T) {
	for _, tc := range []struct{ name, raw, code string }{
		{"malformed", `{"v":2,`, CodeBadSignature},
		{"unknown version", `{"v":3}`, CodeBadDocument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openStore(t)
			if err := os.WriteFile(st.path("legacy"), []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if d := st.Check("legacy", "", "", "", nil, nil, time.Now()); d.Allow || d.Code != tc.code {
				t.Fatalf("Check = %+v, want %s", d, tc.code)
			}
		})
	}
}

func TestStoreCheckRejectsV2(t *testing.T) {
	c, raw := signedFixtureV2(t)
	_, priv := fixtureV2(t)
	st := openStore(t)
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]ed25519.PublicKey{
		"issuer": priv.Public().(ed25519.PublicKey), "other": make(ed25519.PublicKey, ed25519.PublicKeySize),
	} {
		t.Run(name, func(t *testing.T) {
			d := st.Check(c.ID, c.Issuer, c.SubjectNode, c.SubjectAgent, c.Scope, pub, time.Now())
			if d.Allow || d.Code != CodeBadDocument {
				t.Fatalf("Check = %+v", d)
			}
		})
	}
	now := time.Now()
	if err := st.Revoke(c.ID, now); err != nil {
		t.Fatal(err)
	}
	d := st.Check(c.ID, c.Issuer, c.SubjectNode, c.SubjectAgent, c.Scope, priv.Public().(ed25519.PublicKey), now)
	if d.Allow || d.Code != CodeRevoked {
		t.Fatalf("Check after Revoke = %+v, want %s", d, CodeRevoked)
	}
}

func TestStoreConcurrentIDClaim(t *testing.T) {
	c, v2 := signedFixtureV2(t)
	_, v1 := storeV1(t, c.ID)
	st := openStore(t)
	other, err := Open(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() { done <- st.Put(v1) }()
	err2 := other.Put(v2)
	err1 := <-done
	var want []byte
	switch {
	case err1 == nil && errors.Is(err2, ErrInvalid):
		want = v1
	case err2 == nil && errors.Is(err1, ErrInvalid):
		want = v2
	default:
		t.Fatalf("expected one successful claim, got v1 = %v, v2 = %v", err1, err2)
	}
	if got, ok := st.Get(c.ID); !ok || !bytes.Equal(got, want) {
		t.Fatal("stored bytes differ from the successful claim")
	}
}

func TestStoreV1KeepsLegacyDecoding(t *testing.T) {
	st := openStore(t)
	// The version scan must leave unknown fields and integer limits to v1.
	raw := []byte(`{"id":"legacy","extra":{"v":2,"n":1.5},"roster_seq":18446744073709551615,"v":1}`)
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	if got, err := st.List(); err != nil || len(got) != 1 || got[0].RosterSeq != ^uint64(0) {
		t.Fatalf("List = %+v, %v", got, err)
	}
}
