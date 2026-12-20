package credential

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
)

func TestVerifyInventoryMixed(t *testing.T) {
	st := openStore(t)
	v2, raw2 := signedFixtureV2(t)
	_, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	now, err := ids.Parse(v2.NotBefore)
	if err != nil {
		t.Fatal(err)
	}
	// The shorter id sorts first by id, but last by filename.
	v1 := Credential{ID: "0192f1a0", Issuer: "a", SubjectNode: "b", SubjectAgent: "worker",
		Scope: []string{"message:read", "message:write"}, RosterSeq: 1}
	raw1, err := Sign(&v1, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{raw2, raw1} {
		if err := st.Put(raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Revoke(v2.ID, now); err != nil {
		t.Fatal(err)
	}
	want := InventoryReport{
		Counts: InventoryCounts{V1: 1, V2: 1, Revoked: 1},
		Documents: []InventoryEntry{
			{V: 1, ID: v1.ID, Issuer: v1.Issuer, SubjectNode: v1.SubjectNode, SubjectAgent: v1.SubjectAgent,
				Scope: v1.Scope, NotBefore: v1.NotBefore, NotAfter: v1.NotAfter,
				Revocation: RevocationNotRevoked, Window: WindowValid, Signature: SignatureValid},
			{V: 2, ID: v2.ID, Issuer: v2.Issuer, SubjectNode: v2.SubjectNode, SubjectAgent: v2.SubjectAgent,
				Scope: v2.Scope, NotBefore: v2.NotBefore, NotAfter: v2.NotAfter,
				Revocation: RevocationRevoked, Window: WindowValid, Signature: SignatureNotChecked},
		},
		Problems: []InventoryProblem{},
	}
	if got := st.VerifyInventory(pub, now); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	early := st.VerifyInventory(pub, now.Add(-time.Nanosecond))
	if early.Counts.NotYetValid != 2 || early.Counts.Problems != 0 {
		t.Fatalf("before window: %+v", early)
	}
	for _, row := range early.Documents {
		if row.Window != WindowNotYetValid {
			t.Errorf("window: %+v", row)
		}
	}
}

func TestVerifyInventoryLegacyReadOnly(t *testing.T) {
	dir := t.TempDir()
	_, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	_, expired := storeV1(t, "expired")
	now := time.Unix(1700000000, 0).Add(DefaultLifetime)
	c := Credential{ID: "revoked", Issuer: "a", SubjectNode: "b", SubjectAgent: "worker",
		Scope: []string{"message:read"}, RosterSeq: 1}
	revoked, err := Sign(&c, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	// Stage the old layout directly, without Open, Put, or Revoke.
	files := map[string][]byte{
		"expired.json":         expired,
		"revoked.json":         revoked,
		"revoked.json.revoked": []byte(`{"id":"revoked","revoked_at":"2023-11-14T23:13:20.000Z"}`),
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := VerifyInventoryDir(dir, pub, now)
	if got.Counts != (InventoryCounts{V1: 2, Revoked: 1, Expired: 1}) || len(got.Documents) != 2 ||
		got.Documents[0].Window != WindowExpired || got.Documents[0].Revocation != RevocationNotRevoked ||
		got.Documents[1].Window != WindowValid || got.Documents[1].Revocation != RevocationRevoked {
		t.Fatalf("legacy report: %+v", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(files) {
		t.Fatalf("directory after scan: %v, %v", entries, err)
	}
	for name, want := range files {
		if raw, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(raw, want) {
			t.Errorf("%s changed: %v", name, err)
		}
	}
}

func TestVerifyInventoryProblems(t *testing.T) {
	st := openStore(t)
	now := time.Unix(1700000000, 0)
	_, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	_, good := storeV1(t, "good")
	_, bad := storeV1(t, "bad")
	_, moved := storeV1(t, "original")
	for name, raw := range map[string][]byte{
		"good.json":              good,
		"bad.json":               bytes.Replace(bad, []byte("worker"), []byte("other"), 1),
		"moved.json":             moved,
		"fraction.json":          []byte(`{"v":2.0,"id":"fraction"}`),
		"future.json":            []byte(`{"v":3,"id":"future"}`),
		"malformed.json":         []byte("{"),
		"malformed.json.revoked": []byte("{}"),
		"orphan.json.revoked":    []byte("{}"),
		"strict.json":            []byte(unsignedV2),
		"window.json":            []byte(`{"v":1,"id":"window","not_before":"yesterday"}`),
		"truncated.json":         []byte(`{"v":3,"id":`),
		"unrelated":              []byte("ignored"),
	} {
		if err := os.WriteFile(filepath.Join(st.dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(st.path("unreadable"), 0o700); err != nil {
		t.Fatal(err)
	}
	got := st.VerifyInventory(pub, now)
	want := []struct{ file, kind string }{
		{"bad.json", ProblemBadSignature},
		{"fraction.json", ProblemParseDocument},
		{"future.json", ProblemUnknownVersion},
		{"malformed.json", ProblemParseDocument},
		{"moved.json", ProblemIDMismatch},
		{"orphan.json.revoked", ProblemOrphanMarker},
		{"strict.json", ProblemParseDocument},
		{"truncated.json", ProblemParseDocument},
		{"unreadable.json", ProblemReadDocument},
		{"window.json", ProblemParseDocument},
	}
	if got.Counts != (InventoryCounts{V1: 3, Problems: len(want)}) || len(got.Problems) != len(want) {
		t.Fatalf("counts or problems: %+v", got)
	}
	for i, w := range want {
		if p := got.Problems[i]; p.File != w.file || p.Kind != w.kind || p.Detail == "" {
			t.Errorf("problem %d = %+v, want %+v with detail", i, p, w)
		}
	}
	if len(got.Documents) != 3 || got.Documents[0].ID != "bad" || got.Documents[0].Signature != SignatureInvalid ||
		got.Documents[1].ID != "good" || got.Documents[1].Signature != SignatureValid || got.Documents[2].ID != "original" {
		t.Fatalf("documents: %+v", got.Documents)
	}
	if again := st.VerifyInventory(pub, now); !reflect.DeepEqual(got, again) {
		t.Fatalf("different second scan: %+v", again)
	}
}

func inventoryListing(t *testing.T, st *Store) (*os.Root, []os.DirEntry) {
	t.Helper()
	root, err := os.OpenRoot(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	return root, entries
}

func TestVerifyInventoryRevocationFromListing(t *testing.T) {
	st := openStore(t)
	_, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	now := time.Unix(1700000000, 0)
	for _, id := range []string{"first", "second"} {
		_, raw := storeV1(t, id)
		if err := st.Put(raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Revoke("first", now); err != nil {
		t.Fatal(err)
	}
	root, entries := inventoryListing(t, st)
	// Reverse both states after ReadDir. Neither lookup may use the new names.
	if err := os.Rename(st.path("first")+".revoked", st.path("second")+".revoked"); err != nil {
		t.Fatal(err)
	}
	var got InventoryReport
	got.scanDirectory(root, entries, nil, pub, now)
	if got.Counts != (InventoryCounts{V1: 2, Revoked: 1}) || len(got.Documents) != 2 ||
		got.Documents[0].Revocation != RevocationRevoked || got.Documents[1].Revocation != RevocationNotRevoked {
		t.Fatalf("listing changed: %+v", got)
	}

	var partial InventoryReport
	partial.scanDirectory(root, entries, os.ErrPermission, pub, now)
	if partial.Counts != (InventoryCounts{V1: 2, Problems: 1}) || len(partial.Documents) != 2 ||
		partial.Problems[0].Kind != ProblemReadDirectory {
		t.Fatalf("partial listing: %+v", partial)
	}
	for _, row := range partial.Documents {
		if row.Revocation != RevocationUnavailable {
			t.Errorf("partial listing: %+v", row)
		}
	}
}

func TestVerifyInventoryMarkerCaseMismatch(t *testing.T) {
	st := openStore(t)
	_, priv := fixtureV2(t)
	now := time.Unix(1700000000, 0)
	_, raw := storeV1(t, "legacy")
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	// The uppercase marker sorts before the lowercase document.
	if err := st.Revoke("Legacy", now); err != nil {
		t.Fatal(err)
	}
	got := st.VerifyInventory(priv.Public().(ed25519.PublicKey), now)
	if got.Counts != (InventoryCounts{V1: 1, Problems: 1}) || len(got.Documents) != 1 ||
		got.Documents[0].Revocation != RevocationUnavailable || len(got.Problems) != 1 ||
		got.Problems[0].Kind != ProblemMarkerCaseMismatch || got.Problems[0].File != "Legacy.json.revoked" ||
		got.Problems[0].Detail == "" {
		t.Fatalf("case mismatch: %+v", got)
	}
}

func TestVerifyInventoryUnavailableInputs(t *testing.T) {
	st := openStore(t)
	now := time.Unix(1700000000, 0)
	_, raw := storeV1(t, "legacy")
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	for _, pub := range []ed25519.PublicKey{nil, {1}} {
		got := st.VerifyInventory(pub, now)
		if len(got.Problems) != 1 || got.Problems[0].Kind != ProblemKeyUnavailable ||
			len(got.Documents) != 1 || got.Documents[0].Signature != SignatureNotChecked {
			t.Fatalf("unavailable key: %+v", got)
		}
	}
	dir := filepath.Join(t.TempDir(), "missing")
	got := VerifyInventoryDir(dir, make(ed25519.PublicKey, ed25519.PublicKeySize), now)
	if len(got.Problems) != 1 || got.Problems[0].Kind != ProblemReadDirectory || got.Problems[0].File != dir {
		t.Fatalf("missing directory: %+v", got)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected directory to remain absent, got %v", err)
	}
}

func TestVerifyInventorySymlinks(t *testing.T) {
	st := openStore(t)
	_, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	now := time.Unix(1700000000, 0)
	_, raw := storeV1(t, "legacy")
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", st.path("legacy")+".revoked"); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	got := st.VerifyInventory(pub, now)
	if got.Counts != (InventoryCounts{V1: 1, Revoked: 1}) || got.Documents[0].Revocation != RevocationRevoked {
		t.Fatalf("dangling marker: %+v", got)
	}

	root, entries := inventoryListing(t, st)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Rename(st.path("legacy"), outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, st.path("legacy")); err != nil {
		t.Fatal(err)
	}
	// Exercise both a replacement after ReadDir and a visible symlink.
	var swapped InventoryReport
	swapped.scanDirectory(root, entries, nil, pub, now)
	for _, report := range []InventoryReport{swapped, st.VerifyInventory(pub, now)} {
		if len(report.Documents) != 0 || len(report.Problems) == 0 ||
			report.Problems[0].File != "legacy.json" || report.Problems[0].Kind != ProblemReadDocument {
			t.Fatalf("followed symlink: %+v", report)
		}
	}
}

func TestVerifyInventoryDocumentLimit(t *testing.T) {
	st := openStore(t)
	_, priv := fixtureV2(t)
	_, raw := storeV1(t, "legacy")
	// Whitespace leaves the signature valid, including at the exact limit.
	raw = append(raw, bytes.Repeat([]byte(" "), maxInventoryDocument+1-len(raw))...)
	for _, size := range []int{maxInventoryDocument, maxInventoryDocument + 1} {
		if err := os.WriteFile(st.path("legacy"), raw[:size], 0o600); err != nil {
			t.Fatal(err)
		}
		got := st.VerifyInventory(priv.Public().(ed25519.PublicKey), time.Unix(1700000000, 0))
		if size == maxInventoryDocument {
			if got.Counts != (InventoryCounts{V1: 1}) {
				t.Fatalf("at limit: %+v", got)
			}
		} else if len(got.Documents) != 0 || len(got.Problems) != 1 || got.Problems[0].Kind != ProblemReadDocument {
			t.Fatalf("over limit: %+v", got)
		}
	}
}

func TestVerifyInventoryStructureWithoutKey(t *testing.T) {
	st := openStore(t)
	_, raw := storeV1(t, "legacy")
	for name, doc := range map[string]string{
		"duplicate":        `{"\u0069d":"legacy",` + string(raw[1:]),
		"nested duplicate": `{"extra":{"k":1,"k":2},` + string(raw[1:]),
		"utf8":             `{"extra":"` + "\xff" + `",` + string(raw[1:]),
		"escape":           `{"extra":"\ud800",` + string(raw[1:]),
		"trailing":         string(raw) + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(st.path("legacy"), []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			got := st.VerifyInventory(nil, time.Unix(1700000000, 0))
			if len(got.Documents) != 0 || len(got.Problems) != 2 || got.Problems[0].Kind != ProblemKeyUnavailable ||
				got.Problems[1].Kind != ProblemParseDocument || got.Problems[1].File != "legacy.json" {
				t.Fatalf("malformed v1: %+v", got)
			}
		})
	}
}

func TestVerifyInventoryV1ExtraMember(t *testing.T) {
	st := openStore(t)
	_, priv := fixtureV2(t)
	c, raw := storeV1(t, "legacy")
	raw = append([]byte(`{"extra":true,`), raw[1:]...)
	body, err := canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	raw = bytes.Replace(raw, []byte(c.Sig), []byte(sig), 1)
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	got := st.VerifyInventory(priv.Public().(ed25519.PublicKey), time.Unix(1700000000, 0))
	if got.Counts != (InventoryCounts{V1: 1}) || got.Documents[0].Signature != SignatureValid {
		t.Fatalf("signed v1 extension: %+v", got)
	}
}

func TestInventoryVersionErrors(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		unknown bool
	}{
		{`{"v":3}`, true},
		{`{"v":4294967297}`, true},
		{`{"v":0}`, true},
		{`{}`, false},
		{`{"v":null}`, false},
		{`{"v":2.0}`, false},
		{`{"v":3,`, false},
		{`{"v":3,"v":1}`, false},
		{`{"v":0,"v":0}`, false},
		{`{"v":3} {}`, false},
	} {
		_, err := documentVersion([]byte(tc.raw))
		if !errors.Is(err, ErrInvalid) || errors.Is(err, errUnknownVersion) != tc.unknown {
			t.Errorf("%s: got %v, want invalid with unknown=%v", tc.raw, err, tc.unknown)
		}
	}
}

func TestVerifyInventoryProblemDetails(t *testing.T) {
	st := openStore(t)
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	now := time.Unix(1700000000, 0)
	longKey := strings.Repeat(`\u0001`, 60)
	for name, raw := range map[string]string{
		"duplicate": `{"v":1,"` + longKey + `":1,"` + longKey + `":2}`,
		"unknown":   `{"v":2,"extra":1,"other":2}`,
	} {
		if err := os.WriteFile(st.path(name), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := st.VerifyInventory(pub, now)
	if len(got.Problems) != 2 {
		t.Fatalf("expected two problems: %+v", got)
	}
	for _, p := range got.Problems {
		if p.Kind != ProblemParseDocument || len(p.Detail) == 0 || len(p.Detail) > 200 {
			t.Errorf("unexpected detail: %+v", p)
		}
	}
	for range 20 {
		if again := st.VerifyInventory(pub, now); !reflect.DeepEqual(got, again) {
			t.Fatalf("unstable details: %+v vs %+v", got, again)
		}
	}
}
