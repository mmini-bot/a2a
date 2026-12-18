package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
)

func writeGrant(t *testing.T, dir string, g issuedGrant) {
	t.Helper()
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, g.GrantID+".json.issued"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckIssuedGrantWindowRevocationAndMismatch(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	tk := access.ExportTicket{GrantID: "g-1", RequestID: "r-1", Holder: "holder", Dataset: "d", ScopeHash: "sha256:x"}
	tk.Requester.Node = "nuc10"
	g := issuedGrant{GrantID: "g-1", RequestID: "r-1", Holder: "holder", Requester: "nuc10", Dataset: "d", ScopeHash: "sha256:x",
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	writeGrant(t, dir, g)
	if code := checkIssuedGrant(dir, tk, now); code != "" {
		t.Fatalf("valid grant code=%q", code)
	}
	g.NotBefore = now.Add(time.Hour)
	writeGrant(t, dir, g)
	if code := checkIssuedGrant(dir, tk, now); code != "grant_not_yet_valid" {
		t.Fatalf("not_before code=%q", code)
	}
	g.NotBefore = now.Add(-time.Hour)
	g.NotAfter = now.Add(-time.Minute)
	writeGrant(t, dir, g)
	if code := checkIssuedGrant(dir, tk, now); code != "grant_expired" {
		t.Fatalf("expired code=%q", code)
	}
	bad := tk
	bad.Dataset = "other"
	if code := checkIssuedGrant(dir, bad, now); code != "grant_mismatch" {
		t.Fatalf("mismatch code=%q", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "g-1.json.revoked"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := checkIssuedGrant(dir, tk, now); code != "grant_revoked" {
		t.Fatalf("revoked code=%q", code)
	}
	if code := checkIssuedGrant(dir, access.ExportTicket{GrantID: "missing", RequestID: "r", Holder: "h", Dataset: "d", ScopeHash: "s"}, now); code != "grant_unknown" {
		t.Fatalf("missing code=%q", code)
	}
}
