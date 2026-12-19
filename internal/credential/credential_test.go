package credential

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIssueWindowRevokeAndScope(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	raw, err := Sign(&Credential{
		Issuer: "node-a", SubjectNode: "node-b", SubjectAgent: "worker",
		Scope: []string{"message:read", "message:read", "dataset:notes"}, RosterSeq: 4,
	}, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	c, err := Verify(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	ok := st.Check(c.ID, "node-a", "node-b", "worker", []string{"dataset:notes"}, pub, now.Add(time.Minute))
	if !ok.Allow || ok.Code != CodeAllow || ok.VaultGrant {
		t.Fatalf("allow = %+v", ok)
	}
	early := st.Check(c.ID, "node-a", "node-b", "worker", []string{"dataset:notes"}, pub, now.Add(-time.Minute))
	if early.Allow || early.Code != CodeNotYet {
		t.Fatalf("before the window: %+v", early)
	}
	late := st.Check(c.ID, "node-a", "node-b", "worker", []string{"dataset:notes"}, pub, now.Add(DefaultLifetime+time.Minute))
	if late.Allow || late.Code != CodeExpired {
		t.Fatalf("after the window: %+v", late)
	}
	wrong := st.Check(c.ID, "node-a", "node-c", "worker", []string{"dataset:notes"}, pub, now.Add(time.Minute))
	if wrong.Allow || wrong.Code != CodeWrongSubject {
		t.Fatalf("wrong subject: %+v", wrong)
	}
	wide := st.Check(c.ID, "node-a", "node-b", "worker", []string{"dataset:other"}, pub, now.Add(time.Minute))
	if wide.Allow || wide.Code != CodeScopeDenied {
		t.Fatalf("scope outside the credential: %+v", wide)
	}
	if err := st.Revoke(c.ID, now); err != nil {
		t.Fatal(err)
	}
	rev := st.Check(c.ID, "node-a", "node-b", "worker", []string{"dataset:notes"}, pub, now.Add(time.Minute))
	if rev.Allow || rev.Code != CodeRevoked {
		t.Fatalf("revoked: %+v", rev)
	}
	if err := st.Put(raw); err == nil {
		t.Fatal("a revoked id was stored again")
	}
}

func TestRefusesSelfAndEmptyScopeAndLongWindow(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := Sign(&Credential{Issuer: "node-a", SubjectNode: "node-a", SubjectAgent: "worker", Scope: []string{"message:read"}, RosterSeq: 1}, priv, now); err == nil {
		t.Fatal("a credential for this node's own agent was signed")
	}
	if _, err := Sign(&Credential{Issuer: "node-a", SubjectNode: "node-b", SubjectAgent: "worker", RosterSeq: 1}, priv, now); err == nil {
		t.Fatal("an empty scope was signed")
	}
	if _, err := Sign(&Credential{
		Issuer: "node-a", SubjectNode: "node-b", SubjectAgent: "worker",
		Scope: []string{"message:read"}, RosterSeq: 1,
		NotBefore: now.Format(time.RFC3339Nano), NotAfter: now.Add(MaxLifetime + time.Hour).Format(time.RFC3339Nano),
	}, priv, now); err == nil {
		t.Fatal("a window longer than the cap was signed")
	}
}

func TestBadSignatureIsNotAllowed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	raw, err := Sign(&Credential{
		Issuer: "node-a", SubjectNode: "node-b", SubjectAgent: "worker",
		Scope: []string{"message:read"}, RosterSeq: 2,
	}, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	c, err := Verify(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	d := st.Check(c.ID, "node-a", "node-b", "worker", []string{"message:read"}, other, now.Add(time.Second))
	if d.Allow || d.Code != CodeBadSignature {
		t.Fatalf("other key: %+v", d)
	}
}

func TestTTLRejectsAnOverflowingSecondCount(t *testing.T) {
	maxSeconds := int64(MaxLifetime / time.Second)
	for _, seconds := range []int64{0, -1, maxSeconds + 1, 1 << 62} {
		if _, err := TTL(seconds); err == nil {
			t.Fatalf("ttl %d was accepted", seconds)
		}
	}
	got, err := TTL(1)
	if err != nil || got != time.Second {
		t.Fatalf("one second = %s %v", got, err)
	}
	got, err = TTL(maxSeconds)
	if err != nil || got != MaxLifetime {
		t.Fatalf("max ttl = %s %v", got, err)
	}
}

func TestCheckBindsTheSignedIDAndFailsClosedWhenRevocationIsUnreadable(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	raw, err := Sign(&Credential{
		Issuer: "node-a", SubjectNode: "node-b", SubjectAgent: "worker",
		Scope: []string{"message:read"}, RosterSeq: 3,
	}, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	if err := os.WriteFile(filepath.Join(st.dir, "other-id.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	d := st.Check("other-id", "node-a", "node-b", "worker", []string{"message:read"}, pub, now.Add(time.Second))
	if d.Allow || d.Code != CodeBadDocument {
		t.Fatalf("mismatched id: %+v", d)
	}
	prev := statRevocation
	statRevocation = func(string) (os.FileInfo, error) { return nil, errors.New("stat failed") }
	t.Cleanup(func() { statRevocation = prev })
	d = st.Check("missing", "node-a", "node-b", "worker", []string{"message:read"}, pub, now)
	if d.Allow || d.Code != CodeUnavailable {
		t.Fatalf("unreadable revocation: %+v", d)
	}
}

func openStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "credentials"))
	if err != nil {
		t.Fatal(err)
	}
	return st
}
