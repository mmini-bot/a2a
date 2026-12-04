package cli

// Part 2 of SPEC 1: the Mate's copy of the coordinator key is written
// passphrase-encrypted and the signer can load it without ever writing the
// plaintext PKCS8 to disk.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"a2a/internal/identity"
	"a2a/internal/roster"
)

func TestKeygenWithPassphraseSignsFromTheEncryptedFile(t *testing.T) {
	dir := t.TempDir()
	passPath := filepath.Join(dir, "pass")
	if err := os.WriteFile(passPath, []byte("open sesame\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	capPath := filepath.Join(dir, "captain.key")
	matePath := filepath.Join(dir, "mate.key")

	var stdout, stderr bytes.Buffer
	if code := Run([]string{"roster", "keygen", "--out", capPath, "--passphrase-file", passPath}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("encrypted keygen: exit %d, stderr %q", code, stderr.String())
	}
	capPubStr := strings.TrimSpace(stdout.String())
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"roster", "keygen", "--out", matePath}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("plaintext keygen: exit %d, stderr %q", code, stderr.String())
	}
	matePubStr := strings.TrimSpace(stdout.String())

	b, err := os.ReadFile(capPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("PRIVATE KEY")) {
		t.Fatal("the encrypted key file contains a PEM private-key marker")
	}

	unsigned, err := json.Marshal(&roster.Roster{Nodes: []roster.Node{{ID: "a"}, {ID: "b"}}})
	if err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(doc, unsigned, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "roster.json")
	stdout.Reset()
	stderr.Reset()
	code := Run([]string{"roster", "sign", "--in", doc, "--out", out,
		"--key", capPath, "--key-passphrase-file", passPath, "--mate-key", matePath,
		"--data-dir", dir}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("sign with the encrypted key: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	capPub, err := identity.ParseSignKey(capPubStr)
	if err != nil {
		t.Fatal(err)
	}
	matePub, err := identity.ParseSignKey(matePubStr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roster.Verify(raw, roster.Keyring{Captain: capPub, Mate: matePub}); err != nil {
		t.Fatalf("the roster signed from the encrypted key does not verify: %v", err)
	}
}

func TestSignWithAWrongPassphraseFailsHard(t *testing.T) {
	dir := t.TempDir()
	right := filepath.Join(dir, "right")
	wrong := filepath.Join(dir, "wrong")
	if err := os.WriteFile(right, []byte("right passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrong, []byte("wrong passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	capPath := filepath.Join(dir, "captain.key")
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"roster", "keygen", "--out", capPath, "--passphrase-file", right}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("keygen: exit %d, stderr %q", code, stderr.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "mate.key"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A real mate key is not needed: the captain key is read first and fails.
	out := filepath.Join(dir, "roster.json")
	stdout.Reset()
	stderr.Reset()
	code := Run([]string{"roster", "sign", "--in", filepath.Join(dir, "doc.json"), "--out", out,
		"--key", capPath, "--key-passphrase-file", wrong, "--mate-key", filepath.Join(dir, "mate.key"),
		"--data-dir", dir}, &stdout, &stderr)
	if code == ExitOK {
		t.Fatalf("a wrong passphrase signed a roster: stdout %q", stdout.String())
	}
	msg := stderr.String() + stdout.String()
	if !strings.Contains(msg, "passphrase") {
		t.Errorf("the refusal does not mention the passphrase: %q", msg)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a roster was written with a wrong passphrase")
	}
}

func TestSignWithAnEncryptedKeyWithoutAPassphraseIsRefused(t *testing.T) {
	dir := t.TempDir()
	passPath := filepath.Join(dir, "pass")
	if err := os.WriteFile(passPath, []byte("pass"), 0o600); err != nil {
		t.Fatal(err)
	}
	capPath := filepath.Join(dir, "captain.key")
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"roster", "keygen", "--out", capPath, "--passphrase-file", passPath}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("keygen: exit %d, stderr %q", code, stderr.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "doc.json"), []byte(`{"nodes":[{"id":"a"},{"id":"b"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "roster.json")
	stdout.Reset()
	stderr.Reset()
	code := Run([]string{"roster", "sign", "--in", filepath.Join(dir, "doc.json"), "--out", out,
		"--key", capPath, "--mate-key", filepath.Join(dir, "mate.key"), "--data-dir", dir}, &stdout, &stderr)
	if code == ExitOK {
		t.Fatal("an encrypted key signed without a passphrase")
	}
	if msg := stderr.String() + stdout.String(); !strings.Contains(msg, "passphrase") {
		t.Errorf("the refusal does not say the key is encrypted: %q", msg)
	}
}
