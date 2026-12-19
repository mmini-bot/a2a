package cli

// Part 2 of SPEC 1: the Mate's copy of the coordinator key is written
// passphrase-encrypted, the signer can load it without ever writing the
// plaintext PKCS8 to disk, and SPEC 1's rule holds: that copy is loaded only by
// `a2a roster sign --failover`.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/roster"
)

// standbyFixture is the Mate host's shape: the captain key is the
// passphrase-encrypted stand-by copy, the mate key is plaintext, the data dir's
// current roster names node b the active host, and the daemon measures it
// SILENT.
type standbyFixture struct {
	dd, capPath, passPath, matePath, doc, out string
	kr                                        roster.Keyring
}

func encryptedStandby(t *testing.T) standbyFixture {
	t.Helper()
	dir := t.TempDir()
	passPath := filepath.Join(dir, "pass")
	if err := os.WriteFile(passPath, []byte("open sesame\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := func(name string, encrypt bool) (path, pub string) {
		t.Helper()
		path = filepath.Join(dir, name)
		args := []string{"roster", "keygen", "--out", path}
		if encrypt {
			args = append(args, "--passphrase-file", passPath)
		}
		var so, se bytes.Buffer
		if code := Run(args, &so, &se); code != ExitOK {
			t.Fatalf("keygen %s: exit %d, stderr %q", name, code, se.String())
		}
		return path, strings.TrimSpace(so.String())
	}
	capPath, capPubStr := gen("captain.key", true)
	matePath, matePubStr := gen("mate.key", false)
	_, recPubStr := gen("recovery.key", false)

	dd := t.TempDir()
	var so, se bytes.Buffer
	if code := Run([]string{"init", "--data-dir", dd, "--node", "a",
		"--coordinator-key", capPubStr, "--mate-key", matePubStr, "--recovery-key", recPubStr}, &so, &se); code != ExitOK {
		t.Fatalf("init: exit %d, stderr %q", code, se.String())
	}
	var self roster.Node
	if err := json.Unmarshal(so.Bytes(), &self); err != nil {
		t.Fatalf("init output: %v", err)
	}
	capSK, err := identity.LoadEd25519WithPassphrase(capPath, []byte("open sesame"))
	if err != nil {
		t.Fatalf("loading the encrypted captain key: %v", err)
	}
	mateSK, err := identity.LoadEd25519(matePath)
	if err != nil {
		t.Fatalf("loading the mate key: %v", err)
	}
	other := roster.Node{ID: "b", Role: captainRole, SignKey: "ed25519:" + hexOf(pubOf(t)), EncKey: encKeyString(t), Listen: []string{}}
	nodes := []roster.Node{self, other}
	raw, err := roster.Sign(&roster.Roster{Nodes: nodes}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capSK},
		{KeyID: roster.KeyMate, Key: mateSK},
	}, nil, nil)
	if err != nil {
		t.Fatalf("sign current roster: %v", err)
	}
	writeChain(t, dd, raw)

	docRaw, err := json.Marshal(&roster.Roster{Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(doc, docRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	signingPeers(t, dd, []localapi.PathInfo{{
		Peer: "b", Mode: "NO_PATH_MEASURED", Verdict: string(probe.Silent), Reason: "peer silent",
		LastContact: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
	}})
	capPub, err := identity.ParseSignKey(capPubStr)
	if err != nil {
		t.Fatal(err)
	}
	matePub, err := identity.ParseSignKey(matePubStr)
	if err != nil {
		t.Fatal(err)
	}
	return standbyFixture{
		dd: dd, capPath: capPath, passPath: passPath, matePath: matePath,
		doc: doc, out: filepath.Join(dir, "roster.json"),
		kr: roster.Keyring{Captain: capPub, Mate: matePub},
	}
}

func (f standbyFixture) signArgs(t *testing.T) []string {
	t.Helper()
	return []string{"roster", "sign", "--in", f.doc, "--out", f.out,
		"--key", f.capPath, "--key-passphrase-file", f.passPath,
		"--mate-key", f.matePath, "--data-dir", f.dd}
}

func TestKeygenWithPassphraseSignsTheFailover(t *testing.T) {
	f := encryptedStandby(t)
	args := append(f.signArgs(t), "--failover", "--reason", "captain silent",
		"--captain-last-seen", "2026-12-04T10:11:12Z")

	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code != ExitOK {
		t.Fatalf("sign with the encrypted key: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(f.out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Verify(raw, f.kr)
	if err != nil {
		t.Fatalf("the roster signed from the encrypted key does not verify: %v", err)
	}
	if r.Failover == nil || r.Failover.Reason != "captain silent" {
		t.Fatalf("failover note = %+v, want the reason given", r.Failover)
	}
}

func TestSignWithAWrongPassphraseFailsHard(t *testing.T) {
	f := encryptedStandby(t)
	wrong := filepath.Join(t.TempDir(), "wrong")
	if err := os.WriteFile(wrong, []byte("wrong passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append(f.signArgs(t), "--failover", "--reason", "captain silent",
		"--captain-last-seen", "2026-12-04T10:11:12Z")
	for i, a := range args {
		if a == f.passPath {
			args[i] = wrong
		}
	}

	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code == ExitOK {
		t.Fatalf("a wrong passphrase signed a roster: stdout %q", stdout.String())
	}
	if msg := stderr.String() + stdout.String(); !strings.Contains(msg, "passphrase") {
		t.Errorf("the refusal does not mention the passphrase: %q", msg)
	}
	if _, err := os.Stat(f.out); err == nil {
		t.Fatal("a roster was written with a wrong passphrase")
	}
}

func TestSignWithAnEncryptedKeyWithoutAPassphraseIsRefused(t *testing.T) {
	f := encryptedStandby(t)
	args := []string{"roster", "sign", "--in", f.doc, "--out", f.out,
		"--key", f.capPath, "--mate-key", f.matePath, "--data-dir", f.dd,
		"--failover", "--reason", "captain silent", "--captain-last-seen", "2026-12-04T10:11:12Z"}

	var stdout, stderr bytes.Buffer
	if code := Run(args, &stdout, &stderr); code == ExitOK {
		t.Fatal("an encrypted key signed without a passphrase")
	}
	if msg := stderr.String() + stdout.String(); !strings.Contains(msg, "passphrase") {
		t.Errorf("the refusal does not say the key is encrypted: %q", msg)
	}
}
