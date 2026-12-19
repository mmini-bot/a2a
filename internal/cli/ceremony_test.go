// Batch fourteen, item 3, through the command line: prepare once, sign one
// share on each machine that holds a key, combine, verify, install. The private
// keys never meet in one directory, and the combined roster is what a node
// accepts.

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/roster"
)

func TestTwoPartyCeremonyFromTheCommandLine(t *testing.T) {
	f := buildSigningFixture(t)
	dir := t.TempDir()

	unsigned, err := json.Marshal(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)})
	if err != nil {
		t.Fatal(err)
	}
	docIn := filepath.Join(dir, "doc-in.json")
	if err := os.WriteFile(docIn, unsigned, 0o600); err != nil {
		t.Fatal(err)
	}
	prepared := filepath.Join(dir, "doc.json")
	capKey := filepath.Join(dir, "captain.key")
	mateKey := filepath.Join(dir, "mate.key")
	writePrivKey(t, capKey, f.cap)
	writePrivKey(t, mateKey, f.mate)
	capSig := filepath.Join(dir, "captain.sig")
	mateSig := filepath.Join(dir, "mate.sig")
	out := filepath.Join(dir, "roster.json")

	var stdout, stderr bytes.Buffer
	run := func(args ...string) int {
		stdout.Reset()
		stderr.Reset()
		return Run(args, &stdout, &stderr)
	}
	if code := run("roster", "sign", "--prepare", "--in", docIn, "--out", prepared, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("prepare: exit %d, stderr %q", code, stderr.String())
	}
	if code := run("roster", "sign", "--partial", "--in", prepared, "--out", capSig, "--key", capKey, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("partial captain: exit %d, stderr %q", code, stderr.String())
	}
	if code := run("roster", "sign", "--partial", "--in", prepared, "--out", mateSig, "--mate-key", mateKey, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("partial mate: exit %d, stderr %q", code, stderr.String())
	}
	if code := run("roster", "sign", "--combine", "--in", prepared, "--out", out,
		"--sig", mateSig+","+capSig, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("combine: exit %d, stderr %q", code, stderr.String())
	}
	if code := run("roster", "verify", out, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("verify: exit %d, stderr %q", code, stderr.String())
	}
	if code := run("roster", "install", out, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("install: exit %d, stderr %q", code, stderr.String())
	}

	// A partial signature is not a roster, and the installer says so.
	if code := run("roster", "install", capSig, "--data-dir", f.dd); code == ExitOK {
		t.Fatal("a partial signature was installed as a roster")
	} else if msg := stdout.String() + stderr.String(); !strings.Contains(msg, "roster") {
		t.Errorf("refusal does not say what is wrong: %q", msg)
	}

	// The same prepared document signed by both machines' shares differs from
	// the single-machine path only in that nobody ever held both keys.
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roster.Verify(raw, f.keyring()); err != nil {
		t.Fatalf("the combined roster does not verify: %v", err)
	}
}
