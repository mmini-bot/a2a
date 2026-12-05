// Batch fourteen, item 2: the signing tool must not silently downgrade a
// document. A document that declares roster_v 2 is a v2 roster; offering one
// key to it is a refusal that names what is missing, not a quiet rewrite into
// the older one-signature envelope. The live run made a fork exactly that way:
// a negative test turned into a document that looked like a legitimate v1
// roster.

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/roster"
)

func writePreparedDoc(t *testing.T, f *chainFixture, dir string) string {
	t.Helper()
	raw, err := roster.Prepare(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, nil)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	path := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSignWithOneKeyRefusesAV2DocumentAndWritesNothing(t *testing.T) {
	f := buildChainFixture(t)
	dir := t.TempDir()
	doc := writePreparedDoc(t, f, dir)
	keyPath := filepath.Join(dir, "captain.key")
	writePrivKey(t, keyPath, f.cap)
	out := filepath.Join(dir, "roster.json")

	var stdout, stderr bytes.Buffer
	code := Run([]string{"roster", "sign", "--in", doc, "--out", out, "--key", keyPath, "--data-dir", f.dd}, &stdout, &stderr)
	if code == ExitOK {
		t.Fatalf("signing a v2 document with one key succeeded: stdout %q stderr %q", stdout.String(), stderr.String())
	}
	msg := stderr.String() + stdout.String()
	for _, want := range []string{"roster_v 2", "two signatures", "--downgrade-to v1"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal %q does not name %q", msg, want)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a roster file was written although the signing was refused")
	}
}

func TestExplicitDowngradeIsAllowedOnlyWhenTheNodeHoldsNoRoster(t *testing.T) {
	f := buildChainFixture(t)
	dir := t.TempDir()
	doc := writePreparedDoc(t, f, dir)
	keyPath := filepath.Join(dir, "captain.key")
	writePrivKey(t, keyPath, f.cap)
	out := filepath.Join(dir, "v1.json")

	var stdout, stderr bytes.Buffer
	if code := Run([]string{"roster", "sign", "--in", doc, "--out", out, "--key", keyPath,
		"--downgrade-to", "v1", "--data-dir", f.dd}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("an explicit downgrade on a node holding no roster: exit %d, stderr %q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.RosterV != 0 || r.Sig == "" || len(r.Sigs) != 0 {
		t.Fatalf("the downgraded document is roster_v %d, sig %q, sigs %d; want a one-signature v1 envelope", r.RosterV, r.Sig, len(r.Sigs))
	}
	if !strings.Contains(stderr.String(), "WARN: --downgrade-to v1") {
		t.Errorf("no warning about the downgrade: stderr %q", stderr.String())
	}

	// The same command on the same data directory once it holds a roster: a
	// node that holds one refuses v1 outright, so the downgrade is refused.
	held, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, f.routinePair(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeChain(t, f.dd, held)
	out2 := filepath.Join(dir, "v1-again.json")
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"roster", "sign", "--in", doc, "--out", out2, "--key", keyPath,
		"--downgrade-to", "v1", "--data-dir", f.dd}, &stdout, &stderr); code == ExitOK {
		t.Fatal("a downgrade was written for a node that holds a roster")
	}
	if !strings.Contains(stderr.String()+stdout.String(), "holds a roster") {
		t.Errorf("refusal does not say why: %q", stderr.String()+stdout.String())
	}
	if _, err := os.Stat(out2); err == nil {
		t.Fatal("a file was written although the downgrade was refused")
	}
}
