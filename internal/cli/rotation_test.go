// Batch fourteen, item 4, through the command line and the doctor: a node
// whose config pins a declared successor takes a roster the successor signed,
// the old key signs nothing that becomes current afterwards, and the history
// below the rotation still walks.

package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/roster"
)

func TestKeyRotationOnALiveNode(t *testing.T) {
	f := buildChainFixture(t)
	var stdout, stderr bytes.Buffer
	run := func(args ...string) int {
		stdout.Reset()
		stderr.Reset()
		return Run(args, &stdout, &stderr)
	}

	// The node's first roster, signed by the keys it pins today.
	first, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, f.routinePair(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstPath := filepath.Join(t.TempDir(), "first.json")
	if err := os.WriteFile(firstPath, first, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run("roster", "install", firstPath, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("install of the first roster: exit %d, stderr %q", code, stderr.String())
	}

	// The operator declares the successor in the config, with the moment the
	// rotation began.
	capN, capNSK := signKey(t)
	cfg, err := config.Load(f.dd)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CoordinatorKeyNext = "ed25519:" + fmt.Sprintf("%x", capN)
	cfg.KeyRotationStart = time.Now().UTC().Format(time.RFC3339)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(f.dd, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}

	// A roster the successor signed is accepted.
	second, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: capNSK}, {KeyID: roster.KeyMate, Key: f.mate}}, first, nil)
	if err != nil {
		t.Fatal(err)
	}
	secondPath := filepath.Join(t.TempDir(), "second.json")
	if err := os.WriteFile(secondPath, second, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run("roster", "install", secondPath, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("install of the successor-signed roster: exit %d, stderr %q", code, stderr.String())
	}

	// The old key cannot sign the next one.
	third, err := roster.Sign(&roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, f.routinePair(), second, nil)
	if err != nil {
		t.Fatal(err)
	}
	thirdPath := filepath.Join(t.TempDir(), "third.json")
	if err := os.WriteFile(thirdPath, third, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run("roster", "install", thirdPath, "--data-dir", f.dd); code == ExitOK {
		t.Fatal("a roster signed by the retired key was installed")
	}
	// The offline check gives the same answer as the installer would.
	if code := run("roster", "verify", thirdPath, "--data-dir", f.dd); code == ExitOK {
		t.Fatal("roster verify accepted a roster signed by the retired key")
	}
	if code := run("roster", "verify", secondPath, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("roster verify refused the successor-signed roster: exit %d, %q", code, stderr.String())
	}

	// Doctor still passes: the history below the rotation authenticates under
	// the retired key.
	if code := run("doctor", "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("doctor after the rotation: exit %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
}
