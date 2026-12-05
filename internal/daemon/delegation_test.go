package daemon

// Item 4 of batch eight, the daemon end: a delegation refusal is written to the
// node's own audit log, with the reason, through the ledger the daemon opens.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegation"
)

func TestDelegationRefusalIsAuditedByTheDaemon(t *testing.T) {
	a, b := batch5Cluster(t)
	led, err := delegation.Open(b.dataDir, b.rosterSignKey, func(ev map[string]any) error {
		b.audit(ev)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.delegations = led

	rec := &delegation.Record{Grant: "sha256:absent", Delegator: "a", Worker: "b", Purpose: "x",
		DataLabel: "internal", WorkerClearance: "internal",
		Slice: delegation.Slice{Blobs: []string{"sha256:aa"}}}
	raw, err := delegation.SignRecord(rec, a.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.delegations.Delegate(raw, "", ""); delegation.Refused(err) != delegation.ReasonUnknownGrant {
		t.Fatalf("refused %q (%v), want %q", delegation.Refused(err), err, delegation.ReasonUnknownGrant)
	}

	out, err := os.ReadFile(filepath.Join(b.dataDir, "log", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"event":"delegation_refused"`) || !strings.Contains(string(out), `"reason":"unknown_grant"`) {
		t.Fatalf("the refusal is not in the audit log: %s", out)
	}
}
