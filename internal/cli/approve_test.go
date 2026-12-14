package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/access"
)

// TestApproveRefusesWithoutATerminal is the whole point of the command: it is the
// person's decision, so anything driven by a pipe - an agent, a script, a model -
// must not get past the front door.
func TestApproveRefusesWithoutATerminal(t *testing.T) {
	var out, errBuf bytes.Buffer
	err := approveOn(
		[]string{"01a27037-bb50-742c-ae80-5b2b62b0bceb", "--decision", "grant",
			"--approver-key-file", "/nonexistent", "--passphrase-file", "/nonexistent"},
		strings.NewReader("y\n"), &out, &errBuf)
	if err == nil {
		t.Fatal("approve ran with a non-terminal stdin")
	}
	if !strings.Contains(err.Error(), "interactive terminal") {
		t.Errorf("error = %v, want it to say a terminal is required", err)
	}
}

// TestApproveWantsADecisionAndBothFiles: a missing decision or key file is a usage
// error, not something that proceeds to any of the real work.
func TestApproveWantsADecisionAndBothFiles(t *testing.T) {
	for _, args := range [][]string{
		{"req1", "--decision", "maybe", "--approver-key-file", "k", "--passphrase-file", "p"},
		{"req1", "--decision", "grant"},
	} {
		var out, errBuf bytes.Buffer
		if err := approveOn(args, strings.NewReader(""), &out, &errBuf); err == nil {
			t.Errorf("approve accepted %v", args)
		}
	}
}

// TestConfirmOnTerminalOnlyYesIsYes: an empty answer, a no, a closed stdin - all no.
func TestConfirmOnTerminalOnlyYesIsYes(t *testing.T) {
	cases := map[string]bool{
		"y\n": true, "Y\n": true, "yes\n": true,
		"n\n": false, "\n": false, "": false, "maybe\n": false,
	}
	for in, want := range cases {
		var out bytes.Buffer
		if got := confirmOnTerminal(strings.NewReader(in), &out, "? "); got != want {
			t.Errorf("confirm(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestWriteApprovalKeepsTheDocument writes the approval where the specification says
// it lives, readable back as the same document.
func TestWriteApprovalKeepsTheDocument(t *testing.T) {
	a := access.ApprovalSigned{
		ApprovalID: "01a27037-bb50-742c-ae80-5b2b62b0bce1",
		RequestID:  "01a27037-bb50-742c-ae80-5b2b62b0bceb",
		Requester:  access.Principal{Node: "node-a"},
		Dataset:    "ledger", ScopeHash: "sha256:abc",
		Holder: "node-b", DecidedByHost: "node-b",
		Decision: "grant", Sig: "c2ln",
	}
	dd := t.TempDir()
	if err := writeApproval(dd, a); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dd, "approvals", a.ApprovalID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var b access.ApprovalSigned
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatal(err)
	}
	if b.ApprovalID != a.ApprovalID || b.Decision != a.Decision || b.Sig != a.Sig {
		t.Errorf("stored approval differs: %+v", b)
	}
}
