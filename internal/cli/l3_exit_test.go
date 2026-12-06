package cli

// The exit-code table is what adapters branch on (SPEC 9), so the L3 policy
// refusals are asserted at the mapping, not only at the daemon: both codes are
// exit 8 POLICY_REFUSED and nothing else is.

import (
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

func TestPolicyRefusalExitCodes(t *testing.T) {
	if ExitPolicyRefused != 8 {
		t.Fatalf("ExitPolicyRefused = %d, want 8", ExitPolicyRefused)
	}
	for _, code := range []string{
		localapi.CodeL3PayloadForbidden,
		localapi.CodeL3ReceiverUnverified,
	} {
		err := &localapi.Error{Code: code, Message: "refused"}
		if got := codeFor(err); got != ExitPolicyRefused {
			t.Fatalf("%s maps to exit %d, want %d", code, got, ExitPolicyRefused)
		}
	}
	// The neighbouring codes keep their numbers: this ticket adds 8, it does
	// not renumber the table.
	for code, want := range map[string]int{
		localapi.CodeUnroutable:    ExitUnroutable,
		localapi.CodeUnknownPeer:   ExitUnknownPeer,
		localapi.CodeDiskLow:       ExitDiskLow,
		localapi.CodeBadRequest:    ExitUsage,
		localapi.CodeAgentScope:    ExitUsage,
		localapi.CodeNoCurrentPath: ExitUnroutable,
	} {
		if got := codeFor(&localapi.Error{Code: code}); got != want {
			t.Fatalf("%s maps to exit %d, want %d", code, got, want)
		}
	}
}
