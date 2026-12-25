package delegationprotection

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
)

func TestDowngradeRequiresAuthorisedSigner(t *testing.T) {
	s := fresh(t)
	_, attacker, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := next(t, genesis())
	c.KeyID = identity.Fingerprint(attacker.Public().(ed25519.PublicKey))
	raw, err := Sign(c, attacker)
	must(t, err)
	notice, err := s.Apply(raw)
	if notice != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("unauthorised downgrade: %v, %v", notice, err)
	}
	checkState(t, s, RequiredFresh)

	// The configured signer's explicit downgrade is recorded as a weakening
	// while the new selector stays diagnostics-only.
	raw = signed(t, next(t, genesis()))
	notice, err = s.Apply(raw)
	must(t, err)
	if notice == nil || !notice.Applied || !notice.Current || notice.Downgrade == nil ||
		len(notice.Downgrade.Changes) != 1 || notice.Downgrade.Changes[0].From != RequiredFresh ||
		notice.Downgrade.Changes[0].To != Observe || !notice.Downgrade.Changes[0].Default {
		t.Fatalf("downgrade notice: %+v", notice)
	}
	checkState(t, s, Observe)
	_, selector, err := s.Current()
	must(t, err)
	state, err := selector.Resolve("send.text", "msg.text", "alice", "bob")
	must(t, err)
	if state != Observe || !IsObservation(state) || IsEnforced(state) || ClaimsEnforcement(state) || AllowsProtectedOnly(state) {
		t.Fatalf("observation selector: %q", state)
	}
	checkState(t, reopen(t, s, nil), Observe)
}
