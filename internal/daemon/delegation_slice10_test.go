package daemon

import (
	"errors"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationclock"
)

// Clock reader failure must block Admit through the store-lock clock read,
// leaving no admission or fence evidence behind.
func TestAdmissionClockReaderFailureBlocksAdmit(t *testing.T) {
	_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
	createDelegationClockForTest(t, b)
	b.cfg.DelegationClockEnabled = true
	b.cfg.DelegationClockUncertaintyMS = 1000
	forceClockSynchronized(t, false)
	if err := b.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b.delegationClock != nil {
			_ = b.delegationClock.Close()
		}
	})
	now := time.Now().UTC()
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now); err == nil || !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("admission with failed clock reader = %v, want ErrUnsynchronized", err)
	}
	if rec, ok, err := b.delegationAdmission.Lookup(prepared.Protected.Credential.Domain, "a", prepared.Protected.Credential.RequestID); err != nil || ok || rec != nil {
		t.Fatalf("failed clock reader stored admission: %+v %v %v", rec, ok, err)
	}
	if seq, d, err := b.delegationAdmission.FenceHead(); err != nil || seq != 0 || d != delegationadmission.EmptyJournalDigest {
		t.Fatalf("failed clock reader stored fence: %d %s %v", seq, d, err)
	}
	// Reader recovery permits the admission after the monitor's first
	// post-unsynchronized sample re-establishes its origin.
	forceClockSynchronized(t, true)
	for i := 0; i < 2; i++ {
		if _, err := b.trustedDelegationTime(); err == nil {
			break
		} else if !errors.Is(err, delegationclock.ErrClockJump) {
			t.Fatalf("clock recovery sample: %v", err)
		}
	}
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now); err != nil {
		t.Fatalf("admission after reader recovery: %v", err)
	}
}
