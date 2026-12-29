package daemon

import (
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
)

func TestDelegationClockUsesReportedOSUncertainty(t *testing.T) {
	_, a := capabilityPair(t, nil)
	createDelegationClockForTest(t, a)
	a.cfg.DelegationReceiverEnabled = true
	a.cfg.DelegationClockEnabled = true
	a.cfg.DelegationClockUncertaintyMS = 2000
	forceClockSynchronized(t, true)
	if err := a.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.delegationClock != nil {
			_ = a.delegationClock.Close()
		}
	})
	old := readClockSample
	readClockSample = func(limit time.Duration) (time.Duration, bool) { return 40 * time.Millisecond, true }
	t.Cleanup(func() { readClockSample = old })
	tt, err := a.trustedDelegationTime()
	if err != nil {
		t.Fatal(err)
	}
	if tt.Uncertainty != 40*time.Millisecond {
		t.Fatalf("uncertainty = %v, want 40ms", tt.Uncertainty)
	}
	// A credential whose NotBefore is one second ago is valid when the
	// receiver's reported uncertainty is 40ms, even though the configured
	// ceiling is 2000ms.
	now := time.Now().UTC()
	if err := tt.CheckCredentialWindow(now.Add(-2*time.Second), now.Add(-time.Second), now.Add(30*time.Second)); err != nil {
		t.Fatalf("valid credential refused under reported uncertainty: %v", err)
	}
	_ = delegationclock.MaxUncertainty
}
