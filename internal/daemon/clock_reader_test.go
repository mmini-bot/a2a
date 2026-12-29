package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
)

func createDelegationClockForTest(t *testing.T, n *reachNode) {
	t.Helper()
	floor := filepath.Join(n.dataDir, "state", "delegation-clock")
	if _, err := os.Lstat(floor); err == nil {
		return
	}
	m, err := delegationclock.Create(floor,
		filepath.Join(n.dataDir, "protected", "delegation-clock.head"), n.keys.Sign)
	if err != nil {
		t.Fatalf("create clock store: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func forceClockSynchronized(t *testing.T, synchronized bool) {
	t.Helper()
	old := readClockSynchronization
	oldSample := readClockSample
	readClockSynchronization = func(time.Duration) bool { return synchronized }
	readClockSample = func(limit time.Duration) (time.Duration, bool) {
		if !synchronized {
			return 0, false
		}
		return limit, true
	}
	t.Cleanup(func() {
		readClockSynchronization = old
		readClockSample = oldSample
	})
}

func TestLoadDelegationClockNoLongerAutoCreates(t *testing.T) {
	_, a := capabilityPair(t, nil)
	a.cfg.DelegationReceiverEnabled = false
	if err := a.loadDelegationClock(); err != nil || a.delegationClock != nil {
		t.Fatalf("disabled receiver clock: %v", err)
	}
	a.cfg.DelegationReceiverEnabled = true
	if err := a.loadDelegationClock(); err == nil || a.delegationClock != nil {
		t.Fatalf("missing clock storage did not refuse: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.dataDir, "state", "delegation-clock")); !os.IsNotExist(err) {
		t.Fatalf("loadDelegationClock auto-created the clock store: %v", err)
	}
	createDelegationClockForTest(t, a)
	// Receiver enabled but clock disabled only opens existing storage.
	if err := a.loadDelegationClock(); err != nil || a.delegationClock == nil {
		t.Fatalf("existing clock storage: %v", err)
	}
	if err := a.delegationClock.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDelegationClockReaderFailureFailsClosedWithoutFallback(t *testing.T) {
	_, a := capabilityPair(t, nil)
	createDelegationClockForTest(t, a)
	a.cfg.DelegationReceiverEnabled = true
	a.cfg.DelegationClockEnabled = true
	a.cfg.DelegationClockUncertaintyMS = 2000
	forceClockSynchronized(t, true)
	if err := a.loadDelegationClock(); err != nil {
		t.Fatalf("load clock: %v", err)
	}
	t.Cleanup(func() {
		if a.delegationClock != nil {
			_ = a.delegationClock.Close()
		}
	})
	if _, err := a.trustedDelegationTime(); err != nil {
		t.Fatalf("synchronized reading rejected: %v", err)
	}
	// A reader failure must be unsynchronized and must not fall back to the
	// monitor's last accepted Current reading.
	forceClockSynchronized(t, false)
	if _, err := a.trustedDelegationTime(); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("reader failure trusted time = %v, want ErrUnsynchronized", err)
	}
	if _, err := a.recheckDelegationTime(delegationclock.TrustedTime{Now: time.Now().UTC()}); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("reader failure recheck = %v, want ErrUnsynchronized", err)
	}
	if _, err := a.admissionQueryTime(); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("admission query time = %v, want ErrUnsynchronized", err)
	}
}

func TestDelegationClockLoadWithUnsynchronizedReaderStartsUntrusted(t *testing.T) {
	_, a := capabilityPair(t, nil)
	createDelegationClockForTest(t, a)
	a.cfg.DelegationReceiverEnabled = true
	a.cfg.DelegationClockEnabled = true
	a.cfg.DelegationClockUncertaintyMS = 2000
	forceClockSynchronized(t, false)
	if err := a.loadDelegationClock(); err != nil {
		t.Fatalf("load unsynchronized clock: %v", err)
	}
	t.Cleanup(func() {
		if a.delegationClock != nil {
			_ = a.delegationClock.Close()
		}
	})
	if a.delegationClock == nil {
		t.Fatal("clock monitor not open")
	}
	if _, err := a.trustedDelegationTime(); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("trusted time = %v, want ErrUnsynchronized", err)
	}
}

func TestIssuerReaderFailureWithClockSwitchesOff(t *testing.T) {
	_, b, _, _ := issuePair(t, dp.RequiredFresh, false)
	if b.cfg.DelegationClockEnabled || b.cfg.DelegationReceiverEnabled || b.delegationClock != nil {
		t.Fatal("issuer fixture unexpectedly has a durable clock")
	}
	forceClockSynchronized(t, false)
	if _, err := b.admissionQueryTime(); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("issuer admissionQueryTime = %v, want ErrUnsynchronized", err)
	}
	q := issueChallengeQuery(t, b.delegationPolicy)
	body, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	call := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		b.handleDelegationIssueChallenge(w, httptest.NewRequest("POST", delegationIssueChallengePath, nil), "a", body, &auth.Fields{})
		return w
	}
	if w := call(); w.Code != http.StatusServiceUnavailable || w.Body.String() != "verification_unavailable\n" {
		t.Fatalf("issuer challenge with failed reader: %d %q", w.Code, w.Body.String())
	}
	forceClockSynchronized(t, true)
	if w := call(); w.Code != http.StatusOK {
		t.Fatalf("issuer challenge after reader recovery: %d %s", w.Code, w.Body.String())
	}
}

func TestSenderReaderFailureWithClockSwitchesOff(t *testing.T) {
	a, b, _, _ := issuePair(t, dp.RequiredFresh, false)
	if a.cfg.DelegationClockEnabled || a.cfg.DelegationReceiverEnabled || a.delegationClock != nil {
		t.Fatal("sender fixture unexpectedly has a durable clock")
	}
	forceClockSynchronized(t, false)
	if _, err := a.admissionQueryTime(); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("sender admissionQueryTime = %v, want ErrUnsynchronized", err)
	}
	if _, err := a.trustedDelegationTime(); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("sender trustedDelegationTime = %v, want ErrUnsynchronized", err)
	}
	if _, err := a.recheckDelegationTime(delegationclock.TrustedTime{Now: time.Now().UTC()}); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("sender recheck = %v, want ErrUnsynchronized", err)
	}
	q := issueChallengeQuery(t, b.delegationPolicy)
	if _, _, err := a.fetchDelegationIssueChallenge(context.Background(), "b", &q); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("sender issue challenge with failed reader = %v, want ErrUnsynchronized", err)
	}
	forceClockSynchronized(t, true)
	if _, err := a.admissionQueryTime(); err != nil {
		t.Fatalf("sender admissionQueryTime after reader recovery: %v", err)
	}
}

func TestReceiverClockReaderFailureKeepsNoCurrentFallback(t *testing.T) {
	a, _ := capabilityPair(t, nil)
	createDelegationClockForTest(t, a)
	a.cfg.DelegationReceiverEnabled = true
	a.cfg.DelegationClockEnabled = true
	a.cfg.DelegationClockUncertaintyMS = 2000
	forceClockSynchronized(t, true)
	if err := a.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.delegationClock.Close() })
	if _, err := a.trustedDelegationTime(); err != nil {
		t.Fatalf("receiver synchronized reading: %v", err)
	}
	forceClockSynchronized(t, false)
	if _, err := a.trustedDelegationTime(); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("receiver trusted time with failed reader = %v, want ErrUnsynchronized", err)
	}
	if _, err := a.recheckDelegationTime(delegationclock.TrustedTime{Now: time.Now().UTC()}); !errors.Is(err, delegationclock.ErrUnsynchronized) {
		t.Fatalf("receiver recheck with failed reader = %v, want ErrUnsynchronized", err)
	}
}
