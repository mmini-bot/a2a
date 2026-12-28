package daemon

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"

	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
)

func TestContainedReceiverRefusesOrdinaryMatchingAndProtectedEnvelopes(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	installProtection(t, b, dp.RequiredFresh)
	b.delegationMode = delegationprovisioning.ModeContained
	b.cfg.DelegationReceiverEnabled = false
	b.cfg.ProtectionEnabled = true
	b.cfg.DelegationPolicyEnabled = true
	b.cfg.DelegationClockEnabled = true
	b.delegationClock = nil
	// An ordinary message matching the enforced tuple is still refused.
	e, w := signedProtectionText(t, a)
	if v := b.validateInbound("a", e, w.Envelope); v.reason != "protected_required" {
		t.Fatalf("contained ordinary matching verdict = %+v", v)
	}
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerRejected || ans.Reason != "protected_required" {
		t.Fatalf("contained ordinary matching answer = %+v", ans)
	}
	if _, ok := b.st.GetIn("a", e.MsgID); ok {
		t.Fatal("contained receiver stored an ordinary matching message")
	}
	// A protected envelope is refused as well (receiver is off).
	protected, offer := protectedOffer(t, a, b)
	if ans := b.acceptInbound("a", offer, pathPull); ans.Status != store.AnswerRejected || ans.Reason != "protected_not_enabled" {
		t.Fatalf("contained protected envelope answer = %+v", ans)
	}
	if _, ok := b.st.GetIn("a", protected.MsgID); ok {
		t.Fatal("contained receiver stored a protected envelope")
	}
}

func TestRetiredStartupResolvesOnePendingEventThenReadOnly(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleSender)
	m, err := delegationprovisioning.Open(n.dir, n.cfg.NodeID, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := delegationprovisioning.PrepareLifecycleEntry(m, delegationprovisioning.Entry{Kind: delegationprovisioning.KindRetired})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationprovisioning.DeterministicLifecycleEvent(prepared, delegationprovisioning.KindEstablished)
	if err != nil {
		t.Fatal(err)
	}
	if ev.FromState != string(delegationprovisioning.ModeNormal) || ev.ToState != string(delegationprovisioning.ModeRetired) {
		t.Fatalf("retired event states = %s -> %s", ev.FromState, ev.ToState)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := prepared.Digest()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorLifecycle, Kind: string(delegationprovisioning.KindRetired),
		Sequence: int64(len(m.Entries()) + 1), Prev: prepared.Prev, EntryDigest: digest,
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(n.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindRetired, EventTime: prepared.EventTime}); err != nil {
		t.Fatal(err)
	}
	// Switches still set on a retired node are not honored.
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.ProtectionEnabled = true
	if err := n.check(); err != nil {
		t.Fatalf("retired startup check: %v", err)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(n.dir, "state", "delegation-admin-audit"),
		filepath.Join(n.dir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, r := range recs {
		if r.Event.EventID == rec.EventID {
			count++
		}
		if r.Event.Kind == "lifecycle_transition" && r.Event.ToState == string(delegationprovisioning.ModeRetired) {
			if r.Event.EventID != rec.EventID {
				t.Fatalf("retired event id = %s want %s", r.Event.EventID, rec.EventID)
			}
		}
	}
	if count != 1 {
		t.Fatalf("retired lifecycle events = %d, want 1", count)
	}
	if pending, err := delegationwriteahead.ReadAll(n.dir, n.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after retired startup = %d, %v", len(pending), err)
	}
	before := daemonStorageSnapshot(t, n.dir)
	if err := n.check(); err != nil {
		t.Fatalf("second retired startup check: %v", err)
	}
	after := daemonStorageSnapshot(t, n.dir)
	if len(before) != len(after) {
		t.Fatalf("retired startup mutated storage: files %d -> %d", len(before), len(after))
	}
	for name, want := range before {
		if after[name] != want {
			t.Fatalf("retired startup mutated %s", name)
		}
	}
	// No delegation endpoint is served in retired mode.
	node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, delegationMode: delegationprovisioning.ModeRetired}
	req := httptest.NewRequest(http.MethodPost, delegationStatusPath, bytes.NewReader(nil))
	w := httptest.NewRecorder()
	node.handleDelegationStatus(w, req, "peer1", nil, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("retired status endpoint = %d, want 503", w.Code)
	}
}

func TestDirectStatusCredentialDisabledByFirstProfile(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleSender)
	node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, delegationProfile: "first"}
	r := httptest.NewRequest(http.MethodPost, "/local/v1/delegation/status/credential", bytes.NewReader([]byte(`{}`)))
	_, err := node.apiStatusCredential(r, nil)
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeDisabledByProfile {
		t.Fatalf("direct status credential = %v, want disabled_by_profile", err)
	}
	if statusForCode(localapi.CodeDisabledByProfile) != http.StatusForbidden {
		t.Fatalf("disabled_by_profile status = %d", statusForCode(localapi.CodeDisabledByProfile))
	}
}

// Ensure imports used by future extension remain referenced.
var _ = ed25519.PublicKey(nil)
var _ = errors.Is
var _ = identity.Fingerprint
var _ = ids.Now
var _ = os.Getenv
