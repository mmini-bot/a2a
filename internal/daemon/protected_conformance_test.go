package daemon

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
)

// TestProtectedAdmissionSurvivesRestartAndReplaysReceipt covers AC-3 and ST-2:
// a receiver restarted from durable storage must return the original receipt
// for an exact redelivery without admitting the request again.
func TestProtectedAdmissionSurvivesRestartAndReplaysReceipt(t *testing.T) {
	_, b, _, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	now := time.Now().UTC()
	first, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, now)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Created || first.Record.Seq != 1 {
		t.Fatalf("first admission: %+v", first.Record)
	}
	original := bytes.Clone(first.Receipt)

	for _, closeStore := range []func() error{
		b.delegationAdmission.Close, b.delegationAvailability.Close, b.delegationAudit.Close,
	} {
		if err := closeStore(); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.loadDelegationReceiver(); err != nil {
		t.Fatal(err)
	}

	later := now.Add(time.Hour)
	again, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, later)
	if err != nil {
		t.Fatal(err)
	}
	if again.Created || again.Record.Seq != 1 || !bytes.Equal(again.Receipt, original) {
		t.Fatalf("restarted redelivery: created=%t seq=%d receipt=%s", again.Created, again.Record.Seq, again.Receipt)
	}
	c := prepared.Protected.Credential
	record, ok, err := b.delegationAdmission.Lookup(c.Domain, c.SubjectNode, c.RequestID)
	if err != nil || !ok || record.Seq != 1 || !bytes.Equal(record.Receipt, original) {
		t.Fatalf("stored admission after restart: ok=%t record=%+v err=%v", ok, record, err)
	}
	head, ok, err := b.delegationAudit.Head()
	if err != nil || !ok || head.Seq != 2 || head.Event.Decision != "redelivery" || head.Event.Reason != "exact_redelivery" {
		t.Fatalf("redelivery audit after restart: ok=%t head=%+v err=%v", ok, head, err)
	}
	if rows := b.st.ListIn(nil); len(rows) != 0 {
		t.Fatalf("protected admission left %d inbox rows", len(rows))
	}
	if rows := b.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("protected admission left %d outbox rows", len(rows))
	}
}

// TestProtectedAdmissionConcurrentCopiesCreateOneAdmission covers AC-3: one
// hundred concurrent copies produce exactly one admission and one receipt.
func TestProtectedAdmissionConcurrentCopiesCreateOneAdmission(t *testing.T) {
	_, b, _, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	now := time.Now().UTC()
	const copies = 100
	type result struct {
		admission *ProtectedAdmission
		err       error
	}
	results := make(chan result, copies)
	var wg sync.WaitGroup
	for i := 0; i < copies; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			admission, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, now)
			results <- result{admission, err}
		}()
	}
	wg.Wait()
	close(results)

	var first *ProtectedAdmission
	created := 0
	for r := range results {
		if r.err != nil {
			t.Fatalf("concurrent admission copy: %v", r.err)
		}
		if r.admission.Created {
			created++
		}
		if first == nil {
			first = r.admission
			continue
		}
		if r.admission.Record.Seq != first.Record.Seq || !bytes.Equal(r.admission.Receipt, first.Receipt) {
			t.Fatalf("copy differs: seq=%d receipt=%s", r.admission.Record.Seq, r.admission.Receipt)
		}
	}
	if created != 1 || first == nil || !first.Created || first.Record.Seq != 1 {
		t.Fatalf("created admissions = %d, first = %+v", created, first)
	}
	head, ok, err := b.delegationAudit.Head()
	if err != nil || !ok || head.Seq != copies || head.Event.Decision != "redelivery" {
		t.Fatalf("audit after concurrent copies: ok=%t head=%+v err=%v", ok, head, err)
	}
	if rows := b.st.ListIn(nil); len(rows) != 0 {
		t.Fatalf("protected admission left %d inbox rows", len(rows))
	}
}

// TestProtectedAdmissionReusedCredentialWithNewProofIsReplay covers AC-3 and
// section 4.8: a consumed credential presented in a new envelope with a fresh
// proof is a replay, not a new admission and not an exact redelivery.
func TestProtectedAdmissionReusedCredentialWithNewProofIsReplay(t *testing.T) {
	_, b, _, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	now := time.Now().UTC()
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, now); err != nil {
		t.Fatal(err)
	}

	second := *prepared
	second.Protected = &delegationpayload.Protected{
		Credential: prepared.Protected.Credential,
		Action:     prepared.Protected.Action,
		Proof:      new(delegationpayload.Proof),
	}
	*second.Protected.Proof = *prepared.Protected.Proof
	second.Protected.Proof.MsgID = ids.UUIDv7()
	second.Protected.Proof.ProofID = ids.UUIDv7()
	secondDigest := "sha256:" + "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"

	got, err := b.admitDelegationProtected(&second, fresh, "a", second.Protected.Proof.MsgID, secondDigest, now)
	if got != nil || !errors.Is(err, delegationadmission.ErrReplay) {
		t.Fatalf("fresh proof for consumed credential: got=%+v err=%v", got, err)
	}
	c := prepared.Protected.Credential
	record, ok, err := b.delegationAdmission.Lookup(c.Domain, c.SubjectNode, c.RequestID)
	if err != nil || !ok || record.Seq != 1 {
		t.Fatalf("stored admission changed: ok=%t record=%+v err=%v", ok, record, err)
	}
	head, ok, err := b.delegationAudit.Head()
	if err != nil || !ok || head.Seq != 1 || head.Event.Decision != "admission" {
		t.Fatalf("audit changed on replay: ok=%t head=%+v err=%v", ok, head, err)
	}
	if rows := b.st.ListIn(nil); len(rows) != 0 {
		t.Fatalf("replay left %d inbox rows", len(rows))
	}
}

// TestProtectedInboundEntryRejectionsFailClosed covers section 8.1 and AC-2
// at the protected sync entry: routing and authentication refusals produce a
// signed rejection receipt and leave no queued or visible work.
func TestProtectedInboundEntryRejectionsFailClosed(t *testing.T) {
	a, b, _, _, _, _, _ := receiverFixture(t)
	createDelegationClockForTest(t, b)
	b.cfg.DelegationClockEnabled = true
	b.cfg.DelegationClockUncertaintyMS = 1000
	forceClockSynchronized(t, true)
	if err := b.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.delegationClock.Close() })
	now := time.Now().UTC()

	envelopeFor := func(from, to string) (*envelope.Envelope, []byte) {
		t.Helper()
		e := &envelope.Envelope{
			V: envelope.Version, Kind: envelope.KindProtected, From: from, FromAgent: agenttok.OperatorAgent,
			To: to, ToAgent: agenttok.OperatorAgent, MsgID: ids.UUIDv7(), IdempotencyKey: ids.UUIDv7(),
			CreatedAt: ids.Format(now), Deadline: ids.Format(now.Add(10 * time.Second)), RosterSeq: 1,
			PayloadHash: envelope.PayloadHash([]byte("x")),
			Payload:     &envelope.Payload{Enc: envelope.EncScheme, RcptKey: "b", CT: "opaque", Size: 1, ContentType: "application/json"},
			KeyID:       a.keys.KeyID(), Sig: base64.StdEncoding.EncodeToString(make([]byte, 64)),
		}
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return e, raw
	}
	noWork := func(e *envelope.Envelope, peer string) {
		t.Helper()
		if rows := b.st.ListIn(nil); len(rows) != 0 {
			t.Fatalf("rejection left %d inbox rows", len(rows))
		}
		if rows := b.st.ListOut(nil); len(rows) != 0 {
			t.Fatalf("rejection left %d outbox rows", len(rows))
		}
		if claim, ok := claimOf(b, peer, e.IdempotencyKey); ok || claim != nil {
			t.Fatalf("rejection consumed idempotency key: %+v", claim)
		}
	}

	for _, tc := range []struct {
		name       string
		from, to   string
		reason     string
		hasReceipt bool
	}{
		{"sender mismatch", "c", "b", "from_does_not_match_authenticated_peer", false},
		{"wrong recipient", "a", "c", "not_addressed_to_this_node", true},
		{"bad signature", "a", "b", "protected_rejected", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, raw := envelopeFor(tc.from, tc.to)
			ans := b.beginInbound().acceptProtectedInbound("a", e, raw, delegationpath.SyncRequest)
			if ans.MsgID != e.MsgID || ans.Status != "rejected" || ans.Reason != tc.reason {
				t.Fatalf("answer: %+v, want reason %q", ans, tc.reason)
			}
			if tc.hasReceipt {
				rc := b.storedReceipt("a", e.MsgID, ans.Receipt)
				if rc == nil || rc.CorrelationID != envelope.StageRejected {
					t.Fatalf("rejection receipt: %+v", rc)
				}
			} else if len(ans.Receipt) != 0 {
				t.Fatalf("sender mismatch returned %d receipt bytes", len(ans.Receipt))
			}
			noWork(e, "a")
		})
	}

	t.Run("clock reading unavailable", func(t *testing.T) {
		if err := b.delegationClock.Close(); err != nil {
			t.Fatal(err)
		}
		e, raw := envelopeFor("a", "b")
		ans := b.beginInbound().acceptProtectedInbound("a", e, raw, delegationpath.SyncRequest)
		if ans.MsgID != e.MsgID || ans.Status != "rejected" || ans.Reason != "protected_unavailable" {
			t.Fatalf("answer: %+v", ans)
		}
		if rc := b.storedReceipt("a", e.MsgID, ans.Receipt); rc == nil || rc.CorrelationID != envelope.StageRejected {
			t.Fatalf("rejection receipt: %+v", rc)
		}
		noWork(e, "a")
	})
}

// TestLoadDelegationReceiverRefusesStaleOrMissingState covers AC-6 and ST-3:
// an enabled receiver must fail to start when required configuration or
// durable admission storage is absent or its heads are stale.
func TestLoadDelegationReceiverRefusesStaleOrMissingState(t *testing.T) {
	_, disabled := capabilityPair(t, nil)
	disabled.cfg.DelegationReceiverEnabled = false
	if err := disabled.loadDelegationReceiver(); err != nil {
		t.Fatalf("disabled receiver: %v", err)
	}

	_, missingProtection := capabilityPair(t, nil)
	missingProtection.cfg.DelegationReceiverEnabled = true
	if err := missingProtection.loadDelegationReceiver(); err == nil {
		t.Fatal("receiver loaded without protection")
	}

	_, missingPolicy := capabilityPair(t, nil)
	installProtectionState(t, missingPolicy, dp.Disabled)
	missingPolicy.cfg.DelegationReceiverEnabled = true
	if err := missingPolicy.loadDelegationReceiver(); err == nil {
		t.Fatal("receiver loaded without policy")
	}

	_, staleHeads := capabilityPair(t, nil)
	installProtectionState(t, staleHeads, dp.Disabled)
	installCapabilityPolicy(t, staleHeads, nil)
	staleHeads.delegationPolicy.RosterSeq++
	staleHeads.cfg.DelegationReceiverEnabled = true
	if err := staleHeads.loadDelegationReceiver(); err == nil {
		t.Fatal("receiver loaded with stale heads")
	}

	_, missingStorage := capabilityPair(t, nil)
	installProtectionState(t, missingStorage, dp.Disabled)
	installCapabilityPolicy(t, missingStorage, nil)
	missingStorage.cfg.DelegationReceiverEnabled = true
	if err := missingStorage.loadDelegationReceiver(); err == nil {
		t.Fatal("receiver loaded without audit storage")
	}
	audit, err := delegationaudit.Create(filepath.Join(missingStorage.dataDir, "state", "delegation-audit"),
		filepath.Join(missingStorage.dataDir, "protected", "delegation-audit.head"), missingStorage.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := missingStorage.loadDelegationReceiver(); err == nil {
		t.Fatal("receiver loaded without availability storage")
	}
	availability, err := delegationavailability.CreateStore(filepath.Join(missingStorage.dataDir, "state", "delegation-availability"),
		filepath.Join(missingStorage.dataDir, "protected", "delegation-availability.head"), missingStorage.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := availability.Close(); err != nil {
		t.Fatal(err)
	}
	if err := missingStorage.loadDelegationReceiver(); err == nil {
		t.Fatal("receiver loaded without admission storage")
	}
	// No handles were left attached to a refused partial load.
	if missingStorage.delegationAudit != nil || missingStorage.delegationAvailability != nil || missingStorage.delegationAdmission != nil {
		t.Fatal("refused load attached partial receiver state")
	}
}
