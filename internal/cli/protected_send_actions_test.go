package cli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func initSenderCLIFixture(t *testing.T) (*protectedInitFixture, *config.Config, *identity.Keys) {
	t.Helper()
	f := newProtectedInitFixture(t)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("protected init sender: exit %d out %q err %q", code, out, errs)
	}
	cfg, err := config.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	return f, cfg, keys
}

func senderBindings(rid string) delegationintents.Bindings {
	return delegationintents.Bindings{
		RequestID: rid, ActionDigest: "sha256:" + strings.Repeat("ab", 32),
		Domain: "example.test", RuleID: "rule-send", Issuer: "hub1",
		SubjectNode: "n1", SubjectAgent: "rep-n1", RepresentedAgent: "rep-n1",
		AudienceNode: "peer1", DestinationAgent: "dest-peer1", Operation: "send.text",
		MessageKind: "msg.text", Peer: "peer1", FromAgent: "rep-n1", ToAgent: "dest-peer1",
		LogicalDigest: "sha256:" + strings.Repeat("cd", 32), MaxLifetimeSeconds: 60,
	}
}

func writeCLIIntent(t *testing.T, f *protectedInitFixture, keys *identity.Keys, state string, row *store.OutRecord) (string, string) {
	t.Helper()
	rid, msgID := ids.UUIDv7(), ids.UUIDv7()
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: f.dir, NodeID: "n1", NodeKey: keys.Sign,
		Now: func() (time.Time, error) { return time.Now().UTC(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	deadline := now.Add(time.Hour)
	if _, err := mgr.StartNew(senderBindings(rid), msgID, deadline); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	chNA := now.Add(-time.Hour)
	if err := mgr.RecordRequested(rid, 1, "challenge", "sha256:"+strings.Repeat("ef", 32), chNA, "sha256:"+strings.Repeat("12", 32)); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if state == delegationintents.StateIssuanceOutcomeUnknown {
		if err := mgr.RecordIssuanceUnknown(rid, 1, "crash after requested"); err != nil {
			_ = mgr.Close()
			t.Fatal(err)
		}
	}
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	if row != nil {
		st, err := store.Open(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		row.MsgID, row.Kind, row.IdempotencyKey = msgID, envelope.KindProtected, rid
		row.Peer, row.FromAgent, row.ToAgent = "peer1", "rep-n1", "dest-peer1"
		row.Deadline = deadline
		row.Protected.Domain, row.Protected.RuleID = "example.test", "rule-send"
		row.Protected.Issuer, row.Protected.SubjectAgent = "hub1", "rep-n1"
		row.Protected.Operation, row.Protected.MessageKind = "send.text", "msg.text"
		row.Protected.ActionDigest = senderBindings(rid).ActionDigest
		row.Protected.CredentialID = ids.UUIDv7()
		row.Protected.CredentialDigest = "sha256:" + strings.Repeat("34", 32)
		row.Protected.CredentialExpiry = deadline
		row.Protected.PolicySeq = 1
		row.SetState(envelope.Queued, "queued")
		if err := st.PutOut(row); err != nil {
			t.Fatal(err)
		}
	}
	return rid, msgID
}

func TestCLISendActionsRunSenderRecovery(t *testing.T) {
	f, _, keys := initSenderCLIFixture(t)
	// A stale requested intent with no row is recovered to not_sent/unknown
	// before abandon so the offline action sees the recovered state.
	rid, _ := writeCLIIntent(t, f, keys, delegationintents.StateRequested, nil)
	// requested without row recovers to issuance_outcome_unknown; the abandon
	// window (challenge_not_after in the past) is satisfied, so it succeeds.
	code, out, errs := runCLI(t, "send", "--abandon", rid, "--reason", "abandoned", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("abandon after sender recovery: exit %d out %q err %q", code, out, errs)
	}
	if !strings.Contains(out, `"state": "abandoned"`) {
		t.Fatalf("abandon output = %q", out)
	}

	// Durability confirmation failure blocks the action before consuming state.
	rid2, _ := writeCLIIntent(t, f, keys, delegationintents.StateIssuanceOutcomeUnknown, nil)
	restore := fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "state", "outbox"), errors.New("injected outbox dir sync failure"))
	code, out, errs = runCLI(t, "send", "--abandon", rid2, "--reason", "abandoned", "--data-dir", f.dir)
	restore()
	if code == ExitOK || !strings.Contains(out+errs, "storage_integrity_failure") {
		t.Fatalf("abandon with unconfirmed durability = exit %d out %q err %q", code, out, errs)
	}
	mgr, err := delegationintents.OpenManager(delegationintents.Options{DataDir: f.dir, NodeID: "n1", NodeKey: keys.Sign})
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := mgr.LookupByRequestID(rid2); it == nil || it.State != delegationintents.StateIssuanceOutcomeUnknown {
		_ = mgr.Close()
		t.Fatalf("unconfirmed abandon changed intent: %+v", it)
	}
	_ = mgr.Close()
	code, out, errs = runCLI(t, "send", "--abandon", rid2, "--reason", "abandoned", "--data-dir", f.dir, "--json")
	if code != ExitOK || !strings.Contains(out, `"state": "abandoned"`) {
		t.Fatalf("abandon after durability restore: exit %d out %q err %q", code, out, errs)
	}

	// A stale unknown intent behind a surviving matching row is reconciled to
	// queued before abandon, so abandonment of the stale unknown is refused.
	rid3, msg3 := writeCLIIntent(t, f, keys, delegationintents.StateIssuanceOutcomeUnknown, &store.OutRecord{
		Protected: &store.ProtectedBinding{}, Envelope: nil,
	})
	// Rebuild a valid protected outer envelope for the surviving row.
	cfg, err := config.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = cfg
	envelopeRaw, err := makeSenderProtectedEnvelope(t, f, keys, "n1", msg3, rid3)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateOut(msg3, func(r *store.OutRecord) error {
		r.Envelope = envelopeRaw
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "send", "--abandon", rid3, "--reason", "abandoned", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(out+errs, "queued") && !strings.Contains(out+errs, "only issuance_outcome_unknown") {
		t.Fatalf("abandon stale unknown behind surviving row = exit %d out %q err %q", code, out, errs)
	}
}

// makeSenderProtectedEnvelope builds a structurally valid protected outer
// envelope signed by the sender node key.
func makeSenderProtectedEnvelope(t *testing.T, f *protectedInitFixture, keys *identity.Keys, from, msgID, idem string) ([]byte, error) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	deadline := now.Add(30 * time.Minute)
	p := &envelope.Payload{
		Enc: envelope.EncScheme, RcptKey: "test-rcpt-key", CT: "dGVzdA==", Size: 4,
		ContentType: "application/vnd.a2a.delegation.v1+json",
	}
	e := &envelope.Envelope{
		V: envelope.Version, MsgID: msgID, From: from, FromAgent: "rep-n1",
		To: "peer1", ToAgent: "dest-peer1", Kind: envelope.KindProtected,
		IdempotencyKey: idem, CreatedAt: ids.Format(now), Deadline: ids.Format(deadline),
		RosterSeq: 1, Payload: p, PayloadHash: envelope.PayloadHash([]byte("test")),
		KeyID: "test-key",
	}
	raw, err := envelope.Sign(e, keys.Sign)
	if err != nil {
		return nil, err
	}
	if err := envelope.ValidateProtectedOuter(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
