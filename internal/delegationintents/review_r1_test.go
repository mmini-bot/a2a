package delegationintents

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func r1Digest(ch byte) string { return "sha256:" + string(bytes.Repeat([]byte{ch}, 64)) }

func TestR1LiveRowReconcileDoesNotCrashOtherInFlight(t *testing.T) {
	f := newS11Fixture(t)
	logical := r1Digest('1')
	prepID, reqID := ids.UUIDv7(), ids.UUIDv7()
	prepMsg, reqMsg := ids.UUIDv7(), ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(prepID, logical), prepMsg, f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.StartNew(f.bindings(reqID, logical), reqMsg, f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRequested(reqID, 1, "ch", r1Digest('2'), f.now.Add(time.Minute), r1Digest('3')); err != nil {
		t.Fatal(err)
	}
	// Live row reconciliation for an unrelated row (even with no row) never
	// applies crash classification.
	if _, err := f.mgr.ReconcileRow(ids.UUIDv7()); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.mgr.LookupByRequestID(prepID); got.State != StatePreparing {
		t.Fatalf("live reconcile changed unrelated preparing intent to %s", got.State)
	}
	if got, _ := f.mgr.LookupByRequestID(reqID); got.State != StateRequested {
		t.Fatalf("live reconcile changed unrelated requested intent to %s", got.State)
	}
	// Recovery Reconcile is the only path applying crash classification.
	if changed, err := f.mgr.Reconcile(); err != nil || !changed {
		t.Fatalf("recovery Reconcile = changed:%v err:%v", changed, err)
	}
	if got, _ := f.mgr.LookupByRequestID(prepID); got.State != StateNotSent || got.Attempt != 1 {
		t.Fatalf("recovery preparing = %s attempt %d", got.State, got.Attempt)
	}
	if got, _ := f.mgr.LookupByRequestID(reqID); got.State != StateIssuanceOutcomeUnknown || got.Attempt != 1 {
		t.Fatalf("recovery requested = %s attempt %d", got.State, got.Attempt)
	}
}

func TestR1ProvenNotSentAfterRequestedAndCrashUnknown(t *testing.T) {
	f := newS11Fixture(t)
	logical := r1Digest('4')
	rid := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(rid, logical), ids.UUIDv7(), f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRequested(rid, 1, "ch", r1Digest('5'), f.now.Add(time.Minute), r1Digest('6')); err != nil {
		t.Fatal(err)
	}
	// A proven pre-dispatch failure after requested is not_sent, not unknown.
	if err := f.mgr.RecordNotSent(rid, 1, "not_sent: transport never dispatched"); err != nil {
		t.Fatal(err)
	}
	it, _ := f.mgr.LookupByRequestID(rid)
	if it.State != StateNotSent || !IsRetryable(it.State) {
		t.Fatalf("proven not_sent state = %s", it.State)
	}
	if err := f.mgr.RecordNotSent(rid, 1, "duplicate"); err != nil {
		t.Fatalf("idempotent not_sent: %v", err)
	}
	// Replay validates requested -> not_sent.
	dir := f.dir
	key := f.key
	_ = f.mgr.Close()
	mgr, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: f.mgr.Outbox(),
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	replayed, err := mgr.LookupByRequestID(rid)
	if err != nil || replayed == nil || replayed.State != StateNotSent || replayed.Attempt != 1 {
		t.Fatalf("replayed not_sent = %+v err=%v", replayed, err)
	}
	// A requested intent without that proof still recovers as unknown.
	rid2 := ids.UUIDv7()
	if _, err := mgr.StartNew(f.bindings(rid2, logical), ids.UUIDv7(), f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RecordRequested(rid2, 1, "ch", r1Digest('7'), f.now.Add(time.Minute), r1Digest('8')); err != nil {
		t.Fatal(err)
	}
	if changed, err := mgr.Reconcile(); err != nil || !changed {
		t.Fatalf("reconcile = %v %v", changed, err)
	}
	if got, _ := mgr.LookupByRequestID(rid2); got.State != StateIssuanceOutcomeUnknown {
		t.Fatalf("crash after requested = %s, want issuance_outcome_unknown", got.State)
	}
}

func TestR1RetryAttemptMetadataAndCrashScopedAttempt2(t *testing.T) {
	f := newS11Fixture(t)
	logical := r1Digest('9')
	rid := ids.UUIDv7()
	deadline1 := f.now.Add(time.Minute)
	if _, err := f.mgr.StartNew(f.bindings(rid, logical), ids.UUIDv7(), deadline1); err != nil {
		t.Fatal(err)
	}
	notAfter1 := f.now.Add(10 * time.Second)
	if err := f.mgr.RecordRequested(rid, 1, "cha", r1Digest('a'), notAfter1, r1Digest('b')); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRefused(rid, 1, "signed_revoked_refusal"); err != nil {
		t.Fatal(err)
	}
	deadline2 := f.now.Add(2 * time.Minute)
	attempt, _, err := f.mgr.StartRetry(rid, "operator_retry", deadline2, 120)
	if err != nil || attempt != 2 {
		t.Fatalf("StartRetry = %d %v", attempt, err)
	}
	it, _ := f.mgr.LookupByRequestID(rid)
	if it.Deadline != ids.Format(deadline2) || it.MaxLifetimeSeconds != 120 || it.ChallengeNotAfter != "" || it.ChallengeID != "" {
		t.Fatalf("attempt2 metadata = deadline:%s max:%d challenge:%q", it.Deadline, it.MaxLifetimeSeconds, it.ChallengeNotAfter)
	}
	notAfter2 := f.now.Add(20 * time.Second)
	if err := f.mgr.RecordRequested(rid, 2, "chb", r1Digest('c'), notAfter2, r1Digest('d')); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordIssuanceUnknown(rid, 2, "crash after requested attempt 2"); err != nil {
		t.Fatal(err)
	}
	// Abandon window uses attempt 2's persisted challenge_not_after and max
	// lifetime (120s), not attempt 1's 60s or the current policy fallback.
	f.now = notAfter2.Add(60*time.Second + 7*time.Second + time.Second)
	var re *RefusalError
	if _, err := f.mgr.Abandon(rid, "abandoned"); !errors.As(err, &re) || re.Code != RefusalAbandonWindow {
		t.Fatalf("early abandon on attempt2 window = %v", err)
	}
	f.now = notAfter2.Add(120*time.Second + 7*time.Second + time.Second)
	if _, err := f.mgr.Abandon(rid, "abandoned"); err != nil {
		t.Fatalf("abandon after attempt2 window: %v", err)
	}
	// Effective queued deadline is min(delivery deadline, credential not_after)
	// and survives replay without mixing attempt 1 metadata.
	rid2 := ids.UUIDv7()
	delivery := f.now.Add(5 * time.Minute)
	if _, err := f.mgr.StartNew(f.bindings(rid2, logical), ids.UUIDv7(), delivery); err != nil {
		t.Fatal(err)
	}
	credNA := f.now.Add(2 * time.Minute)
	if err := f.mgr.RecordQueued(rid2, 1, ids.UUIDv7(), r1Digest('e'), credNA); err != nil {
		t.Fatal(err)
	}
	// Crash-scoped attempt 2: preparing without row -> not_sent attempt 2;
	// requested without row -> unknown attempt 2.
	rid3 := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(rid3, logical), ids.UUIDv7(), deadline1); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRefused(rid3, 1, "signed_revoked_refusal"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.StartRetry(rid3, "operator_retry", deadline2, 120); err != nil {
		t.Fatal(err)
	}
	rid4 := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(rid4, logical), ids.UUIDv7(), deadline1); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRefused(rid4, 1, "signed_revoked_refusal"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.StartRetry(rid4, "operator_retry", deadline2, 120); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRequested(rid4, 2, "ch4", r1Digest('f'), notAfter2, r1Digest('0')); err != nil {
		t.Fatal(err)
	}
	dir := f.dir
	key := f.key
	_ = f.mgr.Close()
	mgr, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: f.mgr.Outbox(),
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	if got, _ := mgr.LookupByRequestID(rid2); got.Deadline != ids.Format(credNA) || got.CredentialNotAfter != ids.Format(credNA) {
		t.Fatalf("replayed queued effective metadata = deadline:%s cred:%s", got.Deadline, got.CredentialNotAfter)
	}
	if changed, err := mgr.Reconcile(); err != nil || !changed {
		t.Fatalf("reconcile crash retries = %v %v", changed, err)
	}
	if got, _ := mgr.LookupByRequestID(rid3); got.State != StateNotSent || got.Attempt != 2 {
		t.Fatalf("retry crash preparing = %s attempt %d", got.State, got.Attempt)
	}
	if got, _ := mgr.LookupByRequestID(rid4); got.State != StateIssuanceOutcomeUnknown || got.Attempt != 2 {
		t.Fatalf("retry crash requested = %s attempt %d", got.State, got.Attempt)
	}
}

func r1MakeFinal(t *testing.T, f *s11Fixture, state, digest string) string {
	t.Helper()
	rid := ids.UUIDv7()
	logical := r1Digest('1')
	if _, err := f.mgr.StartNew(f.bindings(rid, logical), ids.UUIDv7(), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid, 1, ids.UUIDv7(), r1Digest('2'), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	cur, _ := f.mgr.journal.Intent(rid)
	err := receiptStateTransitionLocked(f.mgr, cur, state, digest)
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return rid
}

func TestR1AnchorSurvivesConflictClosureAfterAttestation(t *testing.T) {
	f := newS11Fixture(t)
	rid := ids.UUIDv7()
	logical := r1Digest('3')
	msgID := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(rid, logical), msgID, f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid, 1, ids.UUIDv7(), r1Digest('4'), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// admission_unresolved then attestation-based acceptance (empty anchor).
	f.mgr.intentMu.Lock()
	cur, _ := f.mgr.journal.Intent(rid)
	_, err := f.mgr.journal.Append(KindUnresolved, simplePayload{V: 1, RequestID: rid, Attempt: 1, State: StateAdmissionUnresolved})
	if err == nil {
		cur, _ = f.mgr.journal.Intent(rid)
		err = attestationTransitionLocked(f.mgr, cur, "admitted", r1Digest('5'))
	}
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := f.mgr.LookupByRequestID(rid); it.State != StateAccepted || it.AcceptedVia != "attestation" || it.ReceiptDigest != "" {
		t.Fatalf("attestation accepted = %+v", it)
	}
	// Contradictory rejection opens conflict; then close it with no anchor.
	if ch, err := f.mgr.applyEvidenceLocked(rid, r1Digest('6'), "receipt", "rejected", f.now); err != nil || !ch {
		t.Fatalf("contradictory rejection = %v %v", ch, err)
	}
	if it, _ := f.mgr.LookupByRequestID(rid); it.State != StateConflict {
		t.Fatalf("state after rejection = %s", it.State)
	}
	if _, err := f.mgr.CloseConflict(rid, "reviewed"); err != nil {
		t.Fatal(err)
	}
	// First accepted receipt after closure becomes the recorded pre-conflict
	// anchor and is evidence, not conflict.
	if ch, err := f.mgr.applyEvidenceLocked(rid, r1Digest('7'), "receipt", "accepted", f.now); err != nil || !ch {
		t.Fatalf("first accepted after closure = %v %v", ch, err)
	}
	it, _ := f.mgr.LookupByRequestID(rid)
	if it.State != StateConflictClosed || it.ConflictBaseAnchor != r1Digest('7') {
		t.Fatalf("anchor after first accepted = state:%s anchor:%q", it.State, it.ConflictBaseAnchor)
	}
	// A second distinct accepted receipt conflicts against that anchor.
	if ch, err := f.mgr.applyEvidenceLocked(rid, r1Digest('8'), "receipt", "accepted", f.now); err != nil || !ch {
		t.Fatalf("second accepted after closure = %v %v", ch, err)
	}
	it, _ = f.mgr.LookupByRequestID(rid)
	if it.State != StateConflict || len(it.ConflictDigests) != 2 {
		t.Fatalf("second distinct accepted = state:%s conflicts:%v", it.State, it.ConflictDigests)
	}
}

func TestR1ConflictPublicationPendingGateAndIntegrityBytes(t *testing.T) {
	f := newS11Fixture(t)
	rid := r1MakeFinal(t, f, StateRejected, r1Digest('9'))
	// Write a conflict entry WITHOUT publishing its event.
	conflictDigest := r1Digest('a')
	body := ConflictBody{RequestID: rid, Digest: conflictDigest, PriorState: StateRejected, EventTime: ids.Format(f.now)}
	payload, err := buildConflictPayload(rid, 1, body, "s1", f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	_, err = f.mgr.journal.Append(KindConflict, payload)
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "protected"), errors.New("injected checkpoint failure"))
	_, err = f.mgr.CloseConflict(rid, "reviewed")
	restore()
	var re *RefusalError
	if !errors.As(err, &re) || re.Code != RefusalConflictPublication {
		t.Fatalf("CloseConflict while publication pending = %v, want conflict_publication_pending", err)
	}
	if it, _ := f.mgr.LookupByRequestID(rid); it.State != StateConflict {
		t.Fatalf("intent closed before publication: %s", it.State)
	}
	it, err := f.mgr.CloseConflict(rid, "reviewed")
	if err != nil || it.State != StateConflictClosed {
		t.Fatalf("CloseConflict after publication = %+v %v", it, err)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.key)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "evidence_conflict" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("conflict events = %d, want 1", n)
	}
	// Conflicting event bytes remain an integrity failure, not pending.
	rid2 := r1MakeFinal(t, f, StateRejected, r1Digest('b'))
	body2 := ConflictBody{RequestID: rid2, Digest: r1Digest('c'), PriorState: StateRejected, EventTime: ids.Format(f.now)}
	payload2, err := buildConflictPayload(rid2, 1, body2, "s1", f.key)
	if err != nil {
		t.Fatal(err)
	}
	wantEv, _, err := delegationadminaudit.NewIntentConflictEvent("s1", identityFingerprint(f.key.Public().(ed25519.PublicKey)), body2)
	if err != nil {
		t.Fatal(err)
	}
	other, err := delegationadminaudit.NewIntegrityFailureEventAt("s1", identityFingerprint(f.key.Public().(ed25519.PublicKey)),
		"protected-delegation", "different_reason", r1Digest('d'), ids.Format(f.now), wantEv.EventID)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := f.mgr.openAdminRead()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Append(*other); err != nil {
		_ = stream.Close()
		t.Fatal(err)
	}
	_ = stream.Close()
	f.mgr.intentMu.Lock()
	_, err = f.mgr.journal.Append(KindConflict, payload2)
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.mgr.CloseConflict(rid2, "reviewed")
	if !errors.Is(err, ErrConflict) && !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("conflicting event bytes = %v, want integrity failure", err)
	}
	var re2 *RefusalError
	if errors.As(err, &re2) {
		t.Fatalf("conflicting event bytes became refusal %v", re2)
	}
}

func TestR1DurabilityVerdictRequiredFailClosed(t *testing.T) {
	f := newS11Fixture(t)
	msgID := ids.UUIDv7()
	row := &store.OutRecord{MsgID: msgID, Peer: "r1", Kind: envelope.KindProtected,
		IdempotencyKey: ids.UUIDv7(), State: envelope.Accepted, Deadline: f.now}
	row.Receipts = []json.RawMessage{json.RawMessage(`{"v":1}`)}
	if err := f.mgr.Outbox().PutOut(row); err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectNoDirSync()
	// A row update without full directory durability registers the piece as
	// unconfirmed and never clears it.
	if cleared, err := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, json.RawMessage(`{"v":2}`))
		return nil
	}); err != nil || cleared {
		restore()
		t.Fatalf("UpdateProtectedRow journal-only = cleared:%v err:%v", cleared, err)
	}
	if !f.mgr.HasUnsynced(msgID) {
		restore()
		t.Fatal("journal-only write did not register evidenceUnsynced")
	}
	if err := f.mgr.EnsureDurability(); !errors.Is(err, ErrStorageIntegrityFailure) {
		restore()
		t.Fatalf("EnsureDurability journal-only = %v, want storage_integrity_failure", err)
	}
	if clearedAny, _ := f.mgr.RetryUnsynced(); clearedAny || !f.mgr.HasUnsynced(msgID) {
		restore()
		t.Fatalf("RetryUnsynced cleared marker on journal-only platform")
	}
	if out, err := f.mgr.ReconcileEvidence(); err != nil || !out {
		restore()
		t.Fatalf("E journal-only = outstanding:%v err:%v", out, err)
	}
	restore()
	if err := f.mgr.EnsureDurability(); err != nil {
		t.Fatalf("EnsureDurability full = %v", err)
	}
	if clearedAny, err := f.mgr.RetryUnsynced(); err != nil || !clearedAny || f.mgr.HasUnsynced(msgID) {
		t.Fatalf("RetryUnsynced full = cleared:%v err:%v marker:%v", clearedAny, err, f.mgr.HasUnsynced(msgID))
	}
}

func TestR1ResolutionSurvivesRestartAndPurge(t *testing.T) {
	f := newS11Fixture(t)
	rid := ids.UUIDv7()
	logical := r1Digest('a')
	if _, err := f.mgr.StartNew(f.bindings(rid, logical), ids.UUIDv7(), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	notAfter := f.now.Add(-time.Hour)
	if err := f.mgr.RecordRequested(rid, 1, "ch", r1Digest('b'), notAfter, r1Digest('c')); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordIssuanceUnknown(rid, 1, "crash after requested"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.Abandon(rid, "abandoned"); err != nil {
		t.Fatal(err)
	}
	// Conflict close resolution too.
	crid := r1MakeFinal(t, f, StateRejected, r1Digest('d'))
	if ch, err := f.mgr.applyEvidenceLocked(crid, r1Digest('e'), "receipt", "accepted", f.now); err != nil || !ch {
		t.Fatalf("conflict evidence = %v %v", ch, err)
	}
	if _, err := f.mgr.CloseConflict(crid, "reviewed"); err != nil {
		t.Fatal(err)
	}
	// Reopen the journal (restart) and purge the outbox.
	dir, key := f.dir, f.key
	_ = f.mgr.Close()
	mgr, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: f.mgr.Outbox(),
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	f.mgr = mgr
	if _, err := mgr.ReconcileEvidence(); err != nil {
		t.Fatal(err)
	}
	mgr.Outbox().Purge(f.now.Add(60 * 24 * time.Hour))
	it, err := mgr.LookupByRequestID(rid)
	if err != nil || it == nil || it.State != StateAbandoned || len(it.Resolutions) != 1 {
		t.Fatalf("abandon resolution after restart/purge = %+v err=%v", it, err)
	}
	cit, err := mgr.LookupByRequestID(crid)
	if err != nil || cit == nil || cit.State != StateConflictClosed || len(cit.Resolutions) != 1 {
		t.Fatalf("close resolution after restart/purge = %+v err=%v", cit, err)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(dir, "state", "delegation-admin-audit"),
		filepath.Join(dir, "protected", "delegation-admin-audit.head"), key)
	if err != nil {
		t.Fatal(err)
	}
	res := 0
	for _, r := range recs {
		if r.Event.Kind == "send_resolution" {
			res++
		}
	}
	if res != 2 {
		t.Fatalf("send_resolution events = %d, want 2", res)
	}
}

func TestR1PurgeGateNarrowedToProtectedRows(t *testing.T) {
	f := newS11Fixture(t)
	// Manager gate rejects non-protected rows; the store must not apply it to
	// ordinary expired mail.
	ordinary := &store.OutRecord{MsgID: ids.UUIDv7(), Peer: "r1", Kind: envelope.KindText,
		IdempotencyKey: ids.UUIDv7(), Deadline: f.now.Add(-40 * 24 * time.Hour), Envelope: json.RawMessage(`{}`)}
	ordinary.SetState(envelope.Expired, "ordinary expired")
	if err := f.mgr.Outbox().PutOut(ordinary); err != nil {
		t.Fatal(err)
	}
	// Force final history timestamp into the past so retention floors pass.
	old := ids.Format(f.now.Add(-40 * 24 * time.Hour))
	ordinary.History = []store.Transition{{At: old, State: string(envelope.Expired), Why: "expired"}}
	ordinary.Deadline = f.now.Add(-40 * 24 * time.Hour)
	if err := f.mgr.Outbox().UpdateOut(ordinary.MsgID, func(r *store.OutRecord) error {
		r.History = ordinary.History
		r.Deadline = ordinary.Deadline
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.mgr.Outbox().SetOutboxPurgeGate(f.mgr.PurgeAllowed)
	res := f.mgr.Outbox().Purge(f.now)
	if _, ok := f.mgr.Outbox().GetOut(ordinary.MsgID); ok || res.Outbox == 0 {
		t.Fatalf("ordinary expired row retained by protected purge gate: result=%+v", res)
	}
}
