package daemon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationsender"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

func preparedProtectedOutboxFixture(t *testing.T, a, b *reachNode, requestID string, data []byte) *delegationsender.Prepared {
	t.Helper()
	caller := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	issuer := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	policyKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	envelopeSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	now := time.Now().UTC().Truncate(time.Millisecond)
	at := func(d time.Duration) string { return ids.Format(now.Add(d)) }

	in := delegationsender.ActionInput{
		Domain: "lab&test", RequestID: requestID,
		SubjectNode: a.cfg.NodeID, SubjectAgent: "caller", RepresentedAgent: "operator",
		AudienceNode: b.cfg.NodeID, DestinationNode: b.cfg.NodeID, DestinationAgent: "worker",
		Operation: "send.text",
		Parameters: delegationexchange.Parameters{
			V: 1, Schema: "text", ContentType: delegationexchange.TextContentType,
		},
	}
	action, err := delegationsender.BuildAction(in, data)
	if err != nil {
		t.Fatal(err)
	}
	actionDigest, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	callerPub := caller.Public().(ed25519.PublicKey)
	issuerPub := issuer.Public().(ed25519.PublicKey)
	rosterDigest := sha256.Sum256([]byte("roster"))
	rosterDigestValue := "sha256:" + hexString(rosterDigest[:])
	cred := credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: ids.UUIDv7(),
		Issuer: "issuer", IssuerKID: identity.Fingerprint(issuerPub),
		Domain: "lab&test", RuleID: "one", RosterSeq: 3, RosterDigest: rosterDigestValue,
		PolicySeq: 1, SubjectNode: a.cfg.NodeID, SubjectAgent: "caller", RepresentedAgent: "operator",
		AudienceNode: b.cfg.NodeID, DestinationNode: b.cfg.NodeID, DestinationAgent: "worker",
		CallerKID: identity.Fingerprint(callerPub), Operation: action.Operation, MessageKind: action.MessageKind,
		Scope: []string{action.Operation}, RequestID: requestID, ActionDigest: actionDigest,
		IssuedAt: at(-40 * time.Second), NotBefore: at(-40 * time.Second), NotAfter: at(20 * time.Second),
		SingleUse: true,
	}
	policy := delegationpolicy.Policy{
		V: 1, Type: delegationpolicy.DocType, Domain: "lab&test", Seq: 1,
		RosterSeq: 3, RosterDigest: rosterDigestValue,
		IssuedAt: at(-60 * time.Second), NotAfter: at(90 * time.Second),
		KeyID: identity.Fingerprint(policyKey.Public().(ed25519.PublicKey)),
		Rules: []delegationpolicy.Rule{{
			RuleID: "one", Enabled: true, Issuer: "issuer",
			IssuerKey: identity.SignKeyString(issuerPub), SubjectNode: a.cfg.NodeID,
			SubjectAgent: "caller", CallerKey: identity.SignKeyString(callerPub),
			RepresentedAgent: "operator", AudienceNode: b.cfg.NodeID, DestinationAgent: "worker",
			Operation: action.Operation, MessageKind: action.MessageKind,
			MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "status",
			StatusKey: identity.SignKeyString(bytes.Repeat([]byte{3}, ed25519.PublicKeySize)),
		}},
	}
	policyRaw, err := delegationpolicy.Sign(&policy, policyKey)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	cred.PolicyDigest = policyDigest
	credRaw, err := credential.SignV2(&cred, issuer)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := delegationsender.Prepare(delegationsender.Request{
		LocalNode: a.cfg.NodeID, Action: *action, Data: data,
		CredentialRaw: credRaw, PolicyRaw: policyRaw,
		PolicyKey: policyKey.Public().(ed25519.PublicKey), Caller: caller,
		CreatedAt: at(0), Deadline: at(10 * time.Second),
		RecipientKey: b.keys.Enc.PublicKey(), EnvelopeSigner: envelopeSigner,
		Trusted: delegationclock.TrustedTime{Now: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2], out[i*2+1] = digits[v>>4], digits[v&15]
	}
	return string(out)
}

func TestEnqueueProtectedOutboxDurableAndInert(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	requestID := ids.UUIDv7()
	p := preparedProtectedOutboxFixture(t, a, b, requestID, []byte("hello protected"))

	row, reused, err := a.enqueueProtectedOutbox(p)
	if err != nil {
		t.Fatal(err)
	}
	if reused {
		t.Fatal("first enqueue reused a row")
	}
	if row.Kind != envelope.KindProtected || row.Peer != b.cfg.NodeID || row.MsgID != p.MsgID ||
		row.FromAgent != "operator" || row.ToAgent != "worker" || row.IdempotencyKey != requestID ||
		row.State != envelope.Queued || !row.RequirePath || row.IsReceipt || len(row.Receipts) != 0 ||
		row.Attempts != 0 || row.RetryCount != 0 {
		t.Fatalf("unexpected protected outbox row: %+v", row)
	}
	if !bytes.Equal(row.Envelope, p.Envelope) {
		t.Fatal("in-memory outbox row did not preserve the exact prepared envelope bytes")
	}
	parsed, err := envelope.Parse(p.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if row.PayloadHash != parsed.PayloadHash || row.CreatedAt != parsed.CreatedAt ||
		row.Deadline != wallClock(mustTime(t, parsed.Deadline)) {
		t.Fatalf("outbox row metadata does not match the envelope: %+v", row)
	}

	// A fresh store loads the durable protected row with the same signed bytes
	// after the store's indentation is compacted back to the wire encoding.
	fresh, err := store.ReadOnly(a.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	loaded, ok := fresh.GetOut(p.MsgID)
	if !ok {
		t.Fatal("fresh store did not load the protected outbox row")
	}
	wire, err := json.Marshal(loaded.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, p.Envelope) || loaded.Kind != envelope.KindProtected ||
		loaded.State != envelope.Queued || loaded.Peer != b.cfg.NodeID ||
		loaded.IdempotencyKey != requestID || loaded.PayloadHash != parsed.PayloadHash ||
		!loaded.RequirePath || loaded.Attempts != 0 {
		t.Fatalf("reloaded protected row changed: %+v", loaded)
	}

	// The ordinary sync selection, wrapping and attempt paths withhold it.
	rows := []*store.OutRecord{row}
	if got := a.pendingFor(b.cfg.NodeID, false); len(got) != 0 {
		t.Fatalf("pendingFor offered %d protected row(s)", len(got))
	}
	if got := a.pendingFor(b.cfg.NodeID, true); len(got) != 0 {
		t.Fatalf("first pendingFor offered %d protected row(s)", len(got))
	}
	if got := a.wrapForSend(rows); len(got) != 0 {
		t.Fatalf("wrapForSend wrapped %d protected row(s)", len(got))
	}
	if got := a.markAttempt(rows, pathPulledByPeer); len(got) != 0 {
		t.Fatalf("markAttempt offered %d protected row(s)", len(got))
	}
	after, _ := a.st.GetOut(p.MsgID)
	if after == nil || after.Attempts != 0 || after.State != envelope.Queued {
		t.Fatalf("ordinary attempt path changed a protected row: %+v", after)
	}

	// An ordinary accepted answer must not advance protected sender state.
	if err := a.applyAnswer(b.cfg.NodeID, store.Answer{MsgID: p.MsgID, Status: store.AnswerAccepted}); err != nil {
		t.Fatal(err)
	}
	after, _ = a.st.GetOut(p.MsgID)
	if after.State != envelope.Queued || after.AcceptedAt != "" || len(after.Receipts) != 0 {
		t.Fatalf("ordinary answer advanced a protected row: %+v", after)
	}
}

func TestEnqueueProtectedOutboxIdempotencyAndConflict(t *testing.T) {
	a, b, _ := relayPeers(t, false)
	requestID := ids.UUIDv7()
	p := preparedProtectedOutboxFixture(t, a, b, requestID, []byte("hello protected"))

	first, reused, err := a.enqueueProtectedOutbox(p)
	if err != nil || reused {
		t.Fatalf("first enqueue = (%+v, %v, %v)", first, reused, err)
	}
	again, reused, err := a.enqueueProtectedOutbox(p)
	if err != nil || !reused || again.MsgID != first.MsgID ||
		!bytes.Equal(again.Envelope, first.Envelope) {
		t.Fatalf("identical retry = (%+v, %v, %v)", again, reused, err)
	}
	if rows := a.st.ListOut(nil); len(rows) != 1 {
		t.Fatalf("identical retry left %d rows, want 1", len(rows))
	}

	conflict := preparedProtectedOutboxFixture(t, a, b, requestID, []byte("different protected body"))
	if _, _, err := a.enqueueProtectedOutbox(conflict); !errors.Is(err, errProtectedOutbox) {
		t.Fatalf("conflicting idempotency key error = %v", err)
	}
	// An ordinary send cannot reuse the protected operation's key either.
	_, err = postSend(t, a, fmt.Sprintf(`{"to":%q,"text":"ordinary","idempotency_key":%q}`, b.cfg.NodeID, requestID))
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeConflict {
		t.Fatalf("ordinary send reusing protected idempotency key: %v", err)
	}
	rows := a.st.ListOut(nil)
	if len(rows) != 1 || rows[0].MsgID != first.MsgID || !bytes.Equal(rows[0].Envelope, first.Envelope) ||
		rows[0].State != envelope.Queued {
		t.Fatalf("conflicting retry changed the outbox: %+v", rows)
	}
}

func TestEnqueueProtectedOutboxConflictsWithOrdinaryKey(t *testing.T) {
	a, b, _ := relayPeers(t, false)
	requestID := ids.UUIDv7()
	if _, err := postSend(t, a, fmt.Sprintf(`{"to":%q,"text":"ordinary","idempotency_key":%q}`, b.cfg.NodeID, requestID)); err != nil {
		t.Fatal(err)
	}
	p := preparedProtectedOutboxFixture(t, a, b, requestID, []byte("hello protected"))
	if _, _, err := a.enqueueProtectedOutbox(p); !errors.Is(err, errProtectedOutbox) {
		t.Fatalf("protected enqueue over ordinary idempotency key error = %v", err)
	}
	rows := a.st.ListOut(nil)
	if len(rows) != 1 || rows[0].Kind != envelope.KindText || rows[0].IdempotencyKey != requestID {
		t.Fatalf("ordinary-key conflict changed the outbox: %+v", rows)
	}
}

func TestEnqueueProtectedOutboxRefusesInvalidPrepared(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	p := preparedProtectedOutboxFixture(t, a, b, ids.UUIDv7(), []byte("hello protected"))

	var notProtected, digestMismatch delegationsender.Prepared
	notProtected = *p
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(p.Envelope, &doc); err != nil {
		t.Fatal(err)
	}
	doc["kind"] = json.RawMessage(`"msg.text"`)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	notProtected.Envelope = raw
	digestMismatch = *p
	digestMismatch.EnvelopeDigest = "sha256:" + strings.Repeat("0", 64)

	for name, tc := range map[string]struct {
		n *Node
		p *delegationsender.Prepared
	}{
		"nil":           {a.Node, nil},
		"empty":         {a.Node, &delegationsender.Prepared{}},
		"not protected": {a.Node, &notProtected},
		"wrong digest":  {a.Node, &digestMismatch},
		"wrong origin":  {b.Node, p},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := tc.n.enqueueProtectedOutbox(tc.p); !errors.Is(err, errProtectedOutbox) {
				t.Fatalf("error = %v, want protected outbox refusal", err)
			}
			if tc.n.st != nil && len(tc.n.st.ListOut(nil)) != 0 {
				t.Fatalf("refusal queued %d row(s)", len(tc.n.st.ListOut(nil)))
			}
		})
	}
}

func TestEnqueueProtectedOutboxWithheldFromSyncAndRelay(t *testing.T) {
	a, b, h := relayPeers(t, false)
	p := preparedProtectedOutboxFixture(t, a, b, ids.UUIDv7(), []byte("hello protected"))
	row, reused, err := a.enqueueProtectedOutbox(p)
	if err != nil || reused {
		t.Fatalf("enqueue = (%+v, %v, %v)", row, reused, err)
	}

	// Sync request selection and sync response wrapping withhold the row.
	if got := a.pendingFor(b.cfg.NodeID, false); len(got) != 0 {
		t.Fatalf("sync selection offered %d protected row(s)", len(got))
	}
	if got := a.wrapForSend([]*store.OutRecord{row}); len(got) != 0 {
		t.Fatalf("sync response wrapped %d protected row(s)", len(got))
	}

	// A transport failure does not perform an ordinary requeue transition.
	if err := a.st.UpdateOut(row.MsgID, func(r *store.OutRecord) error {
		r.SetState(envelope.InFlight, "test in flight")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	inFlight, _ := a.st.GetOut(row.MsgID)
	a.requeue([]*store.OutRecord{inFlight}, "transport error")
	after, _ := a.st.GetOut(row.MsgID)
	if after.State != envelope.InFlight {
		t.Fatalf("ordinary requeue changed protected row to %s", after.State)
	}

	// Relay deposit selects only ordinary rows and direct deposit refuses
	// protected envelopes outright.
	a.hubDepositWaiting(t.Context())
	if rows, err := h.hub.List(b.cfg.NodeID, time.Now()); err != nil || len(rows) != 0 {
		t.Fatalf("relay retained %d protected envelope(s): %v", len(rows), err)
	}
	after, _ = a.st.GetOut(row.MsgID)
	if !after.HubDeposited.IsZero() || !after.HubNext.IsZero() || after.HubGeneration != "" {
		t.Fatalf("relay marked protected row deposited: %+v", after)
	}
	if err := a.depositOne(t.Context(), p.Envelope); !errors.Is(err, envelope.ErrProtectedNotEnabled) {
		t.Fatalf("direct relay deposit error = %v", err)
	}
}

func mustTime(t *testing.T, raw string) time.Time {
	t.Helper()
	ts, err := ids.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}
