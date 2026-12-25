package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

const testProtectedSendContentType = "application/vnd.a2a.delegation.v1+json"

var testProtectedSendKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))

// testProtectedSendEnvelope builds a structurally valid protected outer
// envelope without a credential fixture. The sender-side selectors only check
// the outer shape and the row binding, so the payload needs no real ciphertext.
func testProtectedSendEnvelope(t *testing.T, from, to, msgID, idem, correlation string, created, deadline time.Time) json.RawMessage {
	t.Helper()
	p := &envelope.Payload{
		Enc: envelope.EncScheme, RcptKey: "test-rcpt-key", CT: "dGVzdA==", Size: 4,
		ContentType: testProtectedSendContentType,
	}
	e := &envelope.Envelope{
		V: envelope.Version, MsgID: msgID, From: from, FromAgent: "operator",
		To: to, ToAgent: "worker", Kind: envelope.KindProtected,
		CorrelationID: correlation, IdempotencyKey: idem,
		CreatedAt: ids.Format(created), Deadline: ids.Format(deadline),
		RosterSeq: 1, Payload: p, PayloadHash: envelope.PayloadHash([]byte("test")),
		KeyID: "test-key",
	}
	raw, err := envelope.Sign(e, testProtectedSendKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.ValidateProtectedOuter(raw); err != nil {
		t.Fatalf("synthetic protected envelope: %v", err)
	}
	return raw
}

func testProtectedSendRow(t *testing.T, from, to, msgID, idem, correlation string, deadline time.Time) *store.OutRecord {
	t.Helper()
	if idem == "" {
		idem = ids.UUIDv7()
	}
	created := time.Now().UTC().Truncate(time.Millisecond)
	raw := testProtectedSendEnvelope(t, from, to, msgID, idem, correlation, created, deadline)
	e, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	row := &store.OutRecord{
		MsgID: msgID, Peer: to, Kind: envelope.KindProtected,
		FromAgent: e.FromAgent, ToAgent: e.ToAgent,
		CorrelationID: e.CorrelationID, IdempotencyKey: idem,
		PayloadHash: e.PayloadHash, ContentType: e.Payload.ContentType, ContentTypeKnown: true,
		CreatedAt: e.CreatedAt, Deadline: wallClock(deadline),
		RequirePath: true, Envelope: raw,
	}
	row.SetState(envelope.Queued, "test protected send queued")
	return row
}

func putOutRow(t *testing.T, n *Node, row *store.OutRecord) {
	t.Helper()
	if err := n.st.PutOut(row); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedPendingForRealEnqueuedRow(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	p := preparedProtectedOutboxFixture(t, a, b, ids.UUIDv7(), []byte("hello protected"))
	row, reused, err := a.enqueueProtectedOutbox(p)
	if err != nil || reused {
		t.Fatalf("enqueue = (%+v, %v, %v)", row, reused, err)
	}
	for _, first := range []bool{false, true} {
		got := a.protectedPendingFor(b.cfg.NodeID, first)
		if len(got) != 1 {
			t.Fatalf("first=%t: got %d row(s), want 1", first, len(got))
		}
		if got[0].MsgID != p.MsgID {
			t.Fatalf("first=%t: msg id = %s, want %s", first, got[0].MsgID, p.MsgID)
		}
		if !bytes.Equal(got[0].Envelope, row.Envelope) || !bytes.Equal(got[0].Envelope, p.Envelope) {
			t.Fatalf("first=%t: selected envelope bytes differ from the stored bytes", first)
		}
	}
	got := a.protectedPendingFor(b.cfg.NodeID, false)
	if len(got) != 1 || !validProtectedRow(got[0]) {
		t.Fatalf("selected row is not a valid protected row: %+v", got)
	}
}

func TestProtectedPendingForExclusions(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	future := now.Add(time.Hour)
	past := now.Add(-time.Minute)

	included := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", future)
	putOutRow(t, a.Node, included)

	ordinaryID := ids.UUIDv7()
	ordinary := &store.OutRecord{
		MsgID: ordinaryID, Peer: b.cfg.NodeID, Kind: envelope.KindText,
		IdempotencyKey: ids.UUIDv7(), Deadline: wallClock(future),
		Envelope: fixtureEnvelope("a", b.cfg.NodeID, ordinaryID, envelope.KindText),
	}
	ordinary.SetState(envelope.Queued, "test ordinary queued")
	putOutRow(t, a.Node, ordinary)

	receiptID := ids.UUIDv7()
	receipt := &store.OutRecord{
		MsgID: receiptID, Peer: b.cfg.NodeID, Kind: envelope.KindReceipt,
		IsReceipt: true, ReceiptFor: ordinaryID, Deadline: wallClock(future),
		Envelope: fixtureEnvelope("a", b.cfg.NodeID, receiptID, envelope.KindReceipt),
	}
	receipt.SetState(envelope.Queued, "test receipt queued")
	putOutRow(t, a.Node, receipt)

	otherPeer := testProtectedSendRow(t, "a", "c", ids.UUIDv7(), "", "", future)
	putOutRow(t, a.Node, otherPeer)

	expired := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", past)
	putOutRow(t, a.Node, expired)

	accepted := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", future)
	accepted.SetState(envelope.Accepted, "test accepted")
	putOutRow(t, a.Node, accepted)

	backedOff := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", future)
	backedOff.NextAttempt = now.Add(time.Hour)
	putOutRow(t, a.Node, backedOff)

	wrongKind := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", future)
	wrongKind.Kind = envelope.KindText
	putOutRow(t, a.Node, wrongKind)

	missingIdem := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", future)
	missingIdem.IdempotencyKey = ""
	putOutRow(t, a.Node, missingIdem)

	msgIDMismatch := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", future)
	msgIDMismatch.Envelope = testProtectedSendEnvelope(t, "a", b.cfg.NodeID, ids.UUIDv7(),
		msgIDMismatch.IdempotencyKey, "", now, future)
	putOutRow(t, a.Node, msgIDMismatch)

	for _, first := range []bool{false, true} {
		got := a.protectedPendingFor(b.cfg.NodeID, first)
		if len(got) != 1 || got[0].MsgID != included.MsgID {
			idsOut := make([]string, 0, len(got))
			for _, o := range got {
				idsOut = append(idsOut, o.MsgID)
			}
			t.Fatalf("first=%t: selected %v, want only %s", first, idsOut, included.MsgID)
		}
		if !bytes.Equal(got[0].Envelope, included.Envelope) {
			t.Fatalf("first=%t: selected envelope bytes changed", first)
		}
	}
}

func TestProtectedPendingValidRowRule(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	deadline := now.Add(time.Hour)
	msgID, idem := ids.UUIDv7(), ids.UUIDv7()
	base := testProtectedSendRow(t, "a", b.cfg.NodeID, msgID, idem, "", deadline)
	mutate := func(fn func(*store.OutRecord)) *store.OutRecord {
		r := *base
		fn(&r)
		return &r
	}
	ordinaryEnv := fixtureEnvelope("a", b.cfg.NodeID, msgID, envelope.KindText)
	otherEnvelope := testProtectedSendEnvelope(t, "a", b.cfg.NodeID, ids.UUIDv7(), idem, "", now, deadline)
	cases := []struct {
		name string
		row  *store.OutRecord
		want bool
	}{
		{"valid", base, true},
		{"nil", nil, false},
		{"ordinary kind", mutate(func(r *store.OutRecord) { r.Kind = envelope.KindText }), false},
		{"receipt flag", mutate(func(r *store.OutRecord) { r.IsReceipt = true }), false},
		{"missing idempotency key", mutate(func(r *store.OutRecord) { r.IdempotencyKey = "" }), false},
		{"malformed envelope", mutate(func(r *store.OutRecord) { r.Envelope = json.RawMessage(`{}`) }), false},
		{"ordinary envelope behind protected label", mutate(func(r *store.OutRecord) { r.Envelope = ordinaryEnv }), false},
		{"message id mismatch", mutate(func(r *store.OutRecord) { r.Envelope = otherEnvelope }), false},
		{"peer mismatch", mutate(func(r *store.OutRecord) { r.Peer = "c" }), false},
		{"from agent mismatch", mutate(func(r *store.OutRecord) { r.FromAgent = "other" }), false},
		{"to agent mismatch", mutate(func(r *store.OutRecord) { r.ToAgent = "other" }), false},
		{"idempotency key mismatch", mutate(func(r *store.OutRecord) { r.IdempotencyKey = ids.UUIDv7() }), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validProtectedRow(tc.row); got != tc.want {
				t.Fatalf("validProtectedRow = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestProtectedPendingBatchLimits(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	deadline := now.Add(time.Hour)
	total := exchange.BatchMaxEnvelopes + 4
	msgIDs := make([]string, total)
	for i := range msgIDs {
		msgIDs[i] = ids.UUIDv7()
	}
	sort.Strings(msgIDs)
	for _, msgID := range msgIDs {
		putOutRow(t, a.Node, testProtectedSendRow(t, "a", b.cfg.NodeID, msgID, "", "", deadline))
	}

	first := a.protectedPendingFor(b.cfg.NodeID, true)
	if len(first) != exchange.FirstSyncMaxEnvelopes {
		t.Fatalf("first batch has %d rows, want %d", len(first), exchange.FirstSyncMaxEnvelopes)
	}
	for i, o := range first {
		if o.MsgID != msgIDs[i] {
			t.Fatalf("first batch row %d is %s, want %s", i, o.MsgID, msgIDs[i])
		}
	}

	all := a.protectedPendingFor(b.cfg.NodeID, false)
	if len(all) != exchange.BatchMaxEnvelopes {
		t.Fatalf("steady-state batch has %d rows, want %d", len(all), exchange.BatchMaxEnvelopes)
	}
	for i, o := range all {
		if o.MsgID != msgIDs[i] {
			t.Fatalf("steady-state batch row %d is %s, want %s", i, o.MsgID, msgIDs[i])
		}
	}
}

func TestProtectedPendingEnforcesByteBudget(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	deadline := now.Add(time.Hour)
	// Each padded row is about 380 KB. Two fit under FirstSyncMaxBytes (1 MiB),
	// the third does not; the fourth is tiny but comes after the break.
	pad := strings.Repeat("p", 380_000)
	msgIDs := []string{ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7()}
	sort.Strings(msgIDs)
	rows := make([]*store.OutRecord, len(msgIDs))
	for i, msgID := range msgIDs {
		correlation := ""
		if i < 3 {
			correlation = pad
		}
		rows[i] = testProtectedSendRow(t, "a", b.cfg.NodeID, msgID, "", correlation, deadline)
		putOutRow(t, a.Node, rows[i])
	}
	twoRows := len(rows[0].Envelope) + len(rows[1].Envelope)
	threeRows := twoRows + len(rows[2].Envelope)
	if twoRows > exchange.FirstSyncMaxBytes || threeRows <= exchange.FirstSyncMaxBytes {
		t.Fatalf("fixture sizes do not straddle the byte budget: two=%d three=%d budget=%d",
			twoRows, threeRows, exchange.FirstSyncMaxBytes)
	}

	got := a.protectedPendingFor(b.cfg.NodeID, true)
	if len(got) != 2 {
		t.Fatalf("byte-limited batch has %d rows, want 2", len(got))
	}
	for i, o := range got {
		if o.MsgID != msgIDs[i] {
			t.Fatalf("byte-limited batch row %d is %s, want %s", i, o.MsgID, msgIDs[i])
		}
	}
}

func TestProtectedWrapForSend(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	deadline := now.Add(time.Hour)

	valid := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", deadline)
	valid.Attempts = 2
	putOutRow(t, a.Node, valid)

	accepted := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", deadline)
	accepted.SetState(envelope.Accepted, "test accepted")
	putOutRow(t, a.Node, accepted)

	ordinaryID := ids.UUIDv7()
	ordinary := &store.OutRecord{
		MsgID: ordinaryID, Peer: b.cfg.NodeID, Kind: envelope.KindText,
		IdempotencyKey: ids.UUIDv7(), Deadline: wallClock(deadline),
		Envelope: fixtureEnvelope("a", b.cfg.NodeID, ordinaryID, envelope.KindText),
	}
	ordinary.SetState(envelope.Queued, "test ordinary queued")
	putOutRow(t, a.Node, ordinary)

	receiptID := ids.UUIDv7()
	receipt := &store.OutRecord{
		MsgID: receiptID, Peer: b.cfg.NodeID, Kind: envelope.KindReceipt,
		IsReceipt: true, ReceiptFor: ordinaryID, Deadline: wallClock(deadline),
		Envelope: fixtureEnvelope("a", b.cfg.NodeID, receiptID, envelope.KindReceipt),
	}
	receipt.SetState(envelope.Queued, "test receipt queued")
	putOutRow(t, a.Node, receipt)

	invalid := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", deadline)
	invalid.MsgID = ids.UUIDv7()
	putOutRow(t, a.Node, invalid)

	beforeValid, _ := a.st.GetOut(valid.MsgID)
	beforeAccepted, _ := a.st.GetOut(accepted.MsgID)
	beforeOrdinary, _ := a.st.GetOut(ordinary.MsgID)

	recs := []*store.OutRecord{valid, accepted, ordinary, receipt, invalid, nil}
	wraps := a.protectedWrapForSend(recs)
	if len(wraps) != 1 {
		t.Fatalf("wrapped %d record(s), want 1", len(wraps))
	}
	w := wraps[0]
	if w.Attempt != valid.Attempts+1 {
		t.Fatalf("attempt = %d, want %d", w.Attempt, valid.Attempts+1)
	}
	if w.SentAt == "" {
		t.Fatal("sent_at is empty")
	}
	if _, err := ids.Parse(w.SentAt); err != nil {
		t.Fatalf("sent_at is not a timestamp: %v", err)
	}
	if !bytes.Equal(w.Envelope, valid.Envelope) {
		t.Fatal("wrapper envelope bytes differ from the stored row")
	}

	afterValid, _ := a.st.GetOut(valid.MsgID)
	afterAccepted, _ := a.st.GetOut(accepted.MsgID)
	afterOrdinary, _ := a.st.GetOut(ordinary.MsgID)
	if !reflect.DeepEqual(beforeValid, afterValid) || !reflect.DeepEqual(beforeAccepted, afterAccepted) ||
		!reflect.DeepEqual(beforeOrdinary, afterOrdinary) {
		t.Fatal("protectedWrapForSend mutated stored rows")
	}

	if got := a.protectedWrapForSend(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil input returned %#v, want empty non-nil slice", got)
	}
	if got := a.protectedWrapForSend([]*store.OutRecord{}); got == nil || len(got) != 0 {
		t.Fatalf("empty input returned %#v, want empty non-nil slice", got)
	}
}

func TestProtectedWrapRegressionOrdinarySyncWithholds(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	p := preparedProtectedOutboxFixture(t, a, b, ids.UUIDv7(), []byte("hello protected"))
	row, reused, err := a.enqueueProtectedOutbox(p)
	if err != nil || reused {
		t.Fatalf("enqueue = (%+v, %v, %v)", row, reused, err)
	}
	if got := a.pendingFor(b.cfg.NodeID, false); len(got) != 0 {
		t.Fatalf("pendingFor offered %d protected row(s)", len(got))
	}
	if got := a.pendingFor(b.cfg.NodeID, true); len(got) != 0 {
		t.Fatalf("first pendingFor offered %d protected row(s)", len(got))
	}
	if got := a.wrapForSend([]*store.OutRecord{row}); len(got) != 0 {
		t.Fatalf("wrapForSend wrapped %d protected row(s)", len(got))
	}
	if got := a.protectedPendingFor(b.cfg.NodeID, false); len(got) != 1 || got[0].MsgID != p.MsgID {
		t.Fatalf("protected selector did not find the enqueued row: %+v", got)
	}
}

func TestProtectedPendingAndWrapNilSafety(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	row := testProtectedSendRow(t, "a", b.cfg.NodeID, ids.UUIDv7(), "", "", now.Add(time.Hour))

	var nilNode *Node
	if got := nilNode.protectedPendingFor(b.cfg.NodeID, false); got != nil {
		t.Fatalf("nil node returned %d row(s)", len(got))
	}
	if got := nilNode.protectedPendingFor(b.cfg.NodeID, true); got != nil {
		t.Fatalf("nil node returned %d row(s)", len(got))
	}
	if got := nilNode.protectedWrapForSend(nil); len(got) != 0 {
		t.Fatalf("nil node wrapped %d record(s)", len(got))
	}
	if got := nilNode.protectedWrapForSend([]*store.OutRecord{row}); len(got) != 0 {
		t.Fatalf("nil node wrapped %d record(s)", len(got))
	}

	guards := []struct {
		name   string
		n      *Node
		peerID string
	}{
		{"nil node", nil, b.cfg.NodeID},
		{"empty node", &Node{}, b.cfg.NodeID},
		{"nil config", &Node{st: a.st}, b.cfg.NodeID},
		{"nil store", &Node{cfg: &config.Config{NodeID: "a"}}, b.cfg.NodeID},
		{"empty peer", a.Node, ""},
		{"self peer", a.Node, a.cfg.NodeID},
	}
	for _, tc := range guards {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.n.protectedPendingFor(tc.peerID, false); got != nil {
				t.Fatalf("returned %d row(s), want nil", len(got))
			}
			if got := tc.n.protectedPendingFor(tc.peerID, true); got != nil {
				t.Fatalf("returned %d row(s), want nil", len(got))
			}
		})
	}
}
