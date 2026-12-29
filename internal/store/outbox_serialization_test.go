package store

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
)

func sampleOrdinaryCollisionRow() (*OutRecord, map[string]json.RawMessage) {
	at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	raws := map[string]json.RawMessage{
		"envelope":    json.RawMessage("{\n  \"msg_id\": \"m-ordinary\",\n  \"note\": \"__a2a_outbox_raw_0__\"\n}"),
		"receipts[0]": json.RawMessage(`{"v":1,"msg_id":"m-ordinary","note":"__a2a_outbox_raw_1__"}`),
		"receipts[1]": json.RawMessage("{\n  \"v\": 1,\n  \"note\": \"__a2a_outbox_raw_0__\"\n}"),
		"evidence[0]": json.RawMessage(`{"v":1,"stage":"accepted","note":"__a2a_outbox_raw_2__"}`),
	}
	row := &OutRecord{
		MsgID: "m-ordinary", Peer: "r1", Kind: envelope.KindText,
		FromAgent: "__a2a_outbox_raw_0__", ToAgent: "__a2a_outbox_raw_1__",
		CorrelationID: "__a2a_outbox_raw_2__", IdempotencyKey: "__a2a_outbox_raw_0__",
		PayloadHash: "sha256:" + strings.Repeat("a", 64),
		BlobHashes:  []string{"__a2a_outbox_raw_1__"},
		ContentType: "text/plain; charset=utf-8", ContentTypeKnown: true,
		CreatedAt: "2026-12-28T12:00:01.000Z", Deadline: at.Add(time.Hour),
		State: envelope.Accepted, Attempts: 2, RetryCount: 1,
		FirstAttemptAt: "2026-12-28T12:00:02.000Z", LastAttemptAt: "2026-12-28T12:00:03.000Z",
		Path: "push", AcceptedAt: "2026-12-28T12:00:04.000Z", ProcessedAt: "2026-12-28T12:00:05.000Z",
		Outcome: "delivered", OutcomeAt: "2026-12-28T12:00:06.000Z",
		OutcomeDetail: "__a2a_outbox_raw_0__", Reason: "__a2a_outbox_raw_1__",
		RequirePath: true, HubDeposited: at.Add(-time.Hour), HubNext: at.Add(2 * time.Hour),
		HubGeneration: "__a2a_outbox_raw_2__",
		Receipts:      []json.RawMessage{raws["receipts[0]"], raws["receipts[1]"]},
		ReceiptStages: []string{envelope.StageAccepted, envelope.StageRejected},
		Evidence:      []json.RawMessage{raws["evidence[0]"]},
		History: []Transition{{
			At: "2026-12-28T12:00:04.000Z", State: string(envelope.Accepted),
			Why: "__a2a_outbox_raw_0__",
		}},
		Envelope: raws["envelope"],
	}
	return row, raws
}

func sampleProtectedCollisionRow() (*OutRecord, map[string]json.RawMessage) {
	row, raws := sampleOrdinaryCollisionRow()
	at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	raws["protected.credential"] = json.RawMessage("{\n  \"v\": 2,\n  \"type\": \"delegation.credential\",\n  \"note\": \"__a2a_outbox_raw_0__\",\n  \"id\": \"cred-1\"\n}")
	row.MsgID = "m-protected"
	row.Kind = envelope.KindProtected
	row.IdempotencyKey = "__a2a_outbox_raw_0__"
	row.Protected = &ProtectedBinding{
		Domain: "example.test", RuleID: "rule-send", Issuer: "__a2a_outbox_raw_0__",
		SubjectAgent: "agent-a", Operation: "send.text", MessageKind: "msg.text",
		RosterDigest: "sha256:" + strings.Repeat("b", 64), PolicySeq: 7,
		PolicyDigest:     "sha256:" + strings.Repeat("c", 64),
		EnvelopeDigest:   "sha256:" + strings.Repeat("d", 64),
		ActionDigest:     "sha256:" + strings.Repeat("f", 64),
		CredentialDigest: "sha256:" + strings.Repeat("e", 64),
		CredentialID:     "cred-1", ProofID: "__a2a_outbox_raw_1__",
		CredentialExpiry: at.Add(2 * time.Hour),
		CredentialRaw:    raws["protected.credential"],
	}
	return row, raws
}

func assertOutboxRoundTrip(t *testing.T, dir string, want *OutRecord, raws map[string]json.RawMessage) *OutRecord {
	t.Helper()
	path := filepath.Join(dir, "state", "outbox", want.MsgID+".json")
	fileBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded OutRecord
	if err := json.Unmarshal(fileBytes, &decoded); err != nil {
		t.Fatalf("stored row does not decode into OutRecord: %v", err)
	}
	got, ok := reopenedGet(t, dir, want.MsgID)
	if !ok {
		t.Fatal("row missing after restart")
	}
	wantJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wantJSON, gotJSON) {
		t.Fatalf("row changed on restart:\nwant %s\ngot  %s", wantJSON, gotJSON)
	}
	if !bytes.Equal(decoded.Receipts[0], want.Receipts[0]) || !bytes.Equal(decoded.Receipts[1], want.Receipts[1]) {
		t.Fatalf("decoded receipts changed raw bytes")
	}
	if !bytes.Equal(decoded.Evidence[0], want.Evidence[0]) {
		t.Fatalf("decoded evidence changed raw bytes")
	}
	if !sameJSON(decoded.Envelope, want.Envelope) {
		t.Fatalf("decoded envelope content changed")
	}
	for name, raw := range raws {
		if name == "envelope" {
			if !sameJSON(decoded.Envelope, raw) {
				t.Fatalf("stored file changed %s content", name)
			}
			continue
		}
		if !bytes.Contains(fileBytes, raw) {
			t.Fatalf("stored file changed %s raw bytes", name)
		}
	}
	if len(got.Receipts) != len(want.Receipts) || len(got.Evidence) != len(want.Evidence) {
		t.Fatalf("raw slices changed: receipts=%d evidence=%d", len(got.Receipts), len(got.Evidence))
	}
	for i := range want.Receipts {
		if !bytes.Equal(got.Receipts[i], want.Receipts[i]) {
			t.Fatalf("receipt %d raw bytes changed on restart", i)
		}
	}
	for i := range want.Evidence {
		if !bytes.Equal(got.Evidence[i], want.Evidence[i]) {
			t.Fatalf("evidence %d raw bytes changed on restart", i)
		}
	}
	if !sameJSON(got.Envelope, want.Envelope) {
		t.Fatalf("envelope content changed on restart")
	}
	if want.Protected != nil {
		if got.Protected == nil || !bytes.Equal(got.Protected.CredentialRaw, want.Protected.CredentialRaw) {
			t.Fatalf("protected credential raw bytes changed on restart")
		}
	}
	return got
}

func reopenedGet(t *testing.T, dir, id string) (*OutRecord, bool) {
	t.Helper()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st.GetOut(id)
}

func TestOutboxSerializationCollisionAndRestart(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) {
		dir := t.TempDir()
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		row, raws := sampleOrdinaryCollisionRow()
		if err := st.PutOut(row); err != nil {
			t.Fatal(err)
		}
		got := assertOutboxRoundTrip(t, dir, row, raws)
		if got.IdempotencyKey != "__a2a_outbox_raw_0__" {
			t.Fatalf("idempotency key = %q", got.IdempotencyKey)
		}
		if got.Reason != "__a2a_outbox_raw_1__" {
			t.Fatalf("reason = %q", got.Reason)
		}
	})
	t.Run("protected", func(t *testing.T) {
		dir := t.TempDir()
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		row, raws := sampleProtectedCollisionRow()
		if err := st.PutOut(row); err != nil {
			t.Fatal(err)
		}
		got := assertOutboxRoundTrip(t, dir, row, raws)
		if got.Protected == nil || got.Protected.ProofID != "__a2a_outbox_raw_1__" {
			t.Fatalf("protected fields changed: %+v", got.Protected)
		}
	})
}

func TestOutboxSerializationRejectsInvalidRawFields(t *testing.T) {
	base := func() *OutRecord {
		row, _ := sampleOrdinaryCollisionRow()
		return row
	}
	cases := []struct {
		name string
		edit func(*OutRecord)
	}{
		{"receipt array", func(r *OutRecord) { r.Receipts = []json.RawMessage{json.RawMessage(`[]`)} }},
		{"receipt string", func(r *OutRecord) { r.Receipts = []json.RawMessage{json.RawMessage(`"x"`)} }},
		{"receipt null", func(r *OutRecord) { r.Receipts = []json.RawMessage{json.RawMessage(`null`)} }},
		{"receipt malformed", func(r *OutRecord) { r.Receipts = []json.RawMessage{json.RawMessage(`{`)} }},
		{"receipt nil element", func(r *OutRecord) { r.Receipts = []json.RawMessage{nil} }},
		{"receipt vertical tab wrapper", func(r *OutRecord) { r.Receipts = []json.RawMessage{json.RawMessage("\x0b{}\x0b")} }},
		{"receipt surrounding spaces", func(r *OutRecord) { r.Receipts = []json.RawMessage{json.RawMessage(" {} ")} }},
		{"evidence surrounding newline", func(r *OutRecord) { r.Evidence = []json.RawMessage{json.RawMessage("\n{}\n")} }},
		{"receipt valid standalone but too deep when embedded", func(r *OutRecord) {
			r.Receipts = []json.RawMessage{json.RawMessage(`{"x":` + strings.Repeat("[", 9998) + strings.Repeat("]", 9998) + `}`)}
		}},
		{"evidence array", func(r *OutRecord) { r.Evidence = []json.RawMessage{json.RawMessage(`[1]`)} }},
		{"envelope malformed", func(r *OutRecord) { r.Envelope = json.RawMessage(`{"msg_id":`) }},
		{"credential string", func(r *OutRecord) {
			r.Protected = &ProtectedBinding{CredentialRaw: json.RawMessage(`"cred"`)}
		}},
		{"credential null", func(r *OutRecord) {
			r.Protected = &ProtectedBinding{CredentialRaw: json.RawMessage(`null`)}
		}},
		{"credential malformed", func(r *OutRecord) {
			r.Protected = &ProtectedBinding{CredentialRaw: json.RawMessage(`{"v":`)}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			row := base()
			row.MsgID = "invalid-" + tc.name
			tc.edit(row)
			if err := st.PutOut(row); err == nil {
				t.Fatal("PutOut accepted an invalid raw field")
			}
			if _, ok := st.GetOut(row.MsgID); ok {
				t.Fatal("invalid row is in the store")
			}
			if _, err := os.Stat(filepath.Join(dir, "state", "outbox", row.MsgID+".json")); err == nil {
				t.Fatal("invalid row was written to disk")
			}
		})
	}
}
