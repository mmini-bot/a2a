package daemon

// Regression tests for the claim surface used by the resident responder.
// These exercise the HTTP handlers, not just the helper types.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

func claimTestNode(t *testing.T) (*reachNode, string) {
	t.Helper()
	_, b := batch5Cluster(t)
	tokensFor(t, b.dataDir, "responder")
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	tok := readTokenFile(t, b.dataDir+"/run/agents/responder.token")
	return b, tok
}

func claimTestMessage(t *testing.T, b *reachNode, id string) {
	t.Helper()
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope("a", "b", id, envelope.KindText),
			ToAgent: "responder", State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
}

func claimTestPost(t *testing.T, b *reachNode, tok, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	switch path {
	case "/local/v1/ack":
		b.local(b.apiAck)(rec, req)
	case "/local/v1/complete":
		b.local(b.apiComplete)(rec, req)
	default:
		t.Fatalf("unexpected path %s", path)
	}
	return rec
}

func claimTestCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Code string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Code
}

func TestClaimOnlyWithoutClaimDoesNotTake(t *testing.T) {
	b, tok := claimTestNode(t)
	claimTestMessage(t, b, "m-claim-only")
	rec := claimTestPost(t, b, tok, "/local/v1/ack", `{"msg_id":"m-claim-only","claim_only":true}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("claim-only without claim: HTTP %d (%s), want 404", rec.Code, rec.Body.String())
	}
	row, _ := b.st.FindIn("m-claim-only")
	if row == nil || row.State != envelope.RxAvailable || row.TakenBy != "" {
		t.Fatalf("claim-only took the row: %+v", row)
	}
}

func TestClaimOnlyOnAvailableDoesNotTake(t *testing.T) {
	b, tok := claimTestNode(t)
	claimTestMessage(t, b, "m-claim-available")
	claim := "00000000-0000-4000-a000-000000000011"
	rec := claimTestPost(t, b, tok, "/local/v1/ack", `{"msg_id":"m-claim-available","claim_id":"`+claim+`","claim_only":true}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("claim-only on AVAILABLE: HTTP %d (%s), want 404", rec.Code, rec.Body.String())
	}
	row, _ := b.st.FindIn("m-claim-available")
	if row == nil || row.State != envelope.RxAvailable {
		t.Fatalf("claim-only on AVAILABLE took it: %+v", row)
	}
}

func TestClaimedCompleteAcceptsLegacyTakenRow(t *testing.T) {
	b, tok := claimTestNode(t)
	id := "m-legacy-taken"
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope("a", "b", id, envelope.KindText),
			ToAgent: "responder", State: envelope.RxTaken, TakenAt: "2026-01-01T00:00:00Z",
			TakenBy: "responder", Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	claim := "00000000-0000-4000-a000-000000000012"
	rec := claimTestPost(t, b, tok, "/local/v1/complete", `{"msg_id":"`+id+`","outcome":"done","claim_id":"`+claim+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy claimed complete: HTTP %d (%s), want 200", rec.Code, rec.Body.String())
	}
	row, _ := b.st.FindIn(id)
	if row == nil || row.State != envelope.RxCompleted {
		t.Fatalf("legacy row not completed: %+v", row)
	}
}

func TestClaimedCompleteRefusesForeignLegacyRow(t *testing.T) {
	b, tok := claimTestNode(t)
	id := "m-foreign-taken"
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope("a", "b", id, envelope.KindText),
			ToAgent: "responder", State: envelope.RxTaken, TakenAt: "2026-01-01T00:00:00Z",
			TakenBy: "other-agent", Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	rec := claimTestPost(t, b, tok, "/local/v1/complete", `{"msg_id":"`+id+`","outcome":"done","claim_id":"00000000-0000-4000-a000-000000000013"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("foreign legacy complete: HTTP %d (%s), want 409", rec.Code, rec.Body.String())
	}
}

func TestIdemStatusFailsClosedOnUnboundEnvelope(t *testing.T) {
	b, _ := claimTestNode(t)
	opTok := readTokenFile(t, b.dataDir+"/run/api.token")
	for _, tc := range []struct {
		name string
		env  string
		want int
	}{
		{"no reply binding", `{"msg_id":"out-no-reply"}`, 404},
		{"valid binding", `{"msg_id":"out-valid-binding","from":"b","to":"a","kind":"msg.text","in_reply_to":"m-asked"}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := "idem-" + strings.ReplaceAll(tc.name, " ", "-")
			msgID := "out-" + strings.ReplaceAll(tc.name, " ", "-")
			if err := b.st.PutOut(&store.OutRecord{MsgID: msgID, Peer: "a",
				Kind: envelope.KindText, FromAgent: "operator", IdempotencyKey: key,
				Envelope: []byte(tc.env), State: envelope.Accepted,
				CreatedAt: "2026-01-01T00:00:00Z", Deadline: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/local/v1/status?idem="+key, nil)
			req.Header.Set("Authorization", "Bearer "+opTok)
			rec := httptest.NewRecorder()
			b.local(b.apiStatus)(rec, req)
			var got struct {
				Status  int    `json:"status"`
				ReplyTo string `json:"reply_to"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &got)
			if got.Status != tc.want {
				t.Fatalf("status %s = %d (%s), want %d", tc.name, got.Status, rec.Body.String(), tc.want)
			}
			if tc.want == 200 && got.ReplyTo != "m-asked" {
				t.Fatalf("valid binding reply_to = %q", got.ReplyTo)
			}
		})
	}
}
