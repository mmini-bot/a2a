package daemon

// ARCH-341 gap 4, both halves.
//
// 4a TestStatusIdemIsScopedToTheBearer: the one live status surface,
// GET /local/v1/status (apiStatus), resolves an idempotency key only for the
// principal that sent it - a foreign key is "missing", not "forbidden", so the
// surface is not an existence oracle. A non-operator sees only the rows it
// sent; the legacy operator may read any row. There is no second status
// handler: localapi.ResponderStatus was never routed and has been removed
// (ARCH-341 O1), so its handler-only rows (human 403, both/neither 400) are
// not part of the live contract.
//
// 4b TestMalformedEnvelopeCorpus: every malformed class the design names is
// refused at its stated stage, writes no readable row, queues no receipt and
// leaves msgs_rx alone.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/store"
)

// totalReceiptRows counts every queued receipt, whichever message it names.
func totalReceiptRows(n *wireNode) int {
	count := 0
	for range n.st.ListOut(func(o *store.OutRecord) bool { return o.IsReceipt }) {
		count++
	}
	return count
}

func putIdemRow(t *testing.T, n *reachNode, msgID, fromAgent, key string) {
	t.Helper()
	if err := n.st.PutOut(&store.OutRecord{MsgID: msgID, Peer: "a", Kind: envelope.KindText,
		FromAgent: fromAgent, IdempotencyKey: key, State: envelope.Accepted,
		Envelope:  []byte(`{"from":"b","to":"a","kind":"msg.text","msg_id":"` + msgID + `","in_reply_to":"in-` + msgID + `"}`),
		CreatedAt: "2026-01-01T00:00:00Z", Deadline: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
}

func TestStatusIdemIsScopedToTheBearer(t *testing.T) {
	_, b := batch5Cluster(t)
	alpha := mintFor(t, b, agenttok.Scope{Kind: agenttok.KindAgent, ID: b.cfg.NodeID + "/alpha"})
	human := mintFor(t, b, agenttok.Scope{Kind: agenttok.KindHuman, ID: "mark"})
	opTok := readTokenFile(t, b.dataDir+"/run/api.token")

	putIdemRow(t, b, "out-op", agenttok.OperatorAgent, "key-op")
	putIdemRow(t, b, "out-alpha", "alpha", "key-alpha")
	putIdemRow(t, b, "out-beta", "beta", "key-beta")
	// A human principal's own answer: the live surface admits it (as
	// implemented), unlike the removed handler's kind gate.
	putIdemRow(t, b, "out-mark", "mark", "key-mark")

	// The CLI and the responder resolve these keys with GET /local/v1/status;
	// it is the only status surface (ARCH-341 O1).
	localCall := func(tok, key string) (int, []byte) {
		req := httptest.NewRequest(http.MethodGet, "/local/v1/status?idem="+key, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		b.local(b.apiStatus)(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	for _, tc := range []struct {
		name, token, key string
		want             int
		msgID, replyTo   string
	}{
		{"operator-own", opTok, "key-op", 200, "out-op", "in-out-op"},
		{"agent-own", alpha, "key-alpha", 200, "out-alpha", "in-out-alpha"},
		{"agent-foreign", alpha, "key-beta", 404, "", ""},
		{"unknown", opTok, "key-unknown", 404, "", ""},
		{"human-own", human, "key-mark", 200, "out-mark", "in-out-mark"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, raw := localCall(tc.token, tc.key)
			if code != http.StatusOK {
				t.Fatalf("local status %s: HTTP %d (%s)", tc.name, code, raw)
			}
			var got localapi.IdemStatus
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want {
				t.Fatalf("local status %s = %d (%s), want %d", tc.name, got.Status, raw, tc.want)
			}
			// found() depends on these two fields: without reply_to the
			// responder cannot prove the row answers this message.
			if got.MsgID != tc.msgID || got.ReplyTo != tc.replyTo {
				t.Fatalf("local status %s = msg_id %q reply_to %q, want %q %q",
					tc.name, got.MsgID, got.ReplyTo, tc.msgID, tc.replyTo)
			}
		})
	}

	t.Run("no-existence-oracle", func(t *testing.T) {
		fc, foreign := localCall(alpha, "key-beta")
		uc, unknown := localCall(alpha, "key-nobody-sent")
		if fc != http.StatusOK || uc != http.StatusOK {
			t.Fatalf("local status answered HTTP %d and %d, want 200 both", fc, uc)
		}
		var f, u localapi.IdemStatus
		if err := json.Unmarshal(foreign, &f); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(unknown, &u); err != nil {
			t.Fatal(err)
		}
		if f.Status != http.StatusNotFound || u.Status != http.StatusNotFound {
			t.Fatalf("local status: foreign %d, unknown %d, want 404 both", f.Status, u.Status)
		}
		if !bytes.Equal(foreign, unknown) {
			t.Fatalf("foreign key answers %s, unknown answers %s", foreign, unknown)
		}
	})
}

// fakeSignedPlain builds and signs one envelope with an arbitrary plaintext, so
// the corpus can include a payload that is over the inline limit.
func fakeSignedPlain(t *testing.T, from, to *wireNode, fromAgent string, key ed25519.PrivateKey, plain []byte) []byte {
	t.Helper()
	target, ok := from.rosterNode(to.cfg.NodeID)
	if !ok {
		t.Fatalf("%s is not in %s's roster", to.cfg.NodeID, from.cfg.NodeID)
	}
	encPub, err := identity.ParseEncKey(target.EncKey)
	if err != nil {
		t.Fatal(err)
	}
	p, err := envelope.Seal(plain, "text/plain; charset=utf-8", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	e := envelope.Envelope{V: envelope.Version, MsgID: ids.UUIDv7(), From: from.cfg.NodeID, FromAgent: fromAgent,
		To: to.cfg.NodeID, Kind: envelope.KindText, CreatedAt: ids.Now(),
		Deadline: ids.Format(time.Now().Add(time.Hour)), RosterSeq: from.rs.Seq(),
		Payload: p, PayloadHash: envelope.PayloadHash(plain)}
	e.KeyID = identity.Fingerprint(key.Public().(ed25519.PublicKey))
	raw, err := envelope.Sign(&e, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// countNonRejectedRows counts every stored inbound row that is not a refusal,
// including rows an inbox projection would hide (wrong recipient, stale, not
// AVAILABLE). It reads the store unfiltered: a refusal that merely hides a row
// instead of rejecting it still fails this.
func countNonRejectedRows(n *wireNode) int {
	count := 0
	for _, r := range n.st.ListIn(func(*store.InRecord) bool { return true }) {
		if !r.Rejected {
			count++
		}
	}
	return count
}

func TestMalformedEnvelopeCorpus(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	valid := fakeSignedPlain(t, a, b, "", a.keys.Sign, []byte("a valid body"))
	e, err := envelope.Parse(valid)
	if err != nil {
		t.Fatalf("the reference envelope does not parse: %v", err)
	}
	msgLine := `"msg_id":"` + e.MsgID + `"`
	text := string(valid)
	withDuplicateMember := strings.Replace(text, msgLine, msgLine+","+msgLine, 1)
	withUnknownMember := strings.Replace(text, "{", `{"note":"x",`, 1)
	withWrongMsgIDType := strings.Replace(text, msgLine, `"msg_id":7`, 1)
	sigAt := strings.Index(text, `"sig":"`)
	invalidSig := text
	if sigAt >= 0 {
		end := strings.Index(text[sigAt+len(`"sig":"`):], `"`)
		invalidSig = text[:sigAt] + `"sig":"!!!not-base64!!!"` + text[sigAt+len(`"sig":"`)+end+1:]
	}

	oversized := fakeSignedPlain(t, a, b, "", a.keys.Sign, make([]byte, envelope.MaxInlinePayload+1))
	if _, err := envelope.Parse(oversized); err != nil {
		// The fixture must be structurally sound: if it were refused because
		// the mutation broke the JSON, the size row would prove nothing.
		t.Fatalf("the oversized fixture does not parse: %v", err)
	}
	validSize := len(text)

	fixtures := []struct {
		name    string
		stage   string
		raw     []byte
		reasons []string
	}{
		{"truncated", "decode", []byte(text[:len(text)/2]), []string{"malformed_envelope"}},
		{"duplicate-member", "decode", []byte(withDuplicateMember), []string{"malformed_envelope"}},
		{"unknown-member", "decode", []byte(withUnknownMember), []string{"malformed_envelope"}},
		{"wrong-msg_id-type", "decode", []byte(withWrongMsgIDType), []string{"malformed_envelope"}},
		{"empty", "decode", []byte{}, []string{"malformed_envelope"}},
		{"trailing-bytes", "decode", []byte(text + " x"), []string{"malformed_envelope"}},
		{"invalid-base64-sig", "signature", []byte(invalidSig), []string{"bad_signature"}},
		{"oversized-body", "size", oversized, []string{"malformed_envelope", "payload_too_large", "oversized_body"}},
	}
	if len(oversized) <= validSize {
		t.Fatalf("the oversized fixture is %d bytes, not larger than the valid %d", len(oversized), validSize)
	}

	// The positive control: the builder and the ingress path accept a
	// normal-sized envelope. Without it, the corpus could pass because every
	// fixture is broken for a reason unrelated to the class it names. It gets
	// its own message id: a redelivery of an accepted id is answered from the
	// dedupe row without re-validating the signature, which would mask the
	// corpus rows.
	controlRaw := fakeSignedPlain(t, a, b, "", a.keys.Sign, []byte("a valid control body"))
	beforeVisible := len(b.st.ListIn(opview.InboxFilter("", true, time.Now())))
	beforeRx := peerMsgsRx(b, a.cfg.NodeID)
	control := b.acceptInbound(a.cfg.NodeID, envelope.Wrapper{Attempt: 1, Envelope: controlRaw}, pathPushedByPeer)
	if control.Status != store.AnswerAccepted {
		t.Fatalf("positive control: valid envelope answered %q %q, want accepted", control.Status, control.Reason)
	}
	if got := len(b.st.ListIn(opview.InboxFilter("", true, time.Now()))); got != beforeVisible+1 {
		t.Fatalf("positive control left %d readable rows, want %d", got, beforeVisible+1)
	}
	if got := peerMsgsRx(b, a.cfg.NodeID); got != beforeRx+1 {
		t.Fatalf("positive control moved msgs_rx to %d, want %d", got, beforeRx+1)
	}

	// The boundary control: exactly MaxInlinePayload is still accepted, so a
	// refusal of the +1 fixture is the payload cap, not the HTTP body limit
	// (32 MiB) and not a decode accident in the fixture.
	atLimit := fakeSignedPlain(t, a, b, "", a.keys.Sign, make([]byte, envelope.MaxInlinePayload))
	if ans := b.acceptInbound(a.cfg.NodeID, envelope.Wrapper{Attempt: 1, Envelope: atLimit}, pathPushedByPeer); ans.Status != store.AnswerAccepted {
		t.Fatalf("at-limit payload (%d bytes) answered %q %q, want accepted",
			envelope.MaxInlinePayload, ans.Status, ans.Reason)
	}

	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			beforeVisible := len(b.st.ListIn(opview.InboxFilter("", true, time.Now())))
			beforeReadable := countNonRejectedRows(b)
			beforeRx := peerMsgsRx(b, a.cfg.NodeID)
			beforeReceipts := totalReceiptRows(b)

			ans := b.acceptInbound(a.cfg.NodeID, envelope.Wrapper{Attempt: 1, Envelope: f.raw}, pathPushedByPeer)

			if ans.Status != store.AnswerRejected {
				t.Fatalf("%s (%s stage): answer %q reason %q, want rejected", f.name, f.stage, ans.Status, ans.Reason)
			}
			okReason := false
			for _, want := range f.reasons {
				okReason = okReason || ans.Reason == want
			}
			if !okReason {
				t.Fatalf("%s (%s stage): reason %q, want one of %v", f.name, f.stage, ans.Reason, f.reasons)
			}
			if got := len(b.st.ListIn(opview.InboxFilter("", true, time.Now()))); got != beforeVisible {
				t.Fatalf("%s left %d readable rows, want %d (none new)", f.name, got, beforeVisible)
			}
			if got := countNonRejectedRows(b); got != beforeReadable {
				t.Fatalf("%s left %d stored, non-rejected rows, want %d: a refusal may not hide a row instead of rejecting it",
					f.name, got, beforeReadable)
			}
			if id := ans.MsgID; id != "" {
				if row, ok := b.st.FindIn(id); ok && !row.Rejected {
					t.Fatalf("%s stored an unreadable, non-rejected row: %+v", f.name, row)
				}
			}
			// Count the whole receipt queue, not only the rows under the id the
			// answer named: a refusal can omit an id, and a bug could queue a
			// receipt under another one.
			if got := totalReceiptRows(b); got != beforeReceipts {
				t.Fatalf("%s queued %d receipts, want %d (none new)", f.name, got-beforeReceipts, 0)
			}
			if got := peerMsgsRx(b, a.cfg.NodeID); got != beforeRx {
				t.Fatalf("%s moved msgs_rx from %d to %d", f.name, beforeRx, got)
			}
		})
	}
}

// D3 pinned exactly at the boundary: one byte over `envelope.MaxInlinePayload`
// is refused with `payload_too_large`, exactly the limit is accepted, and the
// refusal is the payload cap rather than the HTTP body limit or a decode
// accident. The corpus above builds its oversized fixture at `limit+1` too, but
// it accepts a set of reasons; this test names the one it must be.
func TestInlinePayloadOverLimitByOneIsRefused(t *testing.T) {
	a, b, _, _ := newWirePair(t)

	// Build the pair from one plaintext size to the next, so "exactly one byte
	// over" is a property of the fixture and not of a constant quoted twice.
	atLimit := make([]byte, envelope.MaxInlinePayload)
	overLimit := make([]byte, envelope.MaxInlinePayload+1)

	for _, tc := range []struct {
		name   string
		plain  []byte
		want   string
		reason string
	}{
		{"at-limit", atLimit, string(store.AnswerAccepted), ""},
		{"limit-plus-one", overLimit, string(store.AnswerRejected), "payload_too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fakeSignedPlain(t, a, b, "", a.keys.Sign, tc.plain)
			// The fixture is structurally sound and carries exactly the
			// advertised plaintext length; otherwise the refusal could be
			// about a broken envelope.
			e, err := envelope.Parse(raw)
			if err != nil {
				t.Fatalf("the fixture does not parse: %v", err)
			}
			plain, err := envelope.Open(e.Payload, b.keys.Enc)
			if err != nil {
				t.Fatalf("the fixture does not open: %v", err)
			}
			if len(plain) != len(tc.plain) {
				t.Fatalf("fixture plaintext is %d bytes, want %d", len(plain), len(tc.plain))
			}

			beforeReadable := countNonRejectedRows(b)
			beforeReceipts := totalReceiptRows(b)
			beforeRx := peerMsgsRx(b, a.cfg.NodeID)

			ans := b.acceptInbound(a.cfg.NodeID, envelope.Wrapper{Attempt: 1, Envelope: raw}, pathPushedByPeer)
			if ans.Status != tc.want {
				t.Fatalf("%d-byte payload answered %q reason %q, want %q",
					len(tc.plain), ans.Status, ans.Reason, tc.want)
			}
			if tc.reason != "" && ans.Reason != tc.reason {
				t.Fatalf("%d-byte payload refused for %q, want %q", len(tc.plain), ans.Reason, tc.reason)
			}
			if tc.want == string(store.AnswerRejected) {
				if got := countNonRejectedRows(b); got != beforeReadable {
					t.Fatalf("the refusal stored %d new readable rows, want none", got-beforeReadable)
				}
				if got := totalReceiptRows(b); got != beforeReceipts {
					t.Fatalf("the refusal queued %d receipts, want none", got-beforeReceipts)
				}
				if got := peerMsgsRx(b, a.cfg.NodeID); got != beforeRx {
					t.Fatalf("the refusal moved msgs_rx from %d to %d", beforeRx, got)
				}
			}
		})
	}
}
