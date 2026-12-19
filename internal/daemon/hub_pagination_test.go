package daemon

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/store"
)

// Use the admitted routes and verify the exact success body, including the
// cursor, against the request nonce. A nil caller sends no credentials.
func hubRequest(t *testing.T, client *http.Client, caller *reachNode, op, body string, want int) []byte {
	t.Helper()
	path := "/v1/hub/" + op
	r, err := http.NewRequest(http.MethodPost, "https://hub.example"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var nonce string
	if caller != nil {
		header, n := auth.SignRequest(caller.keys, r.Method, path, []byte(body), "h")
		nonce = n
		r.Header.Set(auth.HeaderName, header)
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want {
		t.Fatalf("%s: HTTP %d, want %d: %.200s, %v", op, resp.StatusCode, want, raw, err)
	}
	if want == http.StatusOK {
		if err := auth.VerifyResponse(resp.Header.Get(auth.HeaderName), r.Method, path, raw, caller.cfg.NodeID, "h", nonce, caller.keyLookup); err != nil {
			t.Fatal(err)
		}
	}
	return raw
}

func TestRelayMailboxWireAuthorization(t *testing.T) {
	a, b, h := relayPeers(t, false)
	p, _ := b.peer("h")
	call := func(caller *reachNode, op, body string, want int) []byte {
		t.Helper()
		return hubRequest(t, p.client, caller, op, body, want)
	}
	now := time.Now()
	e, first, err := a.makeEnvelope("b", envelope.KindText, []byte("first"), "text/plain", envOpts{Deadline: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// Two authenticated senders can use the same message ID.
	other, _, err := h.makeEnvelope("b", envelope.KindText, []byte("other"), "text/plain", envOpts{Deadline: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	other.MsgID = e.MsgID
	second, err := envelope.Sign(other, h.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	deposit := fmt.Sprintf(`{"envelope_b64":%q}`, base64.StdEncoding.EncodeToString(first))
	call(b, "deposit", deposit, 403)
	call(a, "deposit", deposit, 200)
	if err := h.depositOne(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	ack := fmt.Sprintf(`{"acks":[{"from":"a","msg_id":%q}]}`, e.MsgID)
	call(nil, "fetch", "{}", 401)
	call(nil, "fetch", `{"limit":1}`, 401)
	call(nil, "ack", ack, 401)
	// Claim B's identity with A's credentials. Admission must reject the
	// forged owner before dispatch for both listing formats and deletion.
	for _, tc := range []struct{ op, body string }{{"fetch", "{}"}, {"fetch", `{"limit":1}`}, {"ack", ack}} {
		path := "/v1/hub/" + tc.op
		header, _ := auth.SignRequest(a.keys, http.MethodPost, path, []byte(tc.body), "h")
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(tc.body))
		r.Header.Set(auth.HeaderName, strings.Replace(header, "node=a;", "node=b;", 1))
		resp, err := p.client.Transport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("%s forged owner: HTTP %d", tc.op, resp.StatusCode)
		}
	}
	call(a, "fetch", `{"recipient":"b"}`, 400)
	call(a, "fetch", `{"limit":1,"from":"b"}`, 400)
	call(a, "ack", `{"recipient":"b",`+ack[1:], 400)
	call(b, "ack", `{"acks":[{"msg_id":"no-sender"}]}`, 400)
	for _, body := range []string{`{"limit":-1}`, `{"limit":0}`, `{"limit":null}`, `{"cursor":"!"}`, `{"limit":1,"limit":2}`} {
		call(b, "fetch", body, 400)
	}
	// No selectors: a different authenticated owner sees its own empty
	// mailbox. Unmatched refs are idempotent no-ops, including a wrong ID.
	if got := string(call(a, "fetch", "{}", 200)); got != `{"envelopes_b64":[]}` {
		t.Fatal(got)
	}
	call(a, "ack", ack, 200)
	call(b, "ack", strings.Replace(ack, `"a"`, `"unknown"`, 1), 200)
	call(b, "ack", strings.Replace(ack, e.MsgID, "different", 1), 200)
	want := fmt.Sprintf(`{"envelopes_b64":[%q,%q]}`, base64.StdEncoding.EncodeToString(first), base64.StdEncoding.EncodeToString(second))
	for _, body := range []string{"", "{}"} {
		if got := string(call(b, "fetch", body, 200)); got != want {
			t.Fatal("wrong legacy shape, unauthorized deletion or wrong order")
		}
	}
	var page struct {
		Entries []string `json:"envelopes_b64"`
		Next    string   `json:"next_cursor"`
	}
	if err := json.Unmarshal(call(b, "fetch", `{"limit":1}`, 200), &page); err != nil || len(page.Entries) != 1 || page.Entries[0] != base64.StdEncoding.EncodeToString(first) || page.Next == "" {
		t.Fatalf("first page: %+v %v", page, err)
	}
	next := fmt.Sprintf(`{"cursor":%q}`, page.Next)
	call(a, "fetch", next, 403)
	call(b, "ack", ack, 200)
	want = fmt.Sprintf(`{"envelopes_b64":[%q],"next_cursor":""}`, base64.StdEncoding.EncodeToString(second))
	if got := string(call(b, "fetch", next, 200)); got != want {
		t.Fatal("ack lost the other sender's copy or skipped the tail")
	}
	if got, err := h.hub.List("b", now); err != nil || len(got) != 1 || !bytes.Equal(got[0], second) {
		t.Fatalf("remaining copies: %d, %v", len(got), err)
	}
}

func TestRelayPullAcrossMalformedPages(t *testing.T) {
	a, b, h := relayPeers(t, false)
	now := time.Now()
	var retained []json.RawMessage
	var valid []string
	for i := range 2*hub.MaxPageEntries + 1 {
		e, raw, err := a.makeEnvelope("b", envelope.KindText, []byte("via hub"), "text/plain", envOpts{Deadline: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if i == hub.MaxPageEntries+2 || i == 2*hub.MaxPageEntries {
			valid = append(valid, e.MsgID)
		} else {
			e.Sig = strings.Repeat("A", len(e.Sig))
			raw, err = json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			retained = append(retained, raw)
		}
		if err := h.hub.Put(raw, now); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := b.peer("h")
	var capped struct {
		Entries []string `json:"envelopes_b64"`
		Next    string   `json:"next_cursor"`
	}
	if err := json.Unmarshal(hubRequest(t, p.client, b, "fetch", `{"limit":999}`, 200), &capped); err != nil || len(capped.Entries) != hub.MaxPageEntries || capped.Next == "" {
		t.Fatalf("oversized limit: %d, %v", len(capped.Entries), err)
	}
	// A compromised hub can sign an otherwise well-formed listing with
	// malformed entries. Use the real page boundaries and ack handler.
	wire := p.client.Transport
	var pages, acks int
	p.client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/hub/ack" {
			acks++
			return wire.RoundTrip(r)
		}
		pages++
		return relayTransport(h.admit(func(w http.ResponseWriter, r *http.Request, owner string, body []byte, f *auth.Fields) {
			rec := httptest.NewRecorder()
			h.handleHubFetch(rec, r, owner, body, f)
			var page struct {
				Entries []string `json:"envelopes_b64"`
				Next    string   `json:"next_cursor"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != 200 || len(page.Entries) > hub.MaxPageEntries || pages > 3 {
				t.Fatalf("page %d: HTTP %d, %d entries, %v", pages, rec.Code, len(page.Entries), err)
			}
			if pages < 3 {
				if len(page.Entries) != hub.MaxPageEntries || page.Next == "" {
					t.Fatal("missing continuation")
				}
				page.Entries[0] = "not-base64!"
				page.Entries[1] = base64.StdEncoding.EncodeToString([]byte("{bad-json"))
			}
			h.writeSigned(w, r, owner, f.Nonce, page)
		})).RoundTrip(r)
	})
	b.hubPull(t.Context())
	if pages != 3 || acks != 2 || len(b.st.ListIn(nil)) != 2 || totalReceipts(b) != 2 {
		t.Fatalf("pages=%d acks=%d inbox=%d receipts=%d", pages, acks, len(b.st.ListIn(nil)), totalReceipts(b))
	}
	for _, id := range valid {
		if row, ok := b.st.FindIn(id); !ok || row.Answer.Status != store.AnswerAccepted || row.AttemptsSeen != 1 || receiptRowsFor(b, id) != 1 {
			t.Fatalf("missing or repeated verified delivery %s", id)
		}
	}
	if left, err := h.hub.List("b", now); err != nil || !reflect.DeepEqual(left, retained) {
		t.Fatalf("unverified copies changed: %d left, %v", len(left), err)
	}
}

func TestRelayPullLegacyListingAndCursorLoop(t *testing.T) {
	a, b, h := relayPeers(t, false)
	p, _ := b.peer("h")
	now := time.Now()
	e, raw, err := a.makeEnvelope("b", envelope.KindText, []byte("tail"), "text/plain", envOpts{Deadline: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	for i := range hub.MaxPageEntries {
		// A legacy reply may have more live entries than a page. Put
		// the only correctly signed entry beyond the new page cap.
		bad := *e
		bad.MsgID = fmt.Sprintf("forged-%d", i)
		encoded, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.hub.Put(encoded, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.hub.Put(raw, now); err != nil {
		t.Fatal(err)
	}
	wire := p.client.Transport
	calls := 0
	p.client.Transport = relayTransport(h.admit(func(w http.ResponseWriter, r *http.Request, owner string, _ []byte, f *auth.Fields) {
		calls++
		if calls > 2 {
			t.Fatal("retried a repeated cursor")
		}
		h.writeSigned(w, r, owner, f.Nonce, map[string]any{"envelopes_b64": []string{}, "next_cursor": "stuck"})
	}))
	b.hubPull(t.Context())
	if calls != 2 {
		t.Fatalf("empty page stopped early: %d fetches", calls)
	}
	// A legacy hub ignores the new fields. It returns every live entry in
	// a single signed reply, without next_cursor.
	calls = 0
	p.client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/hub/ack" {
			return wire.RoundTrip(r)
		}
		calls++
		return relayTransport(h.admit(func(w http.ResponseWriter, r *http.Request, owner string, _ []byte, f *auth.Fields) {
			h.handleHubFetch(w, r, owner, []byte("{}"), f)
		})).RoundTrip(r)
	})
	b.hubPull(t.Context())
	if in, ok := b.st.FindIn(e.MsgID); !ok || in.Answer.Status != store.AnswerAccepted || calls != 1 {
		t.Fatalf("legacy pickup: accepted=%v fetches=%d", ok, calls)
	}
	if left, err := h.hub.List("b", now); err != nil || len(left) != hub.MaxPageEntries {
		t.Fatalf("legacy ack: %d left, %v", len(left), err)
	}
}
