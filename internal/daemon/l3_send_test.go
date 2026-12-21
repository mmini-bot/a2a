package daemon

// Tests 1-8 of design v0.1 section 4.7 (ARCH-342 slice 342a), driven through
// apiSend and apiComplete -- the real path -- not through the validators alone.
//
// The canary CANARY-342a-7f3a is the value that must never reach an audit line,
// a stored row or an error: it is a secret shape, not a reference.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/l3scan"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

const l3Canary = "CANARY-342a-7f3a"

// l3Cluster is a and b in one roster, with a's allow-lists set to accept b for
// the purpose the fixture uses.
func l3Cluster(t *testing.T) (*reachNode, *reachNode) {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)
	a.l3 = allowL3("b")
	return a, b
}

func allowL3(receivers ...string) l3Policy {
	p := l3Policy{receivers: map[string]bool{}, purposes: map[string]bool{"retention_check": true}}
	for _, r := range receivers {
		p.receivers[r] = true
	}
	return p
}

// refBody builds a valid reference document. Edits are applied as literal
// replacements so each test states exactly which member it breaks.
func refBody(edits ...func(string) string) string {
	body := `{"schema":"a2a.l3-ref/1","request_id":"ARCH-342","operation":"read",` +
		`"purpose":"retention_check","ref":"vault://keeper/items/01J8Z3K4T9",` +
		`"approval":{"id":"APR-77","status":"pending"}}`
	for _, e := range edits {
		body = e(body)
	}
	return body
}

func outcomeBody(requestID, outcome string) string {
	return `{"schema":"a2a.l3-outcome/1","request_id":"` + requestID + `","outcome":"` + outcome + `"}`
}

func sendL3(t *testing.T, n *reachNode, req localapi.SendRequest) (*localapi.SendResponse, error) {
	t.Helper()
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	v, err := n.apiSend(httptest.NewRequest(http.MethodPost, "/local/v1/send", bytes.NewReader(raw)))
	if err != nil {
		return nil, err
	}
	resp, ok := v.(*localapi.SendResponse)
	if !ok {
		t.Fatalf("send answered %T, want *localapi.SendResponse", v)
	}
	return resp, nil
}

func wantRefusal(t *testing.T, err error, code string) {
	t.Helper()
	var le *localapi.Error
	if !errors.As(err, &le) {
		t.Fatalf("refused with %v, want localapi.Error %s", err, code)
	}
	if le.Code != code {
		t.Fatalf("refused with %s (%s), want %s", le.Code, le.Message, code)
	}
}

func noRowQueued(t *testing.T, n *reachNode) {
	t.Helper()
	if rows := n.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("%d row(s) were queued for a refused message", len(rows))
	}
}

func auditText(t *testing.T, n *reachNode) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(n.dataDir, "log", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// 1. TestSendL3InlineTextRefused.
func TestSendL3InlineTextRefused(t *testing.T) {
	a, _ := l3Cluster(t)
	_, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "msg.text", DataClass: "L3",
		Text: l3Canary + " read the vault item and tell me what it holds",
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	noRowQueued(t, a)
	evs := auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if len(evs) != 1 {
		t.Fatalf("%d refusal events, want 1", len(evs))
	}
	if evs[0]["reason"] != l3scan.ReasonNotADocument {
		t.Fatalf("reason %v, want %q", evs[0]["reason"], l3scan.ReasonNotADocument)
	}
	if logs := auditText(t, a); strings.Contains(logs, l3Canary) {
		t.Fatalf("the audit log echoes the refused body: %s", logs)
	}
}

// 2. TestSendL3AttachRefused: a path and bytes, both refused before any read
// that would store them.
func TestSendL3AttachRefused(t *testing.T) {
	a, _ := l3Cluster(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "doc.txt")
	if err := os.WriteFile(path, []byte(l3Canary+" raw document"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash, _, err := blob.HashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file", Attach: path, DataClass: "L3", Text: refBody(),
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	noRowQueued(t, a)
	if blob.Has(a.dataDir, hash) {
		t.Fatal("the attachment was stored for a refused L3 message")
	}
	// The body may be a valid reference; the attachment alone is the refusal.
	evs := auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if len(evs) != 1 || evs[0]["reason"] != l3scan.ReasonAttachment {
		t.Fatalf("refusal not audited as an attachment: %v", evs)
	}
	// kind=file without an attachment is refused earlier, by the existing
	// check; with one, the L3 no-bytes branch is what refuses it. The code and
	// the queue are asserted here.
	_, err = sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file", Attach: path, ContentType: l3scan.MediaRef, Text: refBody(),
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	if n := len(a.st.ListOut(nil)); n != 0 {
		t.Fatalf("%d rows queued, want 0", n)
	}
	evs = auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if len(evs) != 2 || evs[1]["reason"] != l3scan.ReasonAttachment {
		t.Fatalf("the marker-with-attachment refusal was not an attachment refusal: %v", evs)
	}
	// kind=msg.text with an attachment is refused by the attachment clause
	// alone, so that clause is exercised on its own and not only through the
	// kind=file case.
	_, err = sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "msg.text", Attach: path, DataClass: "L3", Text: refBody(),
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	evs = auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if len(evs) != 3 || evs[2]["reason"] != l3scan.ReasonAttachment {
		t.Fatalf("an attachment on a text message was not refused as an attachment: %v", evs)
	}
	if blob.Has(a.dataDir, hash) {
		t.Fatal("an attachment on a text message was stored")
	}
	// A reply inherits the class, and inherits the no-bytes rule with it.
	if err := a.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "b", MsgID: "m-l3-parent", Kind: envelope.KindTask, Envelope: fixtureEnvelope("b", "a", "m-l3-parent", envelope.KindTask),
			ContentType: l3scan.MediaRef, State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: "m-l3-parent", Attach: path,
		Text: outcomeBody("ARCH-342", "done")})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	evs = auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if len(evs) != 4 || evs[3]["reason"] != l3scan.ReasonAttachment {
		t.Fatalf("an attachment on an L3 reply was not refused as an attachment: %v", evs)
	}
	if blob.Has(a.dataDir, hash) {
		t.Fatal("an attachment on an L3 reply was stored")
	}
}

// 3. TestSendL3FieldCanaries: every grammar rule, the strictness rule, the
// scanner, and the residual.
func TestSendL3FieldCanaries(t *testing.T) {
	a, _ := l3Cluster(t)
	cases := []struct{ name, body, reason string }{
		{"schema", refBody(func(s string) string {
			return strings.Replace(s, `"a2a.l3-ref/1"`, `"a2a.l3-ref/2"`, 1)
		}), l3scan.ReasonBadSchema},
		{"request id grammar", refBody(func(s string) string {
			return strings.Replace(s, `"ARCH-342"`, `"-ARCH-342"`, 1)
		}), l3scan.ReasonBadField},
		{"request id shape the scanner knows", refBody(func(s string) string {
			return strings.Replace(s, `"ARCH-342"`, `"AKIAIOSFODNN7EXAMPLE"`, 1)
		}), l3scan.ReasonSecretShape},
		{"operation", refBody(func(s string) string {
			return strings.Replace(s, `"read"`, `"peek"`, 1)
		}), l3scan.ReasonBadField},
		{"purpose grammar", refBody(func(s string) string {
			return strings.Replace(s, `"retention_check"`, `"Retention Check"`, 1)
		}), l3scan.ReasonBadField},
		{"ref", refBody(func(s string) string {
			return strings.Replace(s, `vault://keeper/items/01J8Z3K4T9`, `vault://keeper/items/`, 1)
		}), l3scan.ReasonBadField},
		{"sha256", refBody(func(s string) string {
			return strings.Replace(s, `"approval":`, `"sha256":"not-a-digest","approval":`, 1)
		}), l3scan.ReasonBadField},
		{"approval id", refBody(func(s string) string {
			return strings.Replace(s, `"APR-77"`, `"APR 77"`, 1)
		}), l3scan.ReasonBadApproval},
		{"approval status", refBody(func(s string) string {
			return strings.Replace(s, `"pending"`, `"maybe"`, 1)
		}), l3scan.ReasonBadApproval},
		{"one required key removed", refBody(func(s string) string {
			return strings.Replace(s, `"operation":"read",`, ``, 1)
		}), l3scan.ReasonMissingKey},
		{"one unknown key added", refBody(func(s string) string {
			return strings.Replace(s, `"schema":`, `"note":"x","schema":`, 1)
		}), l3scan.ReasonUnknownKey},
		{"one key removed inside approval", refBody(func(s string) string {
			return strings.Replace(s, `,"status":"pending"`, ``, 1)
		}), l3scan.ReasonMissingKey},
		{"unknown key inside approval", refBody(func(s string) string {
			return strings.Replace(s, `"status":"pending"`, `"status":"pending","by":"mark"`, 1)
		}), l3scan.ReasonUnknownKey},
		{"a key in the wrong case", refBody(func(s string) string {
			return strings.Replace(s, `"operation":"read"`, `"operation":"read","Operation":"read"`, 1)
		}), l3scan.ReasonUnknownKey},
		{"a member spelled twice", refBody(func(s string) string {
			return strings.Replace(s, `{"schema":"a2a.l3-ref/1"`,
				`{"schema":"a2a.l3-ref/1","schema":"a2a.l3-ref/1"`, 1)
		}), l3scan.ReasonNotADocument},
		{"bytes after the document", refBody(func(s string) string {
			return s + " trailing"
		}), l3scan.ReasonNotADocument},
		{"empty optional digest", refBody(func(s string) string {
			return strings.Replace(s, `"approval":`, `"sha256":"","approval":`, 1)
		}), l3scan.ReasonBadField},
		{"null optional digest", refBody(func(s string) string {
			return strings.Replace(s, `"approval":`, `"sha256":null,"approval":`, 1)
		}), l3scan.ReasonBadField},
	}
	for _, tc := range cases {
		_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: tc.body})
		if err == nil {
			t.Fatalf("%s: accepted", tc.name)
		}
		var le *localapi.Error
		if !errors.As(err, &le) || le.Code != localapi.CodeL3PayloadForbidden {
			t.Fatalf("%s: %v, want %s", tc.name, err, localapi.CodeL3PayloadForbidden)
		}
		evs := auditEvents(t, a.dataDir, "l3_payload_forbidden")
		if last := evs[len(evs)-1]; last["reason"] != tc.reason {
			t.Fatalf("%s: reason %v, want %q", tc.name, last["reason"], tc.reason)
		}
		noRowQueued(t, a)
	}
	// No refusal line carries anything the sender typed: the canary and each
	// case's distinctive value are the probe.
	logs := auditText(t, a)
	for _, probe := range []string{l3Canary, "a2a.l3-ref/2", "-ARCH-342", "not-a-digest",
		"APR 77", "Retention Check", "peek", `"by"`, `"note"`} {
		if strings.Contains(logs, probe) {
			t.Fatalf("the refusal audit echoes %q: %s", probe, logs)
		}
	}
	// A grammar-valid, scanner-clean random id is accepted. This is the
	// residual named in section 4.8: the shape rules cannot prove an id is a
	// reference, only that it is not a known secret shape.
	body := refBody(func(s string) string {
		return strings.Replace(s, `"ARCH-342"`, `"req-7f3a9c2e4b6d8f0a"`, 1)
	})
	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: body}); err != nil {
		t.Fatalf("a grammar-valid random request id was refused: %v", err)
	}
	// idem must match the identifier grammar on L3 traffic.
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody(),
		IdempotencyKey: "has spaces in it"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// The idem and corr fields are on the L3 path too, and a refused one is
	// named by shape only: nothing repeats the value.
	awsCanary := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, req := range []localapi.SendRequest{
		{To: "b", DataClass: "L3", Text: refBody(), IdempotencyKey: awsCanary},
		{To: "b", DataClass: "L3", Text: refBody(), CorrelationID: awsCanary},
	} {
		_, err := sendL3(t, a, req)
		wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	}
	if strings.Contains(auditText(t, a), awsCanary) {
		t.Fatalf("the audit echoes the idem/corr value")
	}
}

// The member name of an unknown key is the sender's text. The document is
// refused, but the name is not repeated in the API error, in the refusal
// string or in the audit, at either level of the object.
func TestUnknownMemberNotEchoed(t *testing.T) {
	a, _ := l3Cluster(t)
	key := "zz" + l3Canary
	for _, body := range []string{
		refBody(func(s string) string {
			return strings.Replace(s, `"schema":`, `"`+key+`":"x","schema":`, 1)
		}),
		refBody(func(s string) string {
			return strings.Replace(s, `"status":"pending"`, `"status":"pending","`+key+`":"x"`, 1)
		}),
	} {
		_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: body})
		wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
		var le *localapi.Error
		if errors.As(err, &le) && strings.Contains(le.Message, key) {
			t.Fatalf("the error repeats the member name: %s", le.Message)
		}
		if strings.Contains(err.Error(), key) {
			t.Fatalf("the refusal string repeats the member name: %v", err)
		}
		noRowQueued(t, a)
	}
	if strings.Contains(auditText(t, a), key) {
		t.Fatal("the audit repeats the member name")
	}
}

// 4. TestSendL3PurposeNotInAllowList.
func TestSendL3PurposeNotInAllowList(t *testing.T) {
	a, _ := l3Cluster(t)
	body := refBody(func(s string) string {
		return strings.Replace(s, `"retention_check"`, `"another_purpose"`, 1)
	})
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: body})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	noRowQueued(t, a)
	evs := auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if len(evs) != 1 || evs[0]["reason"] != l3scan.ReasonPurposeNotAllowed {
		t.Fatalf("refusal not audited as a purpose refusal: %v", evs)
	}
}

// 5. TestSendL3ReferenceAccepted: marker type, audit, no body or digest in the
// log, and the sha256-omitted body accepted.
func TestSendL3ReferenceAccepted(t *testing.T) {
	a, b := l3Cluster(t)
	resp, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()})
	if err != nil {
		t.Fatalf("a valid reference was refused: %v", err)
	}
	out, ok := a.st.GetOut(resp.MsgID)
	if !ok {
		t.Fatal("the accepted reference has no outbox row")
	}
	e, err := envelope.Parse(out.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if e.Payload == nil || e.Payload.ContentType != l3scan.MediaRef {
		t.Fatalf("the marker type was not forced: %+v", e.Payload)
	}
	evs := auditEvents(t, a.dataDir, "l3_reference_accepted")
	if len(evs) != 1 {
		t.Fatalf("%d acceptance events, want 1", len(evs))
	}
	ev := evs[0]
	if ev["request_id"] != "ARCH-342" || ev["operation"] != "read" || ev["approval_id"] != "APR-77" {
		t.Fatalf("acceptance event is missing fields: %v", ev)
	}
	refID, _ := ev["ref_id"].(string)
	if len(refID) != 64 {
		t.Fatalf("ref_id %q is not an HMAC digest", refID)
	}
	// Keyed, not a plain digest of the handle: a dictionary over vault ids
	// must not reverse it, and a different node key must give a different id.
	plain := sha256.Sum256([]byte("vault://keeper/items/01J8Z3K4T9"))
	if refID == hex.EncodeToString(plain[:]) {
		t.Fatal("ref_id is the unkeyed digest of the handle")
	}
	if b.l3AuditRefID("vault://keeper/items/01J8Z3K4T9") == refID {
		t.Fatal("ref_id does not depend on the node's key")
	}
	// A digest in the document stays in the document: it is not an audit field.
	digest := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	withDigest := refBody(func(s string) string {
		return strings.Replace(s, `"approval":`, `"sha256":"`+digest+`","approval":`, 1)
	})
	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: withDigest}); err != nil {
		t.Fatalf("a reference carrying its digest was refused: %v", err)
	}
	logs := auditText(t, a)
	for _, leaked := range []string{"vault://keeper/items/01J8Z3K4T9", l3scan.SchemaRef, digest} {
		if strings.Contains(logs, leaked) {
			t.Fatalf("the audit log carries %q: %s", leaked, logs)
		}
	}
	// The minimal accepted body omits sha256 and is still accepted.
	minimal := `{"schema":"a2a.l3-ref/1","request_id":"ARCH-343","operation":"export",` +
		`"purpose":"retention_check","ref":"vault://keeper/items/A1b2C3",` +
		`"approval":{"id":"APR-78","status":"approved"}}`
	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: minimal}); err != nil {
		t.Fatalf("the sha256-omitted document was refused: %v", err)
	}
}

// 6. TestSendL3ReceiverUnverified, and accepted after the allow-list names it.
func TestSendL3ReceiverUnverified(t *testing.T) {
	a, _ := l3Cluster(t)
	a.l3 = allowL3() // purposes valid, receivers empty
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()})
	wantRefusal(t, err, localapi.CodeL3ReceiverUnverified)
	noRowQueued(t, a)
	evs := auditEvents(t, a.dataDir, "l3_receiver_unverified")
	if len(evs) != 1 || evs[0]["reason"] != l3scan.ReasonReceiverUnverified {
		t.Fatalf("refusal not audited as receiver-unverified: %v", evs)
	}
	a.l3 = allowL3("b")
	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()}); err != nil {
		t.Fatalf("the allow-listed receiver was refused: %v", err)
	}
}

// 7. TestSendL3MarkerForgedRefused: a sender who sets the marker without an L3
// body gets no further than one who declares L3.
func TestSendL3MarkerForgedRefused(t *testing.T) {
	a, _ := l3Cluster(t)
	// The marker, an unclassified header, and prose.
	_, err := sendL3(t, a, localapi.SendRequest{
		To: "b", ContentType: l3scan.MediaRef, Text: l3Canary + " this is not a reference",
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	noRowQueued(t, a)
	// An outcome marker on a new message is a role mismatch, not a reference.
	_, err = sendL3(t, a, localapi.SendRequest{
		To: "b", ContentType: l3scan.MediaOutcome, Text: outcomeBody("ARCH-342", "done"),
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	evs := auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if last := evs[len(evs)-1]; last["reason"] != l3scan.ReasonReplyRole {
		t.Fatalf("reason %v, want %q", last["reason"], l3scan.ReasonReplyRole)
	}
	// A near-miss marker (parameters) is refused too.
	_, err = sendL3(t, a, localapi.SendRequest{
		To: "b", ContentType: l3scan.MediaRef + "; charset=utf-8", DataClass: "L3", Text: refBody(),
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// White space around a marker is a variant, not a way past the check. The
	// parser trims it, so a classifier that did not would send prose.
	for _, ct := range []string{" " + l3scan.MediaRef, "	" + l3scan.MediaOutcome, l3scan.MediaRef + " "} {
		_, err := sendL3(t, a, localapi.SendRequest{To: "b", ContentType: ct, Text: l3Canary + " prose"})
		wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
		noRowQueued(t, a)
	}
}

// 8. TestReplyInheritsL3FromParent: a reply with no data_class to a marker row
// is L3; prose is refused and a valid outcome document is accepted with the
// outcome marker. The parent is planted in the inbox (received) and, in a
// second node pair-free case, only in the outbox (sent).
func TestReplyInheritsL3FromParent(t *testing.T) {
	a, b := l3Cluster(t)
	// Parent in the local inbox: b sent a reference and a accepted it.
	_, raw, err := b.makeEnvelope("a", envelope.KindTask, []byte(refBody()), l3scan.MediaRef,
		envOpts{Deadline: time.Now().Add(time.Hour), ToAgent: "responder"})
	if err != nil {
		t.Fatal(err)
	}
	ans := a.acceptInbound("b", envelope.Wrapper{Attempt: 1, SentAt: time.Now().UTC().Format(time.RFC3339), Envelope: raw}, "pull")
	if ans.Status != store.AnswerAccepted {
		t.Fatalf("the parent reference was not accepted: %+v", ans)
	}
	var inboxParent string
	for _, r := range a.st.ListIn(nil) {
		if r.ContentType == l3scan.MediaRef {
			inboxParent = r.MsgID
		}
	}
	if inboxParent == "" {
		t.Fatal("no inbox parent was planted")
	}
	// Prose is refused.
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: inboxParent, Text: "it went fine"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	noRowQueued(t, a)
	// A valid outcome document is accepted and carries the outcome marker.
	resp, err := sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: inboxParent,
		Text: outcomeBody("ARCH-342", "done")})
	if err != nil {
		t.Fatalf("a valid outcome reply was refused: %v", err)
	}
	out, _ := a.st.GetOut(resp.MsgID)
	e, err := envelope.Parse(out.Envelope)
	if err != nil || e.Payload == nil || e.Payload.ContentType != l3scan.MediaOutcome {
		t.Fatalf("the outcome marker was not forced: %+v", e)
	}
	if got := auditEvents(t, a.dataDir, "l3_answer_sent"); len(got) != 1 || got[0]["outcome"] != "done" {
		t.Fatalf("outcome acceptance not audited: %v", got)
	}
	// Declaring a lower class on the reply does not escape the thread: the
	// parent decides, and prose is still refused.
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: inboxParent, DataClass: "L0", Text: "it went fine"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// Parent only in the local outbox: a follow-up to a message a sent.
	parent, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()})
	if err != nil {
		t.Fatal(err)
	}
	// Prose in the same thread is refused before a row exists, so the next
	// case cannot pass merely because an ordinary reply would also succeed.
	outBefore := len(a.st.ListOut(nil))
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: parent.MsgID, Text: "just checking in"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	if n := len(a.st.ListOut(nil)); n != outBefore {
		t.Fatalf("prose in an L3 thread queued a row: %d -> %d", outBefore, n)
	}
	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: parent.MsgID,
		Text: outcomeBody("ARCH-342", "ref_unavailable")}); err != nil {
		t.Fatalf("a follow-up to a sent reference did not inherit L3: %v", err)
	}
	// A row with the same id in the inbox does not mask the L3 outbox row:
	// both stores are consulted and either verdict of L3 wins.
	if err := a.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "b", MsgID: parent.MsgID, Kind: envelope.KindTask, Envelope: fixtureEnvelope("b", "a", parent.MsgID, envelope.KindTask),
			ContentType: "application/json", State: envelope.RxAvailable,
			Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatalf("planting a colliding inbox row: %v", err)
	}
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: parent.MsgID, Text: "just checking in"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// A row that exists but cannot be read is treated as L3, not as evidence
	// of a non-L3 thread: the class cannot be proved, so the reply does not
	// get the benefit of the doubt.
	if err := a.st.UpdateOut(parent.MsgID, func(r *store.OutRecord) error {
		r.Envelope = []byte(`"not-an-envelope"`)
		return nil
	}); err != nil {
		t.Fatalf("breaking the outbox row: %v", err)
	}
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: parent.MsgID, Text: "just checking in"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// Two peers can present the same msg_id (the inbox is keyed by sender and
	// id). An ordinary row from one peer must not decide the class of another
	// peer's L3 thread, so every row with that id is consulted.
	shared := "m-shared-342a"
	if err := a.st.WithInbox(func(tx *store.InboxTx) error {
		if err := tx.Put(&store.InRecord{From: "c", MsgID: shared, Kind: envelope.KindTask, Envelope: fixtureEnvelope("c", "a", shared, envelope.KindTask),
			ContentType: l3scan.MediaRef, State: envelope.RxAvailable,
			Deadline: time.Now().Add(time.Hour)}); err != nil {
			return err
		}
		for _, peer := range []string{"p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"} {
			if err := tx.Put(&store.InRecord{From: peer, MsgID: shared, Kind: envelope.KindText, Envelope: fixtureEnvelope(peer, "a", shared, envelope.KindText),
				ContentType: "text/plain; charset=utf-8", State: envelope.RxAvailable,
				Deadline: time.Now().Add(time.Hour)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("planting colliding rows: %v", err)
	}
	if got := len(a.st.FindInAll(shared)); got != 9 {
		t.Fatalf("FindInAll returned %d rows, want 9", got)
	}
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: shared, Text: "just checking in"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// A stored marker variant is still L3: the class is not escapable by a
	// spelling, whether this node wrote the row or a peer did.
	if err := a.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "c", MsgID: "m-variant", Kind: envelope.KindTask, Envelope: fixtureEnvelope("c", "a", "m-variant", envelope.KindTask),
			ContentType: " " + l3scan.MediaOutcome, State: envelope.RxAvailable,
			Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: "m-variant", Text: "just checking in"})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// A parent in neither store is BAD_REQUEST, and nothing is queued. Count
	// before and after: the two accepted sends above are the only rows.
	before := len(a.st.ListOut(nil))
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: "m-not-held", Text: outcomeBody("ARCH-342", "done")})
	wantRefusal(t, err, localapi.CodeBadRequest)
	if strings.Contains(err.Error(), "m-not-held") {
		t.Fatalf("the error echoes the unknown parent id: %v", err)
	}
	if after := len(a.st.ListOut(nil)); after != before {
		t.Fatalf("a row was queued for a reply whose parent is unknown: %d -> %d", before, after)
	}
	// An unknown peer is resolved before the payload is read: it answers
	// UNKNOWN_PEER, and no L3 refusal is audited for a message that never
	// reached the policy.
	refusals := len(auditEvents(t, a.dataDir, "l3_payload_forbidden"))
	_, err = sendL3(t, a, localapi.SendRequest{To: "no-such-peer", DataClass: "L3", Text: "prose"})
	wantRefusal(t, err, localapi.CodeUnknownPeer)
	if n := len(auditEvents(t, a.dataDir, "l3_payload_forbidden")); n != refusals {
		t.Fatalf("an unknown peer produced an L3 refusal audit")
	}
	// A destination that cannot be a node id is not repeated back.
	pasted := "sk-" + strings.Repeat("A", 40)
	_, err = sendL3(t, a, localapi.SendRequest{To: pasted, DataClass: "L3", Text: refBody()})
	wantRefusal(t, err, localapi.CodeUnknownPeer)
	if strings.Contains(err.Error(), pasted) {
		t.Fatalf("the error echoes the destination value: %v", err)
	}
}

// The completion vocabulary on a marker row: prose refused, an outcome code
// accepted, and a rejected completion takes empty text or a reason code.
func TestL3CompletionVocabulary(t *testing.T) {
	a, _ := l3Cluster(t)
	plant := func(id string) {
		if err := a.st.WithInbox(func(tx *store.InboxTx) error {
			return tx.Put(&store.InRecord{From: "b", MsgID: id, Kind: envelope.KindTask, Envelope: fixtureEnvelope("b", "a", id, envelope.KindTask),
				ContentType: l3scan.MediaOutcome, State: envelope.RxAvailable,
				Deadline: time.Now().Add(time.Hour)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	complete := func(id, outcome, text string) error {
		raw, _ := json.Marshal(localapi.CompleteRequest{MsgID: id, Outcome: outcome, Text: text})
		_, err := a.apiComplete(httptest.NewRequest(http.MethodPost, "/local/v1/complete", bytes.NewReader(raw)))
		return err
	}
	plant("m-l3-prose")
	wantRefusal(t, complete("m-l3-prose", "done", "all finished, thank you"), localapi.CodeL3PayloadForbidden)
	// The refused completion left the row where it was, the refusal was
	// audited on the receiver side with a fixed reason, and the audit took
	// neither the prose nor the remote peer's from_agent text.
	if r, ok := a.st.FindIn("m-l3-prose"); !ok || r.State != envelope.RxAvailable {
		t.Fatalf("a refused completion changed the row: %+v", r)
	}
	evs := auditEvents(t, a.dataDir, "l3_payload_forbidden")
	if len(evs) != 1 || evs[0]["side"] != "receiver" || evs[0]["peer"] != "b" ||
		evs[0]["reason"] != l3scan.ReasonCompletionNotCode {
		t.Fatalf("the completion refusal was not audited as a receiver refusal: %v", evs)
	}
	if _, has := evs[0]["from_agent"]; has {
		t.Fatalf("the receiver refusal audit carries the remote from_agent: %v", evs[0])
	}
	if strings.Contains(auditText(t, a), "all finished") {
		t.Fatal("the completion audit carries the refused prose")
	}
	plant("m-l3-prose-reject")
	wantRefusal(t, complete("m-l3-prose-reject", "rejected", "no"), localapi.CodeL3PayloadForbidden)
	plant("m-l3-done")
	if err := complete("m-l3-done", "done", "done"); err != nil {
		t.Fatalf("the outcome code was refused: %v", err)
	}
	plant("m-l3-reject")
	if err := complete("m-l3-reject", "rejected", "approval_pending"); err != nil {
		t.Fatalf("a fixed reject reason was refused: %v", err)
	}
	// A rejected completion may carry no text at all.
	plant("m-l3-reject-empty")
	if err := complete("m-l3-reject-empty", "rejected", ""); err != nil {
		t.Fatalf("an empty rejected completion was refused: %v", err)
	}
	// A stored marker variant is treated as L3 for completion too: a peer
	// cannot hand this node prose to complete by spelling the marker oddly.
	if err := a.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "b", MsgID: "m-l3-variant", Kind: envelope.KindTask, Envelope: fixtureEnvelope("b", "a", "m-l3-variant", envelope.KindTask),
			ContentType: " " + l3scan.MediaOutcome, State: envelope.RxAvailable,
			Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, complete("m-l3-variant", "done", "all finished"), localapi.CodeL3PayloadForbidden)
}

func TestStatusForL3Codes(t *testing.T) {
	for _, code := range []string{localapi.CodeL3PayloadForbidden, localapi.CodeL3ReceiverUnverified} {
		if got := statusForCode(code); got != http.StatusUnprocessableEntity {
			t.Fatalf("%s answers HTTP %d, want 422", code, got)
		}
	}
	if got := statusForCode(localapi.CodeBadRequest); got != http.StatusBadRequest {
		t.Fatalf("BAD_REQUEST answers %d, want 400", got)
	}
}

// The refusal through the real HTTP wrapper: a request with a bearer the
// daemon issued answers 422 and the JSON error carries the L3 code, which is
// what the CLI turns into exit 8.
func TestL3RefusalAnswers422(t *testing.T) {
	a, _ := l3Cluster(t)
	tokensFor(t, a.dataDir, "responder")
	st, err := agenttok.Open(a.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	a.agents = st
	tok := readTokenFile(t, filepath.Join(a.dataDir, "run", "agents", "responder.token"))
	raw, _ := json.Marshal(localapi.SendRequest{To: "b", DataClass: "L3", Text: l3Canary + " not a document"})
	req := httptest.NewRequest(http.MethodPost, "/local/v1/send", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	a.local(a.apiSend)(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("HTTP %d, want 422 (body %s)", rec.Code, rec.Body.String())
	}
	var e localapi.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if e.Code != localapi.CodeL3PayloadForbidden {
		t.Fatalf("body code %q, want %q", e.Code, localapi.CodeL3PayloadForbidden)
	}
	if strings.Contains(rec.Body.String(), l3Canary) {
		t.Fatal("the refusal body echoes the refused payload")
	}
}

func TestLoadL3Policy(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	empty, err := loadL3Policy(env(nil))
	if err != nil || len(empty.receivers) != 0 || len(empty.purposes) != 0 {
		t.Fatalf("the default policy is not empty: %+v %v", empty, err)
	}
	p, err := loadL3Policy(env(map[string]string{
		"A2A_L3_RECEIVERS": "b, c", "A2A_L3_PURPOSES": "retention_check, audit_read",
	}))
	if err != nil || !p.receivers["b"] || !p.receivers["c"] || !p.purposes["audit_read"] {
		t.Fatalf("valid lists were not read: %+v %v", p, err)
	}
	bad, err := loadL3Policy(env(map[string]string{"A2A_L3_RECEIVERS": "b, Not A Node"}))
	if err == nil {
		t.Fatal("a malformed receiver id was accepted")
	}
	if len(bad.receivers) != 0 {
		t.Fatal("a malformed list did not fail closed")
	}
	if strings.Contains(err.Error(), "Not A Node") {
		t.Fatalf("the error echoes the entry: %v", err)
	}
	if _, err := loadL3Policy(env(map[string]string{"A2A_L3_PURPOSES": "Bad Purpose"})); err == nil {
		t.Fatal("a malformed purpose was accepted")
	}
}

// Non-L3 traffic is unchanged: a plain message with no class still queues, and
// a plain reply to a message this node holds still works.
func TestSendNonL3Unchanged(t *testing.T) {
	// Path attachments are confined to A2A_ATTACH_ROOT; the node reads it at
	// construction, so it must be set before the cluster exists.
	attachRoot := t.TempDir()
	t.Setenv("A2A_ATTACH_ROOT", attachRoot)
	a, _ := l3Cluster(t)
	parent, err := sendL3(t, a, localapi.SendRequest{To: "b", Text: "ordinary question"})
	if err != nil {
		t.Fatalf("a plain send was refused: %v", err)
	}
	out, _ := a.st.GetOut(parent.MsgID)
	e, _ := envelope.Parse(out.Envelope)
	if e.Payload.ContentType != "text/plain; charset=utf-8" {
		t.Fatalf("a plain send changed its content type: %q", e.Payload.ContentType)
	}
	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: parent.MsgID, Text: "ordinary answer"}); err != nil {
		t.Fatalf("a plain reply was refused: %v", err)
	}
	// Two things the design makes BAD_REQUEST that main accepted: an
	// unparsable content type, and a reply whose parent this node does not
	// hold. Pinned here so a later relaxation is a deliberate change.
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", ContentType: "not a media type", Text: "x"})
	wantRefusal(t, err, localapi.CodeBadRequest)
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: "m-unknown-parent", Text: "x"})
	wantRefusal(t, err, localapi.CodeBadRequest)
	// A file thread stays non-L3: a reply to a sent file is not forced into
	// the outcome vocabulary.
	filePath := filepath.Join(attachRoot, "f.txt")
	if err := os.WriteFile(filePath, []byte("ordinary file"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", Attach: filePath})
	if err != nil {
		t.Fatalf("a plain file send was refused: %v", err)
	}
	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: f.MsgID, Text: "thanks"}); err != nil {
		t.Fatalf("a plain reply to a file was refused: %v", err)
	}
	if rows := a.st.ListOut(nil); len(rows) != 4 {
		t.Fatalf("%d rows queued, want 4", len(rows))
	}
}

// 19 (direct-daemon half). A caller that skips MCP and posts to apiSend is
// still validated: the guard is a client-side authorisation, not the boundary.
// The bypass is exercised with the outcome document itself, not only prose:
// an outcome marker on a new message, an outcome document with an extra
// member, and an invalid outcome code are all refused before a row exists,
// while the valid reply is accepted with the outcome marker.
func TestS7DirectDaemonL3SendIsValidated(t *testing.T) {
	a, _ := l3Cluster(t)
	_, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "msg.text", DataClass: "L3", Text: "free prose in an L3 send",
	})
	wantRefusal(t, err, "L3_PAYLOAD_FORBIDDEN")
	noRowQueued(t, a)

	// An outcome document is a reply by role. Posting it as a new message,
	// with the outcome marker, is the document-level bypass attempt.
	_, err = sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "msg.text", ContentType: l3scan.MediaOutcome,
		Text: outcomeBody("ARCH-342", "done"),
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	noRowQueued(t, a)
	if evs := auditEvents(t, a.dataDir, "l3_payload_forbidden"); len(evs) == 0 ||
		evs[len(evs)-1]["reason"] != l3scan.ReasonReplyRole {
		t.Fatalf("the new-message outcome was not refused as a reply-role mismatch: %v", evs)
	}

	// A real reply is the only place an outcome document is valid. The parent
	// is a reference this node sent, so the child inherits the L3 class.
	parent, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()})
	if err != nil {
		t.Fatalf("the parent reference was refused: %v", err)
	}
	withProse := `{"schema":"a2a.l3-outcome/1","request_id":"ARCH-342","outcome":"done","note":"all finished"}`
	_, err = sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: parent.MsgID, Text: withProse})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	if evs := auditEvents(t, a.dataDir, "l3_payload_forbidden"); len(evs) == 0 ||
		evs[len(evs)-1]["reason"] != l3scan.ReasonUnknownKey {
		t.Fatalf("the outcome document with an extra member was not refused as unknown_key: %v", evs)
	}
	// An outcome code outside the enum is refused on the same path.
	_, err = sendL3(t, a, localapi.SendRequest{
		To: "b", InReplyTo: parent.MsgID,
		Text: `{"schema":"a2a.l3-outcome/1","request_id":"ARCH-342","outcome":"maybe"}`,
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	// The valid document is accepted and the transport forces the marker.
	resp, err := sendL3(t, a, localapi.SendRequest{
		To: "b", InReplyTo: parent.MsgID, Text: outcomeBody("ARCH-342", "done"),
	})
	if err != nil {
		t.Fatalf("a valid outcome reply was refused: %v", err)
	}
	out, ok := a.st.GetOut(resp.MsgID)
	if !ok {
		t.Fatal("the accepted outcome reply has no outbox row")
	}
	e, err := envelope.Parse(out.Envelope)
	if err != nil || e.Payload == nil || e.Payload.ContentType != l3scan.MediaOutcome {
		t.Fatalf("the outcome marker was not forced: %+v", e)
	}
	if got := auditEvents(t, a.dataDir, "l3_answer_sent"); len(got) != 1 || got[0]["outcome"] != "done" {
		t.Fatalf("outcome acceptance not audited: %v", got)
	}
}
