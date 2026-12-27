package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func admissionQueryFor(policyDomain, from, to, requestID, msgID, actionDigest, envelopeDigest string) dx.AdmissionQuery {
	return dx.AdmissionQuery{
		V: dx.Version, Type: dx.AdmissionQueryType, Domain: policyDomain, From: from, To: to,
		RequestID: requestID, MsgID: msgID, ActionDigest: actionDigest, EnvelopeDigest: envelopeDigest,
		Challenge: strings.Repeat("ab", 32), CreatedAt: ids.Now(),
	}
}

func callDelegationAdmission(t *testing.T, n *Node, peerID string, q dx.AdmissionQuery) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	n.handleDelegationAdmission(w, httptest.NewRequest(http.MethodPost, delegationAdmissionPath, nil), peerID, body, &auth.Fields{})
	return w
}

func verifyAdmissionAnswer(t *testing.T, n *Node, w *httptest.ResponseRecorder, q *dx.AdmissionQuery) *dx.AdmissionResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	pub := n.keys.Sign.Public().(ed25519.PublicKey)
	resp, err := dx.VerifyAdmissionResponse(w.Body.Bytes(), pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.CheckBindings(q); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if resp.KeyID != n.keys.KeyID() || resp.ReceiverNode != n.cfg.NodeID || resp.RequesterNode != q.From {
		t.Fatalf("response endpoints: %+v", resp)
	}
	issued, err1 := ids.Parse(resp.IssuedAt)
	notAfter, err2 := ids.Parse(resp.NotAfter)
	if err1 != nil || err2 != nil || !issued.Before(notAfter) || notAfter.Sub(issued) > dx.MaxAdmissionLifetime {
		t.Fatalf("validity interval: %s/%s", resp.IssuedAt, resp.NotAfter)
	}
	return resp
}

func sameJSONDocument(t *testing.T, a, b []byte) bool {
	t.Helper()
	var av, bv any
	if err := json.Unmarshal(a, &av); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(av, bv)
}

func ensureReceiverClock(t *testing.T, b *reachNode) {
	t.Helper()
	createDelegationClockForTest(t, b)
	b.cfg.DelegationClockEnabled = true
	if b.cfg.DelegationClockUncertaintyMS == 0 {
		b.cfg.DelegationClockUncertaintyMS = 1000
	}
	forceClockSynchronized(t, true)
	if b.delegationClock == nil {
		if err := b.loadDelegationClock(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = b.delegationClock.Close() })
}

func TestDelegationAdmissionQueryDecisions(t *testing.T) {
	_, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	ensureReceiverClock(t, b)
	now := time.Now().UTC()
	first, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, now)
	if err != nil {
		t.Fatal(err)
	}
	q := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)

	resp := verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", q), &q)
	if resp.Decision != dx.DecisionAdmitted || !sameJSONDocument(t, resp.Receipt, first.Receipt) {
		t.Fatalf("admitted: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}
	head, ok, err := b.delegationAudit.Head()
	if err != nil || !ok || head.Event.Decision != "recovery" || head.Event.Reason != "historical_recovery" ||
		head.Event.VerificationStage != "receipt" || head.Event.RequestID != q.RequestID || head.Event.MsgID != q.MsgID {
		t.Fatalf("recovery audit head: %+v, %v, %v", head, ok, err)
	}
	if w := callDelegationAdmission(t, b.Node, "a", q); w.Header().Get(auth.HeaderName) == "" {
		t.Fatal("signed response header missing")
	}

	conflictMsg := q
	conflictMsg.MsgID = ids.UUIDv7()
	resp = verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", conflictMsg), &conflictMsg)
	if resp.Decision != dx.DecisionConflict || string(resp.Receipt) != "null" {
		t.Fatalf("conflict msg: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}
	conflictEnvelope := q
	conflictEnvelope.EnvelopeDigest = "sha256:" + strings.Repeat("ef", 32)
	resp = verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", conflictEnvelope), &conflictEnvelope)
	if resp.Decision != dx.DecisionConflict || string(resp.Receipt) != "null" {
		t.Fatalf("conflict envelope: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}

	unseen := admissionQueryFor(p.Domain, "a", "b", ids.UUIDv7(), ids.UUIDv7(),
		"sha256:"+strings.Repeat("11", 32), "sha256:"+strings.Repeat("22", 32))
	resp = verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", unseen), &unseen)
	if resp.Decision != dx.DecisionUnseen || string(resp.Receipt) != "null" {
		t.Fatalf("unseen: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}

	rejectedID, rejectedMsg := ids.UUIDv7(), ids.UUIDv7()
	rejectedAction, rejectedEnvelope := "sha256:"+strings.Repeat("33", 32), "sha256:"+strings.Repeat("44", 32)
	at := ids.Now()
	rejection := delegationadmission.Rejection{
		Domain: p.Domain, OriginNode: "a", ReceiverNode: "b", RequestID: rejectedID, MsgID: rejectedMsg,
		ActionDigest: rejectedAction, EnvelopeDigest: rejectedEnvelope, Reason: "policy_denied", At: at,
		Audit: &delegationaudit.Event{
			EventTime: at, EventID: ids.UUIDv7(), ReceiverNode: "b", AuthenticatedNode: "a",
			RequestID: rejectedID, MsgID: rejectedMsg, ActionDigest: rejectedAction,
			Decision: "denial", Reason: "policy_denied", VerificationStage: "proof",
		},
	}
	if _, _, err := b.delegationAdmission.Reject(rejection, time.Time{}); err != nil {
		t.Fatal(err)
	}
	rejectedQuery := admissionQueryFor(p.Domain, "a", "b", rejectedID, rejectedMsg, rejectedAction, rejectedEnvelope)
	resp = verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", rejectedQuery), &rejectedQuery)
	if resp.Decision != dx.DecisionRejected || string(resp.Receipt) != "null" {
		t.Fatalf("rejected: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}
}

func TestDelegationAdmissionQueryRestrictsRequester(t *testing.T) {
	_, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	ensureReceiverClock(t, b)
	now := time.Now().UTC()
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, now); err != nil {
		t.Fatal(err)
	}
	q := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)
	if resp := verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", q), &q); resp.Decision != dx.DecisionAdmitted {
		t.Fatalf("baseline: %s", resp.Decision)
	}

	// Presenting a query whose from does not match the authenticated peer is refused.
	w := callDelegationAdmission(t, b.Node, "a", admissionQueryFor(p.Domain, "c", "b",
		q.RequestID, q.MsgID, q.ActionDigest, q.EnvelopeDigest))
	if w.Code != http.StatusBadRequest || w.Body.String() != "bad_query\n" {
		t.Fatalf("from mismatch: %d %s", w.Code, w.Body.String())
	}
	// An authenticated node only sees its own operations, even with a matching request id.
	other := admissionQueryFor(p.Domain, "c", "b", q.RequestID, q.MsgID, q.ActionDigest, q.EnvelopeDigest)
	resp := verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "c", other), &other)
	if resp.Decision != dx.DecisionUnseen || string(resp.Receipt) != "null" {
		t.Fatalf("cross-origin lookup: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}
}

func TestDelegationAdmissionQueryBadRequests(t *testing.T) {
	_, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	ensureReceiverClock(t, b)
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	base := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)
	for name, mutate := range map[string]func(*dx.AdmissionQuery){
		"to":     func(q *dx.AdmissionQuery) { q.To = "a" },
		"domain": func(q *dx.AdmissionQuery) { q.Domain = "other" },
		"from":   func(q *dx.AdmissionQuery) { q.From = "c" },
	} {
		t.Run(name, func(t *testing.T) {
			q := base
			mutate(&q)
			w := callDelegationAdmission(t, b.Node, "a", q)
			if w.Code != http.StatusBadRequest || w.Body.String() != "bad_query\n" {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
		})
	}
	for name, raw := range map[string]string{"empty": "", "object": "{}", "null": "null", "bad": "{"} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			b.handleDelegationAdmission(w, httptest.NewRequest(http.MethodPost, delegationAdmissionPath, nil), "a", []byte(raw), &auth.Fields{})
			if w.Code != http.StatusBadRequest || w.Body.String() != "bad_query\n" {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestDelegationAdmissionQueryFailsClosed(t *testing.T) {
	_, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	q := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)
	checkUnavailable := func(t *testing.T) {
		t.Helper()
		w := callDelegationAdmission(t, b.Node, "a", q)
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != "delegation_unavailable\n" {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	}
	for name, kill := range map[string]func(*Node){
		"receiver disabled": func(n *Node) { n.cfg.DelegationReceiverEnabled = false },
		"missing admission": func(n *Node) { n.delegationAdmission = nil },
		"missing policy":    func(n *Node) { n.delegationPolicy = nil },
		"missing protection": func(n *Node) {
			n.protection = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			enabled, admission, policy, protection := b.cfg.DelegationReceiverEnabled, b.delegationAdmission, b.delegationPolicy, b.protection
			t.Cleanup(func() {
				b.cfg.DelegationReceiverEnabled, b.delegationAdmission, b.delegationPolicy, b.protection = enabled, admission, policy, protection
			})
			kill(b.Node)
			checkUnavailable(t)
		})
	}
	if err := b.delegationAdmission.Close(); err != nil {
		t.Fatal(err)
	}
	checkUnavailable(t)
}

func TestDelegationAdmissionExchange(t *testing.T) {
	a, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	ensureReceiverClock(t, b)
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	q := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)
	_, resp, err := a.fetchDelegationAdmission(t.Context(), "b", &q)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != dx.DecisionAdmitted || resp.KeyID != b.keys.KeyID() {
		t.Fatalf("fetched response: %+v", resp)
	}
	if err := resp.CheckBindings(&q); err != nil {
		t.Fatal(err)
	}

	bad := q
	bad.From, bad.To = "b", "a"
	if _, _, err := a.fetchDelegationAdmission(t.Context(), "b", &bad); err == nil {
		t.Fatal("accepted reversed endpoints")
	}
	if _, _, err := a.fetchDelegationAdmission(t.Context(), "b", nil); err == nil {
		t.Fatal("accepted nil query")
	}
	if _, _, err := a.fetchDelegationAdmission(t.Context(), "missing", &q); err == nil {
		t.Fatal("accepted unknown peer")
	}
}

func TestAdmissionResponseValidity(t *testing.T) {
	base := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	resp := &dx.AdmissionResponse{
		IssuedAt: ids.Format(base),
		NotAfter: ids.Format(base.Add(dx.MaxAdmissionLifetime)),
	}
	trusted := func(now time.Time, uncertainty time.Duration) delegationclock.TrustedTime {
		t.Helper()
		v, err := delegationclock.NewTrusted(now, uncertainty)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct {
		name    string
		trusted delegationclock.TrustedTime
		wantErr bool
	}{
		{"at issuance", trusted(base, 0), false},
		{"before expiry", trusted(base.Add(dx.MaxAdmissionLifetime-time.Millisecond), 0), false},
		{"at expiry", trusted(base.Add(dx.MaxAdmissionLifetime), 0), true},
		{"after expiry", trusted(base.Add(dx.MaxAdmissionLifetime+time.Second), 0), true},
		{"future within allowance", trusted(base.Add(-2*time.Second), 0), false},
		{"future beyond allowance", trusted(base.Add(-2*time.Second-time.Millisecond), 0), true},
		{"uncertainty reaches expiry", trusted(base.Add(dx.MaxAdmissionLifetime-time.Second), time.Second), true},
		{"uncertainty before expiry", trusted(base.Add(dx.MaxAdmissionLifetime-time.Second-time.Millisecond), time.Second), false},
		{"uncertainty extends future allowance", trusted(base.Add(-3*time.Second), time.Second), false},
		{"uncertainty future beyond allowance", trusted(base.Add(-3*time.Second-time.Millisecond), time.Second), true},
		{"zero time", delegationclock.TrustedTime{}, true},
		{"uncertainty above limit", delegationclock.TrustedTime{Now: base, Uncertainty: delegationclock.MaxUncertainty + time.Millisecond}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkAdmissionResponseValidity(resp, tc.trusted)
			if tc.wantErr && err == nil {
				t.Fatal("accepted response outside its validity window")
			}
			if !tc.wantErr && err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := checkAdmissionResponseValidity(nil, trusted(base, 0)); err == nil {
		t.Fatal("accepted nil response")
	}
	long := *resp
	long.NotAfter = ids.Format(base.Add(dx.MaxAdmissionLifetime + time.Millisecond))
	if err := checkAdmissionResponseValidity(&long, trusted(base, 0)); err == nil {
		t.Fatal("accepted lifetime above 30 seconds")
	}
}

func TestDelegationAdmissionFetchValidity(t *testing.T) {
	a, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	ensureReceiverClock(t, b)
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	q := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)

	var bodies [][]byte
	peer, _ := a.peer("b")
	client := a.httpClient(peer, b.pub.TLSSPKI)
	inner := client.Transport
	client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			bodies = append(bodies, raw)
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		return inner.RoundTrip(r)
	})

	raw, resp, err := a.fetchDelegationAdmission(t.Context(), "b", &q)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != dx.DecisionAdmitted || len(raw) == 0 {
		t.Fatalf("fetched response: %+v", resp)
	}
	if len(bodies) != 1 {
		t.Fatalf("captured %d request bodies", len(bodies))
	}
	want, err := jcs.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bodies[0], want) {
		t.Fatalf("request body is not canonical JCS: %s", bodies[0])
	}
	plain, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(plain, want) {
		t.Fatal("json.Marshal and jcs.Marshal unexpectedly match; canonical check is ineffective")
	}

	// Each fetch receives a freshly issued response, so injected times are
	// offset from the local clock rather than from an earlier response.
	now := time.Now().UTC()
	ok, err := delegationclock.NewTrusted(now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.fetchDelegationAdmissionAt(t.Context(), "b", &q, &ok); err != nil {
		t.Fatalf("valid injected time: %v", err)
	}
	expired, err := delegationclock.NewTrusted(now.Add(2*time.Minute), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.fetchDelegationAdmissionAt(t.Context(), "b", &q, &expired); err == nil {
		t.Fatal("accepted expired admission response")
	}
	future, err := delegationclock.NewTrusted(now.Add(-time.Minute), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.fetchDelegationAdmissionAt(t.Context(), "b", &q, &future); err == nil {
		t.Fatal("accepted future admission response")
	}
}

func TestDelegationAdmissionFetchClockFailsClosed(t *testing.T) {
	a, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	ensureReceiverClock(t, b)
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	q := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)
	createDelegationClockForTest(t, a)
	a.cfg.DelegationClockEnabled = true
	a.cfg.DelegationClockUncertaintyMS = 1000
	if _, _, err := a.fetchDelegationAdmission(t.Context(), "b", &q); err == nil {
		t.Fatal("accepted response without a trusted clock reading")
	}
	forceClockSynchronized(t, true)
	if err := a.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.delegationClock != nil {
			_ = a.delegationClock.Close()
		}
	})
	if _, resp, err := a.fetchDelegationAdmission(t.Context(), "b", &q); err != nil || resp.Decision != dx.DecisionAdmitted {
		t.Fatalf("sampled clock fetch: %+v, %v", resp, err)
	}
}

func TestDelegationAdmissionRecoveryAuditDecisions(t *testing.T) {
	_, b, p, prepared, fresh, msgID, envelopeDigest := receiverFixture(t)
	ensureReceiverClock(t, b)
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, envelopeDigest, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	q := admissionQueryFor(p.Domain, "a", "b", prepared.Protected.Credential.RequestID, msgID,
		prepared.ActionDigest, envelopeDigest)

	headSeq := func() uint64 {
		t.Helper()
		head, ok, err := b.delegationAudit.Head()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return 0
		}
		return head.Seq
	}

	conflict := q
	conflict.MsgID = ids.UUIDv7()
	before := headSeq()
	resp := verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", conflict), &conflict)
	if resp.Decision != dx.DecisionConflict || string(resp.Receipt) != "null" {
		t.Fatalf("conflict: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}
	if got := headSeq(); got != before {
		t.Fatalf("conflict recovery wrote audit seq %d, want %d", got, before)
	}

	unseen := admissionQueryFor(p.Domain, "a", "b", ids.UUIDv7(), ids.UUIDv7(),
		"sha256:"+strings.Repeat("11", 32), "sha256:"+strings.Repeat("22", 32))
	before = headSeq()
	resp = verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", unseen), &unseen)
	if resp.Decision != dx.DecisionUnseen || string(resp.Receipt) != "null" {
		t.Fatalf("unseen: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}
	if got := headSeq(); got != before {
		t.Fatalf("unseen recovery wrote audit seq %d, want %d", got, before)
	}

	rejectedID, rejectedMsg := ids.UUIDv7(), ids.UUIDv7()
	rejectedAction, rejectedEnvelope := "sha256:"+strings.Repeat("33", 32), "sha256:"+strings.Repeat("44", 32)
	at := ids.Now()
	rejection := delegationadmission.Rejection{
		Domain: p.Domain, OriginNode: "a", ReceiverNode: "b", RequestID: rejectedID, MsgID: rejectedMsg,
		ActionDigest: rejectedAction, EnvelopeDigest: rejectedEnvelope, Reason: "policy_denied", At: at,
		Audit: &delegationaudit.Event{
			EventTime: at, EventID: ids.UUIDv7(), ReceiverNode: "b", AuthenticatedNode: "a",
			RequestID: rejectedID, MsgID: rejectedMsg, ActionDigest: rejectedAction,
			Decision: "denial", Reason: "policy_denied", VerificationStage: "proof",
		},
	}
	if _, _, err := b.delegationAdmission.Reject(rejection, time.Time{}); err != nil {
		t.Fatal(err)
	}
	rejectedQuery := admissionQueryFor(p.Domain, "a", "b", rejectedID, rejectedMsg, rejectedAction, rejectedEnvelope)
	before = headSeq()
	resp = verifyAdmissionAnswer(t, b.Node, callDelegationAdmission(t, b.Node, "a", rejectedQuery), &rejectedQuery)
	if resp.Decision != dx.DecisionRejected || string(resp.Receipt) != "null" {
		t.Fatalf("rejected: decision=%s receipt=%s", resp.Decision, resp.Receipt)
	}
	head, ok, err := b.delegationAudit.Head()
	if err != nil || !ok || head.Seq != before+1 || head.Event.Decision != "recovery" || head.Event.Reason != "historical_recovery" ||
		head.Event.VerificationStage != "proof" || head.Event.RequestID != rejectedID || head.Event.MsgID != rejectedMsg {
		t.Fatalf("rejected recovery audit head: %+v, %v, %v", head, ok, err)
	}
	out, ok, err := b.delegationAdmission.LookupOutcome(head.Event.EventID)
	if err != nil || !ok || out.Decision != "recovery" || out.Reason != "historical_recovery" || out.RequestID != rejectedID {
		t.Fatalf("rejected recovery outcome: %+v, %v, %v", out, ok, err)
	}
}
