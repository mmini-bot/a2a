package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationsender"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// Both directions go through peerMux, including the receiver's status call.
// The transport uses recorders so all authentication runs without sockets.
func protectedSyncPair(t *testing.T) (*reachNode, *reachNode, *delegationsender.Prepared) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	signer := newRosterSigner(t)
	a, b := capabilityPairWithSigner(t, signer, nil)
	target, _ := a.rosterNode(b.cfg.NodeID)
	signer.publish([]roster.Node{withListen(a.pub, target.Listen...), *target}, a, b)
	reverse, _ := b.peer(a.cfg.NodeID)
	mux := a.peerMux()
	b.httpClient(reverse, a.pub.TLSSPKI).Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Result(), nil
	})
	installProtection(t, a, dp.RequiredFresh)
	installProtection(t, b, dp.RequiredFresh)
	callerPub, caller, err := ed25519.GenerateKey(nil)
	must(err)
	issuerPub, issuer, err := ed25519.GenerateKey(nil)
	must(err)
	p := installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
		r := &p.Rules[0]
		r.CallerKey = identity.SignKeyString(callerPub)
		r.IssuerKey = identity.SignKeyString(issuerPub)
		r.StatusNode, r.StatusKey = a.cfg.NodeID, a.pub.SignKey
	})
	a.delegationPolicy = p
	a.cfg.DelegationPolicyEnabled, a.cfg.DelegationPolicyKey = true, b.cfg.DelegationPolicyKey
	r := p.Rules[0]
	status, err := ds.CreateStore(filepath.Join(a.dataDir, "state", "delegation-status"), filepath.Join(a.dataDir, "protected", "delegation-status.head"), a.keys.Sign,
		ds.Config{Domain: p.Domain, Issuer: r.Issuer, RuleID: r.RuleID, StatusNode: r.StatusNode, StatusKID: a.keys.KeyID()})
	must(err)
	must(status.Close())
	a.cfg.DelegationStatusEnabled, a.cfg.DelegationStatusRuleID = true, r.RuleID
	status, err = a.loadDelegationStatus()
	must(err)
	a.delegationStatus = status
	t.Cleanup(func() { _ = status.Close() })
	initProtectedReceiver(t, b)
	createDelegationClockForTest(t, b)
	b.cfg.DelegationClockEnabled, b.cfg.DelegationClockUncertaintyMS = true, 100
	forceClockSynchronized(t, true)
	must(b.loadDelegationClock())
	t.Cleanup(func() { _ = b.delegationClock.Close() })
	data := []byte("protected delivery")
	action, err := delegationsender.BuildAction(delegationsender.ActionInput{
		Domain: p.Domain, RequestID: ids.UUIDv7(), SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent,
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode,
		DestinationAgent: r.DestinationAgent, Operation: r.Operation, Parameters: dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType},
	}, data)
	must(err)
	actionDigest, err := action.Digest()
	must(err)
	pd, err := p.Digest()
	must(err)
	now := time.Now().UTC().Truncate(time.Millisecond)
	start := ids.Format(now.Add(-5 * time.Second))
	cred, err := credential.SignV2(&credential.CredentialV2{V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: r.Issuer, IssuerKID: identity.Fingerprint(issuerPub),
		Domain: p.Domain, RuleID: r.RuleID, RosterSeq: uint64(p.RosterSeq), RosterDigest: p.RosterDigest, PolicySeq: uint64(p.Seq), PolicyDigest: pd,
		SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent, RepresentedAgent: r.RepresentedAgent, CallerKID: identity.Fingerprint(callerPub),
		AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode, DestinationAgent: r.DestinationAgent, Scope: []string{r.Operation},
		Operation: r.Operation, MessageKind: r.MessageKind, RequestID: action.RequestID, ActionDigest: actionDigest, SingleUse: true,
		IssuedAt: start, NotBefore: start, NotAfter: ids.Format(now.Add(45 * time.Second))}, issuer)
	must(err)
	_, err = status.RegisterCredential(cred)
	must(err)
	raw, err := jcs.Marshal(p)
	must(err)
	key, err := a.cfg.PolicyPublicKey()
	must(err)
	prepared, err := delegationsender.Prepare(delegationsender.Request{LocalNode: a.cfg.NodeID, Action: *action, Data: data, CredentialRaw: cred,
		PolicyRaw: raw, PolicyKey: key, Caller: caller, CreatedAt: ids.Format(now), Deadline: ids.Format(now.Add(25 * time.Second)),
		RecipientKey: b.keys.Enc.PublicKey(), EnvelopeSigner: a.keys.Sign, Trusted: delegationclock.TrustedTime{Now: now}})
	must(err)
	_, _, err = a.enqueueProtectedOutbox(prepared)
	must(err)
	return a, b, prepared
}

func TestProtectedDirectSync(t *testing.T) {
	for _, pull := range []bool{false, true} {
		path := pathPush
		if pull {
			path = pathPulledByPeer
		}
		t.Run(path, func(t *testing.T) {
			a, b, prepared := protectedSyncPair(t)
			st, err := store.Open(a.dataDir)
			if err != nil {
				t.Fatal(err)
			}
			a.st = st
			if a.dueCount(b.cfg.NodeID, time.Now()) != 1 || len(a.pendingFor(b.cfg.NodeID, false)) != 0 {
				t.Fatal("incorrect sync eligibility")
			}
			initiator, responder := a, b
			if pull {
				initiator, responder = b, a
			}
			peer, _ := initiator.peer(responder.cfg.NodeID)
			if err := initiator.syncOnce(t.Context(), peer); err != nil {
				t.Fatal(err)
			}
			if pull {
				row, _ := a.st.GetOut(prepared.MsgID)
				if row.State != envelope.InFlight || row.Attempts != 1 || row.NextAttempt.IsZero() {
					t.Fatalf("pull before ack: %+v", row)
				}
				if err := initiator.syncOnce(t.Context(), peer); err != nil {
					t.Fatal(err)
				}
			}
			row, _ := a.st.GetOut(prepared.MsgID)
			if row.State != envelope.Accepted || !row.Final() || row.AcceptedAt == "" || row.Path != path || row.Attempts != 1 || len(row.Receipts) != 1 || row.FirstAttemptAt == "" || row.LastAttemptAt == "" || !row.NextAttempt.IsZero() {
				t.Fatalf("state=%s attempts=%d path=%s reason=%s receipts=%d", row.State, row.Attempts, row.Path, row.Reason, len(row.Receipts))
			}
			admitted, found, err := b.delegationAdmission.Lookup(prepared.Credential.Domain, a.cfg.NodeID, prepared.Credential.RequestID)
			if err != nil || !found || admitted.EnvelopeDigest != prepared.EnvelopeDigest || !bytes.Equal(admitted.Receipt, row.Receipts[0]) {
				t.Fatalf("admission or receipt mismatch: %v", err)
			}
			if _, ok := b.st.GetIn(a.cfg.NodeID, prepared.MsgID); ok {
				t.Fatal("protected message entered ordinary inbox")
			}
			if err := initiator.syncOnce(t.Context(), peer); err != nil {
				t.Fatal(err)
			}
			row, _ = a.st.GetOut(prepared.MsgID)
			if row.Attempts != 1 || len(a.protectedPendingFor(b.cfg.NodeID, false)) != 0 {
				t.Fatal("reoffered accepted operation")
			}
			a.expireProtected(row.Deadline.Add(time.Minute))
			row, _ = a.st.GetOut(prepared.MsgID)
			if row.State != envelope.Accepted || len(row.Receipts) != 1 {
				t.Fatal("expiry replaced accepted admission evidence")
			}
		})
	}
}

func TestProtectedAttemptRejectsStaleOrTerminalRows(t *testing.T) {
	a, _, prepared := protectedSyncPair(t)
	row, _ := a.st.GetOut(prepared.MsgID)
	stale := *row
	if err := a.st.UpdateOut(row.MsgID, func(r *store.OutRecord) error {
		r.Attempts = 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if wraps := a.recordAttempts([]*store.OutRecord{&stale}, pathPush, true); len(wraps) != 0 {
		t.Fatalf("counted stale protected attempt: %+v", wraps)
	}
	after, _ := a.st.GetOut(row.MsgID)
	if after.Attempts != 1 || after.LastAttemptAt != "" || after.State != envelope.Queued {
		t.Fatalf("stale attempt changed row: %+v", after)
	}
	if err := a.st.UpdateOut(row.MsgID, func(r *store.OutRecord) error {
		r.SetState(envelope.Accepted, "test accepted")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	terminal, _ := a.st.GetOut(row.MsgID)
	if wraps := a.recordAttempts([]*store.OutRecord{terminal}, pathPush, true); len(wraps) != 0 {
		t.Fatalf("counted attempt on terminal protected row: %+v", wraps)
	}
	after, _ = a.st.GetOut(row.MsgID)
	if after.State != envelope.Accepted || after.Attempts != terminal.Attempts ||
		after.LastAttemptAt != terminal.LastAttemptAt || len(after.History) != len(terminal.History) {
		t.Fatalf("terminal protected row changed: %+v", after)
	}
}

func TestProtectedDirectCapabilityGate(t *testing.T) {
	a, b, prepared := protectedSyncPair(t)
	peer, _ := a.peer(b.cfg.NodeID)
	client := a.httpClient(peer, b.pub.TLSSPKI)
	transport := client.Transport
	// Refusals and even correctly signed statements for a different
	// authorization context cannot qualify the pending row.
	mode := "missing"
	queries := 0
	client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != capabilityPath {
			body, _ := r.GetBody()
			raw, _ := io.ReadAll(body)
			body.Close()
			var req exchange.Request
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Fatal(err)
			}
			for _, w := range req.Envelopes {
				e, err := envelope.Parse(w.Envelope)
				if err != nil || e.MsgID == prepared.MsgID || e.IdempotencyKey == prepared.Action.RequestID || e.Kind == envelope.KindProtected {
					t.Fatalf("withheld operation offered under %s", mode)
				}
			}
			return transport.RoundTrip(r)
		}
		queries++
		rec := httptest.NewRecorder()
		b.admit(func(w http.ResponseWriter, r *http.Request, id string, body []byte, f *auth.Fields) {
			if mode == "missing" {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			out := httptest.NewRecorder()
			b.handleDelegationCapabilities(out, r, id, body, f)
			c, err := dx.ParseCapability(out.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "observe":
				c.Protection = dx.ProtectionObserve
			case "wrong head":
				c.PolicySeq++
			case "wrong tuple":
				c.SubjectAgent = "different"
			case "wrong challenge":
				c.Challenge = strings.Repeat("ab", 32)
			case "expired":
				c.IssuedAt = ids.Format(time.Now().Add(-time.Minute))
				c.NotAfter = ids.Format(time.Now().Add(-time.Second))
			}
			signed, err := dx.SignCapability(c, b.keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "bad signature" {
				signed = bytes.Replace(signed, []byte(c.Sig), []byte(strings.Repeat("A", len(c.Sig))), 1)
			}
			b.writeSigned(w, r, id, f.Nonce, signed)
		}).ServeHTTP(rec, r)
		return rec.Result(), nil
	})
	e, raw, err := a.makeEnvelope(b.cfg.NodeID, envelope.KindText, []byte("ordinary"), "text/plain", envOpts{FromAgent: "operator", ToAgent: "operator", Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	putOutRow(t, a.Node, &store.OutRecord{MsgID: e.MsgID, Kind: e.Kind, Peer: e.To, State: envelope.Queued, Deadline: mustTime(t, e.Deadline), Envelope: raw})
	for i, scenario := range []string{"missing", "observe", "wrong head", "wrong tuple", "wrong challenge", "expired", "bad signature"} {
		mode = scenario
		if err := a.syncOnce(t.Context(), peer); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		row, _ := a.st.GetOut(prepared.MsgID)
		if row.State != envelope.Queued || row.Attempts != 0 || queries != i+1 {
			t.Fatalf("%s: state=%s attempts=%d queries=%d", mode, row.State, row.Attempts, queries)
		}
		ordinary, _ := a.st.GetOut(e.MsgID)
		if ordinary.State != envelope.Accepted {
			t.Fatalf("ordinary delivery: %s %s", ordinary.State, ordinary.Reason)
		}
	}
	client.Transport = transport
	if err := a.syncOnce(t.Context(), peer); err != nil {
		t.Fatal(err)
	}
	row, _ := a.st.GetOut(prepared.MsgID)
	if row.State != envelope.Accepted || row.Attempts != 1 {
		t.Fatal("fresh capability did not release row")
	}
}

func TestProtectedDirectRetryEvidence(t *testing.T) {
	a, b, prepared := protectedSyncPair(t)
	peer, _ := a.peer(b.cfg.NodeID)
	client := a.httpClient(peer, b.pub.TLSSPKI)
	transport := client.Transport
	var queries, attempts int
	client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == capabilityPath {
			queries++
			return transport.RoundTrip(r)
		}
		rec := httptest.NewRecorder()
		b.admit(func(w http.ResponseWriter, r *http.Request, id string, body []byte, f *auth.Fields) {
			var req exchange.Request
			if err := json.Unmarshal(body, &req); err != nil {
				t.Fatal(err)
			}
			resp := exchange.Response{From: b.cfg.NodeID, To: id, RosterSeq: b.rs.Seq()}
			for _, wr := range req.Envelopes {
				attempts++
				if wr.Attempt != attempts || !bytes.Equal(wr.Envelope, prepared.Envelope) {
					t.Fatal("signed envelope changed on retry")
				}
				ans := store.Answer{MsgID: prepared.MsgID, Status: store.AnswerAccepted}
				switch attempts {
				case 1:
					continue // missing result
				case 2:
					ans.Status = store.AnswerRetry
				case 3: // ordinary acknowledgement
				case 4:
					ans.Receipt = receiptBytes(t, b, prepared.MsgID, envelope.StageAccepted, "", "")
				case 5:
					ans.Receipt = receiptBytes(t, b, prepared.MsgID, envelope.StageAccepted, "", "delegation.v1 sha256:"+strings.Repeat("0", 64))
				case 6:
					ans.Receipt = receiptBytes(t, b, prepared.MsgID, envelope.StageAccepted, "", "delegation.v1 "+prepared.EnvelopeDigest)
					ans.Receipt = resignReceipt(t, ans.Receipt, a.keys.Sign, func(*envelope.Envelope) {})
				case 7:
					ans.Status = store.AnswerRejected // unsigned refusal
				case 8:
					ans.Receipt = receiptBytes(t, b, ids.UUIDv7(), envelope.StageAccepted, "", "delegation.v1 "+prepared.EnvelopeDigest)
				case 9:
					ans.Receipt = receiptBytes(t, b, prepared.MsgID, envelope.StageRejected, "", "refused")
				case 10:
					ans.Receipt, _ = b.makeProtectedReceipt(id, prepared.MsgID, prepared.EnvelopeDigest, mustTime(t, prepared.Proof.Deadline))
				default:
					ans = b.acceptInbound(id, wr, pathPushedByPeer)
				}
				resp.Results = append(resp.Results, ans)
			}
			b.writeSigned(w, r, id, f.Nonce, resp)
		}).ServeHTTP(rec, r)
		return rec.Result(), nil
	})
	for i := 1; i <= 11; i++ {
		start := time.Now()
		if err := a.syncOnce(t.Context(), peer); err != nil {
			t.Fatal(err)
		}
		row, _ := a.st.GetOut(prepared.MsgID)
		if row.Attempts != i || attempts != i || queries != 1 || !bytes.Equal(row.Envelope, prepared.Envelope) {
			t.Fatalf("round %d: attempts=%d wire=%d queries=%d", i, row.Attempts, attempts, queries)
		}
		if i == 11 {
			if row.State != envelope.Accepted || row.RetryCount != 10 || len(row.Receipts) != 1 || row.AcceptedAt == "" {
				t.Fatalf("final state=%s reason=%s", row.State, row.Reason)
			}
			break
		}
		if row.State != envelope.Queued || !row.NextAttempt.Before(row.Deadline) || row.NextAttempt.Before(start) || row.RetryCount != i || row.AcceptedAt != "" || len(row.Receipts) > 0 {
			t.Fatalf("round %d: state=%s retries=%d next=%v", i, row.State, row.RetryCount, row.NextAttempt)
		}
		if i == 1 {
			if err := a.st.UpdateOut(row.MsgID, func(r *store.OutRecord) error { r.NextAttempt = r.Deadline; return nil }); err != nil {
				t.Fatal(err)
			}
			if err := a.syncOnce(t.Context(), peer); err != nil || attempts != i {
				t.Fatalf("retry during backoff: %v", err)
			}
		}
		if err := a.st.UpdateOut(row.MsgID, func(r *store.OutRecord) error { r.NextAttempt = time.Time{}; return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProtectedDirectLostResponseAndConcurrentSync(t *testing.T) {
	a, b, prepared := protectedSyncPair(t)
	peer, _ := a.peer(b.cfg.NodeID)
	client := a.httpClient(peer, b.pub.TLSSPKI)
	transport := client.Transport
	var requests atomic.Int32
	client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		resp, err := transport.RoundTrip(r)
		if err == nil && r.URL.Path == "/v1/sync" && requests.Add(1) == 1 {
			resp.Body.Close()
			return nil, errors.New("lost response")
		}
		return resp, err
	})
	if err := a.syncOnce(t.Context(), peer); err == nil {
		t.Fatal("expected lost response")
	}
	row, _ := a.st.GetOut(prepared.MsgID)
	admitted, found, err := b.delegationAdmission.Lookup(prepared.Action.Domain, a.cfg.NodeID, prepared.Action.RequestID)
	if err != nil || !found || row.State != envelope.Queued || row.Attempts != 1 || row.RetryCount != 1 || row.NextAttempt.IsZero() {
		t.Fatalf("lost response: found=%v err=%v state=%s", found, err, row.State)
	}
	a.mu.Lock()
	for _, ep := range peer.eps {
		ep.notBefore = time.Now().Add(time.Minute)
	}
	a.mu.Unlock()
	if err := a.st.UpdateOut(row.MsgID, func(r *store.OutRecord) error { r.NextAttempt = time.Time{}; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := a.syncOnce(t.Context(), peer); err == nil {
		t.Fatal("expected endpoint backoff")
	}
	row, _ = a.st.GetOut(prepared.MsgID)
	if row.Attempts != 1 {
		t.Fatal("counted unsent attempt")
	}
	a.mu.Lock()
	for _, ep := range peer.eps {
		ep.notBefore = time.Time{}
	}
	a.mu.Unlock()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := a.syncOnce(t.Context(), peer); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	row, _ = a.st.GetOut(prepared.MsgID)
	if row.State != envelope.Accepted || row.Attempts != 2 || len(row.Receipts) != 1 || !bytes.Equal(admitted.Receipt, row.Receipts[0]) {
		t.Fatalf("recovery: state=%s attempts=%d", row.State, row.Attempts)
	}
}

func TestProtectedDirectRefusalAndExpiry(t *testing.T) {
	a, b, prepared := protectedSyncPair(t)
	peer, _ := a.peer(b.cfg.NodeID)
	// A receiver that cannot admit signs a refusal. Its reason is carried
	// inside the verified receipt.
	b.cfg.DelegationReceiverEnabled = false
	if err := a.syncOnce(t.Context(), peer); err != nil {
		t.Fatal(err)
	}
	row, _ := a.st.GetOut(prepared.MsgID)
	if row.State != envelope.Rejected || !row.Final() || row.Attempts != 1 || len(row.Receipts) != 1 || row.AcceptedAt != "" {
		t.Fatalf("refusal: %s reason=%s", row.State, row.Reason)
	}
	a.expireProtected(row.Deadline.Add(time.Second))
	row, _ = a.st.GetOut(row.MsgID)
	if row.State != envelope.Rejected {
		t.Fatal("expiry replaced rejection")
	}

	other := preparedProtectedOutboxFixture(t, a, b, ids.UUIDv7(), []byte("expiry"))
	queued, _, err := a.enqueueProtectedOutbox(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.st.UpdateOut(queued.MsgID, func(r *store.OutRecord) error {
		r.Attempts = 1
		r.SetState(envelope.InFlight, "awaiting acknowledgment")
		r.NextAttempt = r.Deadline
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.expireProtected(queued.Deadline.Add(-time.Millisecond))
	before, _ := a.st.GetOut(queued.MsgID)
	if before.State != envelope.InFlight {
		t.Fatal("early expiry")
	}
	a.expireProtected(queued.Deadline)
	expired, _ := a.st.GetOut(queued.MsgID)
	if expired.State != envelope.Expired || !expired.State.Final() || !expired.NextAttempt.IsZero() || !bytes.Equal(expired.Envelope, other.Envelope) {
		t.Fatal("expiry failed")
	}
	retries := expired.RetryCount
	// Unsigned, invalid and late-signed answers must leave the expired row
	// exactly as it is.
	if err := a.applyDirectAnswer(b.cfg.NodeID, store.Answer{MsgID: queued.MsgID, Status: store.AnswerAccepted}); err != nil {
		t.Fatal(err)
	}
	if later, _ := a.st.GetOut(queued.MsgID); later.State != envelope.Expired || len(later.Receipts) != 0 || later.RetryCount != retries {
		t.Fatal("late unsigned answer reopened expired row")
	}
	invalid, err := b.makeProtectedReceipt(a.cfg.NodeID, queued.MsgID, "sha256:"+strings.Repeat("0", 64), queued.Deadline.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.applyDirectAnswer(b.cfg.NodeID, store.Answer{MsgID: queued.MsgID, Status: store.AnswerAccepted, Receipt: invalid}); err != nil {
		t.Fatal(err)
	}
	if later, _ := a.st.GetOut(queued.MsgID); later.State != envelope.Expired || len(later.Receipts) != 0 || later.RetryCount != retries {
		t.Fatal("late invalid receipt reopened expired row")
	}
	late, err := b.makeProtectedReceipt(a.cfg.NodeID, queued.MsgID, other.EnvelopeDigest, queued.Deadline)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.applyDirectAnswer(b.cfg.NodeID, store.Answer{MsgID: queued.MsgID, Status: store.AnswerAccepted, Receipt: late}); err != nil {
		t.Fatal(err)
	}
	if later, _ := a.st.GetOut(queued.MsgID); later.State != envelope.Expired || len(later.Receipts) != 0 || later.RetryCount != retries {
		t.Fatal("late-signed receipt reopened expired row")
	}
	if a.st.Purge(time.Now().Add(29*24*time.Hour)).Outbox != 0 {
		t.Fatal("early purge")
	}
	if _, reused, err := a.enqueueProtectedOutbox(other); err != nil || !reused {
		t.Fatal("lost request binding", err)
	}
	if a.st.Purge(time.Now().Add(31*24*time.Hour)).Outbox != 2 {
		t.Fatal("terminal protected rows leaked")
	}
}

func TestProtectedDirectLateSignedReceipt(t *testing.T) {
	a, b, prepared := protectedSyncPair(t)
	row, ok := a.st.GetOut(prepared.MsgID)
	if !ok {
		t.Fatal("missing protected row")
	}
	wraps := a.recordAttempts([]*store.OutRecord{row}, pathPush, true)
	if len(wraps) != 1 {
		t.Fatalf("attempt not recorded: %+v", wraps)
	}
	// The receiver admits and signs its receipt before the deadline. The
	// sender's copy of that receipt arrives only after the deadline passes.
	ans := b.acceptInbound(a.cfg.NodeID, wraps[0], pathPushedByPeer)
	if ans.Status != store.AnswerAccepted || len(ans.Receipt) == 0 {
		t.Fatalf("receiver did not accept before deadline: %+v", ans)
	}
	sent, _ := a.st.GetOut(prepared.MsgID)
	rc, err := a.verifyProtectedAnswer(sent, ans)
	if err != nil {
		t.Fatalf("receipt signed before deadline did not verify: %v", err)
	}
	signedAt, err := ids.Parse(rc.At)
	if err != nil || !signedAt.Before(sent.Deadline) {
		t.Fatalf("fixture receipt signed at %q is not before deadline %v", rc.At, sent.Deadline)
	}
	a.expireProtected(sent.Deadline)
	expired, _ := a.st.GetOut(prepared.MsgID)
	if expired.State != envelope.Expired || len(expired.Receipts) != 0 || !bytes.Equal(expired.Envelope, prepared.Envelope) {
		t.Fatalf("protected row did not expire: %+v", expired)
	}
	// The receipt returns through the peer acknowledgement path after expiry.
	reverse, ok := b.peer(a.cfg.NodeID)
	if !ok {
		t.Fatal("missing reverse peer")
	}
	b.mu.Lock()
	reverse.pendingAcks = append(reverse.pendingAcks, ans)
	b.mu.Unlock()
	if err := b.syncOnce(t.Context(), reverse); err != nil {
		t.Fatalf("late acknowledgement sync: %v", err)
	}
	after, _ := a.st.GetOut(prepared.MsgID)
	if after.State != envelope.Accepted || !after.Final() || after.AcceptedAt != rc.At || after.Reason != "" ||
		!after.NextAttempt.IsZero() || len(after.Receipts) != 1 || !bytes.Equal(after.Receipts[0], ans.Receipt) ||
		len(after.ReceiptStages) != 1 || after.ReceiptStages[0] != envelope.StageAccepted {
		t.Fatalf("late signed receipt not committed: %+v", after)
	}
	admitted, found, err := b.delegationAdmission.Lookup(prepared.Credential.Domain, a.cfg.NodeID, prepared.Credential.RequestID)
	if err != nil || !found || admitted.EnvelopeDigest != prepared.EnvelopeDigest || !bytes.Equal(admitted.Receipt, after.Receipts[0]) {
		t.Fatalf("admission evidence mismatch: found=%v err=%v", found, err)
	}
	// Re-delivery is idempotent, the row is not offered again and its request
	// binding stays usable for the full deduplication window.
	if err := a.applyDirectAnswer(b.cfg.NodeID, ans); err != nil {
		t.Fatal(err)
	}
	again, _ := a.st.GetOut(prepared.MsgID)
	if again.State != envelope.Accepted || len(again.Receipts) != 1 || !bytes.Equal(again.Receipts[0], ans.Receipt) {
		t.Fatalf("late receipt redelivery changed evidence: %+v", again)
	}
	if len(a.protectedPendingFor(b.cfg.NodeID, false)) != 0 {
		t.Fatal("accepted row offered again")
	}
	if existing, reused, err := a.enqueueProtectedOutbox(prepared); err != nil || !reused || existing.MsgID != prepared.MsgID {
		t.Fatalf("idempotent enqueue after late receipt: row=%v reused=%v err=%v", existing, reused, err)
	}
	if res := a.st.Purge(time.Now().Add(store.DedupWindow - time.Hour)); res.Outbox != 0 {
		t.Fatalf("late admission evidence purged inside retention window: %+v", res)
	}
	if res := a.st.Purge(time.Now().Add(store.DedupWindow + time.Hour)); res.Outbox != 1 {
		t.Fatalf("terminal protected row not purged after retention: %+v", res)
	}
}

func TestProtectedDirectOfferRechecks(t *testing.T) {
	a, b, prepared := protectedSyncPair(t)
	// Ordinary rows and protected rows share one count and byte limit.
	for _, full := range [][]*store.OutRecord{make([]*store.OutRecord, exchange.FirstSyncMaxEnvelopes), {{Envelope: make([]byte, exchange.FirstSyncMaxBytes)}}} {
		if got := a.protectedCandidates(t.Context(), b.cfg.NodeID, true, full); len(got) != 0 {
			t.Fatal("exceeded combined batch limit")
		}
	}
	candidates := a.protectedCandidates(t.Context(), b.cfg.NodeID, false, nil)
	if len(candidates) != 1 || len(a.activeProtected(candidates)) != 1 {
		t.Fatal("missing qualified candidate")
	}
	candidates[0].until = time.Now().Add(-time.Second)
	if len(a.activeProtected(candidates)) != 0 {
		t.Fatal("reused an expired qualification")
	}

	// A fresh cache entry cannot authorize altered metadata or different keys.
	row, _ := a.st.GetOut(prepared.MsgID)
	for name, edit := range map[string]func(*store.OutRecord){
		"legacy": func(r *store.OutRecord) { r.Protected = nil },
		"tuple":  func(r *store.OutRecord) { r.Protected.SubjectAgent = "different" },
		"policy": func(r *store.OutRecord) { r.Protected.PolicySeq++ },
		"roster": func(r *store.OutRecord) { r.Protected.RosterDigest = "" },
		"recipient": func(r *store.OutRecord) {
			e, err := envelope.Parse(r.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			e.Payload.RcptKey = identity.Fingerprint(a.keys.Enc.PublicKey().Bytes())
			r.Envelope, err = envelope.Sign(e, a.keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			r.Protected.EnvelopeDigest, err = protectedEnvelopeDigest(r.Envelope)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := a.st.UpdateOut(row.MsgID, func(r *store.OutRecord) error {
				*r = *row
				binding := *row.Protected
				r.Protected = &binding
				edit(r)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if got := a.protectedCandidates(t.Context(), b.cfg.NodeID, false, nil); len(got) != 0 {
				t.Fatal("invalid row offered")
			}
		})
	}
}
