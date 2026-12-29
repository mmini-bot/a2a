package daemon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/secretfile"
	"github.com/mmini-bot/a2a/internal/store"
)

// protectedHandlerFixture is a real three-node sender/issuer/receiver fixture
// driven through the protected send/status handlers and sync path.
type protectedHandlerFixture struct {
	t            *testing.T
	s            *reachNode
	i            *reachNode
	r            *reachNode
	policy       *delegationpolicy.Policy
	policyPriv   ed25519.PrivateKey
	caller       ed25519.PrivateKey
	callerPub    ed25519.PublicKey
	rule         delegationpolicy.Rule
	statusStore  *ds.Store
	mux          *http.ServeMux
	opToken      string
	agentToken   string
	otherToken   string
	rosterSigner *rosterSigner
}

func installProtectionForCaller(t *testing.T, n *reachNode, state dp.State) {
	t.Helper()
	key := n.keys.Sign
	raw, err := dp.Sign(&dp.Change{
		V: 1, Type: dp.ChangeType, Domain: "example", ReceiverNode: n.cfg.NodeID, Revision: 1,
		PrevDigest: dp.GenesisDigest, DefaultState: dp.Disabled, Rules: []dp.Rule{{
			Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "caller", DestinationAgent: "worker", State: state,
		}}, IssuedAt: ids.Now(), KeyID: identity.Fingerprint(key.Public().(ed25519.PublicKey)),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := dp.CreateStore(filepath.Join(n.dataDir, "state", "protection"),
		filepath.Join(n.dataDir, "protected", "protection.head"), key, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	n.cfg.ProtectionEnabled = true
	n.protection, err = loadProtection(n.dataDir, n.cfg, n.keys)
	if err != nil {
		t.Fatal(err)
	}
}

func newProtectedHandlerFixture(t *testing.T) *protectedHandlerFixture {
	return newProtectedHandlerFixtureLife(t, 60)
}

func newProtectedHandlerFixtureLife(t *testing.T, maxLife int) *protectedHandlerFixture {
	t.Helper()
	forceClockSynchronized(t, true)
	rs := newRosterSigner(t)
	s := newReachNodeWith(t, "s", rs.pub, false)
	i := newReachNodeWith(t, "i", rs.pub, false)
	r := newReachNodeWith(t, "r", rs.pub, false)
	s.pub.Agents = []string{"caller", "other"}
	r.pub.Agents = []string{"worker"}
	rs.publish([]roster.Node{s.pub, withListen(i.pub, "https://127.0.0.1:8443"), withListen(r.pub, "https://127.0.0.1:8444")}, s, i, r)
	wire := func(from, to *reachNode) {
		peer, ok := from.peer(to.cfg.NodeID)
		if !ok {
			t.Fatalf("missing peer %s", to.cfg.NodeID)
		}
		muxTo := to.peerMux()
		from.httpClient(peer, to.pub.TLSSPKI).Transport = relayRoundTrip(func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			rec := httptest.NewRecorder()
			muxTo.ServeHTTP(rec, req)
			return rec.Result(), nil
		})
	}
	wire(s, i)
	wire(s, r)
	wire(r, i)

	policyPub, policyPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	callerPub, callerPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuerPath := filepath.Join(i.dataDir, "keys", "delegation-issuer.ed25519")
	statusPath := filepath.Join(i.dataDir, "keys", "delegation-status.ed25519")
	issuerPub, err := identity.GenerateCoordinatorKey(issuerPath)
	if err != nil {
		t.Fatal(err)
	}
	statusPub, err := identity.GenerateCoordinatorKey(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	rosterNow, rosterRaw := s.rs.Current()
	rd, err := roster.Hash(rosterRaw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := &delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: "example", Seq: 1,
		RosterSeq: int64(rosterNow.Seq), RosterDigest: rd,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID: "text", Enabled: true, Issuer: "i", IssuerKey: issuerPub,
			SubjectNode: "s", SubjectAgent: "caller", CallerKey: identity.SignKeyString(callerPub),
			RepresentedAgent: "caller", AudienceNode: "r", DestinationAgent: "worker",
			Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: int64(maxLife),
			Freshness: "fresh", StatusNode: "i", StatusKey: statusPub,
		}}}
	signed, err := delegationpolicy.Sign(p, policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	installPolicyOn := func(n *reachNode) {
		st, err := delegationpolicy.CreateStore(filepath.Join(n.dataDir, "state", "delegation-policy"),
			filepath.Join(n.dataDir, "protected", "delegation-policy.head"), n.keys.Sign, policyPub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Install(signed, policyPub); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		n.cfg.DelegationPolicyEnabled = true
		n.cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
		n.delegationPolicy, err = loadDelegationPolicy(n.dataDir, n.cfg, n.keys)
		if err != nil {
			t.Fatal(err)
		}
		n.cfg.DelegationIssuerRuleID = "text"
		n.cfg.DelegationStatusRuleID = "text"
	}
	installPolicyOn(s)
	installPolicyOn(i)
	installPolicyOn(r)
	installProtectionForCaller(t, i, dp.RequiredFresh)
	installProtectionForCaller(t, r, dp.RequiredFresh)
	installProtectionForCaller(t, s, dp.Disabled)

	// Issuer and status stores on i.
	if is, err := delegationissuance.CreateStore(filepath.Join(i.dataDir, "state", "delegation-issuance"),
		filepath.Join(i.dataDir, "protected", "delegation-issuance.head"), i.keys.Sign); err != nil {
		t.Fatal(err)
	} else if err := is.Close(); err != nil {
		t.Fatal(err)
	}
	i.cfg.DelegationIssuerEnabled = true
	iss, rule, err := i.loadDelegationIssuance()
	if err != nil {
		t.Fatal(err)
	}
	i.delegationIssuance, i.issuanceRule = iss, rule
	t.Cleanup(func() { _ = iss.Close() })
	statusKey, err := identity.ParseSignKey(statusPub)
	if err != nil {
		t.Fatal(err)
	}
	if ss, err := ds.CreateStore(filepath.Join(i.dataDir, "state", "delegation-status"),
		filepath.Join(i.dataDir, "protected", "delegation-status.head"), i.keys.Sign,
		ds.Config{Domain: p.Domain, Issuer: "i", RuleID: "text", StatusNode: "i", StatusKID: identity.Fingerprint(statusKey)}); err != nil {
		t.Fatal(err)
	} else if err := ss.Close(); err != nil {
		t.Fatal(err)
	}
	i.cfg.DelegationStatusEnabled = true
	status, err := i.loadDelegationStatus()
	if err != nil {
		t.Fatal(err)
	}
	i.delegationStatus = status
	t.Cleanup(func() { _ = status.Close() })
	r.cfg.DelegationClockUncertaintyMS = 50
	initProtectedReceiver(t, r)

	// Sender admin audit, caller activation, intents journal and local API.
	initAdminAudit(t, s)
	der, err := x509.MarshalPKCS8PrivateKey(callerPriv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := secretfile.Write(delegationcaller.CallerNextKeyPath(s.dataDir, "caller"), pemBytes, 0o600, secretfile.Key); err != nil {
		t.Fatal(err)
	}
	req, err := delegationcaller.RunRequest(delegationcaller.RequestOptions{
		DataDir: s.dataDir, NodeID: s.cfg.NodeID, NodeKey: s.keys.Sign, Roster: rosterNow,
		Agent: "caller", RuleID: "text", Reason: "register", Domain: p.Domain, AfterInit: true,
	})
	if err != nil {
		t.Fatalf("caller request: %v", err)
	}
	candidate := *p
	candidate.Sig = ""
	candidateRaw, err := jcs.Marshal(&candidate)
	if err != nil {
		t.Fatal(err)
	}
	approveOpts := delegationcaller.ApproveOptions{
		DataDir: s.dataDir, RequestRaw: req.Raw, CandidateRaw: candidateRaw,
		Roster: rosterNow, RosterRaw: rosterRaw, PolicyPriv: policyPriv,
		OutputPaths: []string{filepath.Join(t.TempDir(), "caller-approval.json")},
	}
	prep, err := delegationcaller.PrepareApproval(approveOpts)
	if err != nil {
		t.Fatalf("prepare approval: %v", err)
	}
	approveOpts.Confirm = prep.Digest
	approved, err := delegationcaller.Approve(approveOpts)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := delegationcaller.Activate(delegationcaller.ActivationOptions{
		DataDir: s.dataDir, NodeID: s.cfg.NodeID, NodeKey: s.keys.Sign,
		PolicyPublicKey: policyPub, Roster: rosterNow, ApprovalRaw: approved.ApprovalRaw, Reason: "register",
	}); err != nil {
		t.Fatalf("activate caller: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(s.dataDir, "state", "delegation-intents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.dataDir, "protected"), 0o700); err != nil {
		t.Fatal(err)
	}
	ij, err := delegationintents.Create(filepath.Join(s.dataDir, "state", "delegation-intents"),
		filepath.Join(s.dataDir, "protected", "delegation-intents.head"), s.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := ij.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.openDelegationIntents(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s.delegationIntents != nil {
			_ = s.delegationIntents.Close()
		}
	})
	tokensFor(t, s.dataDir, "caller", "other")
	agents, err := agenttok.Open(s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	s.agents = agents
	mux := http.NewServeMux()
	s.registerDelegationOperatorRoutes(mux)
	return &protectedHandlerFixture{
		t: t, s: s, i: i, r: r, policy: p, policyPriv: policyPriv,
		caller: callerPriv, callerPub: callerPub, rule: p.Rules[0], statusStore: status, mux: mux,
		opToken:      readTokenFile(t, filepath.Join(s.dataDir, "run", "api.token")),
		agentToken:   readTokenFile(t, filepath.Join(s.dataDir, "run", "agents", "caller.token")),
		otherToken:   readTokenFile(t, filepath.Join(s.dataDir, "run", "agents", "other.token")),
		rosterSigner: rs,
	}
}

type protectedSendResult struct {
	Code int
	Body string
	Resp localapi.ProtectedSendResponse
	Err  localapi.Error
}

func (f *protectedHandlerFixture) send(token, requestID, text string, deadline int64) protectedSendResult {
	f.t.Helper()
	body, _ := json.Marshal(localapi.ProtectedSendRequest{RuleID: "text", RequestID: requestID, Text: text, DeadlineSeconds: deadline})
	req := httptest.NewRequest(http.MethodPost, "/local/v1/protected/send", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, req)
	res := protectedSendResult{Code: w.Code, Body: w.Body.String()}
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &res.Resp); err != nil {
			f.t.Fatalf("send response JSON: %v: %s", err, w.Body.String())
		}
	} else {
		_ = json.Unmarshal(w.Body.Bytes(), &res.Err)
	}
	return res
}

func (f *protectedHandlerFixture) status(token, requestID, msgID string) (int, localapi.ProtectedSendResponse, localapi.Error) {
	f.t.Helper()
	q := "?request_id=" + requestID
	if msgID != "" {
		q = "?msg_id=" + msgID
	}
	req := httptest.NewRequest(http.MethodGet, "/local/v1/protected/status"+q, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, req)
	var resp localapi.ProtectedSendResponse
	var e localapi.Error
	if w.Code == http.StatusOK {
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
	} else {
		_ = json.Unmarshal(w.Body.Bytes(), &e)
	}
	return w.Code, resp, e
}

func (f *protectedHandlerFixture) sync() {
	f.t.Helper()
	peer, ok := f.s.peer(f.r.cfg.NodeID)
	if !ok {
		f.t.Fatal("missing peer r")
	}
	if err := f.s.syncOnce(f.t.Context(), peer); err != nil {
		f.t.Fatal(err)
	}
}

func (f *protectedHandlerFixture) syncWait() {
	f.t.Helper()
	time.Sleep(120 * time.Millisecond)
	f.sync()
}

func (f *protectedHandlerFixture) row(id string) *store.OutRecord {
	f.t.Helper()
	r, ok := f.s.st.GetOut(id)
	if !ok || r == nil {
		f.t.Fatalf("row %s missing", id)
	}
	return r
}

func (f *protectedHandlerFixture) intent(rid string) *delegationintents.Intent {
	f.t.Helper()
	it, err := f.s.delegationIntents.LookupByRequestID(rid)
	if err != nil || it == nil {
		f.t.Fatalf("intent %s missing: %v", rid, err)
	}
	return it
}

func (f *protectedHandlerFixture) makeStageReceipt(row *store.OutRecord, stage string, at time.Time, detail string) json.RawMessage {
	f.t.Helper()
	if stage == envelope.StageAccepted && detail == "" {
		detail = "delegation.v1 " + row.Protected.EnvelopeDigest
	}
	rc := envelope.Receipt{For: row.MsgID, Stage: stage, Detail: detail, At: ids.Format(at.UTC())}
	plain, err := json.Marshal(rc)
	if err != nil {
		f.t.Fatal(err)
	}
	_, raw, err := f.r.makeEnvelope(f.s.cfg.NodeID, envelope.KindReceipt, plain, "application/json",
		envOpts{InReplyTo: row.MsgID, CorrelationID: stage, Deadline: wallClock(time.Now().Add(24 * time.Hour))})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *protectedHandlerFixture) answer(rowID, status string, receipt []byte) {
	f.t.Helper()
	if err := f.s.applyDirectAnswer(f.r.cfg.NodeID, store.Answer{MsgID: rowID, Status: status, Receipt: receipt}); err != nil {
		f.t.Fatalf("apply answer %s: %v", status, err)
	}
}

func (f *protectedHandlerFixture) markAttempt(rowID string) {
	f.t.Helper()
	if err := f.s.st.UpdateOut(rowID, func(r *store.OutRecord) error {
		if r.Attempts == 0 {
			r.Attempts = 1
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *protectedHandlerFixture) issuerJournalBytes() string {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.i.dataDir, "state", "delegation-issuance", "issuance.journal"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		f.t.Fatal(err)
	}
	return string(raw)
}

func (f *protectedHandlerFixture) countIssuer(kind string) int {
	return strings.Count(f.issuerJournalBytes(), `"kind":"`+kind+`"`)
}

func TestSlice11R1SmokeAcceptedSend(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	rid := ids.UUIDv7()
	res := f.send(f.agentToken, rid, "hello", 30)
	if res.Code != 200 || res.Resp.State != delegationintents.StateQueued || res.Resp.Attempt != 1 {
		t.Fatalf("send = %d %s", res.Code, res.Body)
	}
	time.Sleep(120 * time.Millisecond)
	f.sync()
	st, resp, _ := f.status(f.agentToken, rid, "")
	if st != 200 || resp.State != delegationintents.StateAccepted || resp.MsgID != res.Resp.MsgID || resp.ReceiptDigest == "" {
		row, _ := f.s.st.GetOut(res.Resp.MsgID)
		t.Fatalf("status = %d %+v row=%+v", st, resp, row)
	}
	// same id same msg_id
	res2 := f.send(f.opToken, rid, "hello", 30)
	if res2.Code != 200 || res2.Resp.MsgID != res.Resp.MsgID || res2.Resp.State != delegationintents.StateAccepted {
		t.Fatalf("repeat send = %d %s", res2.Code, res2.Body)
	}
}

func TestSlice11R1HandlerAcceptedConcurrentConflictAndCrossAgent(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	// Accepted send and same id same msg_id.
	rid := ids.UUIDv7()
	res := f.send(f.agentToken, rid, "accepted send", 30)
	if res.Code != 200 || res.Resp.State != delegationintents.StateQueued || res.Resp.Attempt != 1 {
		t.Fatalf("send = %d %s", res.Code, res.Body)
	}
	f.syncWait()
	if st, resp, _ := f.status(f.agentToken, rid, ""); st != 200 || resp.State != delegationintents.StateAccepted || resp.ReceiptDigest == "" {
		t.Fatalf("accepted status = %d %+v", st, resp)
	}
	again := f.send(f.opToken, rid, "accepted send", 30)
	if again.Code != 200 || again.Resp.MsgID != res.Resp.MsgID || again.Resp.State != delegationintents.StateAccepted {
		t.Fatalf("same id send = %d %s", again.Code, again.Body)
	}
	// Cross-agent status is 404.
	if st, _, e := f.status(f.otherToken, rid, ""); st != 404 || e.Code == "" {
		t.Fatalf("cross-agent status = %d %+v", st, e)
	}
	if st, _, _ := f.status(f.otherToken, "", res.Resp.MsgID); st != 404 {
		t.Fatalf("cross-agent msg_id status = %d", st)
	}
	// Same id with new text is a 409 request_conflict.
	conflict := f.send(f.opToken, rid, "different text", 30)
	if conflict.Code != 409 || conflict.Err.Code != localapi.CodeRequestConflict {
		t.Fatalf("new text same id = %d %s", conflict.Code, conflict.Body)
	}
	// Concurrent identical requests share one issuance and one msg_id.
	crid := ids.UUIDv7()
	before := f.countIssuer("issuance")
	const n = 6
	results := make([]protectedSendResult, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = f.send(f.agentToken, crid, "concurrent identical", 30)
		}(i)
	}
	close(start)
	wg.Wait()
	msgID := ""
	for i, r := range results {
		if r.Code != 200 || r.Resp.MsgID == "" || r.Resp.State != delegationintents.StateQueued {
			t.Fatalf("concurrent send %d = %d %s", i, r.Code, r.Body)
		}
		if msgID == "" {
			msgID = r.Resp.MsgID
		} else if r.Resp.MsgID != msgID {
			t.Fatalf("concurrent send %d msg_id %s != %s", i, r.Resp.MsgID, msgID)
		}
	}
	if got := f.countIssuer("issuance") - before; got != 1 {
		t.Fatalf("concurrent identical sends issued %d credentials, want 1", got)
	}
}

func TestSlice11R1HandlerRetryRefusedSupersedeAndOlderConflict(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	// Retry from refused is attempt 2.
	if err := f.statusStore.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	rrid := ids.UUIDv7()
	res := f.send(f.agentToken, rrid, "retry refused material", 30)
	if res.Code != 200 || res.Resp.State != delegationintents.StateRefused || res.Resp.Attempt != 1 {
		t.Fatalf("refused send = %d %s", res.Code, res.Body)
	}
	if err := f.statusStore.SetRuleEnabled(true); err != nil {
		t.Fatal(err)
	}
	retry := f.send(f.agentToken, rrid, "retry refused material", 30)
	if retry.Code != 200 || retry.Resp.State != delegationintents.StateQueued || retry.Resp.Attempt != 2 || retry.Resp.MsgID != res.Resp.MsgID {
		t.Fatalf("retry refused = %d %s", retry.Code, retry.Body)
	}
	f.syncWait()
	if st, resp, _ := f.status(f.agentToken, rrid, ""); st != 200 || resp.State != delegationintents.StateAccepted || resp.Attempt != 2 {
		t.Fatalf("retry accepted status = %d %+v", st, resp)
	}

	// A refused, B queued: retry A is superseded and never contacts I.
	if err := f.statusStore.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	aid, bid := ids.UUIDv7(), ids.UUIDv7()
	if r := f.send(f.agentToken, aid, "supersede queued material", 30); r.Resp.State != delegationintents.StateRefused {
		t.Fatalf("A refused = %d %s", r.Code, r.Body)
	}
	if err := f.statusStore.SetRuleEnabled(true); err != nil {
		t.Fatal(err)
	}
	bres := f.send(f.agentToken, bid, "supersede queued material", 30)
	if bres.Resp.State != delegationintents.StateQueued {
		t.Fatalf("B queued = %d %s", bres.Code, bres.Body)
	}
	// Keep B queued (not final). Superseded must win over prior_attempt_unresolved.
	beforeJournal := f.issuerJournalBytes()
	sup := f.send(f.agentToken, aid, "supersede queued material", 30)
	if sup.Code != 200 || sup.Resp.State != delegationintents.StateRefused || sup.Resp.Reason != delegationintents.RefusalSuperseded ||
		sup.Resp.SupersededBy != bid || sup.Resp.MsgID == "" {
		t.Fatalf("retry A with B queued = %d %s", sup.Code, sup.Body)
	}
	if f.issuerJournalBytes() != beforeJournal {
		t.Fatal("superseded retry contacted issuer I")
	}
	f.syncWait()
	// A refused, B final: still superseded without contacting I.
	if err := f.statusStore.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	a2, b2 := ids.UUIDv7(), ids.UUIDv7()
	if r := f.send(f.agentToken, a2, "supersede final material", 30); r.Resp.State != delegationintents.StateRefused {
		t.Fatalf("A2 refused = %d %s", r.Code, r.Body)
	}
	if err := f.statusStore.SetRuleEnabled(true); err != nil {
		t.Fatal(err)
	}
	if r := f.send(f.agentToken, b2, "supersede final material", 30); r.Resp.State != delegationintents.StateQueued {
		t.Fatalf("B2 queued = %d %s", r.Code, r.Body)
	}
	f.syncWait()
	beforeJournal = f.issuerJournalBytes()
	sup2 := f.send(f.agentToken, a2, "supersede final material", 30)
	if sup2.Code != 200 || sup2.Resp.Reason != delegationintents.RefusalSuperseded || sup2.Resp.SupersededBy != b2 {
		t.Fatalf("retry A2 with B2 final = %d %s", sup2.Code, sup2.Body)
	}
	if f.issuerJournalBytes() != beforeJournal {
		t.Fatal("superseded final retry contacted issuer I")
	}

	// Older intent turned conflict blocks retry with prior_attempt_unresolved.
	oldRID := ids.UUIDv7()
	sent := f.send(f.agentToken, oldRID, "older conflict material", 30)
	if sent.Code != 200 || sent.Resp.State != delegationintents.StateQueued {
		t.Fatalf("older send = %d %s", sent.Code, sent.Body)
	}
	f.syncWait()
	row := f.row(sent.Resp.MsgID)
	if row.State != envelope.Accepted {
		t.Fatalf("older row state = %s", row.State)
	}
	created, _ := ids.Parse(row.CreatedAt)
	contra := f.makeStageReceipt(row, envelope.StageRejected, created.Add(10*time.Millisecond), "contradiction")
	f.answer(row.MsgID, store.AnswerRejected, contra)
	if it := f.intent(oldRID); it.State != delegationintents.StateConflict {
		t.Fatalf("older intent state = %s, want conflict", it.State)
	}
	if err := f.statusStore.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	newRID := ids.UUIDv7()
	if r := f.send(f.agentToken, newRID, "older conflict material", 30); r.Resp.State != delegationintents.StateRefused {
		t.Fatalf("newer refused = %d %s", r.Code, r.Body)
	}
	if err := f.statusStore.SetRuleEnabled(true); err != nil {
		t.Fatal(err)
	}
	beforeJournal = f.issuerJournalBytes()
	blocked := f.send(f.agentToken, newRID, "older conflict material", 30)
	if blocked.Code != 200 || blocked.Resp.State != delegationintents.StateRefused ||
		blocked.Resp.Reason != delegationintents.RefusalPriorAttemptUnresolved {
		t.Fatalf("retry with older conflict = %d %s", blocked.Code, blocked.Body)
	}
	if f.issuerJournalBytes() != beforeJournal {
		t.Fatal("blocked retry contacted issuer I")
	}
}

func TestSlice11R1HandlerPurge409AndAnswerAfterPurge(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	rid := ids.UUIDv7()
	res := f.send(f.agentToken, rid, "purge material", 30)
	if res.Code != 200 || res.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send = %d %s", res.Code, res.Body)
	}
	f.syncWait()
	row := f.row(res.Resp.MsgID)
	if row.State != envelope.Accepted {
		t.Fatalf("row state = %s", row.State)
	}
	// Purge after late evidence retention with the manager gate installed.
	purgeAt := row.Deadline.Add(delegationintents.LateEvidenceRetention + time.Hour)
	f.s.st.Purge(purgeAt)
	if _, ok := f.s.st.GetOut(res.Resp.MsgID); ok {
		t.Fatal("final protected row was not purged after late retention")
	}
	// New text under the same request id after purge is 409 request_conflict.
	conflict := f.send(f.opToken, rid, "changed after purge", 30)
	if conflict.Code != 409 || conflict.Err.Code != localapi.CodeRequestConflict {
		t.Fatalf("new text after purge = %d %s", conflict.Code, conflict.Body)
	}
	// Same id same text still reports the journal state without a row.
	same := f.send(f.opToken, rid, "purge material", 30)
	if same.Code != 200 || same.Resp.State != delegationintents.StateAccepted || same.Resp.MsgID != res.Resp.MsgID {
		t.Fatalf("same text after purge = %d %s", same.Code, same.Body)
	}
	// An answer after purge is only logged and creates nothing.
	var logs bytes.Buffer
	f.s.log = slog.New(slog.NewTextHandler(&logs, nil))
	created, _ := ids.Parse(row.CreatedAt)
	lateAnswer := f.makeStageReceipt(row, envelope.StageAccepted, created.Add(20*time.Millisecond), "")
	f.answer(row.MsgID, store.AnswerAccepted, lateAnswer)
	if _, ok := f.s.st.GetOut(row.MsgID); ok {
		t.Fatal("answer after purge recreated the row")
	}
	if !strings.Contains(logs.String(), "unknown or purged") {
		t.Fatalf("answer after purge not logged: %s", logs.String())
	}
}

func TestSlice11R1ReceiptMatrixTerminalStatesConflictsAndEvidence(t *testing.T) {
	f := newProtectedHandlerFixture(t)

	// Accepted row: second distinct accepted receipt keeps row result, enters
	// Evidence and conflicts against the receipt anchor.
	rid := ids.UUIDv7()
	sent := f.send(f.agentToken, rid, "receipt matrix accepted", 30)
	if sent.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send = %d %s", sent.Code, sent.Body)
	}
	f.syncWait()
	row := f.row(sent.Resp.MsgID)
	if row.State != envelope.Accepted || len(row.Receipts) != 1 {
		t.Fatalf("primary accepted row = %s receipts=%d", row.State, len(row.Receipts))
	}
	created, _ := ids.Parse(row.CreatedAt)
	// Duplicate receipt changes nothing.
	dup := append([]byte(nil), row.Receipts[0]...)
	f.answer(row.MsgID, store.AnswerAccepted, dup)
	if got := f.row(row.MsgID); len(got.Evidence) != 0 {
		t.Fatalf("duplicate changed evidence: %d", len(got.Evidence))
	}
	// Invalid receipt before/after resolution is logged only.
	f.answer(row.MsgID, store.AnswerAccepted, []byte(`{"not":"a receipt"}`))
	if got := f.row(row.MsgID); len(got.Evidence) != 0 {
		t.Fatal("invalid receipt stored after resolution")
	}
	// Late-signed receipt on final row is logged only.
	late := f.makeStageReceipt(row, envelope.StageAccepted, row.Deadline.Add(time.Second), "")
	f.answer(row.MsgID, store.AnswerAccepted, late)
	if got := f.row(row.MsgID); len(got.Evidence) != 0 {
		t.Fatal("late receipt stored on final row")
	}
	// Second distinct accepted receipt: row stays accepted, evidence appended,
	// intent becomes conflict.
	second := f.makeStageReceipt(row, envelope.StageAccepted, created.Add(10*time.Millisecond), "")
	f.answer(row.MsgID, store.AnswerAccepted, second)
	got := f.row(row.MsgID)
	if got.State != envelope.Accepted || len(got.Receipts) != 1 || len(got.Evidence) != 1 {
		t.Fatalf("after second accepted: state=%s receipts=%d evidence=%d", got.State, len(got.Receipts), len(got.Evidence))
	}
	it := f.intent(rid)
	if it.State != delegationintents.StateConflict || len(it.ConflictDigests) != 1 {
		t.Fatalf("intent after second accepted = %s conflicts=%d", it.State, len(it.ConflictDigests))
	}
	// Receipt while conflict is evidence only (no further conflict entry/event).
	third := f.makeStageReceipt(row, envelope.StageRejected, created.Add(20*time.Millisecond), "while conflict")
	f.answer(row.MsgID, store.AnswerRejected, third)
	got = f.row(row.MsgID)
	it = f.intent(rid)
	if got.State != envelope.Accepted || len(got.Evidence) != 2 || it.State != delegationintents.StateConflict ||
		len(it.EvidenceDigests) != 1 || len(it.ConflictDigests) != 1 {
		t.Fatalf("receipt while conflict: row=%s/%d intent=%s ev=%d conf=%d", got.State, len(got.Evidence), it.State, len(it.EvidenceDigests), len(it.ConflictDigests))
	}

	// Rejected row: primary rejected receipt anchors; duplicate no-op; second
	// distinct rejected receipt conflicts while row keeps rejected.
	rid2 := ids.UUIDv7()
	s2 := f.send(f.agentToken, rid2, "receipt matrix rejected", 30)
	if s2.Resp.State != delegationintents.StateQueued {
		t.Fatalf("rejected send = %d %s", s2.Code, s2.Body)
	}
	f.markAttempt(s2.Resp.MsgID)
	r2 := f.row(s2.Resp.MsgID)
	c2, _ := ids.Parse(r2.CreatedAt)
	rej := f.makeStageReceipt(r2, envelope.StageRejected, c2.Add(10*time.Millisecond), "rejected primary")
	f.answer(r2.MsgID, store.AnswerRejected, rej)
	if got := f.row(r2.MsgID); got.State != envelope.Rejected || len(got.Receipts) != 1 || got.Reason != "rejected primary" {
		t.Fatalf("primary rejected row = %s reason=%q receipts=%d", got.State, got.Reason, len(got.Receipts))
	}
	if it := f.intent(rid2); it.State != delegationintents.StateRejected || it.ReceiptDigest == "" {
		t.Fatalf("rejected intent = %+v", it)
	}
	rej2 := f.makeStageReceipt(r2, envelope.StageRejected, c2.Add(20*time.Millisecond), "rejected second")
	f.answer(r2.MsgID, store.AnswerRejected, rej2)
	got2 := f.row(r2.MsgID)
	if got2.State != envelope.Rejected || len(got2.Evidence) != 1 || got2.Reason != "rejected primary" {
		t.Fatalf("second rejected row = %s evidence=%d reason=%q", got2.State, len(got2.Evidence), got2.Reason)
	}
	if it := f.intent(rid2); it.State != delegationintents.StateConflict {
		t.Fatalf("second distinct rejected intent = %s", it.State)
	}

	// Undeliverable before resolution resolves as undeliverable; a later
	// accepted receipt is contradictory evidence and conflicts.
	rid3 := ids.UUIDv7()
	s3 := f.send(f.agentToken, rid3, "receipt matrix undeliverable", 30)
	if s3.Resp.State != delegationintents.StateQueued {
		t.Fatalf("undeliverable send = %d %s", s3.Code, s3.Body)
	}
	f.markAttempt(s3.Resp.MsgID)
	r3 := f.row(s3.Resp.MsgID)
	c3, _ := ids.Parse(r3.CreatedAt)
	und := f.makeStageReceipt(r3, envelope.StageUndeliverable, c3.Add(10*time.Millisecond), "no key")
	f.answer(r3.MsgID, store.AnswerUndeliverable, und)
	if got := f.row(r3.MsgID); got.State != envelope.FailedUndelivered || len(got.Receipts) != 1 {
		t.Fatalf("undeliverable row = %s receipts=%d", got.State, len(got.Receipts))
	}
	if it := f.intent(rid3); it.State != delegationintents.StateUndeliverable {
		t.Fatalf("undeliverable intent = %s", it.State)
	}
	accAfter := f.makeStageReceipt(r3, envelope.StageAccepted, c3.Add(20*time.Millisecond), "")
	f.answer(r3.MsgID, store.AnswerAccepted, accAfter)
	got3 := f.row(r3.MsgID)
	if got3.State != envelope.FailedUndelivered || len(got3.Evidence) != 1 {
		t.Fatalf("accepted after undeliverable row = %s evidence=%d", got3.State, len(got3.Evidence))
	}
	if it := f.intent(rid3); it.State != delegationintents.StateConflict {
		t.Fatalf("accepted after undeliverable intent = %s", it.State)
	}

	// Before resolution (on a queued row), invalid and late-signed receipts
	// are logged only and leave the row queued; a valid receipt then resolves it.
	rid4 := ids.UUIDv7()
	s4 := f.send(f.agentToken, rid4, "receipt matrix before resolution", 30)
	if s4.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send4 = %d %s", s4.Code, s4.Body)
	}
	f.markAttempt(s4.Resp.MsgID)
	r4 := f.row(s4.Resp.MsgID)
	c4, _ := ids.Parse(r4.CreatedAt)
	f.answer(r4.MsgID, store.AnswerAccepted, []byte(`{"bad":true}`))
	if got := f.row(r4.MsgID); got.State != envelope.Queued || len(got.Receipts) != 0 {
		t.Fatalf("invalid receipt before resolution changed row: %s receipts=%d", got.State, len(got.Receipts))
	}
	late4 := f.makeStageReceipt(r4, envelope.StageAccepted, r4.Deadline.Add(time.Second), "")
	f.answer(r4.MsgID, store.AnswerAccepted, late4)
	if got := f.row(r4.MsgID); got.State != envelope.Queued || len(got.Receipts) != 0 {
		t.Fatalf("late receipt before resolution changed row: %s receipts=%d", got.State, len(got.Receipts))
	}
	good4 := f.makeStageReceipt(r4, envelope.StageAccepted, c4.Add(15*time.Millisecond), "")
	f.answer(r4.MsgID, store.AnswerAccepted, good4)
	if got := f.row(r4.MsgID); got.State != envelope.Accepted || len(got.Receipts) != 1 {
		t.Fatalf("valid receipt before resolution = %s receipts=%d", got.State, len(got.Receipts))
	}
	if it := f.intent(rid4); it.State != delegationintents.StateAccepted {
		t.Fatalf("before-resolution intent = %s", it.State)
	}
}

func TestSlice11R1EvidenceWorkerConcurrentReceiptsAndUnsyncedRetry(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	// Two contradictory receipts arriving while the row is still undelivered
	// are both retained: one resolves the row, the other becomes Evidence and
	// the intent conflicts (never silently dropped after errOutMoved).
	rid := ids.UUIDv7()
	sent := f.send(f.agentToken, rid, "concurrent receipts material", 30)
	if sent.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send = %d %s", sent.Code, sent.Body)
	}
	f.markAttempt(sent.Resp.MsgID)
	row := f.row(sent.Resp.MsgID)
	created, _ := ids.Parse(row.CreatedAt)
	acc := f.makeStageReceipt(row, envelope.StageAccepted, created.Add(10*time.Millisecond), "")
	rej := f.makeStageReceipt(row, envelope.StageRejected, created.Add(20*time.Millisecond), "contradiction")
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_ = f.s.applyDirectAnswer(f.r.cfg.NodeID, store.Answer{MsgID: row.MsgID, Status: store.AnswerAccepted, Receipt: acc})
	}()
	go func() {
		defer wg.Done()
		<-start
		_ = f.s.applyDirectAnswer(f.r.cfg.NodeID, store.Answer{MsgID: row.MsgID, Status: store.AnswerRejected, Receipt: rej})
	}()
	close(start)
	wg.Wait()
	got := f.row(row.MsgID)
	if (got.State != envelope.Accepted && got.State != envelope.Rejected) || len(got.Receipts) != 1 || len(got.Evidence) != 1 {
		t.Fatalf("concurrent receipts dropped one: state=%s receipts=%d evidence=%d", got.State, len(got.Receipts), len(got.Evidence))
	}
	if it := f.intent(rid); it.State != delegationintents.StateConflict {
		t.Fatalf("concurrent contradictory intent = %s", it.State)
	}

	// ErrNotDurable on a final-row evidence write registers an unsynced
	// marker and does not consume the receipt until the retry worker confirms.
	rid2 := ids.UUIDv7()
	res2 := f.send(f.agentToken, rid2, "unsynced evidence material", 30)
	if res2.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send2 = %d %s", res2.Code, res2.Body)
	}
	f.syncWait()
	row2 := f.row(res2.Resp.MsgID)
	if row2.State != envelope.Accepted {
		t.Fatalf("row2 state = %s", row2.State)
	}
	c2, _ := ids.Parse(row2.CreatedAt)
	extra := f.makeStageReceipt(row2, envelope.StageAccepted, c2.Add(30*time.Millisecond), "")
	restore := fsutil.InjectDirSyncFailure(filepath.Join(f.s.dataDir, "state", "outbox"), errors.New("injected outbox sync failure"))
	f.answer(row2.MsgID, store.AnswerAccepted, extra)
	restore()
	if !f.s.delegationIntents.HasUnsynced(row2.MsgID) {
		t.Fatal("ErrNotDurable did not register evidenceUnsynced")
	}
	if it := f.intent(rid2); it.State != delegationintents.StateAccepted || len(it.ConflictDigests) != 0 {
		t.Fatalf("unsynced receipt consumed before confirmation: state=%s conflicts=%d", it.State, len(it.ConflictDigests))
	}
	// Start the lifecycle retry worker; it confirms the rewrite, reconciles
	// the affected row and runs E.
	f.s.delegationIntents.StartRetryWorker(t.Context())
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !f.s.delegationIntents.HasUnsynced(row2.MsgID) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if f.s.delegationIntents.HasUnsynced(row2.MsgID) {
		t.Fatal("retry worker did not clear evidenceUnsynced")
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if it := f.intent(rid2); it.State == delegationintents.StateConflict {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if it := f.intent(rid2); it.State != delegationintents.StateConflict {
		t.Fatalf("worker did not reconcile intent after confirmation: %s", it.State)
	}
	if out, err := f.s.delegationIntents.ReconcileEvidence(); err != nil || out {
		t.Fatalf("E after worker = outstanding:%v err:%v", out, err)
	}
}

type roundTripFunc2 func(*http.Request) (*http.Response, error)

func (f roundTripFunc2) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type notSentTransportError struct{}

func (notSentTransportError) Error() string { return "request not dispatched" }
func (notSentTransportError) NotSent() bool { return true }

func TestSlice11R1HandlerProvenNotSentAfterRequestedAndUnknownNeverRetried(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	peerI, _ := f.s.peer(f.i.cfg.NodeID)
	client := f.s.httpClient(peerI, f.i.pub.TLSSPKI)
	base := client.Transport
	client.Transport = roundTripFunc2(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v1/delegation/issue" {
			return nil, notSentTransportError{}
		}
		return base.RoundTrip(req)
	})
	rid := ids.UUIDv7()
	res := f.send(f.agentToken, rid, "proven pre-dispatch material", 30)
	if res.Code != 200 || res.Resp.State != delegationintents.StateNotSent || res.Resp.Attempt != 1 {
		t.Fatalf("proven not_sent send = %d %s", res.Code, res.Body)
	}
	if !strings.Contains(res.Resp.Reason, "not_sent") {
		t.Fatalf("proven not_sent reason = %q", res.Resp.Reason)
	}
	client.Transport = base
	f.s.mu.Lock()
	for _, st := range peerI.eps {
		st.notBefore, st.failures = time.Time{}, 0
	}
	f.s.mu.Unlock()
	retry := f.send(f.agentToken, rid, "proven pre-dispatch material", 30)
	if retry.Code != 200 || retry.Resp.State != delegationintents.StateQueued || retry.Resp.Attempt != 2 || retry.Resp.MsgID != res.Resp.MsgID {
		t.Fatalf("retry after proven not_sent = %d %s", retry.Code, retry.Body)
	}
	f.syncWait()
	if st, resp, _ := f.status(f.agentToken, rid, ""); st != 200 || resp.State != delegationintents.StateAccepted || resp.Attempt != 2 {
		t.Fatalf("accepted retry status = %d %+v", st, resp)
	}

	// Crash after requested on attempt 2 recovers as unknown and is never
	// sent to I by a same-id request.
	if err := f.statusStore.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	crid := ids.UUIDv7()
	ref := f.send(f.agentToken, crid, "crash requested attempt two", 30)
	if ref.Resp.State != delegationintents.StateRefused {
		t.Fatalf("refused seed = %d %s", ref.Code, ref.Body)
	}
	if err := f.statusStore.SetRuleEnabled(true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if attempt, _, err := f.s.delegationIntents.StartRetry(crid, "operator_retry", now.Add(30*time.Second), 60); err != nil || attempt != 2 {
		t.Fatalf("seed StartRetry = %d %v", attempt, err)
	}
	if err := f.s.delegationIntents.RecordRequested(crid, 2, "ch", "sha256:"+strings.Repeat("ab", 32), now.Add(20*time.Second), "sha256:"+strings.Repeat("cd", 32)); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.s.delegationIntents.Reconcile(); err != nil || !changed {
		t.Fatalf("recovery reconcile = %v %v", changed, err)
	}
	if it := f.intent(crid); it.State != delegationintents.StateIssuanceOutcomeUnknown || it.Attempt != 2 {
		t.Fatalf("crash after retry requested = %s attempt %d", it.State, it.Attempt)
	}
	beforeJournal := f.issuerJournalBytes()
	again := f.send(f.agentToken, crid, "crash requested attempt two", 30)
	if again.Code != 200 || again.Resp.State != delegationintents.StateIssuanceOutcomeUnknown || again.Resp.Attempt != 2 {
		t.Fatalf("unknown try = %d %s", again.Code, again.Body)
	}
	if f.issuerJournalBytes() != beforeJournal {
		t.Fatal("issuance_outcome_unknown was sent to I")
	}

	// Crash after retry (preparing) is not_sent attempt 2.
	if err := f.statusStore.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	prid := ids.UUIDv7()
	if r := f.send(f.agentToken, prid, "crash preparing attempt two", 30); r.Resp.State != delegationintents.StateRefused {
		t.Fatalf("refused seed2 = %d %s", r.Code, r.Body)
	}
	if err := f.statusStore.SetRuleEnabled(true); err != nil {
		t.Fatal(err)
	}
	now = time.Now().UTC()
	if _, _, err := f.s.delegationIntents.StartRetry(prid, "operator_retry", now.Add(30*time.Second), 60); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.s.delegationIntents.Reconcile(); err != nil || !changed {
		t.Fatalf("recovery reconcile preparing = %v %v", changed, err)
	}
	if it := f.intent(prid); it.State != delegationintents.StateNotSent || it.Attempt != 2 {
		t.Fatalf("crash after retry = %s attempt %d", it.State, it.Attempt)
	}
}

func (f *protectedHandlerFixture) signAdmission(rid, result string, attestedAt time.Time, uncMS uint64) []byte {
	f.t.Helper()
	it := f.intent(rid)
	row := f.row(it.MsgID)
	pd, err := f.policy.Digest()
	if err != nil {
		f.t.Fatal(err)
	}
	headDigest := "sha256:" + strings.Repeat("aa", 32)
	att := &delegationattestation.Attestation{
		V: delegationattestation.Version, Type: delegationattestation.AttestationType,
		Domain: it.Domain, SubjectNode: it.SubjectNode, AudienceNode: it.AudienceNode,
		RequestID: rid, MsgID: it.MsgID, RuleID: it.RuleID, ActionDigest: it.ActionDigest,
		RequestDigest: it.AttestationRequestDigest, CredentialID: it.CredentialID,
		CredentialIssuer: it.Issuer, CredentialDigest: it.CredentialDigest,
		CredentialNotAfter: it.CredentialNotAfter, Result: result,
		DifferingFields: []string{}, PolicySeq: uint64(row.Protected.PolicySeq),
		PolicyDigest: pd, ReceiptDigest: "sha256:" + strings.Repeat("bb", 32),
		AttestedAt: ids.Format(attestedAt.UTC()), UncertaintyMS: uncMS,
	}
	switch result {
	case "admitted":
		att.EvidenceJournal, att.EvidenceSeq = "admission", 1
		att.Heads = delegationattestation.Heads{
			Admission: delegationattestation.Head{Seq: 1, Digest: headDigest},
			Fence:     delegationattestation.Head{Seq: 0, Digest: delegationattestation.EmptyJournalDigest},
		}
	case "not_admitted":
		att.EvidenceJournal, att.EvidenceSeq, att.ReceiptDigest = "fence", 1, ""
		att.Heads = delegationattestation.Heads{
			Admission: delegationattestation.Head{Seq: 0, Digest: delegationattestation.EmptyJournalDigest},
			Fence:     delegationattestation.Head{Seq: 1, Digest: headDigest},
		}
	case "inconsistent":
		att.EvidenceJournal, att.EvidenceSeq, att.ReceiptDigest = "admission", 1, ""
		att.DifferingFields = []string{"msg_id"}
		att.Heads = delegationattestation.Heads{
			Admission: delegationattestation.Head{Seq: 1, Digest: headDigest},
			Fence:     delegationattestation.Head{Seq: 0, Digest: delegationattestation.EmptyJournalDigest},
		}
	}
	u := *att
	u.Sig = ""
	body, err := jcs.Marshal(&u)
	if err != nil {
		f.t.Fatal(err)
	}
	sig := ed25519.Sign(f.r.keys.Sign, append([]byte(delegationattestation.AttestationDomain+"\n"), body...))
	att.Sig = base64.StdEncoding.EncodeToString(sig)
	raw, err := jcs.Marshal(att)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func TestSlice11R1HandlerAttestationAcceptedAnchorAndSecondConflict(t *testing.T) {
	f := newProtectedHandlerFixtureLife(t, 1)
	rid := ids.UUIDv7()
	sent := f.send(f.agentToken, rid, "attestation acceptance material", 30)
	if sent.Code != 200 || sent.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send = %d %s", sent.Code, sent.Body)
	}
	ridInc := ids.UUIDv7()
	sentInc := f.send(f.agentToken, ridInc, "attestation inconsistent material", 30)
	if sentInc.Code != 200 || sentInc.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send inconsistent = %d %s", sentInc.Code, sentInc.Body)
	}
	it := f.intent(rid)
	itInc := f.intent(ridInc)
	credNA, err := ids.Parse(it.CredentialNotAfter)
	if err != nil {
		t.Fatal(err)
	}
	credNAInc, err := ids.Parse(itInc.CredentialNotAfter)
	if err != nil {
		t.Fatal(err)
	}
	effective := credNA
	if credNAInc.After(effective) {
		effective = credNAInc
	}
	// Wait until both credentials have expired and both row deadlines passed,
	// then verify both intents reached admission_unresolved before requesting
	// attestations. Waiting for only the first credential was flaky.
	for time.Now().UTC().Before(effective.Add(150 * time.Millisecond)) {
		time.Sleep(25 * time.Millisecond)
	}
	waitUntil := time.Now().Add(5 * time.Second)
	for {
		f.s.expireProtected(time.Now().UTC())
		st1, resp1, _ := f.status(f.agentToken, rid, "")
		st2, resp2, _ := f.status(f.agentToken, ridInc, "")
		if st1 == 200 && resp1.State == delegationintents.StateAdmissionUnresolved &&
			st2 == 200 && resp2.State == delegationintents.StateAdmissionUnresolved {
			break
		}
		if time.Now().After(waitUntil) {
			t.Fatalf("expired statuses = %d %+v / %d %+v", st1, resp1, st2, resp2)
		}
		time.Sleep(25 * time.Millisecond)
	}
	// An inconsistent attestation on admission_unresolved opens a conflict.
	if _, _, err := f.s.delegationIntents.AttestRequest(ridInc); err != nil {
		t.Fatalf("AttestRequest inconsistent: %v", err)
	}
	incRaw := f.signAdmission(ridInc, "inconsistent", time.Now().UTC().Add(5*time.Millisecond), 10)
	if _, err := f.s.delegationIntents.ResolveAttestation(ridInc, incRaw, "reviewed"); err != nil {
		t.Fatalf("inconsistent attestation: %v", err)
	}
	if it := f.intent(ridInc); it.State != delegationintents.StateConflict {
		t.Fatalf("inconsistent attestation state = %s, want conflict", it.State)
	}
	rawReq, _, err := f.s.delegationIntents.AttestRequest(rid)
	if err != nil || len(rawReq) == 0 {
		t.Fatalf("AttestRequest = %v", err)
	}
	attested := time.Now().UTC().Add(10 * time.Millisecond)
	attestation := f.signAdmission(rid, "admitted", attested, 10)
	if _, err := f.s.delegationIntents.ResolveAttestation(rid, attestation, "reviewed"); err != nil {
		t.Fatalf("ResolveAttestation admitted: %v", err)
	}
	it = f.intent(rid)
	if it.State != delegationintents.StateAccepted || it.AcceptedVia != "attestation" || it.ReceiptDigest != "" {
		t.Fatalf("attestation accepted = %+v", it)
	}
	f.markAttempt(sent.Resp.MsgID)
	row := f.row(sent.Resp.MsgID)
	created, _ := ids.Parse(row.CreatedAt)
	first := f.makeStageReceipt(row, envelope.StageAccepted, created.Add(10*time.Millisecond), "")
	f.answer(row.MsgID, store.AnswerAccepted, first)
	it = f.intent(rid)
	if it.State != delegationintents.StateAccepted || it.ReceiptDigest == "" || len(it.ConflictDigests) != 0 {
		rowNow := f.row(row.MsgID)
		t.Fatalf("first accepted after attestation = state:%s via:%s anchor:%q conflicts:%d ev:%v named:%v row:%s receipts:%d evidence:%d", it.State, it.AcceptedVia, it.ReceiptDigest, len(it.ConflictDigests), it.EvidenceDigests, it.Named, rowNow.State, len(rowNow.Receipts), len(rowNow.Evidence))
	}
	got := f.row(row.MsgID)
	if got.State != envelope.Accepted || len(got.Receipts) != 1 || len(got.Evidence) != 0 {
		t.Fatalf("row after first accepted = %s receipts=%d evidence=%d", got.State, len(got.Receipts), len(got.Evidence))
	}
	second := f.makeStageReceipt(row, envelope.StageAccepted, created.Add(20*time.Millisecond), "")
	f.answer(row.MsgID, store.AnswerAccepted, second)
	it = f.intent(rid)
	got = f.row(row.MsgID)
	if it.State != delegationintents.StateConflict || len(it.ConflictDigests) != 1 {
		t.Fatalf("second distinct accepted after attestation = state:%s conflicts:%d", it.State, len(it.ConflictDigests))
	}
	if got.State != envelope.Accepted || len(got.Receipts) != 1 || len(got.Evidence) != 1 {
		t.Fatalf("row after second accepted = %s receipts=%d evidence=%d", got.State, len(got.Receipts), len(got.Evidence))
	}
}

func TestSlice11R1HandlerRestartConflictOneEntryEventAndCloseBetween(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	// Case 1: crash after row sync (evidence persisted) before journal conflict
	// entry. Restart yields one conflict entry and one event; close-conflict
	// attempted between only closes after publication.
	rid := ids.UUIDv7()
	sent := f.send(f.agentToken, rid, "restart conflict material", 30)
	if sent.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send = %d %s", sent.Code, sent.Body)
	}
	f.syncWait()
	row := f.row(sent.Resp.MsgID)
	if row.State != envelope.Accepted {
		t.Fatalf("row state = %s", row.State)
	}
	created, _ := ids.Parse(row.CreatedAt)
	contra := f.makeStageReceipt(row, envelope.StageRejected, created.Add(10*time.Millisecond), "contradiction")
	if _, err := f.s.delegationIntents.UpdateProtectedRow(row.MsgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, append([]byte(nil), contra...))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.delegationIntents.Close(); err != nil {
		t.Fatal(err)
	}
	f.s.delegationIntents = nil
	if err := f.s.openDelegationIntents(); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.s.delegationIntents.Reconcile(); err != nil || !changed {
		t.Fatalf("restart reconcile = %v %v", changed, err)
	}
	// Close-conflict after publication succeeds; one entry and one event.
	it, err := f.s.delegationIntents.CloseConflict(rid, "reviewed")
	if err != nil || it.State != delegationintents.StateConflictClosed {
		t.Fatalf("close conflict = %+v %v", it, err)
	}
	if _, err := f.s.delegationIntents.ReconcileEvidence(); err != nil {
		t.Fatal(err)
	}
	entries, err := f.s.delegationIntents.Journal().Entries()
	if err != nil {
		t.Fatal(err)
	}
	conflicts := 0
	for _, e := range entries {
		if e.Kind == delegationintents.KindConflict {
			conflicts++
		}
	}
	if conflicts != 1 {
		t.Fatalf("conflict entries = %d, want 1", conflicts)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.s.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(f.s.dataDir, "protected", "delegation-admin-audit.head"), f.s.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	events := 0
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "evidence_conflict" {
			events++
		}
	}
	if events != 1 {
		t.Fatalf("conflict events = %d, want 1", events)
	}

	// Case 2: crash after conflict entry (event not published), close-conflict
	// attempted between stays pending; after publication it closes once.
	rid2 := ids.UUIDv7()
	sent2 := f.send(f.agentToken, rid2, "restart conflict pending material", 30)
	if sent2.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send2 = %d %s", sent2.Code, sent2.Body)
	}
	f.syncWait()
	row2 := f.row(sent2.Resp.MsgID)
	created2, _ := ids.Parse(row2.CreatedAt)
	contra2 := f.makeStageReceipt(row2, envelope.StageRejected, created2.Add(10*time.Millisecond), "contradiction2")
	if _, err := f.s.delegationIntents.UpdateProtectedRow(row2.MsgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, append([]byte(nil), contra2...))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Fail the audit append so the conflict entry commits without its event.
	restore := fsutil.InjectFileSyncFailure(filepath.Join(f.s.dataDir, "state", "delegation-admin-audit"), errors.New("injected audit sync failure"))
	_, rerr := f.s.delegationIntents.Reconcile()
	restore()
	if rerr == nil {
		t.Fatal("reconcile with audit failure succeeded unexpectedly")
	}
	if it := f.intent(rid2); it.State != delegationintents.StateConflict {
		t.Fatalf("conflict entry not persisted: %s", it.State)
	}
	// Restart after the conflict entry before its event, then attempt
	// close-conflict while publication still fails: it stays conflict.
	if err := f.s.delegationIntents.Close(); err != nil {
		t.Fatal(err)
	}
	f.s.delegationIntents = nil
	if err := f.s.openDelegationIntents(); err != nil {
		t.Fatal(err)
	}
	restore = fsutil.InjectFileSyncFailure(filepath.Join(f.s.dataDir, "state", "delegation-admin-audit"), errors.New("injected audit sync failure"))
	ref, rerr := f.s.delegationIntents.CloseConflict(rid2, "reviewed")
	restore()
	if rerr == nil || !errorsIsRefusal(rerr, delegationintents.RefusalConflictPublication) {
		t.Fatalf("close conflict before publication = %+v %v", ref, rerr)
	}
	if it := f.intent(rid2); it.State != delegationintents.StateConflict {
		t.Fatalf("closed before publication: %s", it.State)
	}
	if it, err := f.s.delegationIntents.CloseConflict(rid2, "reviewed"); err != nil || it.State != delegationintents.StateConflictClosed {
		t.Fatalf("close conflict after publication = %+v %v", it, err)
	}

	// Case 3: conflicting event bytes present before recovery refuse start.
	rid3 := ids.UUIDv7()
	sent3 := f.send(f.agentToken, rid3, "conflicting bytes material", 30)
	if sent3.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send3 = %d %s", sent3.Code, sent3.Body)
	}
	f.syncWait()
	row3 := f.row(sent3.Resp.MsgID)
	created3, _ := ids.Parse(row3.CreatedAt)
	contra3 := f.makeStageReceipt(row3, envelope.StageRejected, created3.Add(10*time.Millisecond), "contradiction3")
	if _, err := f.s.delegationIntents.UpdateProtectedRow(row3.MsgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, append([]byte(nil), contra3...))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	restore = fsutil.InjectFileSyncFailure(filepath.Join(f.s.dataDir, "state", "delegation-admin-audit"), errors.New("injected audit sync failure"))
	_, rerr = f.s.delegationIntents.Reconcile()
	restore()
	if rerr == nil {
		t.Fatal("reconcile with audit failure succeeded unexpectedly")
	}
	entries, err = f.s.delegationIntents.Journal().Entries()
	if err != nil {
		t.Fatal(err)
	}
	payload := mustPayload(t, entries, rid3)
	ev, _, _, err := delegationintents.ConflictEntryEvent(payload, f.s.keys.Sign.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	other, err := delegationadminaudit.NewIntegrityFailureEventAt("s", f.s.keys.KeyID(), "protected-delegation",
		"different_reason", "sha256:"+strings.Repeat("cc", 32), ids.Now(), ev.EventID)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := delegationadminaudit.Open(filepath.Join(f.s.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(f.s.dataDir, "protected", "delegation-admin-audit.head"), f.s.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Append(*other); err != nil {
		_ = stream.Close()
		t.Fatal(err)
	}
	_ = stream.Close()
	if err := f.s.delegationIntents.Close(); err != nil {
		t.Fatal(err)
	}
	f.s.delegationIntents = nil
	err = delegationrecovery.RunSenderRecovery(f.s.dataDir, f.s.cfg.NodeID, f.s.keys.Sign)
	if !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
		t.Fatalf("recovery with conflicting event bytes = %v, want storage_integrity_failure", err)
	}
}

func errorsIsRefusal(err error, code string) bool {
	var re *delegationintents.RefusalError
	return errors.As(err, &re) && re.Code == code
}

func mustPayload(t *testing.T, entries []delegationintents.Entry, rid string) json.RawMessage {
	t.Helper()
	for _, e := range entries {
		if e.Kind == delegationintents.KindConflict {
			var probe struct {
				RequestID string `json:"request_id"`
			}
			if json.Unmarshal(e.Payload, &probe) == nil && probe.RequestID == rid {
				return e.Payload
			}
		}
	}
	t.Fatal("conflict entry not found")
	return nil
}
