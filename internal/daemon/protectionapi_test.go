package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/peerview"
	"github.com/mmini-bot/a2a/internal/store"
)

type protectionAPI struct {
	t               *testing.T
	mux             *http.ServeMux
	operator, agent string
}

func newProtectionAPI(t *testing.T, b *reachNode) protectionAPI {
	t.Helper()
	tokensFor(t, b.dataDir, "worker")
	agents, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = agents
	mux := http.NewServeMux()
	b.registerDelegationOperatorRoutes(mux)
	return protectionAPI{t, mux,
		readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token")),
		readTokenFile(t, filepath.Join(b.dataDir, "run", "agents", "worker.token"))}
}

func (api protectionAPI) post(token, body string, want int) string {
	api.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/local/v1/delegation/protection", strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	api.mux.ServeHTTP(w, r)
	if w.Code != want {
		api.t.Errorf("status %d, want %d: %s", w.Code, want, w.Body)
	}
	if want != 200 {
		var response localapi.Error
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Code == "" || statusForCode(response.Code) != want && want != 401 {
			api.t.Errorf("unexpected local error: %s", w.Body)
		}
	}
	return w.Body.String()
}

func protectionNext(t *testing.T, b *reachNode, state dp.State) dp.Change {
	t.Helper()
	s, err := dp.OpenStore(filepath.Join(b.dataDir, "state", "protection"), filepath.Join(b.dataDir, "protected", "protection.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := s.Current()
	if err = errors.Join(err, s.Close()); err != nil {
		t.Fatal(err)
	}
	digest, err := c.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c.Revision++
	c.PrevDigest, c.IssuedAt, c.Sig = digest, ids.Now(), ""
	c.Rules[0].State = state
	return *c
}

func protectionBody(t *testing.T, c dp.Change, key ed25519.PrivateKey, reason string) string {
	t.Helper()
	raw, err := dp.Sign(&c, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := jcs.Marshal(localapi.DelegationProtectionRequest{Change: raw, Reason: reason})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func protectionAudit(t *testing.T, b *reachNode, count uint64) delegationadminaudit.Event {
	t.Helper()
	s, err := delegationadminaudit.Open(filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	head, ok, err := s.Head()
	if err = errors.Join(err, s.Close()); err != nil {
		t.Fatal(err)
	}
	if ok != (count > 0) || ok && head.Seq != count {
		t.Fatalf("audit head %+v, want count %d", head, count)
	}
	if !ok {
		return delegationadminaudit.Event{}
	}
	return head.Event
}

func protectionAuditRecords(t *testing.T, b *reachNode) []delegationadminaudit.Record {
	t.Helper()
	recs, err := delegationadminaudit.Inspect(filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func TestProtectionLocalAccess(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	api := newProtectionAPI(t, b)
	if !strings.Contains(api.post("", "", 401), "UNAUTHORIZED") ||
		!strings.Contains(api.post(api.agent, "", 403), localapi.CodeAgentScope) ||
		!strings.Contains(api.post(api.operator, "", 404), localapi.CodeNotFound) {
		t.Fatal("unexpected authorization response")
	}
	b.cfg.ProtectionEnabled = true
	api.post(api.operator, "{}", 404)
	for _, name := range []string{"protection", "delegation-admin-audit"} {
		if _, err := os.Stat(filepath.Join(b.dataDir, "state", name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s storage: %v", name, err)
		}
	}
	installProtection(t, b, dp.RequiredFresh)
	body := protectionBody(t, protectionNext(t, b, dp.Disabled), b.keys.Sign, "withdraw_rule")
	b.cfg.ProtectionEnabled = false
	api.post(api.operator, body, 404)
	b.cfg.ProtectionEnabled = true
	api.post("", body, 401)
	api.post(api.agent, body, 403)
	for _, path := range []string{"/v1/delegation/protection", "/local/v1/delegation/protection"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+api.operator)
		w := httptest.NewRecorder()
		b.peerMux().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("peer route %s: %d", path, w.Code)
		}
	}
	api.post(api.operator, body, 500) // Missing audit storage must not be initialized.
	initAdminAudit(t, b)
	protectionAudit(t, b, 0)
	if next := protectionNext(t, b, dp.Disabled); next.Revision != 2 {
		t.Fatal("refusal advanced journal")
	}
}

func TestProtectionLocalHotApply(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	installProtection(t, b, dp.Observe)
	initAdminAudit(t, b)
	api := newProtectionAPI(t, b)
	e, w := signedProtectionText(t, a)
	// Pause an inbound operation at its real snapshot boundary. Finish it
	// after publication, then re-offer the same envelope through dedupe.
	inFlight := b.beginInbound()
	change := protectionNext(t, b, dp.RequiredFresh)
	body := protectionBody(t, change, b.keys.Sign, "enforce_rule")
	first := api.post(api.operator, body, 200)
	digest, err := change.Digest()
	if err != nil {
		t.Fatal(err)
	}
	var response localapi.DelegationProtectionResponse
	if json.Unmarshal([]byte(first), &response) != nil || response.Revision != 2 || response.Digest != digest || response.Downgrade {
		t.Fatal(first)
	}
	if got := inFlight.acceptInboundChecked(a.cfg.NodeID, w, pathPull, &peerview.Reception{}); got.Status != store.AnswerAccepted {
		t.Fatalf("in-flight: %+v", got)
	}
	if got := b.acceptInbound(a.cfg.NodeID, w, pathPushedByPeer); got.Reason != "protected_required" {
		t.Fatalf("redelivery: %+v", got)
	}
	_, fresh := signedProtectionText(t, a)
	if got := b.acceptInbound(a.cfg.NodeID, fresh, pathPull); got.Reason != "protected_required" {
		t.Fatalf("new: %+v", got)
	}
	if got := api.post(api.operator, body, 200); got != first {
		t.Fatal(got)
	}
	api.post(api.operator, strings.Replace(body, "enforce_rule", "other_reason", 1), 500)
	ev := protectionAudit(t, b, 2)
	if ev.Kind != "integrity_failure" || ev.Reason != "audit_conflict" || ev.DetailDigest == "" {
		t.Fatal(ev)
	}
	recs := protectionAuditRecords(t, b)
	if len(recs) != 2 || recs[0].Event.Kind != "protection_state_change" || recs[0].Event.Reason != "enforce_rule" ||
		recs[0].Event.DetailDigest != digest {
		t.Fatal(recs)
	}

	next := protectionNext(t, b, dp.Disabled)
	downgrade := protectionBody(t, next, b.keys.Sign, "withdraw_rule")
	api.post(api.operator, strings.Replace(downgrade, `,"reason":"withdraw_rule"`, "", 1), 400)
	api.post(api.operator, strings.Replace(downgrade, "withdraw_rule", "", 1), 400)
	if v := b.validateInbound(a.cfg.NodeID, e, w.Envelope); v.reason != "protected_required" {
		t.Fatal(v)
	}
	protectionAudit(t, b, 2)
	for range 2 {
		got := api.post(api.operator, downgrade, 200)
		if json.Unmarshal([]byte(got), &response) != nil || response.Revision != 3 || !response.Downgrade {
			t.Fatal(got)
		}
	}
	api.post(api.operator, body, 409)
	ev = protectionAudit(t, b, 3)
	if ev.Kind != "protection_downgrade" || ev.Reason != "withdraw_rule" || ev.FromState != "required-fresh" || ev.ToState != "disabled" || ev.DetailDigest != response.Digest {
		t.Fatal(ev)
	}
	if got := b.acceptInbound(a.cfg.NodeID, fresh, pathPull); got.Status != store.AnswerAccepted {
		t.Fatalf("downgraded: %+v", got)
	}
	journal, err := os.ReadFile(filepath.Join(b.dataDir, "state", "delegation-admin-audit", "admin.journal"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{api.operator, api.agent, e.Sig, e.Payload.CT, `"sig"`, `"rules"`, "private-secret"} {
		if strings.Contains(string(journal)+first, secret) {
			t.Fatal("sensitive data in audit or response")
		}
	}
}

func TestProtectionLocalRejectsInvalid(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	installProtection(t, b, dp.RequiredFresh)
	initAdminAudit(t, b)
	api := newProtectionAPI(t, b)
	before := b.beginInbound().selector
	c := protectionNext(t, b, dp.Observe)
	sign := func(c dp.Change) string { return protectionBody(t, c, b.keys.Sign, "observe_rule") }
	body := sign(c)
	replace := func(old, new string) string {
		out := strings.Replace(body, old, new, 1)
		if out == body {
			t.Fatalf("missing fixture member %q", old)
		}
		return out
	}
	for _, bad := range []string{
		"", "{", "{}", "null", "[]", body + "{}", body + " ", strings.Repeat(" ", 1<<16) + body,
		`{"change":null,"reason":"observe_rule"}`, `{"reason":"observe_rule"}`, `{"change":{},"reason":"observe_rule"}`,
		replace(`"change":`, `"Change":`), replace(`"reason":`, `"Reason":`),
		replace(`"reason":`, `"extra":0,"reason":`), replace(`"reason":`, `"reason":"other","reason":`),
		replace(`"observe_rule"`, "null"), replace(`"observe_rule"`, "true"), replace("observe_rule", " "),
		replace("observe_rule", api.operator), replace("observe_rule", api.agent),
		replace("observe_rule", "unsafe-reason"), replace("observe_rule", strings.Repeat("x", 65)),
		replace(`"revision":2`, `"revision":null`), replace(`"revision":2,`, ""), replace(`"revision":2`, `"revision":2,"revision":2`),
		replace(`"default_state":"disabled"`, `"default_state":null`), replace(`"domain":"example",`, ""),
		replace(`"v":1`, `"v":1,"zz":0`), replace(`"state":"observe"`, `"state":"observe","zz":0`),
		replace(`"state":`, `"State":`), replace(`"state":`, `"other":0,"state":`),
		replace(`"state":"observe"`, `"state":null`), replace(`"state":"observe"`, `"state":"unknown"`),
		replace(`"state":"observe"`, `"state":"disabled"`), // Valid structure, invalid signature.
	} {
		api.post(api.operator, bad, 400)
	}
	pub, otherKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other := c
	other.KeyID = identity.Fingerprint(pub)
	api.post(api.operator, protectionBody(t, other, otherKey, "observe_rule"), 400)
	other = c
	other.ReceiverNode = "other"
	api.post(api.operator, sign(other), 400)
	other = c
	other.Domain = "other"
	api.post(api.operator, sign(other), 400)
	other = c
	other.Revision++
	api.post(api.operator, sign(other), 400)
	other = c
	other.PrevDigest = "sha256:" + strings.Repeat("a", 64)
	api.post(api.operator, sign(other), 409)
	api.post(api.operator, sign(protectionNext(t, b, dp.RequiredFresh)), 400)
	if b.beginInbound().selector != before || protectionNext(t, b, dp.Disabled).Revision != 2 {
		t.Fatal("invalid input changed protection")
	}
	protectionAudit(t, b, 0)
}

func TestProtectionLocalFailureAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name, dir string
		committed bool
	}{
		{"journal", "state/protection", false},
		{"checkpoint", "protected", true},
		{"audit", "state/delegation-admin-audit", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, _, _ := receiptNodes(t)
			installProtection(t, b, dp.RequiredFresh)
			initAdminAudit(t, b)
			api := newProtectionAPI(t, b)
			e, w := signedProtectionText(t, a)
			before := b.beginInbound().selector
			body := protectionBody(t, protectionNext(t, b, dp.Disabled), b.keys.Sign, "withdraw_rule")
			func() {
				defer fsutil.InjectFileSyncFailure(filepath.Join(b.dataDir, tc.dir), errors.New("sync failure"))()
				if got := api.post(api.operator, body, 500); strings.Contains(got, b.dataDir) || strings.Contains(got, "sync failure") {
					t.Fatal("exposed storage details")
				}
			}()
			if before != b.beginInbound().selector || b.validateInbound(a.cfg.NodeID, e, w.Envelope).reason != "protected_required" {
				t.Fatal("failed downgrade changed runtime")
			}
			if tc.name == "checkpoint" {
				// A lagging protection and admin-audit checkpoint is recovery
				// evidence for ordered P2/P3 recovery. A live retry must refuse
				// instead of auto-checkpointing it.
				protDir := filepath.Join(b.dataDir, "state", "protection")
				protCP := filepath.Join(b.dataDir, "protected", "protection.head")
				adminDir := filepath.Join(b.dataDir, "state", "delegation-admin-audit")
				adminCP := filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head")
				protInsp, err := dp.InspectRecovery(protDir, protCP, b.keys.Sign)
				if err != nil || !protInsp.Ahead {
					t.Fatalf("protection ahead after checkpoint failure = %+v, %v", protInsp, err)
				}
				adminInsp, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, b.keys.Sign)
				if err != nil || !adminInsp.Ahead {
					t.Fatalf("admin audit ahead after checkpoint failure = %+v, %v", adminInsp, err)
				}
				if reloaded, err := loadProtection(b.dataDir, b.cfg, b.keys); err == nil || reloaded != nil {
					t.Fatal("restart accepted an unaudited downgrade with lagging checkpoints")
				}
				api.post(api.operator, body, 500)
				protAfter, err := dp.InspectRecovery(protDir, protCP, b.keys.Sign)
				if err != nil || !protAfter.Ahead {
					t.Fatalf("live retry consumed protection checkpoint evidence = %+v, %v", protAfter, err)
				}
				adminAfter, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, b.keys.Sign)
				if err != nil || !adminAfter.Ahead || adminAfter.HeadSeq != adminInsp.HeadSeq || adminAfter.CheckpointSeq != adminInsp.CheckpointSeq {
					t.Fatalf("live retry consumed admin checkpoint evidence: before=%+v after=%+v err=%v", adminInsp, adminAfter, err)
				}
				pending, perr := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
				if perr != nil || len(pending) != 1 {
					t.Fatalf("pending protection record after refused retry = %d, %v", len(pending), perr)
				}
				for _, rec := range adminAfter.Records {
					if rec.Event.Kind == "storage_recovery" {
						t.Fatal("live retry appended storage_recovery outside ordered recovery")
					}
				}
				return
			}
			if tc.committed {
				next := protectionNext(t, b, dp.Observe)
				if next.Revision != 3 {
					t.Fatal("expected a committed journal suffix")
				}
				api.post(api.operator, protectionBody(t, next, b.keys.Sign, "later_change"), 409)
			}
			if tc.name == "audit" {
				if reloaded, err := loadProtection(b.dataDir, b.cfg, b.keys); err == nil || reloaded != nil {
					t.Fatal("restart activated an unaudited downgrade")
				}
			}
			protectionAudit(t, b, 0)
			for range 2 {
				api.post(api.operator, body, 200)
			}
			if b.validateInbound(a.cfg.NodeID, e, w.Envelope).reason != "" || protectionAudit(t, b, 1).Kind != "protection_downgrade" {
				t.Fatal("retry failed")
			}
			if reloaded, err := loadProtection(b.dataDir, b.cfg, b.keys); err != nil || reloaded.digest != b.protection.digest {
				t.Fatalf("restart after repair: %v", err)
			}
		})
	}
}

func TestProtectionLocalConcurrentSwap(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	installProtection(t, b, dp.RequiredFresh)
	initAdminAudit(t, b)
	api := newProtectionAPI(t, b)
	e, w := signedProtectionText(t, a)
	var readers sync.WaitGroup
	stop := make(chan struct{})
	defer func() { close(stop); readers.Wait() }()
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				in := b.beginInbound()
				first := in.protectionReason(e, inboundPath(pathPull))
				if first != "" && first != "protected_required" || in.protectionReason(e, inboundPath(pathPushedByPeer)) != first {
					t.Error("inconsistent evaluation")
					return
				}
				if v := b.validateInbound(a.cfg.NodeID, e, w.Envelope); v.reason != "" && v.reason != "protected_required" {
					t.Errorf("unexpected verdict %s", v.reason)
					return
				}
			}
		})
	}
	for i := range 6 {
		state := dp.Disabled
		if i%2 == 1 {
			state = dp.RequiredFresh
		}
		body := protectionBody(t, protectionNext(t, b, state), b.keys.Sign, "update_rule")
		var writers sync.WaitGroup
		for range 2 {
			writers.Go(func() { api.post(api.operator, body, 200) })
		}
		writers.Wait()
		if v := b.validateInbound(a.cfg.NodeID, e, w.Envelope); (v.reason == "protected_required") != dp.IsEnforced(state) {
			t.Fatal("stale selector")
		}
	}
	protectionAudit(t, b, 6)
}
