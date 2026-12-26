package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func TestDelegationStatusLocalAPI(t *testing.T) {
	b := newReachNodeWith(t, "b", newRosterSigner(t).pub, false)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tokensFor(t, b.dataDir, "claude")
	call := statusAPICaller(t, b)
	op := readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token"))
	agent := readTokenFile(t, filepath.Join(b.dataDir, "run", "agents", "claude.token"))
	paths := []string{"", "/credential", "/rule", "/revoke"}
	for _, path := range paths {
		call("", path, "", 401)
		if !strings.Contains(call(agent, path, "", 403), localapi.CodeAgentScope) || !strings.Contains(call(op, path, "", 404), localapi.CodeNotFound) {
			t.Fatal(path)
		}
	}
	q, snap := authorityQueries()
	cfg := ds.Config{Domain: q.Domain, Issuer: q.Issuer, RuleID: q.RuleID, StatusNode: q.StatusNode, StatusKID: b.keys.KeyID()}
	dir, head := filepath.Join(b.dataDir, "state", "delegation-status"), filepath.Join(b.dataDir, "protected", "delegation-status.head")
	s, err := ds.CreateStore(dir, head, b.keys.Sign, cfg)
	must(err)
	defer func() { s.Close() }()
	must(s.SetHeads(ds.Heads{RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest}))
	b.delegationStatus = s
	b.statusRulePolicyAllowed = true
	for _, path := range paths {
		call(agent, path, "", 403)
		call("", path, "", 401)
	}
	summary := func() localapi.DelegationStatusSummary {
		var out localapi.DelegationStatusSummary
		must(json.Unmarshal([]byte(call(op, "", "", 200)), &out))
		return out
	}
	before := summary()
	const enable = `{"enabled":true}`
	atLimit := enable + strings.Repeat(" ", (1<<16)-len(enable))
	call(op, "/rule", atLimit, 200)
	call(op, "/rule", atLimit+" ", 400)
	if !before.Enabled || !before.RuleEnabled || before.RecordCount != 0 || before.RosterSeq != q.RosterSeq || before.PolicySeq != q.PolicySeq || before.RosterDigest != q.RosterDigest || before.PolicyDigest != q.PolicyDigest {
		t.Fatal(before)
	}
	for path, bodies := range map[string][]string{
		"/credential": {`{"credential":{"v":2,"v":2}}`, `{}`, `{"credential":null}`, `{"credential":{}}`, `{"credential":`},
		"/rule":       {`[]`, `{"enabled":"false"}`, `{}`, `{"enabled":null}`, `{"Enabled":false}`, `{"enabled":false,"x":1}`, `{"enabled":true,"enabled":false}`, `{"enabled":false}{}`, `{"enabled":false}` + strings.Repeat(" ", 1<<16)},
		"/revoke":     {`{"kind":"id"}`, `{"kind":"other","value":"caller"}`, `{"kind":"id","value":"bad"}`, `{"kind":"kid","value":"bad"}`, `{"kind":"agent","value":""}`, `{"kind":"agent","value":"caller","extra":0}`},
	} {
		for _, body := range bodies {
			call(op, path, body, 400)
		}
	}
	if got := summary(); got != before {
		t.Fatal(got)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	now := time.Now()
	c := credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: q.ID, Domain: q.Domain, Issuer: q.Issuer, RuleID: q.RuleID,
		IssuerKID: identity.Fingerprint(pub), CallerKID: b.keys.KeyID(), SubjectNode: "origin", SubjectAgent: "caller", RepresentedAgent: "sender",
		AudienceNode: "a", DestinationNode: "a", DestinationAgent: "inbox",
		RosterSeq: uint64(q.RosterSeq), RosterDigest: q.RosterDigest, PolicySeq: uint64(q.PolicySeq), PolicyDigest: q.PolicyDigest,
		Scope: []string{"send.text"}, Operation: "send.text", MessageKind: "msg.text", SingleUse: true,
		RequestID: q.RequestID, ActionDigest: q.ActionDigest, IssuedAt: ids.Format(now), NotBefore: ids.Format(now), NotAfter: ids.Format(now.Add(time.Minute)),
	}
	sign := func(c credential.CredentialV2) string {
		raw, err := credential.SignV2(&c, key)
		must(err)
		return `{"credential":` + string(raw) + "}"
	}
	body := sign(c)
	var reg localapi.DelegationStatusCredentialResponse
	first := call(op, "/credential", body, 200)
	must(json.Unmarshal([]byte(first), &reg))
	if reg.ID != q.ID || reg.CredentialDigest == "" || reg.RevocationSequence != before.RevocationSequence || call(op, "/credential", body, 200) != first || summary().RecordCount != 1 {
		t.Fatal(reg)
	}
	other := c
	other.RequestID = ids.UUIDv7()
	call(op, "/credential", sign(other), 409)
	q.CredentialDigest = reg.CredentialDigest
	decision := func(want string) {
		q.CreatedAt = ids.Now()
		resp, err := s.StatusResponse(t.Context(), q, time.Now())
		must(err)
		if resp.Decision != want {
			t.Fatal(resp)
		}
	}
	decision(dx.DecisionActive)
	seq := before.RevocationSequence
	for _, enabled := range []bool{false, true} {
		seq++
		var rule localapi.DelegationStatusRuleResponse
		must(json.Unmarshal([]byte(call(op, "/rule", fmt.Sprintf(`{"enabled":%t}`, enabled), 200)), &rule))
		snap.CreatedAt = ids.Now()
		got, err := s.SnapshotResponse(t.Context(), snap, time.Now())
		must(err)
		if got.RuleEnabled != enabled || summary().RuleEnabled != enabled || rule.Enabled != enabled || rule.RevocationSequence != seq {
			t.Fatal(rule)
		}
	}
	revoke := func(kind, value string) string { return fmt.Sprintf(`{"kind":%q,"value":%q}`, kind, value) }
	for _, req := range []string{revoke("id", q.ID), revoke("kid", c.CallerKID), revoke("agent", c.SubjectAgent)} {
		seq++
		for range 2 {
			var out localapi.DelegationStatusRevokeResponse
			must(json.Unmarshal([]byte(call(op, "/revoke", req, 200)), &out))
			if out.RevocationSequence != seq || summary().RevocationSequence != seq {
				t.Fatal(out)
			}
		}
		decision(dx.DecisionRevoked)
	}
	audit, err := os.ReadFile(filepath.Join(b.dataDir, "log", "audit.log"))
	must(err)
	for _, event := range []string{"delegation_credential_registered", "delegation_rule_changed", "delegation_revoked"} {
		if !strings.Contains(string(audit), event) || strings.Contains(string(audit), `"sig"`) {
			t.Fatal(event)
		}
	}
	saved := summary()
	must(s.Close())
	for path, req := range map[string]string{"": "", "/credential": body, "/revoke": revoke("id", q.ID), "/rule": `{"enabled":false}`} {
		call(op, path, req, 500)
	}
	reopened, err := ds.OpenStore(dir, head, b.keys.Sign, cfg)
	must(err)
	s = reopened
	b.delegationStatus = s
	if got := summary(); got != saved {
		t.Fatal(got)
	}
	decision(dx.DecisionRevoked)
	var wg sync.WaitGroup
	for range 5 {
		c.ID = ids.UUIDv7()
		raw, rev := sign(c), revoke("id", c.ID)
		wg.Go(func() { call(op, "/credential", raw, 200) })
		wg.Go(func() { call(op, "/revoke", rev, 200) })
		wg.Go(func() { call(op, "", "", 200) })
	}
	wg.Wait()
	if got := summary(); got.RecordCount != 6 || got.RevocationSequence != seq+5 {
		t.Fatal(got)
	}
}

func statusAPICaller(t *testing.T, b *reachNode) func(string, string, string, int) string {
	t.Helper()
	agents, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = agents
	mux := http.NewServeMux()
	b.registerDelegationOperatorRoutes(mux)
	return func(token, path, body string, want int) string {
		t.Helper()
		method := "POST"
		if path == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "/local/v1/delegation/status"+path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: got %d want %d: %s", path, w.Code, want, w.Body)
		}
		return w.Body.String()
	}
}

func TestDelegationStatusRuleRestart(t *testing.T) {
	_, b := capabilityPairWithSigner(t, newRosterSigner(t), nil)
	installProtection(t, b, dp.RequiredFresh)
	installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
		p.Rules[0].StatusNode, p.Rules[0].StatusKey = "b", b.pub.SignKey
	})
	p := b.delegationPolicy
	r := &p.Rules[0]
	b.cfg.DelegationStatusEnabled = true
	b.cfg.DelegationStatusRuleID = r.RuleID
	cfg := ds.Config{Domain: p.Domain, Issuer: r.Issuer, RuleID: r.RuleID, StatusNode: "b", StatusKID: b.keys.KeyID()}
	s, err := ds.CreateStore(filepath.Join(b.dataDir, "state", "delegation-status"), filepath.Join(b.dataDir, "protected", "delegation-status.head"), b.keys.Sign, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	reload := func() {
		t.Helper()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s, err = b.loadDelegationStatus()
		if err != nil {
			t.Fatal(err)
		}
		b.delegationStatus = s
	}
	call := statusAPICaller(t, b)
	op := readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token"))
	check := func(want bool) {
		t.Helper()
		var summary localapi.DelegationStatusSummary
		if err := json.Unmarshal([]byte(call(op, "", "", 200)), &summary); err != nil {
			t.Fatal(err)
		}
		_, q := authorityQueries()
		q.RosterSeq, q.RosterDigest = p.RosterSeq, p.RosterDigest
		q.PolicySeq = p.Seq
		q.PolicyDigest, err = p.Digest()
		if err != nil {
			t.Fatal(err)
		}
		snap, err := s.SnapshotResponse(t.Context(), q, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if summary.RuleEnabled != want || snap.RuleEnabled != want {
			t.Fatalf("summary=%t snapshot=%t want %t", summary.RuleEnabled, snap.RuleEnabled, want)
		}
	}
	reload()
	check(true)
	call(op, "/rule", `{"enabled":false}`, 200)
	reload()
	check(false)
	call(op, "/rule", `{"enabled":true}`, 200)
	check(true)
	p.Seq++
	r.Enabled = false
	reload()
	check(false)
	body := call(op, "/rule", `{"enabled":true}`, 409)
	if !strings.Contains(body, localapi.CodeConflict) || !strings.Contains(body, "policy rule is disabled") {
		t.Fatal(body)
	}
	check(false)
	call(op, "/rule", `{"enabled":false}`, 200)
	p.Seq++
	r.Enabled = true
	reload()
	check(false)
}

func TestDelegationStatusWrappedStorageError(t *testing.T) {
	err := statusStoreError(fmt.Errorf("%w: %w", ds.ErrStorage, ds.ErrInvalid))
	if e, ok := err.(*localapi.Error); !ok || e.Code != localapi.CodeInternal {
		t.Fatal(err)
	}
}
