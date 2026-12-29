package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationissuer"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

func (f *protectedHandlerFixture) probe(t *testing.T, rule string) (int, localapi.ProtectedProbeResponse, string) {
	t.Helper()
	body, _ := json.Marshal(localapi.ProtectedProbeRequest{RuleID: rule})
	req := httptest.NewRequest(http.MethodPost, "/local/v1/protected/probe", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.opToken)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, req)
	var res localapi.ProtectedProbeResponse
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("probe response JSON: %v: %s", err, w.Body.String())
		}
	}
	return w.Code, res, w.Body.String()
}

func TestProtectedProbeQualificationAndNonFatalDiagnostics(t *testing.T) {
	t.Run("qualified no outbox row", func(t *testing.T) {
		f := newProtectedHandlerFixture(t)
		beforeOut := len(f.s.st.ListOut(func(o *store.OutRecord) bool { return true }))
		code, res, body := f.probe(t, "text")
		_ = body
		if code != http.StatusOK || !res.Qualified || len(res.Diagnostics) != 0 ||
			res.Protection != string(dp.RequiredFresh) || len(res.Freshness) == 0 || res.Freshness[0] != "fresh" {
			t.Fatalf("probe = %d %+v", code, res)
		}
		if got := len(f.s.st.ListOut(func(o *store.OutRecord) bool { return true })); got != beforeOut {
			t.Fatalf("probe created %d outbox rows", got-beforeOut)
		}
		intents, err := f.s.delegationIntents.Journal().Intents()
		if err != nil || len(intents) != 0 {
			t.Fatalf("probe created intents: %d %v", len(intents), err)
		}
	})
	t.Run("unreachable issuer", func(t *testing.T) {
		f := newProtectedHandlerFixture(t)
		f.s.mu.Lock()
		delete(f.s.peers, "i")
		f.s.mu.Unlock()
		code, res, _ := f.probe(t, "text")
		if code != http.StatusOK || res.Qualified || len(res.Diagnostics) == 0 ||
			res.Diagnostics[0].Code != "unreachable_issuer" || !strings.Contains(res.Diagnostics[0].Message, "unreachable issuer") {
			t.Fatalf("unreachable issuer probe = %d %+v", code, res)
		}
	})
	t.Run("no capability", func(t *testing.T) {
		f := newProtectedHandlerFixture(t)
		if err := os.RemoveAll(filepath.Join(f.r.dataDir, "state", "protection")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(f.r.dataDir, "protected", "protection.head")); err != nil {
			t.Fatal(err)
		}
		installProtectionForCaller(t, f.r, dp.Observe)
		code, res, _ := f.probe(t, "text")
		if code != http.StatusOK || res.Qualified || len(res.Diagnostics) == 0 ||
			res.Diagnostics[0].Code != "no_capability" || !strings.Contains(res.Diagnostics[0].Message, "no capability") {
			t.Fatalf("no capability probe = %d %+v", code, res)
		}
	})
	t.Run("refusal", func(t *testing.T) {
		f := newProtectedHandlerFixture(t)
		f.r.delegationPolicy = nil
		code, res, _ := f.probe(t, "text")
		if code != http.StatusOK || res.Qualified || len(res.Diagnostics) == 0 ||
			res.Diagnostics[0].Code != "refusal" {
			t.Fatalf("refusal probe = %d %+v", code, res)
		}
	})
}

func TestIssuerKeyLoaderNeverLoadsNextBeforeActivation(t *testing.T) {
	n := newProvisioningNode(t, "i")
	n.provision(t, delegationprovisioning.RoleIssuer)
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.DelegationIssuerEnabled = true
	n.cfg.DelegationStatusEnabled = true
	prot, err := loadProtection(n.dir, n.cfg, n.keys)
	if err != nil {
		t.Fatalf("load protection: %v", err)
	}
	policy, err := loadDelegationPolicy(n.dir, n.cfg, n.keys)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, protection: prot, delegationPolicy: policy}
	iss, rule, err := node.loadDelegationIssuance()
	if err != nil {
		t.Fatalf("load issuance baseline: %v", err)
	}
	oldPub := node.issuerSigningKey.Public().(ed25519.PublicKey)
	if identity.SignKeyString(oldPub) != rule.IssuerKey {
		t.Fatal("baseline issuer key does not match active rule")
	}
	_ = iss.Close()
	// Stage a successor key pair and corrupt its private file. While the
	// installed policy still names the active key, neither startup nor the
	// issuer loader may read the staged private key.
	newPub, newPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	nextPriv := filepath.Join(n.dir, "keys", "delegation-issuer.next.ed25519")
	nextPub := filepath.Join(n.dir, "keys", "delegation-issuer.next.pub")
	writeTestEd25519Key(t, nextPriv, newPriv)
	if err := os.WriteFile(nextPub, []byte(identity.SignKeyString(newPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nextPriv, []byte("corrupt staged private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	node2 := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, protection: prot, delegationPolicy: policy}
	iss2, _, err := node2.loadDelegationIssuance()
	if err != nil {
		t.Fatalf("issuer loader read .next private before activation: %v", err)
	}
	_ = iss2.Close()
	if !node2.issuerSigningKey.Public().(ed25519.PublicKey).Equal(oldPub) {
		t.Fatal("old active issuer key did not keep signing while successor was staged")
	}
	// Install the successor policy naming the staged public key. Issuance is
	// unavailable with issuer_key_not_activated and the corrupt .next private
	// is still never parsed.
	succ := *n.policy
	succ.Seq = 2
	succ.Prev = n.policyDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), n.policy.Rules...)
	found := false
	for i := range succ.Rules {
		if succ.Rules[i].RuleID == "rule-issue" {
			succ.Rules[i].IssuerKey = identity.SignKeyString(newPub)
			found = true
		}
	}
	if !found {
		t.Fatal("rule-issue missing from fixture policy")
	}
	raw, err := delegationpolicy.Sign(&succ, n.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := delegationpolicy.OpenStore(filepath.Join(n.dir, "state", "delegation-policy"),
		filepath.Join(n.dir, "protected", "delegation-policy.head"), n.keys.Sign, n.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := delegationadminaudit.Open(filepath.Join(n.dir, "state", "delegation-admin-audit"),
		filepath.Join(n.dir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		_ = ps.Close()
		t.Fatal(err)
	}
	_, ierr := ps.InstallAudited(audit, raw, "issuer_rotation")
	_ = audit.Close()
	_ = ps.Close()
	if ierr != nil {
		t.Fatalf("install successor policy: %v", ierr)
	}
	policy2, err := loadDelegationPolicy(n.dir, n.cfg, n.keys)
	if err != nil {
		t.Fatalf("load successor policy: %v", err)
	}
	node3 := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, protection: prot, delegationPolicy: policy2}
	iss3, _, err := node3.loadDelegationIssuance()
	if err == nil || !errors.Is(err, delegationissuer.ErrIssuerKeyNotActivated) ||
		!strings.Contains(err.Error(), "issuer_key_not_activated") {
		t.Fatalf("issuer loader before activation = %v, want issuer_key_not_activated", err)
	}
	if iss3 != nil || node3.issuerSigningKey != nil {
		t.Fatal("issuer loader returned a signer before activation")
	}
}

func TestQualificationThreeNodeProvisionToReceiptAndProbe(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	rid := ids.UUIDv7()
	res := f.send(f.agentToken, rid, "qualified protected send", 30)
	if res.Code != 200 || res.Resp.State != "preparing" && res.Resp.State != "queued" && res.Resp.State != "accepted" {
		// The protected send path records preparing and then queued; the
		// response is the latest intent state.
		if res.Code != 200 {
			t.Fatalf("send = %d %s", res.Code, res.Body)
		}
	}
	f.syncWait()
	st, status, _ := f.status(f.agentToken, rid, "")
	if st != 200 || status.State != "accepted" || status.MsgID == "" || status.ReceiptDigest == "" {
		t.Fatalf("status after receipt = %d %+v (send=%d %s)", st, status, res.Code, res.Body)
	}
	// Probe after qualification still makes no new outbox row or intent.
	rowsBefore := len(f.s.st.ListOut(func(o *store.OutRecord) bool { return true }))
	intentsBefore, _ := f.s.delegationIntents.Journal().Intents()
	code, probe, _ := f.probe(t, "text")
	if code != http.StatusOK || !probe.Qualified {
		t.Fatalf("probe after send = %d %+v", code, probe)
	}
	if got := len(f.s.st.ListOut(func(o *store.OutRecord) bool { return true })); got != rowsBefore {
		t.Fatalf("probe added outbox rows: %d -> %d", rowsBefore, got)
	}
	intentsAfter, _ := f.s.delegationIntents.Journal().Intents()
	if len(intentsAfter) != len(intentsBefore) {
		t.Fatalf("probe added intents: %d -> %d", len(intentsBefore), len(intentsAfter))
	}
}

func TestDefaultOffRegressionNoProtectedArtifactsOrLayoutChange(t *testing.T) {
	k := newRotKeys(t)
	dir := t.TempDir()
	listen := freeAddr(t)
	cfg := &config.Config{
		NodeID: "n1", Listen: listen, Advertise: "https://" + listen, APIAddr: "127.0.0.1:0",
		CoordinatorKey: k.capPub, MateKey: k.matePub, RecoveryKey: k.recPub,
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Init(dir, "n1")
	if err != nil {
		t.Fatal(err)
	}
	peerPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := keys.Public()
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "n1", SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI,
			Listen: []string{"https://" + listen}, Agents: []string{"local"}},
		{ID: "n2", SignKey: identity.SignKeyString(peerPub), EncKey: "x25519:" + strings.Repeat("11", 32),
			TLSSPKI: "sha256:" + strings.Repeat("22", 32), Agents: []string{"worker"}},
	}}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(raw, nil); err != nil || !ok {
		t.Fatalf("install roster: %v %v", ok, err)
	}
	before := treePaths(t, dir)
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
	cl, err := localapi.NewClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP.Timeout = 5 * time.Second
	// Ordinary local API and credential version 1 remain unchanged.
	var issued localapi.CredentialIssueResponse
	if err := cl.Do("POST", "/local/v1/credentials/issue", &localapi.CredentialIssueRequest{
		SubjectNode: "n2", SubjectAgent: "worker", Scope: []string{"message:read"}, TTLSeconds: 3600,
	}, &issued); err != nil {
		t.Fatalf("credential issue: %v", err)
	}
	var doc struct {
		V      int    `json:"v"`
		ID     string `json:"id"`
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(issued.Credential, &doc); err != nil || doc.V != 1 || doc.ID != issued.ID || doc.Issuer != "n1" {
		t.Fatalf("credential version/document = %+v (%v), want version 1", doc, err)
	}
	var decision credential.Decision
	if err := cl.Do("POST", "/local/v1/credentials/check", &localapi.CredentialCheckRequest{
		ID: issued.ID, SubjectNode: "n2", SubjectAgent: "worker", Scope: []string{"message:read"},
	}, &decision); err != nil || !decision.Allow || decision.Code != credential.CodeAllow {
		t.Fatalf("credential check before revoke = %+v, %v", decision, err)
	}
	if err := cl.Do("POST", "/local/v1/credentials/revoke", &localapi.CredentialRevokeRequest{ID: issued.ID}, &map[string]any{}); err != nil {
		t.Fatalf("credential revoke: %v", err)
	}
	if err := cl.Do("POST", "/local/v1/credentials/check", &localapi.CredentialCheckRequest{
		ID: issued.ID, SubjectNode: "n2", SubjectAgent: "worker", Scope: []string{"message:read"},
	}, &decision); err != nil || decision.Allow || decision.Code != credential.CodeRevoked {
		t.Fatalf("credential check after revoke = %+v, %v", decision, err)
	}
	var list []localapi.CredentialInfo
	if err := cl.Do("GET", "/local/v1/credentials", nil, &list); err != nil || len(list) != 1 || !list[0].Revoked {
		t.Fatalf("credential list = %+v, %v", list, err)
	}
	// Default-off protected summary still reports unprovisioned; no protected
	// artifacts or delegation keys were created.
	var summary struct {
		Mode  string `json:"mode"`
		Ready bool   `json:"ready"`
	}
	if err := cl.Do("GET", "/local/v1/protected/summary", nil, &summary); err != nil || summary.Mode != "unprovisioned" || !summary.Ready {
		t.Fatalf("default-off protected summary = %+v, %v", summary, err)
	}
	if err := d.stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	after := treePaths(t, dir)
	for path := range after {
		if strings.Contains(path, "/") {
			continue
		}
		if _, existed := before[path]; existed || path == "run" || path == "log" || path == "state" {
			continue
		}
		t.Fatalf("default-off operation created unexpected top-level artifact %s", path)
	}
	for path := range after {
		if path == "protected" || strings.HasPrefix(path, "protected/") ||
			path == "staging" || strings.HasPrefix(path, "staging/") ||
			path == "state/protection" || strings.HasPrefix(path, "state/protection/") ||
			strings.HasPrefix(path, "state/delegation-") || strings.HasPrefix(path, "keys/delegation-") ||
			strings.Contains(path, "/retired") {
			t.Fatalf("default-off operation created protected artifact %s", path)
		}
	}
}

func treePaths(t *testing.T, root string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		if rel != "." {
			out[filepath.ToSlash(rel)] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
