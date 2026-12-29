package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationissuer"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
)

func freeListenAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no free loopback listen port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type cliRunningDaemon struct {
	cancel context.CancelFunc
	exit   chan error
	mu     sync.Mutex
	done   bool
}

func (d *cliRunningDaemon) stop(t *testing.T) {
	t.Helper()
	d.mu.Lock()
	if d.done {
		d.mu.Unlock()
		return
	}
	d.done = true
	cancel := d.cancel
	d.mu.Unlock()
	cancel()
	select {
	case err := <-d.exit:
		if err != nil && !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("daemon stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop within 10s")
	}
}

// rotationThreeNodeFixture is the single unified three-node qualification
// fixture for caller and issuer rotation: real daemons, real listeners, real
// caller registration/activation and required-fresh protection on I and R.
type rotationThreeNodeFixture struct {
	dirs          map[string]string
	keys          map[string]*identity.Keys
	cfgs          map[string]*config.Config
	daemons       map[string]*cliRunningDaemon
	policy        *delegationpolicy.Policy
	policyPriv    ed25519.PrivateKey
	policyPub     ed25519.PublicKey
	policyKeyPath string
	policyDigest  string
	policyFile    string
	rosterPath    string
	trustPath     string
	issuerPriv    ed25519.PrivateKey
	issuerPub     ed25519.PublicKey
	statusPriv    ed25519.PrivateKey
	statusPub     ed25519.PublicKey
	rosterSeq     uint64
	rosterDigest  string
	oldCallerKey  string
	oldCallerFP   string
	approvalPath  string
	approvalsDir  string
	senderToken   string
}

func newRotationThreeNodeFixture(t *testing.T) *rotationThreeNodeFixture {
	t.Helper()
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, time.Millisecond, nil }, true)
	t.Cleanup(restoreClock)
	restoreJitter := exchange.SetStartupJitterForTest(func() time.Duration { return 0 })
	t.Cleanup(restoreJitter)
	dirs := map[string]string{"s": t.TempDir(), "i": t.TempDir(), "r": t.TempDir()}
	keys := map[string]*identity.Keys{}
	cfgs := map[string]*config.Config{}
	for _, id := range []string{"s", "i", "r"} {
		listen := freeListenAddr(t)
		code, out, errs := runCLI(t, "init", "--data-dir", dirs[id], "--node", id,
			"--api", freeAPIAddr(t), "--listen", listen)
		if code != ExitOK {
			t.Fatalf("init %s: %d %s %s", id, code, out, errs)
		}
		k, err := identity.Load(dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		c, err := config.Load(dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		keys[id], cfgs[id] = k, c
	}
	capPub, capPriv := signKey(t)
	matePub, matePriv := signKey(t)
	for _, id := range []string{"s", "i", "r"} {
		c := cfgs[id]
		c.CoordinatorKey = identity.SignKeyString(capPub)
		c.MateKey = identity.SignKeyString(matePub)
		c.DelegationDomain = "example.test"
		c.DelegationIssuerRuleID = "rule-one"
		c.DelegationStatusRuleID = "rule-one"
		c.DelegationClockUncertaintyMS = 2000
		if id == "r" {
			// Tight receiver clock uncertainty keeps the qualification's real
			// three-node send path deterministic without a multi-second wait.
			c.DelegationClockUncertaintyMS = 1
		}
		c.DelegationPolicyKey = ""
	}
	policyPub, policyPriv := signKey(t)
	policyKeyPath := filepath.Join(t.TempDir(), "policy-key.ed25519")
	writePrivKey(t, policyKeyPath, policyPriv)
	for _, id := range []string{"s", "i", "r"} {
		cfgs[id].DelegationPolicyKey = identity.SignKeyString(policyPub)
	}
	sPub, iPub, rPub := keys["s"].Public(), keys["i"].Public(), keys["r"].Public()
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "s", SignKey: sPub.SignKey, EncKey: sPub.EncKey, TLSSPKI: sPub.TLSSPKI,
			Listen: []string{cfgs["s"].Advertise}, Agents: []string{"caller"}},
		{ID: "i", SignKey: iPub.SignKey, EncKey: iPub.EncKey, TLSSPKI: iPub.TLSSPKI,
			Listen: []string{cfgs["i"].Advertise}},
		{ID: "r", SignKey: rPub.SignKey, EncKey: rPub.EncKey, TLSSPKI: rPub.TLSSPKI,
			Listen: []string{cfgs["r"].Advertise}, Agents: []string{"worker"}},
	}}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rosterPath := filepath.Join(t.TempDir(), "roster.json")
	trustPath := filepath.Join(t.TempDir(), "roster-trust.json")
	if err := os.WriteFile(rosterPath, rawRoster, 0o644); err != nil {
		t.Fatal(err)
	}
	trustRaw, err := json.Marshal(map[string]string{
		"coordinator_key": identity.SignKeyString(capPub),
		"mate_key":        identity.SignKeyString(matePub),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, trustRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s", "i", "r"} {
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), cfgs[id], 0o600); err != nil {
			t.Fatal(err)
		}
		kr, err := cfgs[id].Keyring()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := roster.OpenStore(dirs[id], kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := rs.Install(rawRoster, nil); err != nil || !ok {
			t.Fatalf("install roster %s: %v %v", id, ok, err)
		}
	}
	kr, _ := cfgs["s"].Keyring()
	rs, _ := roster.OpenStoreReadOnly(dirs["s"], kr)
	rosterNow, _ := rs.Current()
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv := signKey(t)
	statusPub, statusPriv := signKey(t)
	writePrivKey(t, filepath.Join(dirs["i"], "keys", "delegation-issuer.ed25519"), issuerPriv)
	if err := os.WriteFile(filepath.Join(dirs["i"], "keys", "delegation-issuer.ed25519.pub"),
		[]byte(identity.SignKeyString(issuerPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivKey(t, filepath.Join(dirs["i"], "keys", "delegation-status.ed25519"), statusPriv)
	code, out, errs := runCLI(t, "protected", "caller", "request", "--agent", "caller",
		"--rule", "rule-one", "--reason", "register", "--data-dir", dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller request: %d %s %s", code, out, errs)
	}
	var reqRes struct {
		CallerKey   string `json:"caller_key"`
		CallerFP    string `json:"caller_fingerprint"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &reqRes); err != nil || reqRes.RequestPath == "" {
		t.Fatalf("caller request json: %s (%v)", out, err)
	}
	now := time.Now().UTC()
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(rosterNow.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID: "rule-one", Enabled: true, Issuer: "i", IssuerKey: identity.SignKeyString(issuerPub),
			SubjectNode: "s", SubjectAgent: "caller", CallerKey: reqRes.CallerKey,
			RepresentedAgent: "caller", AudienceNode: "r", DestinationAgent: "worker",
			Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 5,
			Freshness: "fresh", StatusNode: "i", StatusKey: identity.SignKeyString(statusPub), MaxDepth: 0,
		}},
	}
	writeCandidate := func(p delegationpolicy.Policy) string {
		raw, err := json.MarshalIndent(&p, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "candidate.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	candPath := writeCandidate(*policy)
	canonPath := filepath.Join(t.TempDir(), "candidate.canonical.json")
	code, out, errs = runCLI(t, "protected", "policy", "candidate", "--in", candPath, "--out", canonPath)
	if code != ExitOK {
		t.Fatalf("policy candidate: %d %s %s", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canonPath, "--roster", rosterPath, "--roster-trust", trustPath,
		"--policy-key", policyKeyPath, "--data-dir", dirs["s"])
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canonPath, "--roster", rosterPath, "--roster-trust", trustPath,
		"--policy-key", policyKeyPath, "--confirm", digest, "--data-dir", dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller approve: %d %s %s", code, out, errs)
	}
	var appRes struct {
		ApprovalPath string `json:"approval_path"`
	}
	if err := json.Unmarshal([]byte(out), &appRes); err != nil || appRes.ApprovalPath == "" {
		t.Fatalf("caller approve json: %s (%v)", out, err)
	}
	t.Cleanup(func() { _ = os.Remove(appRes.ApprovalPath) })
	approvalsDir := t.TempDir()
	appRaw, err := os.ReadFile(appRes.ApprovalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(approvalsDir, "caller-approval.json"), appRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(t.TempDir(), "policy.json")
	code, out, errs = runCLI(t, "protected", "policy", "sign", "--in", canonPath,
		"--key", policyKeyPath, "--roster", rosterPath, "--roster-trust", trustPath,
		"--approvals", approvalsDir, "--data-dir", dirs["s"], "--out", policyFile)
	if code != ExitOK {
		t.Fatalf("policy sign: %d %s %s", code, out, errs)
	}
	roles := map[string]string{"s": "sender", "i": "issuer", "r": "receiver"}
	for _, id := range []string{"s", "i", "r"} {
		code, out, errs = runCLI(t, "protected", "init", "--roles", roles[id],
			"--expect-policy-kid", identity.Fingerprint(policyPub), "--policy", policyFile,
			"--data-dir", dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("protected init %s: %d %s %s", id, code, out, errs)
		}
	}
	code, out, errs = runCLI(t, "protected", "caller", "activate", "--approval", appRes.ApprovalPath,
		"--reason", "register", "--data-dir", dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller activate: %d %s %s", code, out, errs)
	}
	cfgs["s"].DelegationPolicyEnabled = true
	cfgs["i"].DelegationPolicyEnabled = true
	cfgs["i"].ProtectionEnabled = true
	cfgs["i"].DelegationIssuerEnabled = true
	cfgs["i"].DelegationStatusEnabled = true
	cfgs["r"].DelegationPolicyEnabled = true
	cfgs["r"].ProtectionEnabled = true
	cfgs["r"].DelegationReceiverEnabled = true
	cfgs["r"].DelegationClockEnabled = true
	for _, id := range []string{"s", "i", "r"} {
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), cfgs[id], 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, lerr := config.Load(dirs[id])
		if lerr != nil {
			t.Fatal(lerr)
		}
		cfgs[id] = loaded
	}
	f := &rotationThreeNodeFixture{
		dirs: dirs, keys: keys, cfgs: cfgs, daemons: map[string]*cliRunningDaemon{},
		policy: policy, policyPriv: policyPriv, policyPub: policyPub,
		policyKeyPath: policyKeyPath, policyDigest: "", policyFile: policyFile,
		rosterPath: rosterPath, trustPath: trustPath,
		issuerPriv: issuerPriv, issuerPub: issuerPub,
		statusPriv: statusPriv, statusPub: statusPub,
		rosterSeq: rosterNow.Seq, rosterDigest: rosterDigest,
		oldCallerKey: reqRes.CallerKey, oldCallerFP: reqRes.CallerFP,
		approvalPath: appRes.ApprovalPath, approvalsDir: approvalsDir,
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	f.policyDigest = policyDigest
	// Raise protection to required-fresh on I and R so protected capability
	// qualification succeeds in the three-node qualification.
	f.applyRequiredFresh(t, "i")
	f.applyRequiredFresh(t, "r")
	code, out, errs = runCLI(t, "agent", "token", "--scope", "agent:s/caller", "--data-dir", dirs["s"])
	if code != ExitOK {
		t.Fatalf("mint sender agent token: %d %s %s", code, out, errs)
	}
	tokRaw, err := os.ReadFile(filepath.Join(dirs["s"], "run", "agents", "caller.token"))
	if err != nil {
		t.Fatal(err)
	}
	f.senderToken = strings.TrimSpace(string(tokRaw))
	t.Cleanup(func() { f.stopAllDaemonsQuietly() })
	f.startDaemon(t, "i")
	f.startDaemon(t, "r")
	f.startDaemon(t, "s")
	f.waitPeerContact(t, "r")
	return f
}

// waitPeerContact waits until S's peer record for id has actually completed a
// first contact (dial succeeded or peer dialled S), so a protected send is not
// racing the daemon's peer startup.
func (f *rotationThreeNodeFixture) waitPeerContact(t *testing.T, id string) {
	t.Helper()
	cl, err := localapi.NewClient(f.dirs["s"])
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP.Timeout = 5 * time.Second
	deadline := time.Now().Add(15 * time.Second)
	for {
		var info localapi.PathInfo
		if err := cl.Do("GET", "/local/v1/reach/"+id, nil, &info); err == nil {
			if info.LastDialOK != "" || info.LastContact != "" || info.FirstContact {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("S did not establish contact with peer %s", id)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (f *rotationThreeNodeFixture) applyRequiredFresh(t *testing.T, id string) {
	t.Helper()
	code, out, errs := runCLI(t, "protected", "summary", "--data-dir", f.dirs[id], "--json")
	if code != ExitOK {
		t.Fatalf("summary before protection %s: %d %s %s", id, code, out, errs)
	}
	var sum struct {
		Protection struct {
			Digest string `json:"digest"`
		} `json:"protection"`
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil || sum.Protection.Digest == "" {
		t.Fatalf("summary %s: %s (%v)", id, out, err)
	}
	doc := map[string]any{
		"default_state": "disabled",
		"rules": []map[string]string{{
			"operation":         "send.text",
			"message_kind":      "msg.text",
			"represented_agent": "caller",
			"destination_agent": "worker",
			"state":             "required-fresh",
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rules-required-fresh.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"protected", "protection", "apply", "--in", path,
		"--expect-prev", sum.Protection.Digest, "--reason", "enable_required_fresh",
		"--data-dir", f.dirs[id]}
	code, out, errs = runCLI(t, base...)
	if code == ExitOK {
		t.Fatalf("protection preview unexpectedly applied on %s: %s %s", id, out, errs)
	}
	diff := parseDiffDigest(t, out)
	code, out, errs = runCLI(t, append(base, "--confirm", diff)...)
	if code != ExitOK {
		t.Fatalf("protection apply %s: %d %s %s", id, code, out, errs)
	}
}

func (f *rotationThreeNodeFixture) startDaemon(t *testing.T, id string) {
	t.Helper()
	if d := f.daemons[id]; d != nil {
		t.Fatalf("daemon %s is already running", id)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &cliRunningDaemon{cancel: cancel, exit: make(chan error, 1)}
	f.daemons[id] = d
	go func() { d.exit <- daemon.Run(ctx, f.dirs[id], Version, io.Discard) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(f.dirs[id], "run", "ready.json")); err == nil {
			return
		}
		select {
		case err := <-d.exit:
			d.mu.Lock()
			d.done = true
			d.mu.Unlock()
			delete(f.daemons, id)
			t.Fatalf("daemon %s exited before readiness: %v", id, err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon %s did not become ready in 10s", id)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f *rotationThreeNodeFixture) stopDaemon(t *testing.T, id string) {
	t.Helper()
	d := f.daemons[id]
	if d == nil {
		return
	}
	d.stop(t)
	delete(f.daemons, id)
}

func (f *rotationThreeNodeFixture) stopAllDaemons(t *testing.T) {
	t.Helper()
	for _, id := range []string{"s", "r", "i"} {
		f.stopDaemon(t, id)
	}
}

func (f *rotationThreeNodeFixture) stopAllDaemonsQuietly() {
	for _, id := range []string{"s", "r", "i"} {
		d := f.daemons[id]
		if d == nil {
			continue
		}
		d.mu.Lock()
		if d.done {
			d.mu.Unlock()
			delete(f.daemons, id)
			continue
		}
		d.done = true
		cancel := d.cancel
		d.mu.Unlock()
		cancel()
		select {
		case <-d.exit:
		case <-time.After(5 * time.Second):
		}
		delete(f.daemons, id)
	}
}

func (f *rotationThreeNodeFixture) expectDaemonStartFailure(t *testing.T, id, want string) {
	t.Helper()
	err := daemon.Run(context.Background(), f.dirs[id], Version, io.Discard)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("daemon %s start = %v, want refusal containing %q", id, err, want)
	}
}

func (f *rotationThreeNodeFixture) senderClient(t *testing.T) *localapi.Client {
	t.Helper()
	cl, err := localapi.NewClientWithBearer(f.dirs["s"], f.senderToken)
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP.Timeout = 15 * time.Second
	return cl
}

func (f *rotationThreeNodeFixture) sendAccepted(t *testing.T, label string) localapi.ProtectedSendResponse {
	t.Helper()
	cl := f.senderClient(t)
	rid := ids.UUIDv7()
	var resp localapi.ProtectedSendResponse
	if err := cl.Do("POST", "/local/v1/protected/send", &localapi.ProtectedSendRequest{
		RuleID: "rule-one", RequestID: rid, Text: label, DeadlineSeconds: 30,
	}, &resp); err != nil {
		t.Fatalf("protected send %q: %v", label, err)
	}
	if resp.State == "refused" || resp.State == "not_sent" {
		t.Fatalf("protected send %q refused: %+v", label, resp)
	}
	deadline := time.Now().Add(20 * time.Second)
	var last localapi.ProtectedSendResponse
	var lastErr error
	for {
		var st localapi.ProtectedSendResponse
		lastErr = cl.Do("GET", "/local/v1/protected/status?request_id="+rid, nil, &st)
		if lastErr == nil {
			last = st
			if st.State == "accepted" && st.ReceiptDigest != "" && st.MsgID != "" {
				return st
			}
		}
		if last.State == "rejected" && last.MsgID != "" {
			t.Fatalf("protected send %q rejected: %+v", label, last)
		}
		if time.Now().After(deadline) {
			t.Fatalf("protected send %q not accepted: initial=%+v last=%+v err=%v", label, resp, last, lastErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (f *rotationThreeNodeFixture) outboxRows(t *testing.T, node string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.dirs[node], "state", "outbox"))
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

func (f *rotationThreeNodeFixture) sendRefused(t *testing.T, label string) localapi.ProtectedSendResponse {
	t.Helper()
	before := f.outboxRows(t, "s")
	cl := f.senderClient(t)
	rid := ids.UUIDv7()
	var resp localapi.ProtectedSendResponse
	if err := cl.Do("POST", "/local/v1/protected/send", &localapi.ProtectedSendRequest{
		RuleID: "rule-one", RequestID: rid, Text: label, DeadlineSeconds: 30,
	}, &resp); err != nil {
		t.Fatalf("protected send %q: %v", label, err)
	}
	if resp.State != "refused" && resp.State != "not_sent" {
		t.Fatalf("protected send %q state = %q during gap, want refused or not_sent: %+v", label, resp.State, resp)
	}
	if resp.ReceiptDigest != "" || resp.CredentialID != "" {
		t.Fatalf("protected send %q produced credential or receipt during gap: %+v", label, resp)
	}
	if after := f.outboxRows(t, "s"); after != before {
		t.Fatalf("protected send %q queued an outbox row during gap: before=%d after=%d", label, before, after)
	}
	return resp
}

func (f *rotationThreeNodeFixture) canonicalCandidate(t *testing.T, p *delegationpolicy.Policy) string {
	t.Helper()
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cand := filepath.Join(t.TempDir(), "candidate.json")
	if err := os.WriteFile(cand, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	canon := filepath.Join(t.TempDir(), "candidate.canonical.json")
	code, out, errs := runCLI(t, "protected", "policy", "candidate", "--in", cand, "--out", canon)
	if code != ExitOK {
		t.Fatalf("policy candidate: %d %s %s", code, out, errs)
	}
	return canon
}

func (f *rotationThreeNodeFixture) assertProbeQualified(t *testing.T) {
	t.Helper()
	code, out, errs := runCLI(t, "protected", "probe", "--rule", "rule-one",
		"--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("protected probe: %d %s %s", code, out, errs)
	}
	var res localapi.ProtectedProbeResponse
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("probe json: %v\n%s", err, out)
	}
	if !res.Qualified || res.Protection != "required-fresh" || len(res.Freshness) == 0 || res.Freshness[0] != "fresh" {
		t.Fatalf("probe after rotation = %s", out)
	}
}

func (f *rotationThreeNodeFixture) assertNoPending(t *testing.T, idsToCheck ...string) {
	t.Helper()
	for _, id := range idsToCheck {
		pending, err := delegationwriteahead.ReadAll(f.dirs[id], f.keys[id].Sign)
		if err != nil || len(pending) != 0 {
			t.Fatalf("pending records on %s after rotation = %d, %v", id, len(pending), err)
		}
	}
}

func TestProtectedIssuerRotationThreeNodesWithSendsAndProbe(t *testing.T) {
	f := newRotationThreeNodeFixture(t)
	// A protected send completes before the rotation.
	before := f.sendAccepted(t, "before issuer rotation")
	if f.outboxRows(t, "s") == 0 {
		t.Fatal("outbox helper did not detect the accepted row")
	}
	if before.ReceiptDigest == "" {
		t.Fatal("before issuer rotation send had no receipt digest")
	}
	f.assertProbeQualified(t)

	// Emergency stop on the running I daemon, then stop I for staged keygen.
	code, out, errs := runCLI(t, "status", "rule", "--enabled=false", "--data-dir", f.dirs["i"], "--json")
	if code != ExitOK {
		t.Fatalf("emergency stop during rotation: %d %s %s", code, out, errs)
	}
	f.stopDaemon(t, "i")
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "issuer", "--stage",
		"--dir", filepath.Join(f.dirs["i"], "keys"), "--json")
	if code != ExitOK {
		t.Fatalf("staged issuer keygen: %d %s %s", code, out, errs)
	}
	var kg struct {
		SignKey string `json:"sign_key"`
		KeyID   string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &kg); err != nil || kg.SignKey == "" {
		t.Fatalf("issuer keygen json: %s (%v)", out, err)
	}
	// Sign the successor through the real workstation policy sign --prev path
	// with an empty approvals directory.
	succ := *f.policy
	succ.Seq = 2
	succ.Prev = f.policyDigest
	succ.Sig = ""
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Rules[0].IssuerKey = kg.SignKey
	canon := f.canonicalCandidate(t, &succ)
	emptyDir := t.TempDir()
	rotatedPolicy := filepath.Join(t.TempDir(), "policy-rotated.json")
	code, out, errs = runCLI(t, "protected", "policy", "sign", "--in", canon,
		"--key", f.policyKeyPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", emptyDir, "--prev", f.policyFile, "--data-dir", f.dirs["s"],
		"--out", rotatedPolicy)
	if code != ExitOK {
		t.Fatalf("issuer rotation policy sign with empty approvals: %d %s %s", code, out, errs)
	}
	// Stop S and R before installing the successor policy on every node.
	f.stopDaemon(t, "s")
	f.stopDaemon(t, "r")
	for _, id := range []string{"i", "s", "r"} {
		code, out, errs = runCLI(t, "protected", "policy", "install", "--in", rotatedPolicy,
			"--reason", "issuer_rotation", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("install issuer rotation policy on %s: %d %s %s", id, code, out, errs)
		}
	}
	// Activation gap: I cannot start, and a protected send from S cannot
	// complete while I is not serving the activated successor key.
	f.expectDaemonStartFailure(t, "i", "issuer_key_not_activated")
	f.startDaemon(t, "r")
	f.startDaemon(t, "s")
	f.waitPeerContact(t, "r")
	gap := f.sendRefused(t, "issuer activation gap")
	if gap.State != "refused" && gap.State != "not_sent" {
		t.Fatalf("issuer activation gap send state = %q: %+v", gap.State, gap)
	}
	// Wait max_lifetime_seconds so credentials issued under the old key expire.
	time.Sleep(time.Duration(f.policy.Rules[0].MaxLifetimeSeconds) * time.Second)
	// Activate offline on the stopped I.
	code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "issuer_rotation",
		"--data-dir", f.dirs["i"], "--json")
	if code != ExitOK {
		t.Fatalf("issuer activate: %d %s %s", code, out, errs)
	}
	f.startDaemon(t, "i")
	f.waitPeerContact(t, "r")
	// Clear the emergency stop through the running I daemon local API.
	code, out, errs = runCLI(t, "status", "rule", "--enabled=true", "--data-dir", f.dirs["i"], "--json")
	if code != ExitOK {
		t.Fatalf("clear emergency stop on running I: %d %s %s", code, out, errs)
	}
	after := f.sendAccepted(t, "after issuer rotation")
	if after.ReceiptDigest == "" {
		t.Fatal("after issuer rotation send had no receipt digest")
	}
	f.assertProbeQualified(t)
	// Restart recovery: stop all nodes, verify offline checks, restart and send.
	f.stopAllDaemons(t)
	for _, id := range []string{"s", "i", "r"} {
		code, out, errs = runCLI(t, "protected", "check", "--offline", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("offline check after issuer rotation on %s: %d %s %s", id, code, out, errs)
		}
	}
	f.assertNoPending(t, "s", "i", "r")
	active, err := identity.LoadEd25519(delegationissuer.IssuerKeyPath(f.dirs["i"]))
	if err != nil || identity.SignKeyString(active.Public().(ed25519.PublicKey)) != kg.SignKey {
		t.Fatalf("active issuer key after rotation = %v", err)
	}
	oldFP := identity.Fingerprint(f.issuerPub)
	if _, err := os.Stat(delegationissuer.RetiredKeyPath(f.dirs["i"], oldFP)); err != nil {
		t.Fatalf("old issuer key not retired: %v", err)
	}
	if _, err := os.Stat(delegationissuer.IssuerNextKeyPath(f.dirs["i"])); !os.IsNotExist(err) {
		t.Fatalf(".next issuer private key survived activation: %v", err)
	}
	records, err := delegationadminaudit.Inspect(
		filepath.Join(f.dirs["i"], "state", "delegation-admin-audit"),
		filepath.Join(f.dirs["i"], "protected", "delegation-admin-audit.head"), f.keys["i"].Sign)
	if err != nil {
		t.Fatal(err)
	}
	rotations := 0
	for _, r := range records {
		if r.Event.Kind == "key_rotation" {
			rotations++
		}
	}
	if rotations != 1 {
		t.Fatalf("issuer key_rotation events = %d, want 1", rotations)
	}
	f.startDaemon(t, "i")
	f.startDaemon(t, "r")
	f.startDaemon(t, "s")
	f.waitPeerContact(t, "r")
	restarted := f.sendAccepted(t, "after issuer rotation restart")
	if restarted.ReceiptDigest == "" {
		t.Fatal("after issuer rotation restart send had no receipt digest")
	}
}

func TestCallerRotationThreeNodesWithSendsAndRestart(t *testing.T) {
	f := newRotationThreeNodeFixture(t)
	before := f.sendAccepted(t, "before caller rotation")
	if f.outboxRows(t, "s") == 0 {
		t.Fatal("outbox helper did not detect the accepted row")
	}
	if before.ReceiptDigest == "" {
		t.Fatal("before caller rotation send had no receipt digest")
	}
	f.assertProbeQualified(t)
	// Stage the successor caller key on S (daemon stopped for the lock).
	f.stopDaemon(t, "s")
	code, out, errs := runCLI(t, "protected", "caller", "request", "--agent", "caller",
		"--rule", "rule-one", "--reason", "caller_rotation", "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller rotation request: %d %s %s", code, out, errs)
	}
	var reqRes struct {
		CallerKey   string `json:"caller_key"`
		CallerFP    string `json:"caller_fingerprint"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &reqRes); err != nil || reqRes.RequestPath == "" {
		t.Fatalf("caller rotation request json: %s (%v)", out, err)
	}
	if reqRes.CallerKey == f.oldCallerKey {
		t.Fatal("caller rotation reused the active key instead of staging .next")
	}
	succ := *f.policy
	succ.Seq = 2
	succ.Prev = f.policyDigest
	succ.Sig = ""
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Rules[0].CallerKey = reqRes.CallerKey
	canon := f.canonicalCandidate(t, &succ)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canon, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dirs["s"])
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canon, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller rotation approve: %d %s %s", code, out, errs)
	}
	var appRes struct {
		ApprovalPath string `json:"approval_path"`
	}
	if err := json.Unmarshal([]byte(out), &appRes); err != nil || appRes.ApprovalPath == "" {
		t.Fatalf("caller rotation approve json: %s (%v)", out, err)
	}
	t.Cleanup(func() { _ = os.Remove(appRes.ApprovalPath) })
	approvals2 := t.TempDir()
	appRaw, err := os.ReadFile(appRes.ApprovalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(approvals2, "caller-approval.json"), appRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	policy2 := filepath.Join(t.TempDir(), "policy-next.json")
	code, out, errs = runCLI(t, "protected", "policy", "sign", "--in", canon,
		"--key", f.policyKeyPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", approvals2, "--prev", f.policyFile, "--data-dir", f.dirs["s"], "--out", policy2)
	if code != ExitOK {
		t.Fatalf("caller rotation policy sign: %d %s %s", code, out, errs)
	}
	f.stopDaemon(t, "i")
	f.stopDaemon(t, "r")
	for _, id := range []string{"i", "r", "s"} {
		code, out, errs = runCLI(t, "protected", "policy", "install", "--in", policy2,
			"--reason", "caller_rotation", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("caller rotation policy install on %s: %d %s %s", id, code, out, errs)
		}
	}
	f.startDaemon(t, "i")
	f.startDaemon(t, "r")
	// Start S with the successor policy installed but before activation; sends
	// are refused with caller_key_not_activated.
	f.startDaemon(t, "s")
	gap := f.sendRefused(t, "caller activation gap")
	if !strings.Contains(gap.Reason, "caller_key_not_activated") {
		t.Fatalf("caller activation gap refusal = %+v, want caller_key_not_activated", gap)
	}
	f.stopDaemon(t, "s")
	code, out, errs = runCLI(t, "protected", "caller", "activate", "--approval", appRes.ApprovalPath,
		"--reason", "caller_rotation", "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller rotation activate: %d %s %s", code, out, errs)
	}
	f.startDaemon(t, "s")
	f.waitPeerContact(t, "r")
	after := f.sendAccepted(t, "after caller rotation")
	if after.ReceiptDigest == "" {
		t.Fatal("after caller rotation send had no receipt digest")
	}
	f.assertProbeQualified(t)
	if _, err := os.Stat(delegationcaller.RetiredKeyPath(f.dirs["s"], f.oldCallerFP)); err != nil {
		t.Fatalf("old caller key was not retired: %v", err)
	}
	if _, err := os.Stat(delegationcaller.CallerNextKeyPath(f.dirs["s"], "caller")); !os.IsNotExist(err) {
		t.Fatalf(".next caller key survived activation: %v", err)
	}
	if _, err := os.Stat(delegationcaller.ActivationRecordPath(f.dirs["s"], reqRes.CallerFP)); err != nil {
		t.Fatalf("rotated activation record missing: %v", err)
	}
	// Restart recovery: all daemons stop, offline checks pass, restart and send.
	f.stopAllDaemons(t)
	for _, id := range []string{"s", "i", "r"} {
		code, out, errs = runCLI(t, "protected", "check", "--offline", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("offline check after caller rotation on %s: %d %s %s", id, code, out, errs)
		}
	}
	f.assertNoPending(t, "s", "i", "r")
	f.startDaemon(t, "i")
	f.startDaemon(t, "r")
	f.startDaemon(t, "s")
	f.waitPeerContact(t, "r")
	restarted := f.sendAccepted(t, "after caller rotation restart")
	if restarted.ReceiptDigest == "" {
		t.Fatal("after caller rotation restart send had no receipt digest")
	}
}
