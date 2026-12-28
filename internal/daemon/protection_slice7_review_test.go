package daemon

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
)

func provisionedProtectionFixture(t *testing.T) (protectionAPI, *Node, *provisioningNode, dp.Change) {
	t.Helper()
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	n.cfg.DelegationReceiverEnabled = true
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.DelegationClockEnabled = true
	n.cfg.DelegationClockUncertaintyMS = 2000

	head := provisionedHead(t, n)
	digest, err := head.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c2 := *head
	c2.Revision = 2
	c2.PrevDigest = digest
	c2.IssuedAt = ids.Now()
	c2.Rules = []dp.Rule{{
		Operation: "send.text", MessageKind: "msg.text",
		RepresentedAgent: "rep-peer2b", DestinationAgent: "dest-n1", State: dp.Observe,
	}}
	c2.Sig = ""
	applyProvisionedProtection(t, n, &c2, "enable_observe")

	p, err := loadProtection(n.dir, n.cfg, n.keys)
	if err != nil {
		t.Fatalf("load protection: %v", err)
	}
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	tokensFor(t, n.dir, "worker")
	if err := writeNamedTokenFile(filepath.Join(n.dir, "run", "api.token"), ids.Random(32)); err != nil {
		t.Fatal(err)
	}
	agents, err := agenttok.Open(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	node := &Node{
		dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, agents: agents,
		protection: p, delegationMode: delegationprovisioning.ModeNormal,
		delegationRoles:  []delegationprovisioning.Role{delegationprovisioning.RoleReceiver},
		delegationPolicy: n.policy,
	}
	mux := http.NewServeMux()
	node.registerDelegationOperatorRoutes(mux)
	api := protectionAPI{t: t, mux: mux,
		operator: readTokenFile(t, filepath.Join(n.dir, "run", "api.token")),
		agent:    readTokenFile(t, filepath.Join(n.dir, "run", "agents", "worker.token"))}
	return api, node, n, c2
}

func provisionedHead(t *testing.T, n *provisioningNode) *dp.Change {
	t.Helper()
	insp, err := dp.InspectRecovery(filepath.Join(n.dir, "state", "protection"),
		filepath.Join(n.dir, "protected", "protection.head"), n.keys.Sign)
	if err != nil || insp.Head == nil {
		t.Fatalf("inspect protection head: %v %+v", err, insp)
	}
	return insp.Head
}

func applyProvisionedProtection(t *testing.T, n *provisioningNode, c *dp.Change, reason string) {
	t.Helper()
	raw, err := dp.Sign(c, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	s, err := dp.OpenStore(filepath.Join(n.dir, "state", "protection"),
		filepath.Join(n.dir, "protected", "protection.head"), n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := delegationadminaudit.Open(filepath.Join(n.dir, "state", "delegation-admin-audit"),
		filepath.Join(n.dir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	if _, err := s.ApplyAudited(audit, raw, reason); err != nil {
		_ = s.Close()
		_ = audit.Close()
		t.Fatalf("apply protection: %v", err)
	}
	if err := errors.Join(s.Close(), audit.Close()); err != nil {
		t.Fatal(err)
	}
}

func provisionedNextCandidate(t *testing.T, head *dp.Change, mutate func(*dp.Change)) dp.Change {
	t.Helper()
	digest, err := head.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c := *head
	c.Rules = append([]dp.Rule{}, head.Rules...)
	c.Revision = head.Revision + 1
	c.PrevDigest = digest
	c.IssuedAt = ids.Now()
	c.Sig = ""
	if mutate != nil {
		mutate(&c)
	}
	return c
}

func provisionedAuditRecords(t *testing.T, n *provisioningNode) []delegationadminaudit.Record {
	t.Helper()
	recs, err := delegationadminaudit.Inspect(filepath.Join(n.dir, "state", "delegation-admin-audit"),
		filepath.Join(n.dir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func pendingProtectionCount(t *testing.T, n *provisioningNode) int {
	t.Helper()
	all, err := delegationwriteahead.ReadAll(n.dir, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for i := range all {
		if all[i].Record.Locator.Type == delegationwriteahead.LocatorProtection {
			count++
		}
	}
	return count
}

func TestProvisionedProtectionConcurrentRequests(t *testing.T) {
	api, _, n, _ := provisionedProtectionFixture(t)
	head := provisionedHead(t, n)
	a := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	b := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules = []dp.Rule{}
	})
	bodyA := protectionBody(t, a, n.keys.Sign, "first_rule")
	bodyB := protectionBody(t, b, n.keys.Sign, "second_rule")
	start := make(chan struct{})
	results := make([]struct {
		code int
		le   localapi.Error
	}, 2)
	var wg sync.WaitGroup
	for i, body := range []string{bodyA, bodyB} {
		wg.Add(1)
		go func(i int, body string) {
			defer wg.Done()
			<-start
			code, le, _ := protectionPostRaw(t, api, body)
			results[i].code, results[i].le = code, le
		}(i, body)
	}
	close(start)
	wg.Wait()
	success, conflicts := 0, 0
	for _, res := range results {
		switch res.code {
		case http.StatusOK:
			success++
		case http.StatusConflict:
			if res.le.Code != localapi.CodeStalePredecessor && res.le.Code != localapi.CodeRevisionConflict {
				t.Fatalf("conflict code = %q", res.le.Code)
			}
			conflicts++
		default:
			t.Fatalf("unexpected status %d code %q", res.code, res.le.Code)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("concurrent results = %d success, %d conflict", success, conflicts)
	}
	if head := provisionedHead(t, n); head.Revision != 3 {
		t.Fatalf("head revision after concurrent apply = %d, want 3", head.Revision)
	}
	if pendingProtectionCount(t, n) != 0 {
		t.Fatal("pending protection record remains")
	}
}

func TestProvisionedProtectionContainedClassification(t *testing.T) {
	api, node, n, rev2 := provisionedProtectionFixture(t)
	node.delegationMode = delegationprovisioning.ModeContained
	head := provisionedHead(t, n)
	c3 := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	applyProvisionedProtection(t, n, &c3, "enable_fresh")
	head = provisionedHead(t, n)
	if head.Revision != 3 {
		t.Fatalf("head revision = %d, want 3", head.Revision)
	}

	// Stale predecessor: lower revision than the current head.
	stale := *head
	stale.Revision = 2
	stale.PrevDigest = rev2.PrevDigest
	stale.IssuedAt = ids.Now()
	stale.Sig = ""
	code, le, body := protectionPostRaw(t, api, protectionBody(t, stale, n.keys.Sign, "stale_rule"))
	if code != http.StatusConflict || le.Code != localapi.CodeStalePredecessor {
		t.Fatalf("contained stale = %d %q: %s", code, le.Code, body)
	}

	// Fork at the current revision with different content.
	fork := *head
	fork.Rules = []dp.Rule{{
		Operation: "send.text", MessageKind: "msg.text",
		RepresentedAgent: "rep-peer2b", DestinationAgent: "dest-n1", State: dp.Observe,
	}}
	fork.IssuedAt = ids.Now()
	fork.Sig = ""
	code, le, body = protectionPostRaw(t, api, protectionBody(t, fork, n.keys.Sign, "fork_rule"))
	if code != http.StatusConflict || le.Code != localapi.CodeRevisionConflict {
		t.Fatalf("contained fork = %d %q: %s", code, le.Code, body)
	}

	// No effective transition in contained mode must classify as
	// invalid_successor (400), not generic 409 downgrade conflict.
	noTransition := provisionedNextCandidate(t, head, nil)
	code, le, body = protectionPostRaw(t, api, protectionBody(t, noTransition, n.keys.Sign, "no_transition"))
	if code != http.StatusBadRequest || le.Code != localapi.CodeInvalidSuccessor {
		t.Fatalf("contained no-transition = %d %q: %s", code, le.Code, body)
	}
	if got := provisionedHead(t, n); got.Revision != 3 {
		t.Fatalf("classification failures changed head to %d", got.Revision)
	}
}

func TestProvisionedProtectionInterruptedAuditPublication(t *testing.T) {
	api, _, n, _ := provisionedProtectionFixture(t)
	head := provisionedHead(t, n)
	c3 := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	digest, err := c3.Digest()
	if err != nil {
		t.Fatal(err)
	}
	body := protectionBody(t, c3, n.keys.Sign, "enable_fresh")
	crash := errors.New("interrupted audit publication")
	restore := dp.InjectFaultAfterJournalCommit(func(*dp.Change) error { return crash })
	code, _, out := protectionPostRaw(t, api, body)
	restore()
	if code != http.StatusInternalServerError {
		t.Fatalf("interrupted apply = %d: %s", code, out)
	}
	if pendingProtectionCount(t, n) != 1 {
		t.Fatal("pending protection record missing after interrupted audit publication")
	}
	eventCount := func() int {
		count := 0
		for _, rec := range provisionedAuditRecords(t, n) {
			if rec.Event.DetailDigest == digest &&
				(rec.Event.Kind == "protection_state_change" || rec.Event.Kind == "protection_downgrade") {
				count++
			}
		}
		return count
	}
	if eventCount() != 0 {
		t.Fatal("audit event exists before publication completed")
	}
	code, _, out = protectionPostRaw(t, api, body)
	if code != http.StatusOK {
		t.Fatalf("retry after interrupted publication = %d: %s", code, out)
	}
	if pendingProtectionCount(t, n) != 0 || eventCount() != 1 {
		t.Fatalf("after retry pending=%d events=%d", pendingProtectionCount(t, n), eventCount())
	}
	code, _, out = protectionPostRaw(t, api, body)
	if code != http.StatusOK {
		t.Fatalf("idempotent retry = %d: %s", code, out)
	}
	if pendingProtectionCount(t, n) != 0 || eventCount() != 1 {
		t.Fatalf("after idempotent retry pending=%d events=%d", pendingProtectionCount(t, n), eventCount())
	}
	if _, err := delegationprovisioning.LoadProtectionHead(n.dir, n.keys.Sign); err != nil {
		t.Fatalf("load protection head after publication: %v", err)
	}
}

func TestProvisionedProtectionUnsafeStorageNotInvalidSuccessor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix mode bits")
	}
	api, node, n, _ := provisionedProtectionFixture(t)
	head := provisionedHead(t, n)
	c3 := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	body := protectionBody(t, c3, n.keys.Sign, "enable_fresh")
	journal := filepath.Join(n.dir, "state", "protection", "protection.journal")
	if err := os.Chmod(journal, 0o666); err != nil {
		t.Fatal(err)
	}
	node.cfg.ProtectionEnabled = true
	code, le, out := protectionPostRaw(t, api, body)
	if code == http.StatusBadRequest || le.Code == localapi.CodeInvalidSuccessor {
		t.Fatalf("unsafe storage mapped to client error: %d %q: %s", code, le.Code, out)
	}
	if !strings.Contains(le.Message, "unavailable") && le.Code != localapi.CodeInternal {
		t.Fatalf("unsafe storage response = %d %q: %s", code, le.Code, out)
	}
}

func TestProvisionedProtectionStartupResolvesPendingAudit(t *testing.T) {
	_, _, n, _ := provisionedProtectionFixture(t)
	head := provisionedHead(t, n)
	c3 := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	digest, err := c3.Digest()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := dp.Sign(&c3, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	s, err := dp.OpenStore(filepath.Join(n.dir, "state", "protection"),
		filepath.Join(n.dir, "protected", "protection.head"), n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := delegationadminaudit.Open(filepath.Join(n.dir, "state", "delegation-admin-audit"),
		filepath.Join(n.dir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	crash := errors.New("crash after journal commit")
	restore := dp.InjectFaultAfterJournalCommit(func(*dp.Change) error { return crash })
	_, err = s.ApplyAudited(audit, raw, "enable_fresh")
	restore()
	if !errors.Is(err, crash) {
		t.Fatalf("crash apply = %v", err)
	}
	if err := errors.Join(s.Close(), audit.Close()); err != nil {
		t.Fatal(err)
	}
	if pendingProtectionCount(t, n) != 1 {
		t.Fatal("pending protection record missing after crash")
	}
	if err := n.check(); err != nil {
		t.Fatalf("startup recovery: %v", err)
	}
	if pendingProtectionCount(t, n) != 0 {
		t.Fatal("startup left pending protection record")
	}
	count := 0
	for _, rec := range provisionedAuditRecords(t, n) {
		if rec.Event.DetailDigest == digest &&
			(rec.Event.Kind == "protection_state_change" || rec.Event.Kind == "protection_downgrade") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("startup audit events = %d, want 1", count)
	}
	if err := n.check(); err != nil {
		t.Fatalf("second startup: %v", err)
	}
	count = 0
	for _, rec := range provisionedAuditRecords(t, n) {
		if rec.Event.DetailDigest == digest &&
			(rec.Event.Kind == "protection_state_change" || rec.Event.Kind == "protection_downgrade") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("second startup duplicated audit: %d", count)
	}
}

func TestProvisionedProtectionLiveRetryPreservesCheckpointEvidence(t *testing.T) {
	api, _, n, _ := provisionedProtectionFixture(t)
	head := provisionedHead(t, n)
	c3 := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	digest, err := c3.Digest()
	if err != nil {
		t.Fatal(err)
	}
	body := protectionBody(t, c3, n.keys.Sign, "enable_fresh")
	crash := errors.New("audit checkpoint publication failed")
	restore := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error {
		return crash
	})
	code, _, out := protectionPostRaw(t, api, body)
	restore()
	if code != http.StatusInternalServerError {
		t.Fatalf("checkpoint failure apply = %d: %s", code, out)
	}
	adminDir := filepath.Join(n.dir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(n.dir, "protected", "delegation-admin-audit.head")
	before, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, n.keys.Sign)
	if err != nil || !before.Ahead || before.HeadSeq < 1 {
		t.Fatalf("admin audit after checkpoint failure = %+v, %v", before, err)
	}
	if pendingProtectionCount(t, n) != 1 {
		t.Fatal("pending protection record missing after checkpoint failure")
	}

	// A live retry must refuse rather than auto-checkpointing the audit suffix
	// or appending storage_recovery outside ordered P2/P3 recovery.
	code, _, out = protectionPostRaw(t, api, body)
	if code != http.StatusInternalServerError {
		t.Fatalf("live retry with lagging audit checkpoint = %d: %s", code, out)
	}
	afterRetry, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, n.keys.Sign)
	if err != nil || !afterRetry.Ahead || afterRetry.HeadSeq != before.HeadSeq || afterRetry.CheckpointSeq != before.CheckpointSeq {
		t.Fatalf("live retry consumed checkpoint evidence: before=%+v after=%+v err=%v", before, afterRetry, err)
	}
	if pendingProtectionCount(t, n) != 1 {
		t.Fatal("live retry resolved pending record with lagging checkpoint")
	}
	for _, rec := range provisionedAuditRecordsAllowAhead(t, n, adminDir, adminCP) {
		if rec.Event.Kind == "storage_recovery" {
			t.Fatal("live retry appended storage_recovery outside ordered recovery")
		}
	}

	if err := n.check(); err != nil {
		t.Fatalf("ordered startup recovery: %v", err)
	}
	recovered, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, n.keys.Sign)
	if err != nil || recovered.Ahead {
		t.Fatalf("admin audit after ordered recovery = %+v, %v", recovered, err)
	}
	if pendingProtectionCount(t, n) != 0 {
		t.Fatal("ordered recovery left pending protection record")
	}
	storageRecovery, protectionEvents := 0, 0
	for _, rec := range provisionedAuditRecords(t, n) {
		switch {
		case rec.Event.Kind == "storage_recovery":
			storageRecovery++
		case rec.Event.DetailDigest == digest &&
			(rec.Event.Kind == "protection_state_change" || rec.Event.Kind == "protection_downgrade"):
			protectionEvents++
		}
	}
	if storageRecovery != 1 || protectionEvents != 1 {
		t.Fatalf("after ordered recovery storage_recovery=%d protection=%d", storageRecovery, protectionEvents)
	}
	code, _, out = protectionPostRaw(t, api, body)
	if code != http.StatusOK {
		t.Fatalf("idempotent retry after ordered recovery = %d: %s", code, out)
	}
}

func provisionedAuditRecordsAllowAhead(t *testing.T, n *provisioningNode, dir, cp string) []delegationadminaudit.Record {
	t.Helper()
	insp, err := delegationadminaudit.InspectAllowAhead(dir, cp, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return insp.Records
}

func TestProvisionedProtectionLiveRetryPreservesProtectionCheckpointEvidence(t *testing.T) {
	api, _, n, _ := provisionedProtectionFixture(t)
	head := provisionedHead(t, n)
	c3 := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	body := protectionBody(t, c3, n.keys.Sign, "enable_fresh")
	protDir := filepath.Join(n.dir, "state", "protection")
	protCP := filepath.Join(n.dir, "protected", "protection.head")
	oldCP, err := os.ReadFile(protCP)
	if err != nil {
		t.Fatal(err)
	}
	code, _, out := protectionPostRaw(t, api, body)
	if code != http.StatusOK {
		t.Fatalf("apply rev3 = %d: %s", code, out)
	}
	// Simulate an interrupted protection checkpoint publication after the
	// journal commit and audit append: the signed checkpoint still names rev2.
	if err := os.WriteFile(protCP, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := dp.InspectRecovery(protDir, protCP, n.keys.Sign)
	if err != nil || !before.Ahead {
		t.Fatalf("protection store ahead = %+v, %v", before, err)
	}
	code, _, out = protectionPostRaw(t, api, body)
	if code != http.StatusInternalServerError {
		t.Fatalf("live retry with lagging protection checkpoint = %d: %s", code, out)
	}
	afterRetry, err := dp.InspectRecovery(protDir, protCP, n.keys.Sign)
	if err != nil || !afterRetry.Ahead || afterRetry.CheckpointSeq != before.CheckpointSeq {
		t.Fatalf("live retry consumed protection checkpoint evidence: before=%+v after=%+v err=%v", before, afterRetry, err)
	}
	if err := n.check(); err != nil {
		t.Fatalf("ordered startup recovery: %v", err)
	}
	recovered, err := dp.InspectRecovery(protDir, protCP, n.keys.Sign)
	if err != nil || recovered.Ahead {
		t.Fatalf("protection after ordered recovery = %+v, %v", recovered, err)
	}
	storageRecovery := 0
	for _, rec := range provisionedAuditRecords(t, n) {
		if rec.Event.Kind == "storage_recovery" && rec.Event.Reason == "startup_recovery" {
			storageRecovery++
		}
	}
	if storageRecovery == 0 {
		t.Fatal("ordered recovery did not record protection storage_recovery evidence")
	}
}
