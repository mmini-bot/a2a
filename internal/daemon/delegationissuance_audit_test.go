package daemon

import (
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

func createNodeAdminAudit(t *testing.T, b *reachNode) string {
	t.Helper()
	dir := filepath.Join(b.dataDir, "state", "delegation-admin-audit")
	cp := filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cp), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := delegationadminaudit.Create(dir, cp, b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return cp
}

func TestIssuanceWritesPendingAndSignedAuditEvent(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	w := issuePost(b, "a", body)
	if w.Code != 200 {
		t.Fatalf("issue status %d: %s", w.Code, w.Body.String())
	}
	q, err := dx.ParseIssueQuery(req.Query)
	if err != nil {
		t.Fatal(err)
	}
	raw, digest, err := status.CredentialByRequestID(q.Action.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.ParseV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	recs := adminAuditRecords(t, b.dataDir, b.keys)
	if len(recs) == 0 {
		t.Fatal("no admin audit event after issuance")
	}
	last := recs[len(recs)-1].Event
	if last.Kind != "credential_issuance" || last.CredentialID != cred.ID || last.DetailDigest != digest {
		t.Fatalf("credential_issuance event = %+v; cred=%s digest=%s", last, cred.ID, digest)
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after issuance = %+v, %v", pending, err)
	}
}

func TestIssuanceAuditReaderFailureRefusesBeforeIssue(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	cp := createNodeAdminAudit(t, b)
	if err := os.WriteFile(cp, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	req, body := signedIssue(t, b, caller)
	w := issuePost(b, "a", body)
	if w.Code != 503 {
		t.Fatalf("issue with corrupt audit = %d: %s", w.Code, w.Body.String())
	}
	q, _ := dx.ParseIssueQuery(req.Query)
	if rec, err := b.delegationIssuance.LookupIssuance(q.Action.RequestID); err != nil || rec != nil {
		t.Fatalf("issuance mutated despite audit failure: %+v %v", rec, err)
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); !errors.Is(err, ds.ErrUnknown) {
		t.Fatalf("status registration mutated despite audit failure: %v", err)
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending written despite audit failure: %+v %v", pending, err)
	}
}

func TestIssuanceCrashBeforeRegistrationRetryFails503(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	faultAfterIssuanceCommit = func(*delegationadminaudit.Event) error { return errors.New("crash before registration") }
	w := issuePost(b, "a", body)
	faultAfterIssuanceCommit = nil
	if w.Code != 503 {
		t.Fatalf("simulated crash issue = %d: %s", w.Code, w.Body.String())
	}
	q, _ := dx.ParseIssueQuery(req.Query)
	if rec, err := b.delegationIssuance.LookupIssuance(q.Action.RequestID); err != nil || rec == nil {
		t.Fatalf("issuance was not committed before crash: %+v %v", rec, err)
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); err == nil {
		t.Fatal("credential unexpectedly registered")
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorIssuance {
		t.Fatalf("pending after crash = %+v, %v", pending, err)
	}
	if got := countAdminKind(adminAuditRecords(t, b.dataDir, b.keys), "credential_issuance"); got != 0 {
		t.Fatalf("credential_issuance events after crash = %d, want 0", got)
	}
	// Retry: issuance replays but status has no credential; the retry path
	// fails at CredentialByRequestID with 503 and never mints again.
	w = issuePost(b, "a", body)
	if w.Code != 503 {
		t.Fatalf("retry after crash = %d: %s", w.Code, w.Body.String())
	}
	if got := countAdminKind(adminAuditRecords(t, b.dataDir, b.keys), "credential_issuance"); got != 0 {
		t.Fatalf("retry added credential_issuance events: %d", got)
	}
}

func TestIssuanceRegisterErrorEmitsCommittedUnregistered(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	faultAfterIssuanceCommit = func(*delegationadminaudit.Event) error {
		return status.Close()
	}
	w := issuePost(b, "a", body)
	faultAfterIssuanceCommit = nil
	if w.Code != 503 {
		t.Fatalf("issue with registration failure = %d: %s", w.Code, w.Body.String())
	}
	q, _ := dx.ParseIssueQuery(req.Query)
	if rec, err := b.delegationIssuance.LookupIssuance(q.Action.RequestID); err != nil || rec == nil {
		t.Fatalf("issuance not committed: %+v %v", rec, err)
	}
	recs := adminAuditRecords(t, b.dataDir, b.keys)
	if got := countAdminKind(recs, "credential_issuance"); got != 1 {
		t.Fatalf("credential_issuance events = %d, want 1", got)
	}
	found := false
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "committed_unregistered" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing committed_unregistered integrity_failure: %+v", recs)
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after register failure = %+v, %v", pending, err)
	}
}

func TestIssuanceCheckpointPublicationFailureKeepsPending(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	q, _ := dx.ParseIssueQuery(req.Query)
	var restoreSync func()
	restoreFault := delegationissuance.InjectFaultAfterConsume(func() error {
		restoreSync = fsutil.InjectDirSyncFailure(filepath.Join(b.dataDir, "protected"), errors.New("issuance checkpoint publication failure"))
		return nil
	})
	w := issuePost(b, "a", body)
	restoreFault()
	if restoreSync != nil {
		restoreSync()
	}
	if w.Code != 503 {
		t.Fatalf("issue with checkpoint failure = %d: %s", w.Code, w.Body.String())
	}
	pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
	if err != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorIssuance ||
		pending[0].Record.Locator.RequestID != q.Action.RequestID {
		t.Fatalf("pending after uncertain issuance = %+v, %v", pending, err)
	}
	rec, lerr := b.delegationIssuance.LookupIssuance(q.Action.RequestID)
	if lerr != nil || rec == nil {
		t.Fatalf("issuance outcome after checkpoint restoration = %+v, %v", rec, lerr)
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); !errors.Is(err, ds.ErrUnknown) {
		t.Fatalf("status registered despite refusal: %v", err)
	}
	if got := countAdminKind(adminAuditRecords(t, b.dataDir, b.keys), "credential_issuance"); got != 0 {
		t.Fatalf("credential_issuance events = %d, want 0", got)
	}
}

func TestIssuanceRetryFinalizesAuditBeforeCredential(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	q, _ := dx.ParseIssueQuery(req.Query)
	auditErr := errors.New("audit append failed")
	faultBeforeIssuanceAuditAppend = func(*delegationadminaudit.Event) error { return auditErr }
	w := issuePost(b, "a", body)
	if w.Code != 503 {
		faultBeforeIssuanceAuditAppend = nil
		t.Fatalf("issue with failed audit append = %d: %s", w.Code, w.Body.String())
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 1 {
		faultBeforeIssuanceAuditAppend = nil
		t.Fatalf("pending after failed audit append = %+v, %v", pending, err)
	}
	if got := countAdminKind(adminAuditRecords(t, b.dataDir, b.keys), "credential_issuance"); got != 0 {
		faultBeforeIssuanceAuditAppend = nil
		t.Fatalf("credential_issuance events before retry = %d, want 0", got)
	}
	// Retrying while the audit append still fails must return 503 without a
	// credential and keep the pending record.
	w = issuePost(b, "a", body)
	if w.Code != 503 {
		faultBeforeIssuanceAuditAppend = nil
		t.Fatalf("retry with failed audit append = %d: %s", w.Code, w.Body.String())
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 1 {
		faultBeforeIssuanceAuditAppend = nil
		t.Fatalf("pending after failed retry = %+v, %v", pending, err)
	}
	faultBeforeIssuanceAuditAppend = nil
	w = issuePost(b, "a", body)
	if w.Code != 200 {
		t.Fatalf("retry after audit recovery = %d: %s", w.Code, w.Body.String())
	}
	if _, digest, err := status.CredentialByRequestID(q.Action.RequestID); err != nil || digest == "" {
		t.Fatalf("status credential after retry: %v", err)
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after audit finalization = %+v, %v", pending, err)
	}
	recs := adminAuditRecords(t, b.dataDir, b.keys)
	if got := countAdminKind(recs, "credential_issuance"); got != 1 {
		t.Fatalf("credential_issuance events after retry = %d, want 1", got)
	}
}

func TestIssuanceRetryAuditConflictKeepsPendingAndRefuses(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	q, _ := dx.ParseIssueQuery(req.Query)
	faultAfterIssuancePendingWrite = func(ev *delegationadminaudit.Event) error {
		s, err := delegationadminaudit.Open(
			filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
			filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
		if err != nil {
			return err
		}
		conflict := *ev
		conflict.Reason = "credential_issuance_conflict"
		_, aerr := s.Append(conflict)
		_ = s.Close()
		return aerr
	}
	w := issuePost(b, "a", body)
	faultAfterIssuancePendingWrite = nil
	if w.Code != 503 {
		t.Fatalf("issue with audit conflict = %d: %s", w.Code, w.Body.String())
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); err != nil {
		t.Fatalf("credential was not registered before audit conflict: %v", err)
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 1 {
		t.Fatalf("pending after audit conflict = %+v, %v", pending, err)
	}
	w = issuePost(b, "a", body)
	if w.Code != 503 {
		t.Fatalf("retry with unresolved audit conflict = %d: %s", w.Code, w.Body.String())
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 1 {
		t.Fatalf("pending after conflict retry = %+v, %v", pending, err)
	}
}

func TestIssuanceRegistrationCheckpointFailureKeepsPendingForRecovery(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	cfg := status.Config()
	req, body := signedIssue(t, b, caller)
	q, _ := dx.ParseIssueQuery(req.Query)
	var restoreSync func()
	faultAfterIssuanceCommit = func(*delegationadminaudit.Event) error {
		restoreSync = fsutil.InjectDirSyncFailure(filepath.Join(b.dataDir, "protected"),
			errors.New("status checkpoint publication failure"))
		return nil
	}
	w := issuePost(b, "a", body)
	faultAfterIssuanceCommit = nil
	if restoreSync != nil {
		restoreSync()
	}
	if w.Code != 503 {
		t.Fatalf("issue with registration checkpoint failure = %d: %s", w.Code, w.Body.String())
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 1 ||
		pending[0].Record.Locator.Type != delegationwriteahead.LocatorIssuance {
		t.Fatalf("pending after uncertain registration = %+v, %v", pending, err)
	}
	recs := adminAuditRecords(t, b.dataDir, b.keys)
	if got := countAdminKind(recs, "credential_issuance"); got != 0 {
		t.Fatalf("credential_issuance events after uncertain registration = %d, want 0", got)
	}
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "committed_unregistered" {
			t.Fatalf("false committed_unregistered recorded for uncertain registration: %+v", r.Event)
		}
	}
	// P3 recovery of the status journal exposes the durable registration
	// without any committed_unregistered event.
	recovered, err := ds.OpenStore(filepath.Join(b.dataDir, "state", "delegation-status"),
		filepath.Join(b.dataDir, "protected", "delegation-status.head"), b.keys.Sign, cfg)
	if err != nil {
		t.Fatalf("status P3 recovery: %v", err)
	}
	if raw, _, err := recovered.CredentialByRequestID(q.Action.RequestID); err != nil || len(raw) == 0 {
		recovered.Close()
		t.Fatalf("recovered status registration: %v", err)
	}
	mustClose := recovered.Close()
	if mustClose != nil {
		t.Fatal(mustClose)
	}
	status2, err := ds.OpenStore(filepath.Join(b.dataDir, "state", "delegation-status"),
		filepath.Join(b.dataDir, "protected", "delegation-status.head"), b.keys.Sign, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.delegationStatus = status2
	t.Cleanup(func() { _ = status2.Close() })
	w = issuePost(b, "a", body)
	if w.Code != 200 {
		t.Fatalf("retry after P3 recovery = %d: %s", w.Code, w.Body.String())
	}
	recs = adminAuditRecords(t, b.dataDir, b.keys)
	if got := countAdminKind(recs, "credential_issuance"); got != 1 {
		t.Fatalf("credential_issuance events after recovery/retry = %d, want 1", got)
	}
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "committed_unregistered" {
			t.Fatalf("unexpected committed_unregistered after recovery: %+v", r.Event)
		}
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after recovery/retry = %+v, %v", pending, err)
	}
}

func TestIssuanceCommittedUnregisteredPermanentRefusal(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	q, _ := dx.ParseIssueQuery(req.Query)
	if w := issuePost(b, "a", body); w.Code != 200 {
		t.Fatalf("initial issue = %d: %s", w.Code, w.Body.String())
	}
	_, digest, err := status.CredentialByRequestID(q.Action.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	// Record committed_unregistered for this credential after the fact; a
	// retry must stay refused and never release the credential again.
	stream, err := delegationadminaudit.Open(
		filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewIntegrityFailureEvent(b.cfg.NodeID, b.keys.KeyID(), "protected-delegation",
		"committed_unregistered", digest, ids.Now(), "committed_unregistered\nmanual-test")
	if err != nil {
		_ = stream.Close()
		t.Fatal(err)
	}
	if _, err := stream.Append(*ev); err != nil {
		_ = stream.Close()
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	w := issuePost(b, "a", body)
	if w.Code != 503 {
		t.Fatalf("retry after committed_unregistered = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "credential") {
		t.Fatalf("refused retry leaked credential body: %s", w.Body.String())
	}
}

func TestIssuanceStrictAuditJournalAheadRefusesBeforeWrite(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	stream, err := delegationadminaudit.Open(
		filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewIntegrityFailureEvent(b.cfg.NodeID, b.keys.KeyID(), "protected-delegation",
		"ahead_test", "sha256:"+strings.Repeat("b", 64), ids.Now(), "ahead")
	if err != nil {
		t.Fatal(err)
	}
	crash := errors.New("ahead crash")
	restore := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error { return crash })
	_, aerr := stream.Append(*ev)
	restore()
	if !errors.Is(aerr, crash) {
		t.Fatalf("ahead append = %v", aerr)
	}
	_ = stream.Close()
	req, body := signedIssue(t, b, caller)
	q, _ := dx.ParseIssueQuery(req.Query)
	w := issuePost(b, "a", body)
	if w.Code != 503 {
		t.Fatalf("issue with audit journal ahead = %d: %s", w.Code, w.Body.String())
	}
	if rec, err := b.delegationIssuance.LookupIssuance(q.Action.RequestID); err != nil || rec != nil {
		t.Fatalf("issuance mutated with audit ahead: %+v %v", rec, err)
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); !errors.Is(err, ds.ErrUnknown) {
		t.Fatalf("status mutated with audit ahead: %v", err)
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending written with audit ahead: %+v %v", pending, err)
	}
}

func TestIssuanceAuditRedactionSentinel(t *testing.T) {
	b, caller, _ := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	w := issuePost(b, "a", body)
	if w.Code != 200 {
		t.Fatalf("issue = %d: %s", w.Code, w.Body.String())
	}
	issuerPub := issueSigningKey(t, b).Public().(ed25519.PublicKey)
	resp, err := dx.VerifyIssueResponse(w.Body.Bytes(), issuerPub)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := dx.ParseIssueChallenge(req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	sentinels := []string{string(resp.Credential), ch.Challenge}
	if len(sentinels[0]) < 32 || len(sentinels[1]) < 32 {
		t.Fatal("test fixture produced no credential/challenge sentinels")
	}
	for _, r := range adminAuditRecords(t, b.dataDir, b.keys) {
		raw, err := r.Event.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		for _, sentinel := range sentinels {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("admin audit event leaked sentinel %q", sentinel)
			}
		}
	}
	if pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after issue = %+v, %v", pending, err)
	}
	logPath := filepath.Join(b.dataDir, "log", "audit.log")
	if logRaw, err := os.ReadFile(logPath); err == nil {
		for _, sentinel := range sentinels {
			if strings.Contains(string(logRaw), sentinel) {
				t.Fatalf("audit log leaked sentinel %q", sentinel)
			}
		}
	}
	exportDir := t.TempDir()
	_ = exportDir
}

func openProvisionedIssuerNode(t *testing.T) (*provisioningNode, *reachNode, *ds.Store) {
	t.Helper()
	pn := newProvisioningNode(t, "n1")
	pn.provision(t, delegationprovisioning.RoleIssuer)
	if err := pn.check(); err != nil {
		t.Fatalf("provisioned check/P6: %v", err)
	}
	protDir := filepath.Join(pn.dir, "state", "protection")
	protCP := filepath.Join(pn.dir, "protected", "protection.head")
	ps, err := dp.OpenStore(protDir, protCP, pn.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	cur, _, err := ps.Current()
	if err != nil {
		ps.Close()
		t.Fatal(err)
	}
	prevDigest, err := cur.Digest()
	if err != nil {
		ps.Close()
		t.Fatal(err)
	}
	raw, err := dp.Sign(&dp.Change{
		V: 1, Type: dp.ChangeType, Domain: pn.policy.Domain, ReceiverNode: pn.cfg.NodeID,
		Revision: cur.Revision + 1, PrevDigest: prevDigest, DefaultState: dp.RequiredFresh,
		Rules: []dp.Rule{}, IssuedAt: ids.Now(),
		KeyID: identity.Fingerprint(pn.keys.Sign.Public().(ed25519.PublicKey)),
	}, pn.keys.Sign)
	if err != nil {
		ps.Close()
		t.Fatal(err)
	}
	audit, err := delegationadminaudit.Open(
		filepath.Join(pn.dir, "state", "delegation-admin-audit"),
		filepath.Join(pn.dir, "protected", "delegation-admin-audit.head"), pn.keys.Sign)
	if err != nil {
		ps.Close()
		t.Fatal(err)
	}
	_, applyErr := ps.ApplyAudited(audit, raw, "enable_enforcement")
	closeErr := errors.Join(audit.Close(), ps.Close())
	if applyErr != nil {
		t.Fatalf("enable protection: %v", applyErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	pn.cfg.ProtectionEnabled = true
	pn.cfg.DelegationPolicyEnabled = true
	pn.cfg.DelegationStatusEnabled = true
	pn.cfg.DelegationIssuerEnabled = true
	pn.cfg.DelegationStatusRuleID = "rule-issue"
	pn.cfg.DelegationIssuerRuleID = "rule-issue"
	prot, err := loadProtection(pn.dir, pn.cfg, pn.keys)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := loadDelegationPolicy(pn.dir, pn.cfg, pn.keys)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := pn.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(pn.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(pn.dir)
	if err != nil {
		t.Fatal(err)
	}
	node := &Node{
		dataDir: pn.dir, cfg: pn.cfg, keys: pn.keys, rs: rs, st: st,
		log:                     slog.New(slog.NewTextHandler(io.Discard, nil)),
		protection:              prot,
		delegationPolicy:        policy,
		statusRulePolicyAllowed: true,
	}
	iss, rule, err := node.loadDelegationIssuance()
	if err != nil {
		t.Fatal(err)
	}
	node.delegationIssuance, node.issuanceRule = iss, rule
	t.Cleanup(func() { _ = iss.Close() })
	statusPub, err := identity.ParseSignKey(rule.StatusKey)
	if err != nil {
		t.Fatal(err)
	}
	statusCfg := ds.Config{
		Domain: policy.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
		StatusNode: rule.StatusNode, StatusKID: identity.Fingerprint(statusPub),
	}
	status, err := ds.OpenStore(filepath.Join(pn.dir, "state", "delegation-status"),
		filepath.Join(pn.dir, "protected", "delegation-status.head"), pn.keys.Sign, statusCfg)
	if err != nil {
		t.Fatal(err)
	}
	node.delegationStatus = status
	t.Cleanup(func() { _ = status.Close() })
	pub := pn.keys.Public()
	return pn, &reachNode{Node: node, pub: roster.Node{ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI}}, status
}

func TestIssuancePendingRetryAfterPendingPublicationRecovers(t *testing.T) {
	forceClockSynchronized(t, true)
	pn, node, status := openProvisionedIssuerNode(t)
	req, body := signedIssueForRule(t, node, pn.issueCaller, &pn.policy.Rules[1])
	q, err := dx.ParseIssueQuery(req.Query)
	if err != nil {
		t.Fatal(err)
	}
	peer := q.Action.SubjectNode
	faultAfterIssuancePendingWrite = func(*delegationadminaudit.Event) error {
		return errors.New("failure after pending publication")
	}
	w := issuePost(node, peer, body)
	faultAfterIssuancePendingWrite = nil
	if w.Code != 503 {
		t.Fatalf("issue after pending publication failure = %d: %s", w.Code, w.Body.String())
	}
	pending, err := delegationwriteahead.ReadAll(node.dataDir, node.keys.Sign)
	if err != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorIssuance {
		t.Fatalf("pending after failure = %+v, %v", pending, err)
	}
	oldCredID := pending[0].Event.CredentialID
	// Same-process retry reconciles the definitively absent pending issuance
	// and issues once under a single pending record.
	w = issuePost(node, peer, body)
	if w.Code != 200 {
		t.Fatalf("same-process retry = %d: %s", w.Code, w.Body.String())
	}
	if pending, err := delegationwriteahead.ReadAll(node.dataDir, node.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after retry = %+v, %v", pending, err)
	}
	rawCred, digest, err := status.CredentialByRequestID(q.Action.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := credential.ParseV2(rawCred)
	if err != nil {
		t.Fatal(err)
	}
	if cred.ID == oldCredID {
		t.Fatalf("retry reused the old pending credential id %s", oldCredID)
	}
	// The subsequent P4 recovery on restart must succeed without treating the
	// old pending record as conflicting evidence.
	if err := node.delegationIssuance.Close(); err != nil {
		t.Fatal(err)
	}
	if err := status.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := delegationrecovery.RecoverAdmin(delegationrecovery.Options{
		DataDir: pn.dir, NodeID: pn.cfg.NodeID, NodeKey: pn.keys.Sign,
		PolicyPublicKey: pn.policyPub,
		StatusRuleID:    pn.cfg.DelegationStatusRuleID, IssuerRuleID: pn.cfg.DelegationIssuerRuleID,
		Switches: delegationprovisioning.SwitchesFromConfig(pn.cfg),
	}); err != nil {
		t.Fatalf("P4 recovery after same-process retry: %v", err)
	}
	if pending, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after recovery = %+v, %v", pending, err)
	}
	recs := adminAuditRecords(t, pn.dir, pn.keys)
	if got := countAdminKind(recs, "credential_issuance"); got != 1 {
		t.Fatalf("credential_issuance events after recovery = %d, want 1", got)
	}
	for _, r := range recs {
		if r.Event.Kind == "credential_issuance" && (r.Event.CredentialID != cred.ID || r.Event.DetailDigest != digest) {
			t.Fatalf("credential_issuance event does not match issued credential: %+v", r.Event)
		}
		if r.Event.Kind == "integrity_failure" {
			t.Fatalf("unexpected integrity_failure after recovery: %+v", r.Event)
		}
	}
}

func TestIssuancePendingRetryRefusesWhileUncertain(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	q, err := dx.ParseIssueQuery(req.Query)
	if err != nil {
		t.Fatal(err)
	}
	faultAfterIssuancePendingWrite = func(*delegationadminaudit.Event) error {
		return errors.New("failure after pending publication")
	}
	if w := issuePost(b, "a", body); w.Code != 503 {
		faultAfterIssuancePendingWrite = nil
		t.Fatalf("issue after pending publication failure = %d: %s", w.Code, w.Body.String())
	}
	faultAfterIssuancePendingWrite = nil
	pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending after failure = %+v, %v", pending, err)
	}
	// Record the pending event in the audit stream so the mutation is no
	// longer definitively absent. Retry must refuse without replacing the
	// pending record or minting a new credential id.
	stream, err := delegationadminaudit.Open(
		filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev := *pending[0].Event
	if _, err := stream.Append(ev); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if w := issuePost(b, "a", body); w.Code != 503 {
		t.Fatalf("retry with pending evidence already audited = %d: %s", w.Code, w.Body.String())
	}
	after, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
	if err != nil || len(after) != 1 || after[0].Record.EventID != pending[0].Record.EventID {
		t.Fatalf("pending changed while uncertain: %+v, %v", after, err)
	}
	if rec, err := b.delegationIssuance.LookupIssuance(q.Action.RequestID); err != nil || rec != nil {
		t.Fatalf("issuance mutated while uncertain: %+v, %v", rec, err)
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); !errors.Is(err, ds.ErrUnknown) {
		t.Fatalf("status mutated while uncertain: %v", err)
	}
}

func TestIssuancePendingRetryRefusesConflictingAuditDigest(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	q, err := dx.ParseIssueQuery(req.Query)
	if err != nil {
		t.Fatal(err)
	}
	faultAfterIssuancePendingWrite = func(*delegationadminaudit.Event) error {
		return errors.New("failure after pending publication")
	}
	if w := issuePost(b, "a", body); w.Code != 503 {
		faultAfterIssuancePendingWrite = nil
		t.Fatalf("issue after pending publication failure = %d: %s", w.Code, w.Body.String())
	}
	faultAfterIssuancePendingWrite = nil
	pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending after failure = %+v, %v", pending, err)
	}
	stream, err := delegationadminaudit.Open(
		filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev := *pending[0].Event
	ev.DetailDigest = "sha256:" + strings.Repeat("a", 64)
	if _, err := stream.Append(ev); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if w := issuePost(b, "a", body); w.Code != 503 {
		t.Fatalf("retry with conflicting audit digest = %d: %s", w.Code, w.Body.String())
	}
	after, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
	if err != nil || len(after) != 1 || after[0].Record.EventID != pending[0].Record.EventID {
		t.Fatalf("pending changed on conflict: %+v, %v", after, err)
	}
	if rec, err := b.delegationIssuance.LookupIssuance(q.Action.RequestID); err != nil || rec != nil {
		t.Fatalf("issuance mutated on conflict: %+v, %v", rec, err)
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); !errors.Is(err, ds.ErrUnknown) {
		t.Fatalf("status mutated on conflict: %v", err)
	}
}

func TestIssuancePendingRetryRefusesCrossKindEventIDConflict(t *testing.T) {
	b, caller, status := issueNode(t, dp.RequiredFresh, false)
	createNodeAdminAudit(t, b)
	req, body := signedIssue(t, b, caller)
	q, err := dx.ParseIssueQuery(req.Query)
	if err != nil {
		t.Fatal(err)
	}
	faultAfterIssuancePendingWrite = func(*delegationadminaudit.Event) error {
		return errors.New("failure after pending publication")
	}
	if w := issuePost(b, "a", body); w.Code != 503 {
		faultAfterIssuancePendingWrite = nil
		t.Fatalf("issue after pending publication failure = %d: %s", w.Code, w.Body.String())
	}
	faultAfterIssuancePendingWrite = nil
	pending, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending after failure = %+v, %v", pending, err)
	}
	stream, err := delegationadminaudit.Open(
		filepath.Join(b.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-admin-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev := *pending[0].Event
	ev.Kind = "credential_revocation"
	if _, err := stream.Append(ev); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if w := issuePost(b, "a", body); w.Code != 503 {
		t.Fatalf("retry with cross-kind event id conflict = %d: %s", w.Code, w.Body.String())
	}
	after, err := delegationwriteahead.ReadAll(b.dataDir, b.keys.Sign)
	if err != nil || len(after) != 1 || after[0].Record.EventID != pending[0].Record.EventID || after[0].Digest != pending[0].Digest {
		t.Fatalf("pending changed on cross-kind conflict: %+v, %v", after, err)
	}
	if rec, err := b.delegationIssuance.LookupIssuance(q.Action.RequestID); err != nil || rec != nil {
		t.Fatalf("issuance mutated on cross-kind conflict: %+v, %v", rec, err)
	}
	if _, _, err := status.CredentialByRequestID(q.Action.RequestID); !errors.Is(err, ds.ErrUnknown) {
		t.Fatalf("status mutated on cross-kind conflict: %v", err)
	}
}
