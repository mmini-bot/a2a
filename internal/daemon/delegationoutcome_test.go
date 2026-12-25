package daemon

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestProtectedRedeliveryRecordsAudit(t *testing.T) {
	_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
	now := time.Now().UTC()
	first, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	head, ok, err := b.delegationAudit.Head()
	if err != nil || !ok || head.Seq != 1 || head.Event.Decision != "admission" {
		t.Fatalf("first audit head: %+v %v %v", head, ok, err)
	}
	later := now.Add(time.Minute)
	second, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, later)
	if err != nil {
		t.Fatal(err)
	}
	if second.Created || second.Record.Seq != first.Record.Seq || !bytes.Equal(second.Receipt, first.Receipt) {
		t.Fatalf("redelivery changed admission: %+v", second.Record)
	}
	head, ok, err = b.delegationAudit.Head()
	if err != nil || !ok || head.Seq != 2 {
		t.Fatalf("redelivery audit head: %+v %v %v", head, ok, err)
	}
	e := head.Event
	if e.Decision != "redelivery" || e.Reason != "exact_redelivery" || e.VerificationStage != "redelivery" ||
		e.EventTime != ids.Format(later.UTC()) || e.EventID == first.Record.Audit.EventID {
		t.Fatalf("redelivery audit event: %+v", e)
	}
	// The event retains the verified decision evidence of the original admission.
	want := *first.Record.Audit
	if e.AuthenticatedCaller != want.AuthenticatedCaller || e.CallerKID != want.CallerKID ||
		e.Issuer != want.Issuer || e.IssuerKID != want.IssuerKID ||
		e.RepresentedAgent != want.RepresentedAgent || e.DestinationAgent != want.DestinationAgent ||
		e.Operation != want.Operation || e.MessageKind != want.MessageKind ||
		e.CredentialReference != want.CredentialReference || e.RuleID != want.RuleID ||
		e.RosterSeq != want.RosterSeq || e.RosterDigest != want.RosterDigest ||
		e.PolicySeq != want.PolicySeq || e.PolicyDigest != want.PolicyDigest ||
		e.RevocationSequence != want.RevocationSequence || e.FreshnessClass != want.FreshnessClass {
		t.Fatalf("redelivery audit lost decision evidence: %+v", e)
	}
	out, ok, err := b.delegationAdmission.LookupOutcome(e.EventID)
	if err != nil || !ok || out.Seq != 1 || out.Decision != "redelivery" || out.EnvelopeDigest != digest {
		t.Fatalf("redelivery outcome: %+v %v %v", out, ok, err)
	}
	// A conflicting redelivery is refused without another audit event.
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID,
		"sha256:"+strings.Repeat("f", 64), later); !errors.Is(err, delegationadmission.ErrRequestConflict) {
		t.Fatalf("conflicting redelivery: %v", err)
	}
	after, ok, err := b.delegationAudit.Head()
	if err != nil || !ok || after.Seq != head.Seq || after.Event.EventID != e.EventID {
		t.Fatalf("conflict changed audit: %+v %v %v", after, ok, err)
	}
}

func TestProtectedRedeliveryAuditFailureFailsClosed(t *testing.T) {
	_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
	now := time.Now().UTC()
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("audit stream unavailable")
	restore := fsutil.InjectFileSyncFailure(filepath.Join(b.dataDir, "state", "delegation-audit"), failure)
	got, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now.Add(time.Second))
	restore()
	if got != nil || !errors.Is(err, failure) {
		t.Fatalf("redelivery without audit succeeded: %+v, %v", got, err)
	}
}

func TestDelegationOutcomeEventGuards(t *testing.T) {
	if _, err := delegationOutcomeEvent(nil, time.Now(), "retry", "r", "freshness"); err == nil {
		t.Fatal("accepted nil source")
	}
	if _, err := delegationOutcomeEvent(&delegationaudit.Event{}, time.Now(), "retry", "Bad", "freshness"); err == nil {
		t.Fatal("accepted invalid source")
	}
}
