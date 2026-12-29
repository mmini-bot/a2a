package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	receiver "github.com/mmini-bot/a2a/internal/delegationreceiver"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func receiverFixture(t *testing.T) (*reachNode, *reachNode, *delegationpolicy.Policy, *receiver.Prepared, *receiver.FreshnessResult, string, string) {
	t.Helper()
	a, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredFresh)
	p := installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) { p.Rules[0].Freshness = "fresh" })
	r := &p.Rules[0]
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	callerPub, err := identity.ParseSignKey(r.CallerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	requestID, msgID, proofID := ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7()
	actionDigest := "sha256:" + strings.Repeat("ab", 32)
	notBefore := ids.Format(now.Add(-10 * time.Second))
	notAfter := ids.Format(now.Add(30 * time.Second))
	act := &dx.Action{V: 1, Type: dx.ActionType, Domain: p.Domain, RequestID: requestID, IdempotencyKey: requestID,
		SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent, RepresentedAgent: r.RepresentedAgent,
		AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode, DestinationAgent: r.DestinationAgent,
		Operation: r.Operation, MessageKind: r.MessageKind, PayloadDigest: actionDigest,
		Parameters: dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType}}
	cred := &credential.CredentialV2{V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: r.Issuer,
		IssuerKID: identity.Fingerprint(issuerPub), Domain: p.Domain, RuleID: r.RuleID,
		RosterSeq: uint64(p.RosterSeq), RosterDigest: p.RosterDigest, PolicySeq: uint64(p.Seq), PolicyDigest: digest,
		SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent, CallerKID: identity.Fingerprint(callerPub),
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode,
		DestinationAgent: r.DestinationAgent, Scope: []string{r.Operation}, Operation: r.Operation, MessageKind: r.MessageKind,
		RequestID: requestID, ActionDigest: actionDigest, SingleUse: true, IssuedAt: notBefore, NotBefore: notBefore, NotAfter: notAfter}
	proof := &delegationpayload.Proof{V: 1, Type: delegationpayload.ProofType, Domain: p.Domain,
		CallerKID: identity.Fingerprint(callerPub), SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent,
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode, CredentialDigest: actionDigest,
		ActionDigest: actionDigest, RequestID: requestID, MsgID: msgID, IdempotencyKey: requestID, ProofID: proofID,
		CreatedAt: notBefore, Deadline: notAfter}
	prepared := &receiver.Prepared{Policy: p, Rule: r, PolicyDigest: digest, RequiredFreshness: "fresh",
		CredentialDigest: actionDigest, ActionDigest: actionDigest,
		Decision:  delegationpath.Decision{Action: delegationpath.ProtectedAdmission, Enforced: true, State: dp.RequiredFresh},
		Protected: &delegationpayload.Protected{Credential: cred, Action: act, Proof: proof}}
	fresh := &receiver.FreshnessResult{FreshnessClass: "fresh", RevocationSequence: 1,
		IssuedAt: now, NotAfter: now.Add(time.Minute), ValidUntil: now.Add(time.Minute)}

	initProtectedReceiver(t, b)
	return a, b, p, prepared, fresh, msgID, "sha256:" + strings.Repeat("cd", 32)
}

func initProtectedReceiver(t *testing.T, b *reachNode) {
	t.Helper()
	audit, err := delegationaudit.Create(filepath.Join(b.dataDir, "state", "delegation-audit"),
		filepath.Join(b.dataDir, "protected", "delegation-audit.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegationavailability.CreateStore(filepath.Join(b.dataDir, "state", "delegation-availability"),
		filepath.Join(b.dataDir, "protected", "delegation-availability.head"), b.keys.Sign); err != nil {
		t.Fatal(err)
	}
	adm, err := delegationadmission.Create(filepath.Join(b.dataDir, "state", "delegation-admission"),
		filepath.Join(b.dataDir, "protected", "delegation-admission.head"), b.keys.Sign, audit)
	if err != nil {
		t.Fatal(err)
	}
	if err := adm.Close(); err != nil {
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	b.cfg.DelegationReceiverEnabled = true
	createDelegationClockForTest(t, b)
	b.cfg.DelegationClockEnabled = true
	if b.cfg.DelegationClockUncertaintyMS == 0 {
		b.cfg.DelegationClockUncertaintyMS = 1000
	}
	forceClockSynchronized(t, true)
	if err := b.loadDelegationClock(); err != nil {
		t.Fatal(err)
	}
	if err := b.loadDelegationReceiver(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b.delegationClock != nil {
			_ = b.delegationClock.Close()
		}
		if b.delegationAdmission != nil {
			_ = b.delegationAdmission.Close()
		}
		if b.delegationAvailability != nil {
			_ = b.delegationAvailability.Close()
		}
		if b.delegationAudit != nil {
			_ = b.delegationAudit.Close()
		}
	})
}

func TestProtectedAdmissionCommitAndRetry(t *testing.T) {
	a, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
	now := time.Now().UTC()
	first, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Created || first.Record.Seq != 1 || !bytes.Equal(first.Record.Receipt, first.Receipt) {
		t.Fatalf("bad first admission: %+v", first.Record)
	}
	if len(first.Receipt) == 0 || !json.Valid(first.Receipt) {
		t.Fatal("invalid receipt")
	}
	second, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	if second.Created || !bytes.Equal(second.Receipt, first.Receipt) || second.Record.Seq != first.Record.Seq {
		t.Fatalf("retry changed admission: %+v", second.Record)
	}
	rcEnvelope := b.storedReceipt("a", msgID, first.Receipt)
	if rcEnvelope == nil {
		t.Fatal("receipt does not verify")
	}
	key, _, ok := a.encryptionKey(rcEnvelope.Payload.RcptKey)
	if !ok {
		t.Fatal("receipt key missing")
	}
	plain, err := envelope.Open(rcEnvelope.Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	var rc envelope.Receipt
	if err := json.Unmarshal(plain, &rc); err != nil {
		t.Fatal(err)
	}
	if rc.For != msgID || rc.Stage != envelope.StageAccepted || rc.Detail != "delegation.v1 "+digest || rc.At != ids.Format(now.UTC()) {
		t.Fatalf("receipt binding: %+v", rc)
	}
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, "sha256:"+strings.Repeat("ff", 32), now); !errors.Is(err, delegationadmission.ErrRequestConflict) {
		t.Fatalf("mismatched retry: %v", err)
	}
	late, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now.Add(2*time.Hour))
	if err != nil || late.Created || !bytes.Equal(late.Receipt, first.Receipt) || late.Record.Seq != first.Record.Seq {
		t.Fatalf("expired exact retry: %+v, %v", late, err)
	}
}

func TestProtectedAdmissionAllowsAuthorityClockLead(t *testing.T) {
	for _, tc := range []struct {
		name string
		lead time.Duration
		ok   bool
	}{
		{"within max uncertainty", delegationclock.MaxUncertainty, true},
		{"beyond max uncertainty", delegationclock.MaxUncertainty + time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
			now := time.Now().UTC()
			fr := *fresh
			fr.IssuedAt = now.Add(tc.lead)
			admitted, err := b.admitDelegationProtected(prepared, &fr, "a", msgID, digest, now)
			if tc.ok {
				if err != nil || admitted == nil || !admitted.Created {
					t.Fatalf("within uncertainty: %+v, %v", admitted, err)
				}
			} else if err == nil {
				t.Fatal("authority lead beyond max uncertainty accepted")
			}
		})
	}
}

func TestProtectedAdmissionRefusals(t *testing.T) {
	_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
	now := time.Now().UTC()
	check := func(name string, mutate func(*receiver.Prepared, *receiver.FreshnessResult, *string, *string, *string, *time.Time)) {
		t.Helper()
		pr := *prepared
		pr.Protected = &delegationpayload.Protected{Credential: new(credential.CredentialV2), Action: prepared.Protected.Action, Proof: prepared.Protected.Proof}
		*pr.Protected.Credential = *prepared.Protected.Credential
		fr := *fresh
		peer, mid, dg, at := "a", msgID, digest, now
		mutate(&pr, &fr, &peer, &mid, &dg, &at)
		if _, err := b.admitDelegationProtected(&pr, &fr, peer, mid, dg, at); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	check("bad peer", func(_ *receiver.Prepared, _ *receiver.FreshnessResult, peer, _ *string, _ *string, _ *time.Time) {
		*peer = "bad!"
	})
	check("bad msg", func(_ *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, mid, _ *string, _ *time.Time) {
		*mid = "not-a-uuid"
	})
	check("bad digest", func(_ *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, dg *string, _ *time.Time) {
		*dg = "sha256:00"
	})
	check("fresh class", func(_ *receiver.Prepared, fr *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		fr.FreshnessClass = "bounded"
	})
	check("fresh expired", func(_ *receiver.Prepared, fr *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		fr.ValidUntil = now.Add(-time.Second)
	})
	check("credential expired", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		pr.Protected.Credential.NotAfter = ids.Format(now.Add(-time.Second))
	})
	check("stale policy", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		pr.PolicyDigest = "sha256:" + strings.Repeat("00", 32)
	})
	check("future time", func(_ *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, at *time.Time) {
		*at = now.Add(time.Hour)
	})
	check("unknown peer", func(_ *receiver.Prepared, _ *receiver.FreshnessResult, peer, _ *string, _ *string, _ *time.Time) {
		*peer = "c"
	})

	check("peer not subject", func(_ *receiver.Prepared, _ *receiver.FreshnessResult, peer, _ *string, _ *string, _ *time.Time) {
		*peer = "b"
	})
	check("msg not proof", func(_ *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, mid, _ *string, _ *time.Time) {
		*mid = ids.UUIDv7()
	})
	check("rule freshness", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		copyRule := *pr.Rule
		copyRule.Freshness = "bounded"
		pr.Rule = &copyRule
	})
	check("proof binding", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		copyProof := *pr.Protected.Proof
		copyProof.CredentialDigest = "sha256:" + strings.Repeat("00", 32)
		pr.Protected.Proof = &copyProof
	})
	check("proof domain", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		copyProof := *pr.Protected.Proof
		copyProof.Domain = "other"
		pr.Protected.Proof = &copyProof
	})
	check("action digest", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		pr.ActionDigest = "sha256:" + strings.Repeat("00", 32)
	})
	check("proof expired", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		copyProof := *pr.Protected.Proof
		copyProof.Deadline = ids.Format(time.Now().Add(-time.Second))
		pr.Protected.Proof = &copyProof
	})
	check("proof too old", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		copyProof := *pr.Protected.Proof
		copyProof.CreatedAt = ids.Format(now.Add(-29 * time.Second))
		pr.Protected.Proof = &copyProof
	})
	check("proof past credential", func(pr *receiver.Prepared, _ *receiver.FreshnessResult, _ *string, _ *string, _ *string, _ *time.Time) {
		copyProof := *pr.Protected.Proof
		na, _ := ids.Parse(pr.Protected.Credential.NotAfter)
		copyProof.Deadline = ids.Format(na.Add(time.Second))
		pr.Protected.Proof = &copyProof
	})

	if rec, ok, err := b.delegationAdmission.Lookup(prepared.Policy.Domain, prepared.Protected.Credential.SubjectNode, prepared.Protected.Credential.RequestID); err != nil || ok || rec != nil {
		t.Fatal("refused admission persisted", ok, err)
	}
	b.delegationAdmission = nil
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now); !errors.Is(err, ErrDelegationReceiverUnavailable) {
		t.Fatal("missing store accepted", err)
	}
}

func TestProtectedAdmissionStaleRevocation(t *testing.T) {
	_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
	now := time.Now().UTC()
	if err := b.delegationAvailability.Advance(prepared.Policy.Domain, prepared.Rule.Issuer, fresh.RevocationSequence+1, now); err != nil {
		t.Fatal(err)
	}
	if _, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now); err == nil {
		t.Fatal("stale revocation accepted")
	}
}

func TestProtectedAdmissionReceiptImmutability(t *testing.T) {
	_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
	now := time.Now().UTC()
	first, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(first.Receipt)
	first.Receipt[0] = 'X'
	first.Record.Receipt[0] = 'Y'
	second, err := b.admitDelegationProtected(prepared, fresh, "a", msgID, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second.Receipt, original) || !bytes.Equal(second.Record.Receipt, original) {
		t.Fatal("mutating returned receipt changed stored admission")
	}
}

func TestProtectedAdmissionTrustedUncertaintyBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*receiver.Prepared)
	}{
		{"credential expires within uncertainty", func(pr *receiver.Prepared) {
			na := ids.Format(time.Now().UTC().Add(500 * time.Millisecond))
			pr.Protected.Credential.NotAfter = na
			pr.Protected.Proof.Deadline = na
		}},
		{"credential not yet conservative", func(pr *receiver.Prepared) {
			nb := ids.Format(time.Now().UTC().Add(-500 * time.Millisecond))
			pr.Protected.Credential.NotBefore = nb
			pr.Protected.Proof.CreatedAt = nb
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, b, _, prepared, fresh, msgID, digest := receiverFixture(t)
			clone := *prepared
			clone.Protected = &delegationpayload.Protected{Credential: new(credential.CredentialV2), Action: prepared.Protected.Action, Proof: new(delegationpayload.Proof)}
			*clone.Protected.Credential = *prepared.Protected.Credential
			*clone.Protected.Proof = *prepared.Protected.Proof
			tc.change(&clone)
			trusted := delegationclock.TrustedTime{Now: time.Now().UTC(), Uncertainty: time.Second}
			if _, err := b.admitDelegationProtectedTrusted(&clone, fresh, "a", msgID, digest, trusted); err == nil {
				t.Fatal("accepted outside conservative validity window")
			}
		})
	}
}
