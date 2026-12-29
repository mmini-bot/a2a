package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationchallenge"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	receiver "github.com/mmini-bot/a2a/internal/delegationreceiver"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

var ErrDelegationReceiverUnavailable = errors.New("delegation receiver unavailable")

type ProtectedAdmission struct {
	Record  *delegationadmission.Record
	Receipt json.RawMessage
	Created bool
}

func (n *Node) loadDelegationReceiver() error {
	if !n.cfg.DelegationReceiverEnabled {
		return nil
	}
	if n.protection == nil || n.delegationPolicy == nil || n.rs == nil {
		return errors.New("protection, policy and roster required")
	}
	if !n.policyRosterCurrent() {
		return errors.New("stale policy or roster heads")
	}
	n.delegationChallenges = delegationchallenge.New()
	if _, err := n.delegationPolicy.Digest(); err != nil {
		return err
	}
	audit, err := delegationaudit.Open(filepath.Join(n.dataDir, "state", "delegation-audit"),
		filepath.Join(n.dataDir, "protected", "delegation-audit.head"), n.keys.Sign)
	if err != nil {
		return err
	}
	availability, err := delegationavailability.OpenStore(filepath.Join(n.dataDir, "state", "delegation-availability"),
		filepath.Join(n.dataDir, "protected", "delegation-availability.head"), n.keys.Sign)
	if err != nil {
		_ = audit.Close()
		return err
	}
	clockFn := func() (delegationclock.TrustedTime, error) {
		if n.delegationClock == nil && !n.cfg.DelegationClockEnabled {
			return delegationclock.TrustedTime{}, delegationclock.ErrUnsynchronized
		}
		return n.recheckDelegationTime(delegationclock.TrustedTime{})
	}
	admission, err := delegationadmission.OpenWithOptions(filepath.Join(n.dataDir, "state", "delegation-admission"),
		filepath.Join(n.dataDir, "protected", "delegation-admission.head"), n.keys.Sign, audit,
		delegationadmission.WithLocalNode(n.cfg.NodeID),
		delegationadmission.WithProfile(n.delegationProfile),
		delegationadmission.WithClock(clockFn))
	if err != nil {
		_ = availability.Close()
		_ = audit.Close()
		return err
	}
	n.delegationAudit, n.delegationAvailability, n.delegationAdmission = audit, availability, admission
	return nil
}

func canonicalValidDigest(s string) bool {
	if len(s) != len("sha256:")+64 || s[:len("sha256:")] != "sha256:" {
		return false
	}
	for _, c := range s[len("sha256:"):] {
		if c < '0' || c > '9' {
			if c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return true
}

func (n *Node) receiverCurrent(p *receiver.Prepared) error {
	if n.protection == nil || n.delegationPolicy == nil || !n.policyRosterCurrent() ||
		n.delegationAdmission == nil || n.delegationAvailability == nil || n.delegationAudit == nil {
		return ErrDelegationReceiverUnavailable
	}
	if p == nil || p.Policy == nil || p.Rule == nil || p.Protected == nil || p.Protected.Credential == nil ||
		p.Protected.Action == nil || p.Protected.Proof == nil {
		return errors.New("invalid receiver preparation")
	}
	local := n.delegationPolicy
	digest, err := local.Digest()
	if err != nil {
		return err
	}
	prepared, err := p.Policy.Digest()
	if err != nil || digest != prepared || digest != p.PolicyDigest || local.Domain != p.Policy.Domain {
		return errors.New("stale receiver policy")
	}
	found := false
	for _, r := range local.Rules {
		if r.RuleID == p.Rule.RuleID && r.Enabled {
			if r != *p.Rule {
				return errors.New("receiver rule does not match policy")
			}
			found = true
			break
		}
	}
	if !found {
		return errors.New("receiver rule not enabled in policy")
	}
	if p.Rule.Freshness != p.RequiredFreshness {
		return errors.New("receiver freshness does not match rule")
	}
	c := p.Protected.Credential
	a, proof := p.Protected.Action, p.Protected.Proof
	if len(c.Scope) != 1 || c.Scope[0] != c.Operation || !c.SingleUse || c.Depth != 0 || c.ParentID != nil ||
		c.Domain != a.Domain || c.SubjectNode != a.SubjectNode || c.SubjectAgent != a.SubjectAgent ||
		c.RepresentedAgent != a.RepresentedAgent || c.AudienceNode != a.AudienceNode ||
		c.DestinationNode != a.DestinationNode || c.DestinationAgent != a.DestinationAgent ||
		c.Operation != a.Operation || c.MessageKind != a.MessageKind || c.RequestID != a.RequestID ||
		proof.RequestID != a.RequestID || proof.CallerKID != c.CallerKID || proof.CredentialDigest != p.CredentialDigest ||
		proof.ActionDigest != p.ActionDigest || proof.SubjectNode != a.SubjectNode || proof.SubjectAgent != a.SubjectAgent ||
		proof.RepresentedAgent != a.RepresentedAgent || proof.AudienceNode != a.AudienceNode ||
		proof.Domain != c.Domain || c.ActionDigest != p.ActionDigest || a.RequestID != a.IdempotencyKey ||
		proof.IdempotencyKey != a.IdempotencyKey {
		return errors.New("receiver credential or proof binding mismatch")
	}
	if uint64(local.RosterSeq) != c.RosterSeq || uint64(local.Seq) != c.PolicySeq ||
		local.RosterDigest != c.RosterDigest || digest != c.PolicyDigest || local.Domain != c.Domain ||
		p.Rule.Issuer != c.Issuer || p.Rule.RuleID != c.RuleID {
		return errors.New("receiver heads do not match credential")
	}
	nb, e1 := ids.Parse(c.NotBefore)
	na, e2 := ids.Parse(c.NotAfter)
	ia, e3 := ids.Parse(c.IssuedAt)
	pe, e4 := ids.Parse(p.Policy.NotAfter)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || ids.Format(nb) != c.NotBefore ||
		ids.Format(na) != c.NotAfter || ids.Format(ia) != c.IssuedAt || ids.Format(pe) != p.Policy.NotAfter ||
		nb.Before(ia) || !nb.Before(na) || na.After(pe) || na.Sub(ia) > time.Duration(p.Rule.MaxLifetimeSeconds)*time.Second {
		return errors.New("receiver credential lifetime outside policy")
	}
	return nil
}

func (n *Node) makeProtectedReceipt(peerID, msgID, envelopeDigest string, at time.Time) (json.RawMessage, error) {
	rc := envelope.Receipt{For: msgID, Stage: envelope.StageAccepted, Detail: "delegation.v1 " + envelopeDigest, At: ids.Format(at.UTC())}
	plain, err := json.Marshal(rc)
	if err != nil {
		return nil, err
	}
	var rosterSeq uint64
	if n.delegationPolicy != nil && n.delegationPolicy.RosterSeq > 0 {
		rosterSeq = uint64(n.delegationPolicy.RosterSeq)
	}
	_, raw, err := n.makeEnvelope(peerID, envelope.KindReceipt, plain, "application/json",
		envOpts{InReplyTo: msgID, CorrelationID: envelope.StageAccepted, Deadline: wallClock(time.Now().Add(24 * time.Hour)), RosterSeq: rosterSeq})
	return raw, err
}

// readClockSynchronization is a seam over the OS clock reader so tests can
// exercise synchronized, unsynchronized and reader-failure behavior.
var readClockSynchronization = delegationclock.ReadOSClockSample
var readClockSample = func(limit time.Duration) (time.Duration, bool) {
	u, err := delegationclock.ReadOSClockUncertainty(limit)
	return u, err == nil
}

// loadDelegationClock opens the durable clock monitor in the background. The
// clock floor is created by `a2a protected init`; this loader never creates
// storage, and a missing clock store is a startup refusal. A reader failure
// yields an unsynchronized sample, which leaves the monitor without an accepted
// reading and fails closed for admission, attestation, issuance and sending.
func (n *Node) loadDelegationClock() error {
	if !n.cfg.DelegationReceiverEnabled && !n.cfg.DelegationClockEnabled {
		return nil
	}
	if err := delegationclock.CheckOSClockReader(); err != nil {
		return err
	}
	if n.delegationClock != nil {
		_ = n.delegationClock.Close()
		n.delegationClock = nil
	}
	m, err := delegationclock.Open(filepath.Join(n.dataDir, "state", "delegation-clock"),
		filepath.Join(n.dataDir, "protected", "delegation-clock.head"), n.keys.Sign)
	if err != nil {
		if errors.Is(err, delegationclock.ErrMissing) {
			return fmt.Errorf("%w: delegation clock storage is missing", delegationprovisioning.ErrInconsistent)
		}
		return err
	}
	n.delegationClock = m
	if !n.cfg.DelegationClockEnabled {
		return nil
	}
	n.delegationClockUncertainty = n.effectiveDelegationClockUncertainty()
	n.delegationClockOrigin = time.Now()
	s, ok := n.delegationClockSample()
	if ok {
		if _, err := n.delegationClock.Observe(s); err != nil &&
			!errors.Is(err, delegationclock.ErrClockJump) && !errors.Is(err, delegationclock.ErrUnsynchronized) {
			_ = m.Close()
			n.delegationClock = nil
			return err
		}
	}
	return nil
}

// effectiveDelegationClockUncertainty is the threshold loaded at startup and
// captured in run/ready.json. Live sampling uses the captured value rather
// than reloading configuration.
func (n *Node) effectiveDelegationClockUncertainty() time.Duration {
	if n != nil && n.delegationClockUncertainty > 0 && n.delegationClockUncertainty <= delegationclock.MaxUncertainty {
		return n.delegationClockUncertainty
	}
	ms := 0
	if n != nil && n.cfg != nil {
		ms = n.cfg.DelegationClockUncertaintyMS
	}
	u := time.Duration(ms) * time.Millisecond
	if u <= 0 || u > delegationclock.MaxUncertainty {
		u = delegationclock.MaxUncertainty
	}
	return u
}

func (n *Node) delegationClockSample() (delegationclock.Sample, bool) {
	if n == nil || n.cfg == nil || !n.cfg.DelegationClockEnabled || n.delegationClock == nil || n.delegationClockUncertainty <= 0 {
		return delegationclock.Sample{}, false
	}
	uncertainty, synchronized := readClockSample(n.delegationClockUncertainty)
	if !synchronized {
		return delegationclock.Sample{}, false
	}
	return delegationclock.Sample{Wall: time.Now().UTC(), Monotonic: time.Since(n.delegationClockOrigin),
		Uncertainty: uncertainty, Synchronized: true}, true
}

func (n *Node) trustedDelegationTime() (delegationclock.TrustedTime, error) {
	if n == nil || n.cfg == nil {
		return delegationclock.TrustedTime{}, delegationclock.ErrNoReading
	}
	if n.delegationClock != nil || n.cfg.DelegationClockEnabled || n.cfg.DelegationReceiverEnabled {
		if n.delegationClock == nil {
			return delegationclock.TrustedTime{}, delegationclock.ErrUnsynchronized
		}
		s, ok := n.delegationClockSample()
		if !ok {
			return delegationclock.TrustedTime{}, delegationclock.ErrUnsynchronized
		}
		return n.delegationClock.Observe(s)
	}
	return n.sampleDirectOSClock()
}

func (n *Node) recheckDelegationTime(_ delegationclock.TrustedTime) (delegationclock.TrustedTime, error) {
	if n == nil || n.cfg == nil {
		return delegationclock.TrustedTime{}, delegationclock.ErrNoReading
	}
	if n.delegationClock != nil || n.cfg.DelegationClockEnabled || n.cfg.DelegationReceiverEnabled {
		if n.delegationClock == nil {
			return delegationclock.TrustedTime{}, delegationclock.ErrUnsynchronized
		}
		s, ok := n.delegationClockSample()
		if !ok {
			return delegationclock.TrustedTime{}, delegationclock.ErrUnsynchronized
		}
		return n.delegationClock.Recheck(s)
	}
	return n.sampleDirectOSClock()
}

// sampleDirectOSClock is the sender/issuer path: no durable clock floor is
// kept, so every protected time check samples the OS reader directly with the
// 2000 ms protocol uncertainty and fails closed with a typed error when the
// platform or reader cannot provide a synchronized sample.
func (n *Node) sampleDirectOSClock() (delegationclock.TrustedTime, error) {
	if err := delegationclock.CheckOSClockReader(); err != nil {
		return delegationclock.TrustedTime{}, err
	}
	if !readClockSynchronization(delegationclock.MaxUncertainty) {
		return delegationclock.TrustedTime{}, delegationclock.ErrUnsynchronized
	}
	now := time.Now().UTC()
	if now.IsZero() {
		return delegationclock.TrustedTime{}, delegationclock.ErrUnsynchronized
	}
	return delegationclock.NewTrusted(now, delegationclock.MaxUncertainty)
}

// admitDelegationProtected commits a prepared request after freshness and
// returns the original durable receipt. It does not accept or dispatch work.
func (n *Node) admitDelegationProtected(p *receiver.Prepared, fresh *receiver.FreshnessResult, peerID, msgID, envelopeDigest string, now time.Time) (*ProtectedAdmission, error) {
	return n.admitDelegationProtectedTrusted(p, fresh, peerID, msgID, envelopeDigest,
		delegationclock.TrustedTime{Now: now, Uncertainty: 0})
}

func (n *Node) admitDelegationProtectedTrusted(p *receiver.Prepared, fresh *receiver.FreshnessResult, peerID, msgID, envelopeDigest string,
	trusted delegationclock.TrustedTime) (*ProtectedAdmission, error) {
	if !identity.ValidNodeID(peerID) || ids.ValidateUUIDv7(msgID) != nil || !canonicalValidDigest(envelopeDigest) ||
		fresh == nil || fresh.FreshnessClass == "" || trusted.Now.IsZero() || trusted.Uncertainty < 0 ||
		trusted.Uncertainty > delegationclock.MaxUncertainty || p == nil || p.Protected == nil ||
		p.Protected.Proof == nil || p.Protected.Credential == nil {
		return nil, errors.New("invalid admission input")
	}
	if msgID != p.Protected.Proof.MsgID || peerID != p.Protected.Credential.SubjectNode {
		return nil, errors.New("admission endpoint does not match request")
	}
	now := trusted.Now.UTC()
	uncertainty := trusted.Uncertainty
	n.delegationAuthMu.Lock()
	defer n.delegationAuthMu.Unlock()
	if err := n.receiverCurrent(p); err != nil {
		return nil, err
	}
	c := p.Protected.Credential
	existing, found, err := n.delegationAdmission.Lookup(c.Domain, c.SubjectNode, c.RequestID)
	if err != nil {
		return nil, err
	}
	if found {
		if existing.EnvelopeDigest != envelopeDigest || existing.MsgID != msgID || existing.From != peerID ||
			existing.CredentialID != c.ID || existing.CredentialDigest != p.CredentialDigest || existing.ActionDigest != p.ActionDigest {
			// A consumed credential presented in a new envelope, including one
			// carrying a newly generated proof, is a replay. A repeated message
			// identifier with different bytes remains a request conflict.
			if existing.From == peerID && existing.MsgID != msgID && existing.CredentialID == c.ID &&
				existing.CredentialDigest == p.CredentialDigest && existing.ActionDigest == p.ActionDigest {
				return nil, delegationadmission.ErrReplay
			}
			return nil, delegationadmission.ErrRequestConflict
		}
		// Admit performs the exact-retry repair (pending audit and checkpoint).
		existing.ProofDeadline = p.Protected.Proof.Deadline
		repaired, _, err := n.delegationAdmission.Admit(*existing, now)
		if err != nil {
			return nil, err
		}
		if err := n.recordDelegationRedelivery(repaired, now); err != nil {
			return nil, err
		}
		return &ProtectedAdmission{Record: repaired, Receipt: repaired.Receipt, Created: false}, nil
	}
	if fresh.FreshnessClass != p.RequiredFreshness {
		return nil, errors.New("stale freshness")
	}
	nb, e1 := ids.Parse(c.NotBefore)
	na, e2 := ids.Parse(c.NotAfter)
	pe, e3 := ids.Parse(p.Policy.NotAfter)
	fi, e4 := ids.Parse(ids.Format(fresh.IssuedAt.UTC()))
	fn, e5 := ids.Parse(ids.Format(fresh.NotAfter.UTC()))
	fv, e6 := ids.Parse(ids.Format(fresh.ValidUntil.UTC()))
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil ||
		ids.Format(nb) != c.NotBefore || ids.Format(na) != c.NotAfter || ids.Format(pe) != p.Policy.NotAfter ||
		now.Add(-uncertainty).Before(nb) || !now.Add(uncertainty).Before(na) || !now.Add(uncertainty).Before(pe) ||
		now.Add(uncertainty+delegationclock.FutureAllowance).Before(fi) || fi.After(fn) ||
		!now.Add(uncertainty).Before(fv) || !now.Add(uncertainty).Before(fn) {
		return nil, errors.New("stale credential or freshness result")
	}
	pc, e7 := ids.Parse(p.Protected.Proof.CreatedAt)
	pd, e8 := ids.Parse(p.Protected.Proof.Deadline)
	if e7 != nil || e8 != nil || ids.Format(pc) != p.Protected.Proof.CreatedAt || ids.Format(pd) != p.Protected.Proof.Deadline ||
		pc.Before(nb) || !pc.Before(na) || !pc.Before(pd) || pd.After(na) ||
		pc.After(now.Add(uncertainty+delegationclock.FutureAllowance)) ||
		now.Add(uncertainty).Sub(pc) > delegationclock.MaxProofAge || !now.Add(uncertainty).Before(pd) {
		return nil, errors.New("stale proof deadline")
	}
	highWater, err := n.delegationAvailability.HighWater(p.Policy.Domain, p.Rule.Issuer)
	if err != nil {
		return nil, err
	}
	if fresh.RevocationSequence < highWater {
		return nil, errors.New("stale revocation sequence")
	}
	receipt, err := n.makeProtectedReceipt(peerID, msgID, envelopeDigest, now)
	if err != nil {
		return nil, err
	}
	e := n.storedReceipt(peerID, msgID, receipt)
	if e == nil || e.CorrelationID != envelope.StageAccepted {
		return nil, errors.New("invalid protected receipt")
	}
	rec, err := receiver.BuildAdmissionRecord(p, receiver.RecordRequest{
		EnvelopeDigest: envelopeDigest, Receipt: receipt, AdmittedAt: now.UTC(), Freshness: fresh,
	})
	if err != nil {
		return nil, err
	}
	rec.ProofDeadline = p.Protected.Proof.Deadline
	committed, created, err := n.delegationAdmission.Admit(rec, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("admission: %w", err)
	}
	out := &ProtectedAdmission{Record: committed, Receipt: committed.Receipt, Created: created}
	if created {
		n.audit(map[string]any{"side": "receiver", "event": "delegation_admitted", "msg_id": msgID,
			"request_id": committed.RequestID, "credential_id": committed.CredentialID,
			"envelope_digest": envelopeDigest, "created": true})
	}
	return out, nil
}
