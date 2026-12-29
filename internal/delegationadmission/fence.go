package delegationadmission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	fenceFileName         = "admission.fences"
	fenceCheckpointSuffix = ".fences"
	maxFenceBytes         = 32 << 10
)

// EmptyJournalDigest is the digest of an empty prefix (SHA-256 of no bytes).
const EmptyJournalDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

var (
	// ErrFenced marks a request that a committed admission fence already covers.
	ErrFenced = fmt.Errorf("%w: request is fenced", ErrInvalid)
	// ErrHistoryIncomplete marks a receiver attestation refusal caused by a
	// clock failure, incomplete recovery, corrupt admission history or a
	// receiver audit event still queued for publication.
	ErrHistoryIncomplete = errors.New("admission_history_incomplete")
)

// Option configures an admission store at Create/Open time.
type Option func(*Store)

// WithLocalNode binds replay validation to the local receiver node id.
func WithLocalNode(nodeID string) Option { return func(s *Store) { s.localNode = nodeID } }

// WithProfile selects the deployment profile ("first" enables the strict
// subject-node replay and Admit predicate).
func WithProfile(profile string) Option { return func(s *Store) { s.profile = profile } }

// WithClock installs the trusted clock read under the store lock.
func WithClock(fn func() (delegationclock.TrustedTime, error)) Option {
	return func(s *Store) { s.clock = fn }
}

// Fence is one admission fence line. Its members are exact and bounded.
type Fence struct {
	Seq                      uint64                 `json:"seq"`
	Domain                   string                 `json:"domain"`
	OriginNode               string                 `json:"origin_node"`
	ReceiverNode             string                 `json:"receiver_node"`
	RequestID                string                 `json:"request_id"`
	SubjectNode              string                 `json:"subject_node"`
	MsgID                    string                 `json:"msg_id"`
	RuleID                   string                 `json:"rule_id"`
	ActionDigest             string                 `json:"action_digest"`
	CredentialID             string                 `json:"credential_id"`
	CredentialIssuer         string                 `json:"credential_issuer"`
	CredentialDigest         string                 `json:"credential_digest"`
	CredentialNotAfter       string                 `json:"credential_not_after"`
	AttestationRequestDigest string                 `json:"attestation_request_digest"`
	FencedAt                 string                 `json:"fenced_at"`
	Audit                    *delegationaudit.Event `json:"audit"`
}

var fenceKeys = []string{"seq", "domain", "origin_node", "receiver_node", "request_id",
	"subject_node", "msg_id", "rule_id", "action_digest", "credential_id", "credential_issuer",
	"credential_digest", "credential_not_after", "attestation_request_digest", "fenced_at", "audit"}

func (f Fence) key() requestKey   { return requestKey{f.Domain, f.OriginNode, f.RequestID} }
func (f Fence) msgKey() [2]string { return [2]string{f.OriginNode, f.MsgID} }
func (f Fence) clone() *Fence {
	if f.Audit != nil {
		e := *f.Audit
		f.Audit = &e
	}
	return &f
}

func (f Fence) validate() error {
	switch {
	case f.Seq == 0:
		return fmt.Errorf("%w: fence sequence", ErrInvalid)
	case !validToken(f.Domain):
		return fmt.Errorf("%w: domain", ErrInvalid)
	case !identity.ValidNodeID(f.OriginNode) || !identity.ValidNodeID(f.ReceiverNode) || !identity.ValidNodeID(f.SubjectNode):
		return fmt.Errorf("%w: node", ErrInvalid)
	case f.OriginNode != f.SubjectNode:
		return fmt.Errorf("%w: fence origin differs from subject", ErrInvalid)
	case !validUUIDv7(f.RequestID) || !validUUIDv7(f.MsgID) || f.RequestID == f.MsgID:
		return fmt.Errorf("%w: request or transport id", ErrInvalid)
	case !validToken(f.RuleID):
		return fmt.Errorf("%w: rule", ErrInvalid)
	case !digestRe.MatchString(f.ActionDigest) || !digestRe.MatchString(f.CredentialDigest) ||
		!digestRe.MatchString(f.AttestationRequestDigest):
		return fmt.Errorf("%w: digest", ErrInvalid)
	case !validUUIDv7(f.CredentialID) || !validToken(f.CredentialIssuer):
		return fmt.Errorf("%w: credential", ErrInvalid)
	}
	if t, err := ids.Parse(f.CredentialNotAfter); err != nil || ids.Format(t) != f.CredentialNotAfter {
		return fmt.Errorf("%w: credential_not_after", ErrInvalid)
	}
	if t, err := ids.Parse(f.FencedAt); err != nil || ids.Format(t) != f.FencedAt {
		return fmt.Errorf("%w: fenced_at", ErrInvalid)
	}
	e := f.Audit
	if err := e.Validate(); err != nil {
		return fmt.Errorf("%w: audit: %w", ErrInvalid, err)
	}
	ref, err := delegationaudit.CredentialReference(f.Domain, f.CredentialIssuer, f.CredentialID)
	if err != nil || e.Decision != "fence" || e.VerificationStage != "commit" ||
		e.ReceiverNode != f.ReceiverNode || e.AuthenticatedNode != f.OriginNode ||
		e.RequestID != f.RequestID || e.MsgID != f.MsgID || e.ActionDigest != f.ActionDigest ||
		e.CredentialReference != ref || e.RuleID != f.RuleID || e.EventTime != f.FencedAt {
		return fmt.Errorf("%w: fence audit binding", ErrInvalid)
	}
	return nil
}

func decodeFence(line []byte) (Fence, error) {
	var f Fence
	if len(line) > maxFenceBytes {
		return f, ErrCorrupt
	}
	v, err := jcs.Decode(line)
	if err != nil || !exactObject(v, fenceKeys) {
		return f, ErrCorrupt
	}
	wire := struct {
		*Fence
		Audit json.RawMessage `json:"audit"`
	}{Fence: &f}
	if json.Unmarshal(line, &wire) != nil {
		return f, ErrCorrupt
	}
	f.Audit, err = delegationaudit.Parse(wire.Audit)
	if err != nil || f.validate() != nil {
		return f, ErrCorrupt
	}
	canonical, err := jcs.Marshal(f)
	if err != nil || !bytes.Equal(canonical, line) {
		return f, ErrCorrupt
	}
	return f, nil
}

type fenceStore struct {
	journalState
	owner    *Store
	requests map[requestKey]*Fence
	messages map[[2]string]*Fence
}

func (j *fenceStore) replay() error {
	return j.scan(maxFenceBytes, func(line []byte, seq uint64) bool {
		f, err := decodeFence(line)
		if err != nil || f.Seq != seq {
			return false
		}
		if j.owner.localNode != "" && f.ReceiverNode != j.owner.localNode {
			return false
		}
		return j.claim(&f, false) == nil
	})
}

func (j *fenceStore) claim(f *Fence, persist bool) error {
	key, msg := f.key(), f.msgKey()
	if j.owner.auditIDs[f.Audit.EventID] || j.owner.requests[key] != nil ||
		j.owner.messages[msg] || j.requests[key] != nil || j.messages[msg] != nil {
		return ErrRequestConflict
	}
	if persist {
		line, err := jcs.Marshal(f)
		if err != nil {
			return err
		}
		if _, err := decodeFence(line); err != nil {
			return fmt.Errorf("%w: unreplayable fence", ErrInvalid)
		}
		if err := j.appendLine(append(line, '\n')); err != nil {
			return err
		}
	}
	j.owner.auditIDs[f.Audit.EventID] = true
	j.owner.pending = append(j.owner.pending, f.Audit)
	j.requests[key] = f
	j.messages[msg] = f
	return nil
}

// FenceHead returns the current fence journal sequence and prefix digest.
func (s *Store) FenceHead() (uint64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return 0, "", err
	}
	defer unlock()
	return s.fences.seq, s.fences.digest(), nil
}

// LookupFence returns a private copy of the original fence, if present.
func (s *Store) LookupFence(domain, originNode, requestID string) (*Fence, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	f := s.fences.requests[requestKey{domain, originNode, requestID}]
	if f == nil {
		return nil, false, nil
	}
	return f.clone(), true, nil
}

// HeadRef is one evidence journal head: sequence and prefix digest.
type HeadRef struct {
	Seq    uint64 `json:"seq"`
	Digest string `json:"digest"`
}

// EvidenceHeads commits to both evidence journals at signing time.
type EvidenceHeads struct {
	Admission HeadRef `json:"admission"`
	Fence     HeadRef `json:"fence"`
}

// AttestInput is the verified S request reduced to the fence fields.
type AttestInput struct {
	Domain                   string
	SubjectNode              string
	ReceiverNode             string
	RequestID                string
	MsgID                    string
	RuleID                   string
	ActionDigest             string
	CredentialID             string
	CredentialIssuer         string
	CredentialDigest         string
	CredentialNotAfter       string
	AttestationRequestDigest string
	Reason                   string
}

// AttestOutcome is the evidence result handed to the signer under the lock.
type AttestOutcome struct {
	Result          string
	EvidenceJournal string
	EvidenceSeq     uint64
	DifferingFields []string
	Heads           EvidenceHeads
	Trusted         delegationclock.TrustedTime
	Fence           *Fence
	Record          *Record
}

var (
	faultAfterFenceLineSync   func(*Fence) error
	faultAfterFenceAudit      func(*Fence) error
	faultAfterFenceCheckpoint func(*Fence) error
)

// InjectFaultAfterFenceLineSync fires after the fence line is synced and
// before the audit event is published.
func InjectFaultAfterFenceLineSync(fn func(*Fence) error) func() {
	prev := faultAfterFenceLineSync
	faultAfterFenceLineSync = fn
	return func() { faultAfterFenceLineSync = prev }
}

// InjectFaultAfterFenceAudit fires after the fence audit event is synced and
// before the fence checkpoint is published.
func InjectFaultAfterFenceAudit(fn func(*Fence) error) func() {
	prev := faultAfterFenceAudit
	faultAfterFenceAudit = fn
	return func() { faultAfterFenceAudit = prev }
}

// InjectFaultAfterFenceCheckpoint fires after the fence checkpoint is
// published and before the attestation signer runs.
func InjectFaultAfterFenceCheckpoint(fn func(*Fence) error) func() {
	prev := faultAfterFenceCheckpoint
	faultAfterFenceCheckpoint = fn
	return func() { faultAfterFenceCheckpoint = prev }
}

func historyIncomplete(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrHistoryIncomplete, fmt.Sprintf(format, args...))
}

type evidenceRecord struct {
	journal            string
	seq                uint64
	requestID          string
	msgID              string
	ruleID             string
	actionDigest       string
	credentialID       string
	credentialIssuer   string
	credentialDigest   string
	credentialNotAfter string
	subjectNode        string
	receiverNode       string
	record             *Record
	fence              *Fence
}

func admissionEvidence(r *Record) evidenceRecord {
	rule := ""
	if r.Audit != nil {
		rule = r.Audit.RuleID
	}
	return evidenceRecord{
		journal: "admission", seq: r.Seq, requestID: r.RequestID, msgID: r.MsgID, ruleID: rule,
		actionDigest: r.ActionDigest, credentialID: r.CredentialID, credentialIssuer: r.CredentialIssuer,
		credentialDigest: r.CredentialDigest, credentialNotAfter: r.CredentialNotAfter,
		subjectNode: r.SubjectNode, receiverNode: r.ReceiverNode, record: r,
	}
}

func fenceEvidence(f *Fence) evidenceRecord {
	return evidenceRecord{
		journal: "fence", seq: f.Seq, requestID: f.RequestID, msgID: f.MsgID, ruleID: f.RuleID,
		actionDigest: f.ActionDigest, credentialID: f.CredentialID, credentialIssuer: f.CredentialIssuer,
		credentialDigest: f.CredentialDigest, credentialNotAfter: f.CredentialNotAfter,
		subjectNode: f.SubjectNode, receiverNode: f.ReceiverNode, fence: f,
	}
}

func evidenceDifferences(e evidenceRecord, in AttestInput) []string {
	// Section 8.5 defines a matching hit through credential digest, action
	// digest and msg_id. This implementation intentionally applies a stricter
	// contract and compares every binding field carried by the evidence
	// record (request, message, rule, action, credential identity, lifetime,
	// subject and receiver); a difference in any of them is reported as
	// inconsistent with the differing field names.
	var out []string
	add := func(name, have, want string) {
		if have != want {
			out = append(out, name)
		}
	}
	add("request_id", e.requestID, in.RequestID)
	add("msg_id", e.msgID, in.MsgID)
	add("rule_id", e.ruleID, in.RuleID)
	add("action_digest", e.actionDigest, in.ActionDigest)
	add("credential_id", e.credentialID, in.CredentialID)
	add("credential_issuer", e.credentialIssuer, in.CredentialIssuer)
	add("credential_digest", e.credentialDigest, in.CredentialDigest)
	add("credential_not_after", e.credentialNotAfter, in.CredentialNotAfter)
	add("subject_node", e.subjectNode, in.SubjectNode)
	add("receiver_node", e.receiverNode, in.ReceiverNode)
	sort.Strings(out)
	return out
}

func (s *Store) evidenceHeads() EvidenceHeads {
	return EvidenceHeads{
		Admission: HeadRef{Seq: s.seq, Digest: s.digest()},
		Fence:     HeadRef{Seq: s.fences.seq, Digest: s.fences.digest()},
	}
}

func (s *Store) checkpointsAtHeadsLocked(repairFence bool) error {
	if s.cpSeq != s.seq {
		return historyIncomplete("admission checkpoint is behind its journal")
	}
	if s.fences.cpSeq != s.fences.seq {
		if !repairFence {
			return historyIncomplete("fence checkpoint is behind its journal")
		}
		if err := s.fences.writeCheckpoint(false); err != nil {
			return historyIncomplete("fence checkpoint: %v", err)
		}
	}
	return nil
}

// Attest resolves the verified request against the durable admission and fence
// journals under the store lock, creates a fence when there is no evidence,
// ensures both evidence checkpoints are published, and only then calls sign
// while the lock is still held. Any failure after the fence line is synced is
// reported as ErrHistoryIncomplete; a repeat repairs the audit event and
// checkpoint and signs.
func (s *Store) Attest(in AttestInput, clock func() (delegationclock.TrustedTime, error), sign func(AttestOutcome) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return historyIncomplete("%v", err)
	}
	defer unlock()
	if clock == nil {
		clock = s.clock
	}
	if clock == nil {
		return historyIncomplete("trusted clock unavailable")
	}
	trusted, err := clock()
	if err != nil {
		return historyIncomplete("clock: %v", err)
	}
	if trusted.Now.IsZero() || trusted.Uncertainty < 0 || trusted.Uncertainty > delegationclock.MaxUncertainty {
		return historyIncomplete("untrusted clock reading")
	}
	trusted.Now = trusted.Now.UTC()
	// Evaluate the expiry predicate at the same millisecond precision the
	// signed attestation commits to: attested_at is formatted with
	// ids.Format and uncertainty_ms is truncated to whole milliseconds. A
	// nanosecond reading just above the boundary would otherwise be signed as
	// a millisecond timestamp S rejects.
	attestedAt, err := ids.Parse(ids.Format(trusted.Now))
	if err != nil {
		return historyIncomplete("attested_at: %v", err)
	}
	trusted.Now = attestedAt
	trusted.Uncertainty = time.Duration(trusted.Uncertainty/time.Millisecond) * time.Millisecond
	if err := s.syncPending(); err != nil {
		return historyIncomplete("receiver audit publication: %v", err)
	}
	if len(s.pending) != 0 {
		return historyIncomplete("queued receiver audit event")
	}
	if s.cpSeq != s.seq {
		return historyIncomplete("admission checkpoint is behind its journal")
	}
	notAfter, err := ids.Parse(in.CredentialNotAfter)
	if err != nil || ids.Format(notAfter) != in.CredentialNotAfter {
		return fmt.Errorf("%w: credential_not_after", ErrInvalid)
	}
	if !trusted.Now.Add(-trusted.Uncertainty).After(notAfter) {
		return historyIncomplete("credential not_after has not passed under clock uncertainty")
	}
	if in.ReceiverNode == "" {
		in.ReceiverNode = s.localNode
	}
	if s.localNode != "" && in.ReceiverNode != s.localNode {
		return fmt.Errorf("%w: receiver node does not match local node", ErrInvalid)
	}
	key := requestKey{in.Domain, in.SubjectNode, in.RequestID}
	msg := [2]string{in.SubjectNode, in.MsgID}
	rec := s.requests[key]
	if rec == nil {
		rec = s.messageRecords[msg]
	}
	if rec != nil {
		ev := admissionEvidence(rec)
		diff := evidenceDifferences(ev, in)
		if err := s.checkpointsAtHeadsLocked(false); err != nil {
			return err
		}
		out := AttestOutcome{
			Result: "admitted", EvidenceJournal: "admission", EvidenceSeq: rec.Seq,
			Heads: s.evidenceHeads(), Trusted: trusted, Record: rec.clone(),
		}
		if len(diff) != 0 {
			out.Result, out.DifferingFields = "inconsistent", diff
		}
		if sign == nil {
			return fmt.Errorf("%w: missing attestation signer", ErrInvalid)
		}
		return sign(out)
	}
	f := s.fences.requests[key]
	if f == nil {
		f = s.fences.messages[msg]
	}
	if f != nil {
		ev := fenceEvidence(f)
		diff := evidenceDifferences(ev, in)
		if len(diff) != 0 {
			if err := s.checkpointsAtHeadsLocked(false); err != nil {
				return err
			}
			if sign == nil {
				return fmt.Errorf("%w: missing attestation signer", ErrInvalid)
			}
			return sign(AttestOutcome{
				Result: "inconsistent", EvidenceJournal: "fence", EvidenceSeq: f.Seq,
				DifferingFields: diff, Heads: s.evidenceHeads(), Trusted: trusted, Fence: f.clone(),
			})
		}
		if err := s.repairFenceLocked(f); err != nil {
			return err
		}
		if err := s.checkpointsAtHeadsLocked(true); err != nil {
			return err
		}
		if sign == nil {
			return fmt.Errorf("%w: missing attestation signer", ErrInvalid)
		}
		return sign(AttestOutcome{
			Result: "not_admitted", EvidenceJournal: "fence", EvidenceSeq: f.Seq,
			Heads: s.evidenceHeads(), Trusted: trusted, Fence: f.clone(),
		})
	}
	// No hit: create the fence under the lock.
	if !reasonRe.MatchString(in.Reason) {
		return fmt.Errorf("%w: reason", ErrInvalid)
	}
	now := trusted.Now.UTC()
	fencedAt := ids.Format(now)
	ref, err := delegationaudit.CredentialReference(in.Domain, in.CredentialIssuer, in.CredentialID)
	if err != nil {
		return fmt.Errorf("%w: credential reference", ErrInvalid)
	}
	ev := &delegationaudit.Event{
		EventTime: fencedAt, EventID: ids.UUIDv7(), ReceiverNode: in.ReceiverNode,
		AuthenticatedNode: in.SubjectNode, RequestID: in.RequestID, MsgID: in.MsgID,
		ActionDigest: in.ActionDigest, CredentialReference: ref, RuleID: in.RuleID,
		Decision: "fence", Reason: in.Reason, VerificationStage: "commit",
	}
	nf := Fence{
		Seq: s.fences.seq + 1, Domain: in.Domain, OriginNode: in.SubjectNode,
		ReceiverNode: in.ReceiverNode, RequestID: in.RequestID, SubjectNode: in.SubjectNode,
		MsgID: in.MsgID, RuleID: in.RuleID, ActionDigest: in.ActionDigest,
		CredentialID: in.CredentialID, CredentialIssuer: in.CredentialIssuer,
		CredentialDigest: in.CredentialDigest, CredentialNotAfter: in.CredentialNotAfter,
		AttestationRequestDigest: in.AttestationRequestDigest, FencedAt: fencedAt, Audit: ev,
	}
	if err := nf.validate(); err != nil {
		return err
	}
	if err := s.fences.claim(&nf, true); err != nil {
		return err
	}
	if faultAfterFenceLineSync != nil {
		if err := faultAfterFenceLineSync(nf.clone()); err != nil {
			return historyIncomplete("after fence line sync: %v", err)
		}
	}
	if err := s.syncPending(); err != nil {
		return historyIncomplete("receiver audit event: %v", err)
	}
	if faultAfterFenceAudit != nil {
		if err := faultAfterFenceAudit(nf.clone()); err != nil {
			return historyIncomplete("after fence audit: %v", err)
		}
	}
	if s.fences.cpSeq < s.fences.seq {
		if err := s.fences.writeCheckpoint(false); err != nil {
			return historyIncomplete("fence checkpoint: %v", err)
		}
	}
	if faultAfterFenceCheckpoint != nil {
		if err := faultAfterFenceCheckpoint(nf.clone()); err != nil {
			return historyIncomplete("after fence checkpoint: %v", err)
		}
	}
	if err := s.checkpointsAtHeadsLocked(true); err != nil {
		return err
	}
	if sign == nil {
		return fmt.Errorf("%w: missing attestation signer", ErrInvalid)
	}
	if err := sign(AttestOutcome{
		Result: "not_admitted", EvidenceJournal: "fence", EvidenceSeq: nf.Seq,
		Heads: s.evidenceHeads(), Trusted: trusted, Fence: nf.clone(),
	}); err != nil {
		return historyIncomplete("signer: %v", err)
	}
	return nil
}

func (s *Store) repairFenceLocked(f *Fence) error {
	s.pending = append(s.pending, f.Audit)
	if err := s.syncPending(); err != nil {
		return historyIncomplete("receiver audit event repair: %v", err)
	}
	if faultAfterFenceAudit != nil {
		if err := faultAfterFenceAudit(f.clone()); err != nil {
			return historyIncomplete("after fence audit repair: %v", err)
		}
	}
	if s.fences.cpSeq < s.fences.seq {
		if err := s.fences.writeCheckpoint(false); err != nil {
			return historyIncomplete("fence checkpoint repair: %v", err)
		}
	}
	if faultAfterFenceCheckpoint != nil {
		if err := faultAfterFenceCheckpoint(f.clone()); err != nil {
			return historyIncomplete("after fence checkpoint repair: %v", err)
		}
	}
	return nil
}

// SetLocalNode configures the local receiver node after Open (before use).
func (s *Store) SetLocalNode(nodeID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localNode = nodeID
}

// SetProfile configures the deployment profile after Open (before use).
func (s *Store) SetProfile(profile string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profile = profile
}

// SetClock configures the trusted clock read under the store lock.
func (s *Store) SetClock(fn func() (delegationclock.TrustedTime, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clock = fn
}
