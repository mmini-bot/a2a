// Package delegationstatus builds unsigned answers from trusted
// issuance and revocation state. Transport authentication, policy
// evaluation and response signing belong to the caller.
package delegationstatus

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var (
	ErrInvalid  = errors.New("invalid delegation status input")
	ErrConflict = errors.New("conflicting delegation status state")
	// Unknown and revoked are wire decisions, not exchange failures.
	ErrUnknown         = errors.New("unknown credential")
	ErrRevoked         = errors.New("revoked credential")
	ErrStaleHeads      = errors.New("stale_heads")
	ErrOutsideValidity = errors.New("outside_validity")
	ErrTooLarge        = errors.New("snapshot exceeds size limit")

	kidPattern    = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type Config struct {
	Domain, Issuer, RuleID, StatusNode, StatusKID string
}

// Eligibility status values returned by Store.Eligibility in precedence order:
// stale heads, outside validity, refused with a cause, then eligible.
const (
	EligibilityEligible        = "eligible"
	EligibilityStaleHeads      = "stale_heads"
	EligibilityOutsideValidity = "outside_validity"
	EligibilityRefused         = "refused"

	// Short aliases for the eligibility status values.
	Eligible        = EligibilityEligible
	StaleHeads      = EligibilityStaleHeads
	OutsideValidity = EligibilityOutsideValidity
	Refused         = EligibilityRefused

	CauseRuleDisabled      = "rule_disabled"
	CauseCredentialRevoked = "credential_revoked"
	CauseKIDRevoked        = "kid_revoked"
	CauseAgentDisabled     = "agent_disabled"

	RuleDisabled      = CauseRuleDisabled
	CredentialRevoked = CauseCredentialRevoked
	KIDRevoked        = CauseKIDRevoked
	AgentDisabled     = CauseAgentDisabled
)

// Eligibility is the ordered eligibility classification of a credential at
// an instant. Cause is set only when Status is EligibilityRefused.
type Eligibility struct {
	Status string
	Cause  string
}

// EligibilityStatus aliases Eligibility for callers naming the result type.
type EligibilityStatus = Eligibility

func (e Eligibility) String() string {
	if e.Cause != "" {
		return e.Status + ":" + e.Cause
	}
	return e.Status
}

type Heads struct {
	RosterSeq    int64
	RosterDigest string
	PolicySeq    int64
	PolicyDigest string
}

// Digest returns the canonical JCS digest of the heads document used as the
// status_change detail digest for SetHeads.
func (h Heads) Digest() (string, error) {
	raw, err := jcs.Marshal(struct {
		RosterSeq    int64  `json:"roster_seq"`
		RosterDigest string `json:"roster_digest"`
		PolicySeq    int64  `json:"policy_seq"`
		PolicyDigest string `json:"policy_digest"`
	}{h.RosterSeq, h.RosterDigest, h.PolicySeq, h.PolicyDigest})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

// Record includes the digest of the complete canonical signed document.
type Record struct {
	credential.CredentialV2
	CredentialDigest string
}

type Authority struct {
	// Store installs this hook before publishing the authority. It runs
	// after validation and before any state change, under the write lock.
	beforeChange   func(string, any) error
	cfg            Config
	mu             sync.RWMutex
	heads          Heads
	records        map[string]Record
	revokedIDs     map[string]bool
	revokedKIDs    map[string]bool
	disabledAgents map[string]bool
	sequence       int64
	enabled        bool
}

func validText(s string) bool {
	return s != "" && len(s) <= dx.MaxIdentityBytes && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

// New creates an enabled authority. Queries require an initial SetHeads.
func New(cfg Config) (*Authority, error) {
	if !validText(cfg.Domain) || !validText(cfg.RuleID) ||
		!identity.ValidNodeID(cfg.Issuer) || !identity.ValidNodeID(cfg.StatusNode) || !kidPattern.MatchString(cfg.StatusKID) {
		return nil, ErrInvalid
	}
	return &Authority{
		cfg: cfg, enabled: true,
		records:        make(map[string]Record),
		revokedIDs:     make(map[string]bool),
		revokedKIDs:    make(map[string]bool),
		disabledAgents: make(map[string]bool),
	}, nil
}

func (a *Authority) prepare(kind string, payload any) error {
	if a.beforeChange != nil {
		return a.beforeChange(kind, payload)
	}
	return nil
}

func (a *Authority) SetHeads(h Heads) error {
	const maxSeq = 1<<53 - 1
	if h.RosterSeq < 1 || h.PolicySeq < 1 || h.RosterSeq > maxSeq || h.PolicySeq > maxSeq ||
		!digestPattern.MatchString(h.RosterDigest) || !digestPattern.MatchString(h.PolicyDigest) {
		return ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.heads
	if h.RosterSeq < old.RosterSeq || h.PolicySeq < old.PolicySeq ||
		(h.RosterSeq == old.RosterSeq && h.RosterDigest != old.RosterDigest) ||
		(h.PolicySeq == old.PolicySeq && h.PolicyDigest != old.PolicyDigest) {
		return ErrConflict
	}
	if old == h {
		return nil
	}
	if err := a.prepare("set_heads", h); err != nil {
		return err
	}
	a.heads = h
	return nil
}

func (a *Authority) CopyHeads() Heads {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.heads
}

// RegisterCredential requires a trusted feed. ParseV2 checks signature
// encoding only. Registration never clears a preexisting revocation.
func (a *Authority) RegisterCredential(raw []byte) (*Record, error) {
	c, err := credential.ParseV2(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if c.Domain != a.cfg.Domain || c.Issuer != a.cfg.Issuer || c.RuleID != a.cfg.RuleID {
		return nil, ErrInvalid
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	r := Record{*c, fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))}
	a.mu.Lock()
	defer a.mu.Unlock()
	if old, ok := a.records[r.ID]; ok {
		if old.CredentialDigest != r.CredentialDigest {
			return nil, ErrConflict
		}
		r = old
	} else {
		if err := a.prepare("register", canonical); err != nil {
			return nil, err
		}
		a.records[r.ID] = r
	}
	// Scope is the only mutable member allowed by ParseV2 (ParentID is nil).
	r.Scope = slices.Clone(r.Scope)
	return &r, nil
}

func (a *Authority) revoke(kind string, set map[string]bool, value string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !set[value] {
		if err := a.prepare(kind, value); err != nil {
			return err
		}
		set[value] = true
		a.sequence++
	}
	return nil
}

func (a *Authority) RevokeID(id string) error {
	if ids.ValidateUUIDv7(id) != nil || strings.ToLower(id) != id {
		return ErrInvalid
	}
	return a.revoke("revoke_id", a.revokedIDs, id)
}

func (a *Authority) RevokeKID(kid string) error {
	if !kidPattern.MatchString(kid) {
		return ErrInvalid
	}
	return a.revoke("revoke_kid", a.revokedKIDs, kid)
}

func (a *Authority) DisableAgent(agent string) error {
	if !identity.ValidAgentName(agent) {
		return ErrInvalid
	}
	return a.revoke("disable_agent", a.disabledAgents, agent)
}

// SetRuleEnabled advances the sequence on each transition in either direction.
func (a *Authority) SetRuleEnabled(enabled bool) {
	_ = a.setRuleEnabled(enabled)
}

func (a *Authority) setRuleEnabled(enabled bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if enabled != a.enabled {
		if err := a.prepare("set_rule", enabled); err != nil {
			return err
		}
		a.enabled = enabled
		a.sequence++
	}
	return nil
}

func (a *Authority) RevocationSequence() int64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.sequence
}

// eligible assumes the read lock. Rule state is reported separately in snapshots.
func (a *Authority) eligible(r Record, now time.Time) bool {
	start, _ := ids.Parse(r.NotBefore)
	end, _ := ids.Parse(r.NotAfter)
	return !now.Before(start) && now.Before(end) &&
		a.heads == (Heads{int64(r.RosterSeq), r.RosterDigest, int64(r.PolicySeq), r.PolicyDigest}) &&
		!a.revokedIDs[r.ID] && !a.revokedKIDs[r.IssuerKID] && !a.revokedKIDs[r.CallerKID] &&
		!a.disabledAgents[r.SubjectAgent] && !a.disabledAgents[r.RepresentedAgent] && !a.disabledAgents[r.DestinationAgent]
}

// Digest validates all query fields, including canonical time and node syntax.
func (a *Authority) checkQuery(ctx context.Context, now time.Time, created, domain, issuer, rule, node string, window time.Duration) error {
	if ctx == nil || now.IsZero() {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	t, err := ids.Parse(created)
	if err != nil || ids.Format(t) != created || now.Sub(t).Abs() > window ||
		domain != a.cfg.Domain || issuer != a.cfg.Issuer || rule != a.cfg.RuleID || node != a.cfg.StatusNode {
		return ErrInvalid
	}
	return nil
}

// StatusResponse conceals partial matches, including in the response lifetime.
func (a *Authority) StatusResponse(ctx context.Context, q *dx.StatusQuery, now time.Time) (*dx.StatusResponse, error) {
	if q == nil {
		return nil, ErrInvalid
	}
	digest, err := q.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	now = now.UTC()
	if err := a.checkQuery(ctx, now, q.CreatedAt, q.Domain, q.Issuer, q.RuleID, q.StatusNode, 5*time.Second); err != nil {
		return nil, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.heads != (Heads{q.RosterSeq, q.RosterDigest, q.PolicySeq, q.PolicyDigest}) {
		return nil, ErrConflict
	}

	decision := dx.DecisionUnknown
	until := now.Add(dx.MaxStatusLifetime)
	if r, ok := a.records[q.ID]; ok && r.CredentialDigest == q.CredentialDigest &&
		r.ActionDigest == q.ActionDigest && r.RequestID == q.RequestID && r.AudienceNode == q.ReceiverNode {
		decision = dx.DecisionRevoked
		if a.enabled && a.eligible(r, now) {
			decision = dx.DecisionActive
		}
		if end, _ := ids.Parse(r.NotAfter); end.After(now) && end.Before(until) {
			until = end
		}
	}
	return &dx.StatusResponse{
		V: dx.Version, Type: dx.StatusType, Domain: q.Domain, StatusNode: q.StatusNode, StatusKID: a.cfg.StatusKID,
		ReceiverNode: q.ReceiverNode, Issuer: q.Issuer, RuleID: q.RuleID, ID: q.ID,
		RequestDigest: digest, Challenge: q.Challenge, CredentialDigest: q.CredentialDigest, RequestID: q.RequestID, ActionDigest: q.ActionDigest,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		RevocationSequence: a.sequence, Decision: decision, IssuedAt: ids.Format(now), NotAfter: ids.Format(until),
	}, nil
}

// SnapshotResponse lists independently eligible credentials even when the
// rule is disabled. Receivers must reject a snapshot with RuleEnabled false.
// Only issuer and caller keys referenced in this coverage are reported.
func (a *Authority) SnapshotResponse(ctx context.Context, q *dx.SnapshotQuery, now time.Time) (*dx.SnapshotResponse, error) {
	if q == nil {
		return nil, ErrInvalid
	}
	digest, err := q.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	now = now.UTC()
	if err := a.checkQuery(ctx, now, q.CreatedAt, q.Domain, q.Issuer, q.RuleID, q.StatusNode, dx.MaxSnapshotLifetime); err != nil {
		return nil, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.heads != (Heads{q.RosterSeq, q.RosterDigest, q.PolicySeq, q.PolicyDigest}) {
		return nil, ErrConflict
	}
	s := &dx.SnapshotResponse{
		V: dx.Version, Type: dx.SnapshotType, Domain: q.Domain, StatusNode: q.StatusNode, StatusKID: a.cfg.StatusKID,
		ReceiverNode: q.ReceiverNode, Issuer: q.Issuer, RuleID: q.RuleID, RequestDigest: digest, Challenge: q.Challenge,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		RevocationSequence: a.sequence, Complete: true, RuleEnabled: a.enabled,
		ActiveCredentials: []dx.ActiveCredential{}, RevokedIDs: []string{}, RevokedKIDs: []string{}, DisabledAgents: []string{},
		IssuedAt: ids.Format(now), NotAfter: ids.Format(now.Add(dx.MaxSnapshotLifetime)),
	}
	for _, r := range a.records {
		if r.AudienceNode != q.ReceiverNode {
			continue
		}
		if a.eligible(r, now) {
			s.ActiveCredentials = append(s.ActiveCredentials, dx.ActiveCredential{
				ID: r.ID, CredentialDigest: r.CredentialDigest,
				RequestID: r.RequestID, ActionDigest: r.ActionDigest, NotAfter: r.NotAfter,
			})
		}
		if a.revokedIDs[r.ID] {
			s.RevokedIDs = append(s.RevokedIDs, r.ID)
		}
		for _, k := range []string{r.IssuerKID, r.CallerKID} {
			if a.revokedKIDs[k] {
				s.RevokedKIDs = append(s.RevokedKIDs, k)
			}
		}
		for _, agent := range []string{r.SubjectAgent, r.RepresentedAgent, r.DestinationAgent} {
			if a.disabledAgents[agent] {
				s.DisabledAgents = append(s.DisabledAgents, agent)
			}
		}
	}
	slices.SortFunc(s.ActiveCredentials, func(x, y dx.ActiveCredential) int { return strings.Compare(x.ID, y.ID) })
	slices.Sort(s.RevokedIDs)
	slices.Sort(s.RevokedKIDs)
	slices.Sort(s.DisabledAgents)
	s.RevokedKIDs = slices.Compact(s.RevokedKIDs)
	s.DisabledAgents = slices.Compact(s.DisabledAgents)
	raw, err := jcs.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	// The signer adds one base64 Ed25519 signature member; keep a wide margin
	// so a complete snapshot always remains parseable after signing.
	if len(raw)+1024 > dx.MaxSnapshotBytes {
		return nil, ErrTooLarge
	}
	return s, nil
}

func (a *Authority) RuleEnabled() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.enabled
}

func (a *Authority) RecordCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.records)
}

// CredentialByRequestID returns the unique canonical signed document and its digest.
// CredentialRecordByID returns a registered credential record by id, if any.
func (a *Authority) CredentialRecordByID(id string) (*Record, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	r, ok := a.records[id]
	if !ok {
		return nil, false
	}
	cp := r
	cp.Scope = slices.Clone(r.Scope)
	return &cp, true
}

func (a *Authority) CredentialByRequestID(requestID string) ([]byte, string, error) {
	if ids.ValidateUUIDv7(requestID) != nil {
		return nil, "", ErrInvalid
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	var found Record
	for _, r := range a.records {
		if r.RequestID != requestID {
			continue
		}
		if found.ID != "" {
			return nil, "", ErrConflict
		}
		found = r
	}
	if found.ID == "" {
		return nil, "", ErrUnknown
	}
	raw, err := jcs.Marshal(found.CredentialV2)
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != found.CredentialDigest {
		return nil, "", ErrInvalid
	}
	return raw, found.CredentialDigest, nil
}
