package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationissuer"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationstatusaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

const delegationIssuePath = "/v1/delegation/issue"
const delegationIssueChallengePath = delegationIssuePath + "/challenge"

func (n *Node) loadDelegationIssuance() (*delegationissuance.Store, *delegationpolicy.Rule, error) {
	if !n.cfg.DelegationIssuerEnabled {
		return nil, nil, nil
	}
	p := n.delegationPolicy
	if p == nil || n.protection == nil {
		return nil, nil, errors.New("protection and delegation policy required")
	}
	var found *delegationpolicy.Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		matches := n.cfg.DelegationIssuerRuleID != "" && r.RuleID == n.cfg.DelegationIssuerRuleID
		if n.cfg.DelegationIssuerRuleID == "" && r.Enabled && r.Issuer == n.cfg.NodeID {
			matches = true
		}
		if matches {
			if found != nil {
				return nil, nil, errors.New("duplicate issuance rule")
			}
			found = r
		}
	}
	if found == nil {
		return nil, nil, errors.New("missing issuance rule")
	}
	rule := *found
	if !rule.Enabled {
		return nil, nil, errors.New("issuance rule is disabled")
	}
	// A local issuer is co-located with the transport role, so it signs with a
	// dedicated issuer key rather than the node signing key. The node key still
	// authenticates transport and the local storage checkpoint.
	issuerKeyPath := filepath.Join(n.dataDir, "keys", "delegation-issuer.ed25519")
	stagedIssuerMatches := func() bool {
		raw, rerr := os.ReadFile(filepath.Join(n.dataDir, "keys", "delegation-issuer.next.pub"))
		if rerr != nil {
			return false
		}
		p, perr := identity.ParseSignKey(strings.TrimSpace(string(raw)))
		return perr == nil && identity.SignKeyString(p) == rule.IssuerKey
	}
	key, err := identity.LoadEd25519(issuerKeyPath)
	if err != nil {
		if stagedIssuerMatches() {
			return nil, nil, fmt.Errorf("load delegation issuer key: %w: rule %q names the staged issuer key; run `a2a protected issuer activate --reason CODE`", delegationissuer.ErrIssuerKeyNotActivated, rule.RuleID)
		}
		return nil, nil, fmt.Errorf("load delegation issuer key: %w", err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if rule.Issuer != n.cfg.NodeID || rule.IssuerKey != identity.SignKeyString(pub) {
		if stagedIssuerMatches() {
			return nil, nil, fmt.Errorf("%w: rule %q names the staged issuer key; run `a2a protected issuer activate --reason CODE`", delegationissuer.ErrIssuerKeyNotActivated, rule.RuleID)
		}
		return nil, nil, errors.New("issuance rule does not authorize local node and key")
	}
	if pub.Equal(n.keys.Sign.Public().(ed25519.PublicKey)) {
		return nil, nil, errors.New("issuer key must differ from node signing key")
	}
	if p.Seq < 1 || p.Seq > 1<<53-1 || !n.policyRosterCurrent() {
		return nil, nil, errors.New("invalid or stale delegation heads")
	}
	if _, err := p.Digest(); err != nil {
		return nil, nil, err
	}
	store, err := delegationissuance.OpenStore(filepath.Join(n.dataDir, "state", "delegation-issuance"),
		filepath.Join(n.dataDir, "protected", "delegation-issuance.head"), n.keys.Sign)
	if err != nil {
		return nil, nil, err
	}
	n.issuerSigningKey = key
	return store, &rule, nil
}

func (n *Node) issuanceReady() bool {
	r, p := n.issuanceRule, n.delegationPolicy
	return n.protection != nil && n.delegationIssuance != nil && n.issuerSigningKey != nil && p != nil && r != nil && r.Enabled && r.MaxLifetimeSeconds > 0 && slices.Contains(p.Rules, *r)
}

func (n *Node) issuanceKeyID() string {
	return identity.Fingerprint(n.issuerSigningKey.Public().(ed25519.PublicKey))
}

// issueQueryAuthorize validates the static issue query binding and the current
// policy authority window. It returns the policy end and an HTTP status: 0
// eligible structurally, 400 bad_query, or 503 unavailable. It deliberately
// does not check the 5-second query freshness, so an exact replay of a durable
// issuance or persisted refusal is not rejected merely because time passed;
// callers enforce issueQueryFresh only when committing a new outcome.
func (n *Node) issueQueryAuthorize(peerID string, q *delegationexchange.IssueQuery, now time.Time) (time.Time, int) {
	var zero time.Time
	p, rule := n.delegationPolicy, n.issuanceRule
	if p == nil || rule == nil || n.cfg == nil {
		return zero, http.StatusServiceUnavailable
	}
	// The authenticated peer must be the action subject even when the policy
	// window or status eligibility would otherwise classify the request first.
	if peerID != q.Action.SubjectNode {
		return zero, http.StatusBadRequest
	}
	start, e1 := ids.Parse(p.IssuedAt)
	end, e2 := ids.Parse(p.NotAfter)
	if e1 != nil || e2 != nil || ids.Format(start) != p.IssuedAt || ids.Format(end) != p.NotAfter ||
		now.Before(start) || !now.Before(end) || !n.policyRosterCurrent() {
		return zero, http.StatusServiceUnavailable
	}
	pd, err := p.Digest()
	if err != nil {
		return zero, http.StatusServiceUnavailable
	}
	caller, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil || q.CallerKID != identity.Fingerprint(caller) {
		return zero, http.StatusBadRequest
	}
	a := q.Action
	if q.Issuer != n.cfg.NodeID || q.Domain != p.Domain || q.RuleID != rule.RuleID ||
		q.RosterSeq != p.RosterSeq || q.RosterDigest != p.RosterDigest ||
		q.PolicySeq != p.Seq || q.PolicyDigest != pd ||
		peerID != a.SubjectNode || a.SubjectNode != rule.SubjectNode || a.SubjectAgent != rule.SubjectAgent ||
		a.RepresentedAgent != rule.RepresentedAgent || a.AudienceNode != rule.AudienceNode ||
		a.DestinationNode != rule.AudienceNode || a.DestinationAgent != rule.DestinationAgent ||
		a.Operation != rule.Operation || a.MessageKind != rule.MessageKind || a.RequestID != a.IdempotencyKey {
		return zero, http.StatusBadRequest
	}
	return end, 0
}

// issueQueryFresh applies the 5-second timestamp freshness rule.
func issueQueryFresh(q *delegationexchange.IssueQuery, now time.Time) bool {
	created, err := ids.Parse(q.CreatedAt)
	return err == nil && ids.Format(created) == q.CreatedAt && now.Sub(created).Abs() <= 5*time.Second
}

// issueSelectorCheck applies the active protection selector rule.
func issueSelectorCheck(q *delegationexchange.IssueQuery, selector *dp.Selector) int {
	a := q.Action
	state, err := selector.Resolve(a.Operation, a.MessageKind, a.RepresentedAgent, a.DestinationAgent)
	if err != nil || !dp.IsEnforced(state) {
		return http.StatusServiceUnavailable
	}
	return 0
}

// issueEligibilityCredential is the prospective credential view used at the
// challenge and issue stages before any credential id exists. It applies the
// same Eligibility order to the selector's agents and keys.
func (n *Node) issueEligibilityCredential(q *delegationexchange.IssueQuery) *credential.CredentialV2 {
	p := n.delegationPolicy
	if p == nil {
		return nil
	}
	a := q.Action
	return &credential.CredentialV2{
		Domain: q.Domain, Issuer: q.Issuer, RuleID: q.RuleID,
		IssuerKID: n.issuanceKeyID(), CallerKID: q.CallerKID,
		SubjectNode: a.SubjectNode, SubjectAgent: a.SubjectAgent,
		RepresentedAgent: a.RepresentedAgent, AudienceNode: a.AudienceNode,
		DestinationNode: a.DestinationNode, DestinationAgent: a.DestinationAgent,
		RosterSeq: uint64(q.RosterSeq), RosterDigest: q.RosterDigest,
		PolicySeq: uint64(q.PolicySeq), PolicyDigest: q.PolicyDigest,
		NotBefore: p.IssuedAt, NotAfter: p.NotAfter,
	}
}

func (n *Node) refusalBody(domain, peerID, requestDigest, at string) ([]byte, error) {
	e := &delegationexchange.DelegationError{
		V: delegationexchange.Version, Type: delegationexchange.DelegationErrorType,
		Domain: domain, From: n.cfg.NodeID, To: peerID,
		RequestDigest: requestDigest, Code: delegationexchange.ErrorCodeRevoked,
		Retryable: false, At: at,
	}
	return e.Canonical()
}

func (n *Node) handleDelegationIssueChallenge(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	status, _ := n.delegationStatus.(*delegationstatus.Store)
	if !n.delegationAllowsNormalEndpoint() || !n.issuanceReady() || status == nil || n.protection == nil {
		http.Error(w, "verification_unavailable", http.StatusServiceUnavailable)
		return
	}
	bad := func() { http.Error(w, "bad_query", http.StatusBadRequest) }
	unavailable := func() { http.Error(w, "verification_unavailable", http.StatusServiceUnavailable) }
	q, err := delegationexchange.ParseIssueQuery(body)
	if err != nil {
		bad()
		return
	}
	n.delegationAuthMu.Lock()
	defer n.delegationAuthMu.Unlock()
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	trusted, terr := n.admissionQueryTime()
	if terr != nil {
		unavailable()
		return
	}
	now := trusted.Now.UTC()
	selector := n.protection.selector.Load()
	policyEnd, code := n.issueQueryAuthorize(peerID, q, now)
	if code == http.StatusBadRequest {
		bad()
		return
	}
	if code != 0 {
		unavailable()
		return
	}
	if !issueQueryFresh(q, now) {
		bad()
		return
	}
	if code := issueSelectorCheck(q, selector); code != 0 {
		unavailable()
		return
	}
	qd, err := q.Digest()
	if err != nil {
		bad()
		return
	}
	eligibility, err := status.Eligibility(n.issueEligibilityCredential(q), now)
	if err != nil {
		unavailable()
		return
	}
	switch eligibility.Status {
	case delegationstatus.EligibilityStaleHeads, delegationstatus.EligibilityOutsideValidity:
		unavailable()
		return
	case delegationstatus.EligibilityRefused:
		raw, berr := n.refusalBody(q.Domain, peerID, qd, ids.Format(now))
		if berr != nil {
			unavailable()
			return
		}
		// The refusal is signed after classification; no challenge is recorded.
		n.writeSignedStatus(w, r, peerID, f.Nonce, http.StatusForbidden, raw)
		return
	case delegationstatus.EligibilityEligible:
	default:
		unavailable()
		return
	}
	a := q.Action
	issued, err := ids.Parse(ids.Format(now))
	if err != nil {
		unavailable()
		return
	}
	notAfter := issued.Add(delegationexchange.MaxChallengeLifetime)
	if policyEnd.Before(notAfter) {
		notAfter = policyEnd
	}
	if !notAfter.After(issued) {
		unavailable()
		return
	}
	actionDigest, err := a.Digest()
	if err != nil {
		bad()
		return
	}
	var rawChallenge [32]byte
	if _, err := rand.Read(rawChallenge[:]); err != nil {
		unavailable()
		return
	}
	ch := &delegationexchange.IssueChallenge{
		V: delegationexchange.Version, Type: delegationexchange.IssueChallengeType,
		Domain: q.Domain, Issuer: q.Issuer, IssuerKID: n.issuanceKeyID(),
		SubjectNode: a.SubjectNode, SubjectAgent: a.SubjectAgent, CallerKID: q.CallerKID, RuleID: q.RuleID,
		RequestDigest: qd, RequestID: a.RequestID, ActionDigest: actionDigest,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		ClientNonce: q.ClientNonce, Challenge: hex.EncodeToString(rawChallenge[:]),
		IssuedAt: ids.Format(issued), NotAfter: ids.Format(notAfter),
	}
	signed, err := delegationexchange.SignIssueChallenge(ch, n.issuerSigningKey)
	if err != nil {
		unavailable()
		return
	}
	if err := n.delegationIssuance.RecordChallenge(ch); err != nil {
		unavailable()
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, signed)
}

func (n *Node) handleDelegationIssue(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	status, _ := n.delegationStatus.(*delegationstatus.Store)
	unavailable := func() { http.Error(w, "verification_unavailable", http.StatusServiceUnavailable) }
	if !n.delegationAllowsNormalEndpoint() || status == nil || !n.issuanceReady() {
		unavailable()
		return
	}
	if n.protection == nil {
		unavailable()
		return
	}
	caller, err := identity.ParseSignKey(n.issuanceRule.CallerKey)
	if err != nil {
		unavailable()
		return
	}
	req, err := delegationexchange.VerifyIssueRequest(body, caller, n.issuerSigningKey.Public().(ed25519.PublicKey))
	if err != nil {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return
	}
	// Verification already checked both nested documents and their mutual bindings.
	q, _ := delegationexchange.ParseIssueQuery(req.Query)
	ch, _ := delegationexchange.ParseIssueChallenge(req.Challenge)
	raw, code := n.commitIssue(w, status, peerID, req, q, ch)
	if raw != nil {
		n.writeSignedStatus(w, r, peerID, f.Nonce, code, raw)
	}
}

func (n *Node) commitIssue(w http.ResponseWriter, status *delegationstatus.Store, peerID string, req *delegationexchange.IssueRequest, q *delegationexchange.IssueQuery, ch *delegationexchange.IssueChallenge) ([]byte, int) {
	n.delegationAuthMu.Lock()
	defer n.delegationAuthMu.Unlock()
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	selector := n.protection.selector.Load()
	unavailable := func() ([]byte, int) {
		http.Error(w, "verification_unavailable", http.StatusServiceUnavailable)
		return nil, 0
	}
	bad := func() ([]byte, int) {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return nil, 0
	}
	trusted, terr := n.admissionQueryTime()
	if terr != nil {
		return unavailable()
	}
	now := trusted.Now.UTC()
	requestDigest, err := req.Digest()
	if err != nil {
		return unavailable()
	}
	// The authenticated peer binding and static query binding are enforced
	// before any replay lookup, independently of replay freshness or status
	// eligibility, so another peer cannot obtain a credential or refusal.
	policyEnd, code := n.issueQueryAuthorize(peerID, q, now)
	if code == http.StatusBadRequest {
		return bad()
	}
	if code != 0 {
		return unavailable()
	}
	if code := issueSelectorCheck(q, selector); code != 0 {
		return unavailable()
	}
	existing, err := n.delegationIssuance.LookupIssuance(ch.RequestID)
	if err != nil {
		return unavailable()
	}
	end := policyEnd
	if existing == nil {
		// Existing refused entries re-serve their signed 403 before eligibility
		// is reclassified, so a persisted refusal is stable across restarts.
		refusal, rerr := n.delegationIssuance.LookupRefusal(ch.RequestID)
		if rerr != nil {
			return unavailable()
		}
		if refusal != nil {
			if refusal.RequestDigest != requestDigest || refusal.Challenge != ch.Challenge {
				return bad()
			}
			raw, berr := n.refusalBody(q.Domain, peerID, refusal.RequestDigest, refusal.RefusedAt)
			if berr != nil {
				return unavailable()
			}
			return raw, http.StatusForbidden
		}
		// Freshness applies only to a new outcome. Exact replays of an
		// existing issuance or persisted refusal above are independent of it.
		if !issueQueryFresh(q, now) {
			return bad()
		}
		start, e1 := ids.Parse(ch.IssuedAt)
		deadline, e2 := ids.Parse(ch.NotAfter)
		reqTime, e3 := ids.Parse(req.CreatedAt)
		if e1 != nil || e2 != nil || e3 != nil || ids.Format(start) != ch.IssuedAt || ids.Format(deadline) != ch.NotAfter ||
			ids.Format(reqTime) != req.CreatedAt || now.Before(start) || !now.Before(deadline) {
			return bad()
		}
		if now.Sub(reqTime).Abs() > 5*time.Second || reqTime.Before(start.Add(-5*time.Second)) || reqTime.After(deadline.Add(5*time.Second)) {
			return bad()
		}
		eligibility, eerr := status.Eligibility(n.issueEligibilityCredential(q), now)
		if eerr != nil {
			return unavailable()
		}
		switch eligibility.Status {
		case delegationstatus.EligibilityStaleHeads, delegationstatus.EligibilityOutsideValidity:
			return unavailable()
		case delegationstatus.EligibilityRefused:
			// Persist the refusal evidence before signing the response.
			if rferr := n.delegationIssuance.RefuseChallenge(ch.Challenge, ch.RequestID, requestDigest, eligibility.Cause, now); rferr != nil {
				return unavailable()
			}
			raw, berr := n.refusalBody(q.Domain, peerID, requestDigest, ids.Format(now))
			if berr != nil {
				return unavailable()
			}
			return raw, http.StatusForbidden
		case delegationstatus.EligibilityEligible:
		default:
			return unavailable()
		}
	}
	auditRequired, aerr := n.signedStatusAuditRequired()
	if aerr != nil {
		return unavailable()
	}
	var signed []byte
	var pendingEvent *delegationadminaudit.Event
	var pendingDigest string
	if existing == nil {
		// A previous attempt may have published a pending issuance record for
		// this request before failing prior to Issue. Reconcile that record
		// before minting a new credential id: an orphan record carrying a
		// different credential id would make P4 reject the later successful
		// registration on restart. Discard only when both durable issuance and
		// registration are proven absent; otherwise refuse while unresolved.
		if err := n.reconcilePendingIssuanceForNew(ch.RequestID, status, auditRequired); err != nil {
			return unavailable()
		}
		if _, _, err := status.CredentialByRequestID(ch.RequestID); !errors.Is(err, delegationstatus.ErrUnknown) {
			return unavailable()
		}
		c := n.issueCredential(q, ch, now, end)
		signed, err = credential.SignV2(c, n.issuerSigningKey)
		if err != nil {
			return unavailable()
		}
		if cerr := status.CheckIssuance(c, now); cerr != nil {
			return unavailable()
		}
		if auditRequired {
			if err := n.checkStatusAuditReader(); err != nil {
				return unavailable()
			}
			_, credDigest, _, err := canonicalCredential(signed)
			if err != nil {
				return unavailable()
			}
			cfg := status.Config()
			ev, err := delegationadminaudit.NewCredentialIssuanceEvent(n.cfg.NodeID, n.statusAuditActor(), cfg.Domain,
				c.SubjectNode, c.SubjectAgent, c.ID, credDigest, ids.Now(), "credential_issuance")
			if err != nil {
				return unavailable()
			}
			rawEvent, err := ev.Canonical()
			if err != nil {
				return unavailable()
			}
			evDigest, err := ev.Digest()
			if err != nil {
				return unavailable()
			}
			loc := delegationwriteahead.Locator{
				Type: delegationwriteahead.LocatorIssuance, Kind: "credential_issuance",
				RequestID: ch.RequestID,
			}
			rec, recRaw, err := delegationwriteahead.NewRecord(rawEvent, loc, n.keys.Sign)
			if err != nil {
				return unavailable()
			}
			if err := delegationwriteahead.Write(n.dataDir, rec.EventID, recRaw); err != nil {
				return unavailable()
			}
			pendingEvent, pendingDigest = ev, evDigest
			if faultAfterIssuancePendingWrite != nil {
				if err := faultAfterIssuancePendingWrite(ev); err != nil {
					return unavailable()
				}
			}
		}
	}
	// Commit issuance first so status never advertises an uncommitted credential.
	// A crash before registration leaves a permanent gap. Never mint on retry.
	rec, created, err := delegationissuance.Issue(n.delegationIssuance, req, now)
	switch {
	case errors.Is(err, delegationissuance.ErrConflict):
		n.discardPendingIssuance(pendingEvent)
		http.Error(w, localapi.CodeConflict, http.StatusConflict)
		return nil, 0
	case errors.Is(err, delegationissuance.ErrConsumed):
		n.discardPendingIssuance(pendingEvent)
		return bad()
	case errors.Is(err, delegationissuance.ErrUnknown), errors.Is(err, delegationissuance.ErrMismatch),
		errors.Is(err, delegationissuance.ErrExpired), errors.Is(err, delegationissuance.ErrNotYetValid):
		n.discardPendingIssuance(pendingEvent)
		return bad()
	case err != nil:
		// Preserve pending credential_issuance evidence on any uncertain
		// issuance outcome; P4 resolves it after lookup of durable state.
		return unavailable()
	}
	if created {
		if faultAfterIssuanceCommit != nil {
			if ferr := faultAfterIssuanceCommit(pendingEvent); ferr != nil {
				return unavailable()
			}
		}
		registered, regErr := status.RegisterCredential(signed)
		if regErr != nil && registrationOutcomeUncertain(regErr) {
			// A storage failure can happen after the registration journal
			// entry is durable. Keep the pending record and let P3/P4 decide
			// whether the credential was registered; never emit a false
			// committed_unregistered event from an uncertain outcome.
			return unavailable()
		}
		if auditRequired && pendingEvent != nil {
			if aerr := n.finalizeIssuanceAudit(pendingEvent, pendingDigest, regErr == nil); aerr != nil {
				return unavailable()
			}
		}
		if regErr != nil {
			return unavailable()
		}
		n.audit(map[string]any{"side": "issuer", "event": "delegation_credential_issued", "id": registered.ID, "credential_digest": registered.CredentialDigest})
	} else {
		var digest string
		signed, digest, err = status.CredentialByRequestID(ch.RequestID)
		if err != nil {
			return unavailable()
		}
		c, err := credential.VerifyV2(signed, n.issuerSigningKey.Public().(ed25519.PublicKey))
		if err != nil {
			return unavailable()
		}
		if auditRequired {
			// A retry that returns a credential must first resolve the
			// pending audit record under the strict reader preflight.
			if err := n.checkStatusAuditReader(); err != nil {
				return unavailable()
			}
			credEvent, unregistered, aerr := n.issuanceAuditState(c.ID, digest)
			if aerr != nil || unregistered {
				return unavailable()
			}
			pending, perr := n.pendingIssuanceForRequest(ch.RequestID)
			if perr != nil {
				return unavailable()
			}
			if pending != nil {
				if pending.Event.CredentialID != c.ID || pending.Event.DetailDigest != digest {
					return unavailable()
				}
				if ferr := n.finalizeIssuanceAudit(pending.Event, pending.Digest, true); ferr != nil {
					return unavailable()
				}
			} else if !credEvent {
				return unavailable()
			}
		}
	}
	resp := &delegationexchange.IssueResponse{
		V: delegationexchange.Version, Type: delegationexchange.IssueResponseType, Domain: q.Domain, Issuer: q.Issuer, IssuerKID: n.issuanceKeyID(),
		RequestDigest: rec.RequestDigest, Challenge: ch.Challenge, Credential: signed, IssuedAt: ids.Format(now),
	}
	if resp.CheckBindings(req) != nil {
		return unavailable()
	}
	raw, err := delegationexchange.SignIssueResponse(resp, n.issuerSigningKey)
	if err != nil {
		return unavailable()
	}
	return raw, http.StatusOK
}

// registrationOutcomeUncertain reports whether a RegisterCredential error may
// have followed a durable status journal commit. Validation, conflict and
// closed-store refusals happen before any mutation and are definitive.
func registrationOutcomeUncertain(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, delegationstatus.ErrInvalid) || errors.Is(err, delegationstatus.ErrConflict) ||
		errors.Is(err, delegationstatus.ErrClosed) {
		return false
	}
	return true
}

func (n *Node) discardPendingIssuance(ev *delegationadminaudit.Event) {
	if ev == nil {
		return
	}
	_ = delegationwriteahead.Remove(delegationwriteahead.Path(n.dataDir, ev.EventID))
}

func (n *Node) pendingIssuanceForRequest(requestID string) (*delegationwriteahead.Pending, error) {
	all, err := delegationwriteahead.ReadAll(n.dataDir, n.keys.Sign)
	if err != nil {
		return nil, err
	}
	var found *delegationwriteahead.Pending
	for i := range all {
		if all[i].Record.Locator.Type != delegationwriteahead.LocatorIssuance ||
			all[i].Record.Locator.RequestID != requestID {
			continue
		}
		if found != nil {
			return nil, errors.New("multiple pending issuance records for request")
		}
		p := all[i]
		found = &p
	}
	return found, nil
}

// reconcilePendingIssuanceForNew resolves a pre-existing pending issuance
// record for requestID before a new credential id may be created. It removes
// the record only when durable issuance and status registration are both
// proven absent (and, when audit is required, the admin audit stream is
// readable and has no recorded event for the pending credential). Any
// unresolved or uncertain state leaves the pending record in place and makes
// the caller refuse with 503 without issuing a credential.
func (n *Node) reconcilePendingIssuanceForNew(requestID string, status *delegationstatus.Store, auditRequired bool) error {
	pending, err := n.pendingIssuanceForRequest(requestID)
	if err != nil || pending == nil {
		return err
	}
	if pending.Event == nil {
		return errors.New("pending issuance record is missing its event")
	}
	rec, err := n.delegationIssuance.LookupIssuance(requestID)
	if err != nil {
		return err
	}
	if rec != nil {
		return errors.New("pending issuance exists alongside a durable issuance record")
	}
	if _, _, err := status.CredentialByRequestID(requestID); err == nil {
		return errors.New("pending issuance exists alongside a registered credential")
	} else if !errors.Is(err, delegationstatus.ErrUnknown) {
		return err
	}
	if auditRequired {
		if err := n.checkStatusAuditReader(); err != nil {
			return err
		}
		credEvent, committedUnregistered, conflict, err := n.issuanceAuditEvidence(pending)
		if err != nil {
			return err
		}
		if conflict {
			return errors.New("conflicting credential_issuance evidence in the admin audit stream")
		}
		if credEvent || committedUnregistered {
			return errors.New("pending issuance evidence already exists in the admin audit stream")
		}
	}
	return delegationwriteahead.Remove(pending.Path)
}

// issuanceAuditEvidence compares the admin audit stream against a pending
// issuance record. An event sharing the pending event id or credential id but
// carrying different canonical bytes is a conflict and must be refused rather
// than treated as absent.
func (n *Node) issuanceAuditEvidence(pending *delegationwriteahead.Pending) (credentialEvent bool, committedUnregistered bool, conflict bool, err error) {
	recs, err := delegationadminaudit.Inspect(
		filepath.Join(n.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(n.dataDir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		return false, false, false, err
	}
	credentialEvent, committedUnregistered, err = n.issuanceAuditState(pending.Event.CredentialID, pending.Event.DetailDigest)
	if err != nil {
		return false, false, false, err
	}
	for i := range recs {
		ev := &recs[i].Event
		sameID := ev.EventID == pending.Event.EventID
		sameCredential := ev.Kind == "credential_issuance" && ev.CredentialID == pending.Event.CredentialID
		if sameID || sameCredential {
			evDigest, cerr := ev.Digest()
			if cerr != nil {
				return false, false, false, cerr
			}
			if pending.Digest != "" && evDigest != pending.Digest {
				conflict = true
				continue
			}
			credentialEvent = true
		}
		if ev.Kind == "integrity_failure" && ev.Reason == "committed_unregistered" && ev.DetailDigest == pending.Event.DetailDigest {
			committedUnregistered = true
		}
	}
	return credentialEvent, committedUnregistered, conflict, nil
}

// issuanceAuditState reads the strict admin audit stream and reports whether
// the credential_issuance event is present and whether committed_unregistered
// was recorded for this credential digest (a permanent refusal marker).
func (n *Node) issuanceAuditState(credentialID, credentialDigest string) (credentialEvent bool, committedUnregistered bool, err error) {
	recs, err := delegationadminaudit.Inspect(
		filepath.Join(n.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(n.dataDir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		return false, false, err
	}
	for i := range recs {
		ev := &recs[i].Event
		switch {
		case ev.Kind == "credential_issuance" && ev.CredentialID == credentialID && ev.DetailDigest == credentialDigest:
			credentialEvent = true
		case ev.Kind == "integrity_failure" && ev.Reason == "committed_unregistered" && ev.DetailDigest == credentialDigest:
			committedUnregistered = true
		}
	}
	return credentialEvent, committedUnregistered, nil
}

func (n *Node) issueCredential(q *delegationexchange.IssueQuery, ch *delegationexchange.IssueChallenge, now, end time.Time) *credential.CredentialV2 {
	issued, _ := ids.Parse(ids.Format(now))
	limit := issued.Add(time.Duration(n.issuanceRule.MaxLifetimeSeconds) * time.Second)
	if limit.Before(end) {
		end = limit
	}
	a := q.Action
	return &credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: q.Issuer, IssuerKID: n.issuanceKeyID(), Domain: q.Domain, RuleID: q.RuleID,
		RosterSeq: uint64(q.RosterSeq), RosterDigest: q.RosterDigest, PolicySeq: uint64(q.PolicySeq), PolicyDigest: q.PolicyDigest,
		SubjectNode: a.SubjectNode, SubjectAgent: a.SubjectAgent, CallerKID: q.CallerKID, RepresentedAgent: a.RepresentedAgent,
		AudienceNode: a.AudienceNode, DestinationNode: a.DestinationNode, DestinationAgent: a.DestinationAgent,
		Scope: []string{a.Operation}, Operation: a.Operation, MessageKind: a.MessageKind, RequestID: a.RequestID, ActionDigest: ch.ActionDigest,
		SingleUse: true, IssuedAt: ids.Format(issued), NotBefore: ids.Format(issued), NotAfter: ids.Format(end),
	}
}

// Fault-injection seams for tests. Nothing in production installs them.
var (
	faultAfterIssuancePendingWrite func(*delegationadminaudit.Event) error
	faultAfterIssuanceCommit       func(*delegationadminaudit.Event) error
)

func (n *Node) finalizeIssuanceAudit(ev *delegationadminaudit.Event, digest string, registered bool) error {
	dir := filepath.Join(n.dataDir, "state", "delegation-admin-audit")
	cp := filepath.Join(n.dataDir, "protected", "delegation-admin-audit.head")
	s, err := delegationadminaudit.OpenNoRecovery(dir, cp, n.keys.Sign)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = s.Close()
		}
	}()
	if _, _, err := s.Head(); err != nil {
		return err
	}
	if faultBeforeIssuanceAuditAppend != nil {
		if err := faultBeforeIssuanceAuditAppend(ev); err != nil {
			return err
		}
	}
	if err := delegationstatusaudit.AppendEventWithActor(s, n.cfg.NodeID, n.statusAuditActor(), ev, digest, "issuance_pending_event_conflict"); err != nil {
		return err
	}
	if !registered {
		fev := mustIntegrityFailure(n, ev)
		if fev == nil {
			return fmt.Errorf("committed_unregistered integrity failure event")
		}
		if err := delegationstatusaudit.AppendIntegrityFailureBytes(s, fev); err != nil {
			return err
		}
	}
	if faultBeforeIssuancePendingRemoval != nil {
		if err := faultBeforeIssuancePendingRemoval(ev); err != nil {
			return err
		}
	}
	if err := delegationwriteahead.Remove(delegationwriteahead.Path(n.dataDir, ev.EventID)); err != nil {
		return err
	}
	closed = true
	return s.Close()
}

var (
	faultBeforeIssuanceAuditAppend    func(*delegationadminaudit.Event) error
	faultBeforeIssuancePendingRemoval func(*delegationadminaudit.Event) error
)

func mustIntegrityFailure(n *Node, ev *delegationadminaudit.Event) *delegationadminaudit.Event {
	detail := ev.DetailDigest
	if detail == "" {
		detail = ev.EventID
	}
	fev, err := delegationadminaudit.NewIntegrityFailureEvent(n.cfg.NodeID, n.statusAuditActor(),
		"protected-delegation", "committed_unregistered", detail, ev.EventTime, "committed_unregistered\n"+ev.EventID)
	if err != nil {
		return nil
	}
	return fev
}
