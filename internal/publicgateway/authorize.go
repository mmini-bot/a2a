package publicgateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
)

// RosterView is the read-only part of the accepted roster the gateway
// authorization layer needs. It exposes no write, roster signing or admin
// operation.
type RosterView interface {
	LocalNodeID() string
	HasNode(node string) bool
	HasAgent(node, agent string) bool
	AgentKey(node, agent string) (string, bool)
}

// RosterNode is one immutable node entry in a RosterSnapshot.
type RosterNode struct {
	Agents    []string
	AgentKeys map[string]string
}

// RosterSnapshot is a small read-only roster view for tests and adapters.
type RosterSnapshot struct {
	LocalNode string
	Nodes     map[string]RosterNode
}

func (r RosterSnapshot) LocalNodeID() string { return r.LocalNode }

func (r RosterSnapshot) HasNode(node string) bool {
	_, ok := r.Nodes[node]
	return ok
}

func (r RosterSnapshot) HasAgent(node, agent string) bool {
	n, ok := r.Nodes[node]
	return ok && slices.Contains(n.Agents, agent)
}

func (r RosterSnapshot) AgentKey(node, agent string) (string, bool) {
	n, ok := r.Nodes[node]
	if !ok || n.AgentKeys == nil {
		return "", false
	}
	key, ok := n.AgentKeys[agent]
	return key, ok
}

// CallerSource returns the currently active caller policy for a key ID. The
// gateway Registry implements it; tests and later wiring may provide another
// validated source. It must fail closed with ErrUnauthorized or
// ErrRegistryUnavailable rather than return stale policy.
type CallerSource interface {
	ActiveCaller(keyID string, now time.Time) (Caller, error)
}

// ActiveCaller reapplies the registry snapshot validity, enabled, revocation
// and time-window checks and returns a defensive copy of the caller policy.
func (r *Registry) ActiveCaller(keyID string, now time.Time) (Caller, error) {
	k, err := r.lookup(keyID, now)
	if err != nil {
		return Caller{}, err
	}
	caller := k.caller
	caller.AllowedDestinations = slices.Clone(caller.AllowedDestinations)
	if caller.DefaultDestination != nil {
		d := *caller.DefaultDestination
		caller.DefaultDestination = &d
	}
	return caller, nil
}

// AuthorizationDecision is the exact validated tuple the gateway is allowed to
// submit: caller principal, dedicated gateway agent, destination, operation,
// kind, content type, payload bytes and deadline. Its unexported marker means
// only Authorize can construct an authorized decision; SubmissionCapability
// refuses any decision that did not pass through the authorization engine.
type AuthorizationDecision struct {
	CallerPrincipal  string
	CallerKeyID      string
	GatewayAgent     string
	Destination      Destination
	Operation        string
	Kind             string
	ContentType      string
	Text             string
	PayloadBytes     int
	ContextID        string
	HasContextID     bool
	MessageID        string
	IdempotencyKey   string
	Deadline         time.Time
	DeadlineSeconds  int64
	ValidatedAt      time.Time
	RegistryRevision uint64
	Limits           CallerLimits
	Rule             string
	authorized       bool
}

func (d *AuthorizationDecision) Authorized() bool { return d != nil && d.authorized }

// DeriveIdempotencyKey binds a native idempotency key to the dedicated gateway
// ID, the authenticated caller principal and the validated messageId. The
// encoding is length-delimited so different caller/message splits cannot
// collide. A reused key with different payload or destination is left for the
// native outbox to reject as a conflict without overwriting the original row.
func DeriveIdempotencyKey(gatewayID, principal, messageID string) string {
	h := sha256.New()
	var lenBuf [8]byte
	for _, field := range []string{"a2a-gateway-idempotency-v1", gatewayID, principal, messageID} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(field)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(field))
	}
	return "gateway-idem-v1:" + hex.EncodeToString(h.Sum(nil))
}

// Authorizer enforces the caller principal mapping, destination allowlist,
// accepted roster destination placement, message limits and deadline bounds
// for every request. It never calls the submission path.
type Authorizer struct {
	cfg     config.PublicGatewayConfig
	limits  config.PublicGatewayLimitsConfig
	source  CallerSource
	roster  RosterView
	now     func() time.Time
	mu      sync.Mutex
	lastNow time.Time
}

func NewAuthorizer(cfg config.PublicGatewayConfig, source CallerSource, roster RosterView, now func() time.Time) (*Authorizer, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) ||
		!agenttok.ValidAgent(cfg.GatewayAgent) || cfg.GatewayAgent == agenttok.OperatorAgent ||
		cfg.Auth.Mode != "signed_request" || source == nil || roster == nil {
		return nil, errors.New("public gateway authorization configuration is invalid")
	}
	local := roster.LocalNodeID()
	if !identity.ValidNodeID(local) || !roster.HasAgent(local, cfg.GatewayAgent) {
		return nil, errors.New("public gateway dedicated agent is not assigned to the local node")
	}
	return &Authorizer{
		cfg:    cfg,
		limits: effectiveLimits(cfg.Limits),
		source: source,
		roster: roster,
		now:    clockOrDefault(now),
	}, nil
}

// trustedNow fails closed on a clock rollback or a zero time value.
func (a *Authorizer) trustedNow() (time.Time, bool) {
	now := a.now()
	if now.IsZero() {
		return time.Time{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.lastNow.IsZero() && now.Before(a.lastNow) {
		return time.Time{}, false
	}
	a.lastNow = now
	return now, true
}

func containsDestination(list []Destination, dest Destination) bool {
	for _, allowed := range list {
		if allowed.Node == dest.Node && allowed.Agent == dest.Agent {
			return true
		}
	}
	return false
}

const gatewayCallerPrincipalPrefix = "gateway-caller:"

// validCallerPrincipal enforces the closed external caller namespace. A
// caller principal must be exactly gateway-caller:<caller-id> with the same
// bounded canonical identifier syntax used by the caller registry, so
// operator/human/agent principals, whitespace and control characters can never
// enter either the authorization or submission layer.
func validCallerPrincipal(principal string) bool {
	callerID, ok := strings.CutPrefix(principal, gatewayCallerPrincipalPrefix)
	return ok && validGatewayID(callerID)
}

func (a *Authorizer) gatewayIdentityValid() bool {
	local := a.roster.LocalNodeID()
	return identity.ValidNodeID(local) && agenttok.ValidAgent(a.cfg.GatewayAgent) &&
		a.cfg.GatewayAgent != agenttok.OperatorAgent && a.roster.HasAgent(local, a.cfg.GatewayAgent)
}

// Authorize checks the complete request tuple in the gate order: active caller
// from the registry snapshot, gateway identity mapping, destination allowlist
// and roster placement, text size, identifier and deadline bounds. Rejections
// are uniform, sanitized and side-effect free.
func (a *Authorizer) Authorize(ctx context.Context, caller Caller, req *SendRequest) (*AuthorizationDecision, *APIError) {
	if a == nil || req == nil {
		return nil, errUnavailable("internal")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, errUnavailable("request_cancelled")
	}
	if !a.gatewayIdentityValid() {
		return nil, errUnavailable("gateway_identity_invalid")
	}
	now, ok := a.trustedNow()
	if !ok {
		return nil, errUnavailable("clock_untrusted")
	}
	if !validGatewayID(caller.KeyID) || !validCallerPrincipal(caller.Principal) {
		return nil, errUnauthorized("caller_inactive")
	}
	if caller.GatewayAgent != a.cfg.GatewayAgent || caller.GatewayAgent == agenttok.OperatorAgent ||
		!agenttok.ValidAgent(caller.GatewayAgent) {
		return nil, errForbidden("caller_mapping_invalid")
	}
	fresh, err := a.source.ActiveCaller(caller.KeyID, now)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorized):
			return nil, errUnauthorized("caller_inactive")
		case errors.Is(err, ErrRegistryUnavailable):
			return nil, errUnavailable("registry_unavailable")
		default:
			return nil, errUnavailable("registry_unavailable")
		}
	}
	if fresh.KeyID != caller.KeyID || fresh.Principal != caller.Principal ||
		!validCallerPrincipal(fresh.Principal) {
		return nil, errUnauthorized("caller_inactive")
	}
	if fresh.GatewayAgent != a.cfg.GatewayAgent || fresh.GatewayAgent == agenttok.OperatorAgent ||
		!agenttok.ValidAgent(fresh.GatewayAgent) {
		return nil, errForbidden("caller_mapping_invalid")
	}
	if fresh.Revision < caller.Revision {
		return nil, errUnavailable("registry_inconsistent")
	}
	if !fresh.Limits.valid(a.limits) {
		return nil, errUnavailable("caller_limits_invalid")
	}

	var dest Destination
	rule := "allowlist"
	switch {
	case req.HasPeer:
		dest = req.Peer
	case fresh.DefaultDestination != nil:
		dest = *fresh.DefaultDestination
		rule = "default_allowlist"
	default:
		return nil, errForbidden("destination_denied")
	}
	local := a.roster.LocalNodeID()
	if !dest.valid() || dest.Agent == agenttok.OperatorAgent || !containsDestination(fresh.AllowedDestinations, dest) ||
		dest.Node == local || !a.roster.HasNode(dest.Node) ||
		(dest.Agent != "" && !a.roster.HasAgent(dest.Node, dest.Agent)) {
		return nil, errForbidden("destination_denied")
	}

	maxText := a.limits.MaxTextBytes
	if fresh.Limits.MaxTextBytes < maxText {
		maxText = fresh.Limits.MaxTextBytes
	}
	if req.Text == "" || hasDisallowedControl(req.Text) {
		return nil, errInvalidRequest("invalid_text")
	}
	if len(req.Text) > maxText {
		return nil, errPayloadTooLarge("text_too_large")
	}
	if req.MessageID != "" && !validMessageID(req.MessageID) {
		return nil, errInvalidRequest("invalid_message_id")
	}

	maxDeadline := a.limits.MaxDeadlineSeconds
	if fresh.Limits.MaxDeadlineSeconds < maxDeadline {
		maxDeadline = fresh.Limits.MaxDeadlineSeconds
	}
	if maxDeadline < GatewayMinDeadlineSeconds {
		return nil, errUnavailable("limits_invalid")
	}
	maxDuration := time.Duration(maxDeadline) * time.Second
	// Deadlines are millisecond-precision timestamps. Compare the minimum lead
	// from the millisecond-truncated clock so a caller that writes now+1s and
	// truncates it to the wire format is not refused by sub-millisecond drift.
	minDeadline := now.Truncate(time.Millisecond).Add(time.Duration(GatewayMinDeadlineSeconds) * time.Second)
	var deadline time.Time
	var deadlineSeconds int64
	if req.HasDeadline {
		deadline = req.Deadline
		if deadline.IsZero() || deadline.Before(minDeadline) || deadline.After(now.Add(maxDuration)) {
			return nil, errInvalidRequest("invalid_deadline")
		}
		deadlineSeconds = int64(deadline.Sub(now) / time.Second)
		if deadlineSeconds < GatewayMinDeadlineSeconds || deadlineSeconds > int64(maxDeadline) {
			return nil, errInvalidRequest("invalid_deadline")
		}
	} else {
		def := a.limits.DefaultDeadlineSeconds
		if fresh.Limits.MaxDeadlineSeconds < def {
			def = fresh.Limits.MaxDeadlineSeconds
		}
		if def < GatewayMinDeadlineSeconds {
			def = GatewayMinDeadlineSeconds
		}
		if def > maxDeadline {
			def = maxDeadline
		}
		deadlineSeconds = int64(def)
		deadline = now.Add(time.Duration(def) * time.Second)
	}

	if ctx.Err() != nil {
		return nil, errUnavailable("request_cancelled")
	}
	callerPrincipal := fresh.Principal
	if !validCallerPrincipal(callerPrincipal) {
		return nil, errUnauthorized("caller_inactive")
	}
	callerKeyID := fresh.KeyID
	gatewayAgent := a.cfg.GatewayAgent
	registryRevision := fresh.Revision
	idempotencyKey := ""
	if req.MessageID != "" {
		idempotencyKey = DeriveIdempotencyKey(a.cfg.GatewayID, callerPrincipal, req.MessageID)
	}
	return &AuthorizationDecision{
		CallerPrincipal:  callerPrincipal,
		CallerKeyID:      callerKeyID,
		GatewayAgent:     gatewayAgent,
		Destination:      dest,
		Operation:        GatewayOperationSend,
		Kind:             GatewayMessageKind,
		ContentType:      GatewayTextContentType,
		Text:             req.Text,
		PayloadBytes:     len(req.Text),
		ContextID:        req.ContextID,
		HasContextID:     req.HasContextID,
		MessageID:        req.MessageID,
		IdempotencyKey:   idempotencyKey,
		Deadline:         deadline,
		DeadlineSeconds:  deadlineSeconds,
		ValidatedAt:      now,
		RegistryRevision: registryRevision,
		Limits:           fresh.Limits,
		Rule:             rule,
		authorized:       true,
	}, nil
}
