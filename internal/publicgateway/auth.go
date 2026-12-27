package publicgateway

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
)

const (
	HeaderKey       = "X-A2A-Gateway-Key"
	HeaderTimestamp = "X-A2A-Gateway-Timestamp"
	HeaderNonce     = "X-A2A-Gateway-Nonce"
	HeaderSignature = "X-A2A-Gateway-Signature"
)

var (
	ErrUnauthorized          = errors.New("gateway authentication failed")
	ErrBodyTooLarge          = errors.New("gateway request body too large")
	ErrRateLimited           = errors.New("gateway rate limit exceeded")
	errLifecycleCloseTimeout = errors.New("public gateway lifecycle close timed out")
)

// Authenticator owns the transport and replay policy for one validated
// gateway. The lifecycle owner runs Registry.Run and may call Registry.Reload
// on an authenticated local signal. Construction starts no goroutines.
type Authenticator struct {
	Registry       *Registry
	policy         *TransportPolicy
	replay         *ReplayStore
	pinned         *pinnedRoot
	gateway        string
	skew           time.Duration
	maxBody        int64
	now            func() time.Time
	configRevision uint64
	auditMu        sync.RWMutex
	audit          AuditHook
	auditAgg       *auditAggregator
	metricsMu      sync.RWMutex
	metrics        *Metrics
	life           sync.RWMutex
	closed         bool
}

func NewAuthenticator(root string, cfg config.PublicGatewayConfig, now func() time.Time) (*Authenticator, error) {
	if !validGatewayID(cfg.GatewayID) || cfg.ParseError() != nil || cfg.SchemaVersion != config.PublicGatewaySchemaVersion {
		return nil, ErrUnauthorized
	}
	policy, err := NewTransportPolicy(cfg)
	if err != nil {
		return nil, err
	}
	pinned, err := pinDataRoot(root)
	if err != nil {
		return nil, ErrRegistryUnavailable
	}
	registry, err := newRegistryWithRoot(pinned, false, cfg, now)
	if err != nil {
		_ = pinned.Close()
		return nil, err
	}
	replay, err := openReplayStoreAt(pinned, false, cfg, now)
	if err != nil {
		_ = registry.Close()
		_ = pinned.Close()
		return nil, err
	}
	a := &Authenticator{
		Registry:       registry,
		policy:         policy,
		replay:         replay,
		pinned:         pinned,
		gateway:        cfg.GatewayID,
		skew:           time.Duration(cfg.Auth.MaxClockSkewSeconds) * time.Second,
		maxBody:        int64(cfg.Limits.MaxBodyBytes),
		now:            clockOrDefault(now),
		configRevision: ConfigRevision(cfg),
	}
	a.auditAgg = newAuditAggregator(a.now, a.currentAuditHook, a.currentMetrics)
	return a, nil
}

// SetAuditHook attaches an optional terminal audit sink for authentication,
// replay and pre-auth rate rejections. Successful authentication emits no
// event here; the processor records the request's authorization and
// submission events. A nil hook restores the silent behavior.
func (a *Authenticator) SetAuditHook(hook AuditHook) {
	if a == nil {
		return
	}
	a.auditMu.Lock()
	a.audit = hook
	a.auditMu.Unlock()
}

func (a *Authenticator) currentAuditHook() AuditHook {
	if a == nil {
		return nil
	}
	a.auditMu.RLock()
	defer a.auditMu.RUnlock()
	return a.audit
}

// SetMetrics attaches shared counters used when aggregated audit writes fail.
func (a *Authenticator) SetMetrics(m *Metrics) {
	if a == nil {
		return
	}
	a.metricsMu.Lock()
	a.metrics = m
	a.metricsMu.Unlock()
}

func (a *Authenticator) currentMetrics() *Metrics {
	if a == nil {
		return nil
	}
	a.metricsMu.RLock()
	defer a.metricsMu.RUnlock()
	return a.metrics
}

// FlushAudit drains aggregated rejection audit events using ctx. Request paths
// never call it; it exists for orderly shutdown and deterministic diagnostics.
func (a *Authenticator) FlushAudit(ctx context.Context) error {
	if a == nil || a.auditAgg == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return a.auditAgg.Flush(ctx)
}

func (a *Authenticator) emitAuthenticationFailure(r *http.Request, err error) {
	hook := a.currentAuditHook()
	if hook == nil {
		return
	}
	apiErr := APIErrorFrom(err)
	if apiErr == nil {
		return
	}
	event := AuditEvent{
		Side: "gateway", Event: AuditEventRequestDecision, GatewayID: a.gateway,
		GatewayRequestID: "gw-" + ids.Random(16), Decision: auditDecisionForError(apiErr.Code),
		Outcome: "refused", HTTPStatus: apiErr.Status, ErrorCode: apiErr.Code, Reason: apiErr.Reason,
		ConfigRevision: a.configRevision, EventTime: timestampNow(a.now()),
	}
	if r != nil {
		if source, trusted, perr := a.policy.CheckRequest(r); perr == nil {
			event.SourceAddress = source.String()
			event.TrustedProxy = trusted
		} else if peer, peerTrusted := a.policy.PeerAttribution(r); peer.IsValid() {
			event.SourceAddress = peer.String()
			event.TrustedProxy = peerTrusted
		}
		event.Method = r.Method
		if r.URL != nil && (r.URL.Path == GatewayRPCPath || r.URL.Path == GatewayCardPath) {
			event.Route = r.URL.Path
			if r.URL.Path == GatewayRPCPath {
				event.Operation = GatewayOperationSend
			}
		}
	}
	if a.auditAgg != nil {
		a.auditAgg.Record(event)
	}
}

// RecordPreAuthRejection routes a pre-authentication refusal (transport,
// request contract, or preflight/card admission) through the same bounded
// aggregation used for authentication failures. The caller resolves the peer
// attribution independently of whether the transport policy accepted the
// request.
func (a *Authenticator) RecordPreAuthRejection(r *http.Request, source netip.Addr, trusted bool, route string, apiErr *APIError) {
	if a == nil || apiErr == nil || a.currentAuditHook() == nil {
		return
	}
	apiErr = canonicalAPIError(apiErr)
	event := AuditEvent{
		Side: "gateway", Event: AuditEventRequestDecision, GatewayID: a.gateway,
		GatewayRequestID: "gw-" + ids.Random(16), Decision: auditDecisionForError(apiErr.Code),
		Outcome: "refused", HTTPStatus: apiErr.Status, ErrorCode: apiErr.Code, Reason: apiErr.Reason,
		ConfigRevision: a.configRevision, TrustedProxy: trusted, EventTime: timestampNow(a.now()),
	}
	if source.IsValid() {
		event.SourceAddress = source.String()
	}
	if r != nil {
		event.Method = r.Method
		if route != "" {
			event.Route = route
			if route == GatewayRPCPath {
				event.Operation = GatewayOperationSend
			}
		}
	}
	if a.auditAgg != nil {
		a.auditAgg.Record(event)
	}
}

type AuthenticatedRequest struct {
	Caller        Caller
	ClientIP      netip.Addr
	TrustedProxy  bool
	ReplayOutcome string
	Body          []byte
}

type evidence struct {
	key, stamp, nonce string
	signedAt          time.Time
	signature         []byte
}

func validNonce(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func requestEvidence(r *http.Request) (evidence, bool) {
	var e evidence
	if r.Method != http.MethodPost || r.URL == nil || r.URL.Path != "/rpc" || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
		r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.Opaque != "" || (r.RequestURI != "" && r.RequestURI != "/rpc") ||
		len(r.Trailer) != 0 || len(r.TransferEncoding) > 1 || (len(r.TransferEncoding) == 1 && r.TransferEncoding[0] != "chunked") {
		return e, false
	}
	var contentType string
	// TransportPolicy has already rejected case-variant duplicate names.
	for name, values := range r.Header {
		field := strings.ToLower(name)
		if field == "accept" {
			if len(values) == 0 {
				return e, false
			}
			for _, value := range values {
				if value == "" {
					return e, false
				}
			}
			if !acceptPermitsJSON(strings.Join(values, ",")) {
				return e, false
			}
			continue
		}
		if !strings.HasPrefix(field, "x-a2a-gateway-") && field != "content-type" && field != "content-encoding" &&
			field != "authorization" && field != "proxy-authorization" && field != "trailer" {
			continue
		}
		if len(values) != 1 || values[0] == "" {
			return e, false
		}
		value := values[0]
		switch field {
		case strings.ToLower(HeaderKey):
			e.key = value
		case strings.ToLower(HeaderTimestamp):
			e.stamp = value
		case strings.ToLower(HeaderNonce):
			e.nonce = value
		case strings.ToLower(HeaderSignature):
			e.signature = decodeBase64(value, ed25519.SignatureSize)
		case "content-encoding":
			if value != "identity" {
				return e, false
			}
		case "content-type":
			contentType = value
		default:
			return e, false
		}
	}
	var ok bool
	e.signedAt, ok = timestamp(e.stamp)
	return e, ok && validGatewayID(e.key) && validNonce(e.nonce) && e.signature != nil && contentType == "application/json"
}

// acceptPermitsJSON reports whether an Accept field value allows a JSON
// response. The most specific matching media range determines acceptability,
// so an explicit application/json;q=0 is not overridden by */*. Malformed
// ranges and unknown constraints fail closed.
func acceptPermitsJSON(header string) bool {
	if header == "" {
		return false
	}
	bestSpecificity := 0
	bestQuality := 0.0
	for _, raw := range strings.Split(header, ",") {
		mediaRange, quality, ok := parseAcceptRange(raw)
		if !ok {
			return false
		}
		specificity := 0
		switch mediaRange {
		case "*/*":
			specificity = 1
		case "application/*":
			specificity = 2
		case "application/json":
			specificity = 3
		}
		if specificity == 0 {
			continue
		}
		if specificity > bestSpecificity {
			bestSpecificity, bestQuality = specificity, quality
		} else if specificity == bestSpecificity && quality > bestQuality {
			bestQuality = quality
		}
	}
	return bestSpecificity > 0 && bestQuality > 0
}

func parseAcceptRange(raw string) (string, float64, bool) {
	raw = strings.Trim(raw, " \t")
	if raw == "" {
		return "", 0, false
	}
	parts := strings.Split(raw, ";")
	media := strings.ToLower(strings.Trim(parts[0], " \t"))
	slash := strings.IndexByte(media, '/')
	if slash <= 0 || slash == len(media)-1 || strings.IndexByte(media[slash+1:], '/') >= 0 {
		return "", 0, false
	}
	typ, sub := media[:slash], media[slash+1:]
	if !acceptToken(typ) || !acceptToken(sub) || (typ == "*" && sub != "*") {
		return "", 0, false
	}
	quality := 1.0
	seenQuality := false
	matchesJSON := media == "*/*" || media == "application/*" || media == "application/json"
	for _, param := range parts[1:] {
		param = strings.Trim(param, " \t")
		name, value, ok := strings.Cut(param, "=")
		if !ok {
			return "", 0, false
		}
		name = strings.ToLower(strings.Trim(name, " \t"))
		value = strings.ToLower(strings.Trim(value, " \t"))
		if !acceptToken(name) || !acceptToken(value) {
			return "", 0, false
		}
		switch name {
		case "q":
			if seenQuality {
				return "", 0, false
			}
			parsed, ok := parseQValue(value)
			if !ok {
				return "", 0, false
			}
			quality, seenQuality = parsed, true
		case "charset":
			if matchesJSON && value != "utf-8" {
				return "", 0, false
			}
		default:
			if matchesJSON {
				return "", 0, false
			}
		}
	}
	return typ + "/" + sub, quality, true
}

func acceptToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func parseQValue(s string) (float64, bool) {
	if s == "0" || s == "1" {
		return float64(s[0] - '0'), true
	}
	if len(s) < 3 || len(s) > 5 || (s[0] != '0' && s[0] != '1') || s[1] != '.' {
		return 0, false
	}
	digits := s[2:]
	if len(digits) == 0 || len(digits) > 3 {
		return 0, false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' || (s[0] == '1' && digits[i] != '0') {
			return 0, false
		}
	}
	value, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func (e evidence) input(method, path, gateway string, body []byte) []byte {
	digest := sha256.Sum256(body)
	return []byte(strings.Join([]string{"a2a-gateway-auth-v1", strings.ToUpper(method), path, gateway, e.key, e.stamp, e.nonce,
		"sha256:" + hex.EncodeToString(digest[:])}, "\n"))
}

func (a *Authenticator) current(e evidence, now time.Time) bool {
	delta := now.Sub(e.signedAt)
	return delta >= -a.skew && delta <= a.skew
}

// Authenticate consumes the bounded raw body. Only the returned bytes may
// proceed to parsing. Authentication confers no authorization to submit.
func (a *Authenticator) Authenticate(r *http.Request) (*AuthenticatedRequest, error) {
	return a.authenticate(r, nil)
}

// AuthenticateWithAdmission applies the cheap pre-authentication per-source
// rate and burst budget after the transport policy resolves the source and
// before the body is read. A nil admission controller behaves like
// Authenticate. The final listener calls this method without opening any
// listener in this package.
func (a *Authenticator) AuthenticateWithAdmission(r *http.Request, admission *AdmissionController) (*AuthenticatedRequest, error) {
	return a.authenticate(r, admission)
}

// AuthenticateAdmitted is an alias for AuthenticateWithAdmission.
func (a *Authenticator) AuthenticateAdmitted(r *http.Request, admission *AdmissionController) (*AuthenticatedRequest, error) {
	return a.authenticate(r, admission)
}

func (a *Authenticator) authenticate(r *http.Request, admission *AdmissionController) (*AuthenticatedRequest, error) {
	req, err := a.authenticateInner(r, admission)
	if err != nil {
		a.emitAuthenticationFailure(r, err)
	}
	return req, err
}

func (a *Authenticator) authenticateInner(r *http.Request, admission *AdmissionController) (*AuthenticatedRequest, error) {
	a.life.RLock()
	defer a.life.RUnlock()
	if a.closed {
		return nil, ErrReplayUnavailable
	}
	source, trustedProxy, err := a.policy.CheckRequest(r)
	if err != nil {
		return nil, err
	}
	if admission != nil {
		if apiErr := admission.AdmitUnauthenticatedAddr(source); apiErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrRateLimited, apiErr)
		}
	}
	e, ok := requestEvidence(r)
	if !ok || !a.current(e, a.now()) || r.Body == nil || r.ContentLength < -1 {
		return nil, ErrUnauthorized
	}
	if r.ContentLength > a.maxBody {
		return nil, ErrBodyTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, a.maxBody+1))
	if int64(len(body)) > a.maxBody {
		return nil, ErrBodyTooLarge
	}
	if err != nil || len(r.Trailer) != 0 || len(body) == 0 || (r.ContentLength >= 0 && int64(len(body)) != r.ContentLength) {
		return nil, ErrUnauthorized
	}
	now := a.now()
	key, err := a.Registry.lookup(e.key, now)
	if err != nil {
		return nil, err
	}
	if !a.current(e, now) || !ed25519.Verify(key.public, e.input(r.Method, r.URL.Path, a.gateway, body), e.signature) {
		return nil, ErrUnauthorized
	}
	if err := a.replay.Reserve(r.Context(), a.gateway, e.key, e.nonce); err != nil {
		return nil, err
	}
	// A reload or expiry during verification or disk I/O must not admit a
	// request under obsolete policy. An uncertain admission spends the nonce.
	now = a.now()
	latest, err := a.Registry.lookup(e.key, now)
	if err != nil {
		return nil, err
	}
	if !a.current(e, now) || latest.caller.Revision != key.caller.Revision || r.Context().Err() != nil {
		return nil, ErrUnauthorized
	}
	caller := key.caller
	caller.AllowedDestinations = slices.Clone(caller.AllowedDestinations)
	if caller.DefaultDestination != nil {
		d := *caller.DefaultDestination
		caller.DefaultDestination = &d
	}
	return &AuthenticatedRequest{Caller: caller, ClientIP: source, TrustedProxy: trustedProxy, ReplayOutcome: "reserved", Body: body}, nil
}

// Close releases the authenticator's lifecycle resources. The registry and
// replay store share one pinned data-root descriptor, which is closed only
// after both users have stopped.
func (a *Authenticator) Close() error {
	if a == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditAdminTimeout)
	defer cancel()
	if !lockRWMutexContext(&a.life, ctx) {
		return errLifecycleCloseTimeout
	}
	defer a.life.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	var err error
	if a.auditAgg != nil {
		a.auditAgg.Close()
	}
	if a.replay != nil {
		err = errors.Join(err, a.replay.Close())
	}
	if a.Registry != nil {
		err = errors.Join(err, a.Registry.Close())
	}
	if a.pinned != nil {
		err = errors.Join(err, a.pinned.Close())
	}
	return err
}
