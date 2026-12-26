package publicgateway

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
)

// ProcessResult summarizes the sanitized outcome of one authenticated request
// for tests and metrics. It contains no payload, credential or native error
// text.
type ProcessResult struct {
	Status           int
	Success          bool
	ErrorCode        string
	Reason           string
	NativeMessageID  string
	GatewayRequestID string
}

// Processor is the transport-independent slice 4.2c request core for an
// already authenticated message/send request: strict parse, authorization,
// pre-submission audit decision, narrow submission and bounded response. It
// opens no listener and implements no management, mailbox or read route.
type Processor struct {
	cfg         config.PublicGatewayConfig
	limits      config.PublicGatewayLimitsConfig
	authorizer  *Authorizer
	submitter   *SubmissionCapability
	audit       AuditHook
	responses   *ResponseWriter
	nextRequest func() string
}

func NewProcessor(cfg config.PublicGatewayConfig, authorizer *Authorizer, submitter *SubmissionCapability, audit AuditHook) (*Processor, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) ||
		authorizer == nil || submitter == nil || audit == nil {
		return nil, errors.New("public gateway processor configuration is invalid")
	}
	responses, err := NewResponseWriter(cfg, audit)
	if err != nil {
		return nil, err
	}
	return &Processor{
		cfg:         cfg,
		limits:      effectiveLimits(cfg.Limits),
		authorizer:  authorizer,
		submitter:   submitter,
		audit:       audit,
		responses:   responses,
		nextRequest: func() string { return "gw-" + ids.Random(16) },
	}, nil
}

func (p *Processor) failure(ctx context.Context, rw http.ResponseWriter, id *JSONID, base AuditEvent, apiErr *APIError) ProcessResult {
	apiErr = canonicalAPIError(apiErr)
	event := base
	event.Event = AuditEventRequestDecision
	event.Decision = auditDecisionForError(apiErr.Code)
	event.HTTPStatus = apiErr.Status
	event.ErrorCode = apiErr.Code
	event.Reason = apiErr.Reason
	_ = p.audit.Emit(ctx, event)
	outcome := p.responses.WriteError(ctx, rw, id, apiErr)
	return ProcessResult{
		Status:           outcome.Status,
		ErrorCode:        outcome.Code,
		Reason:           apiErr.Reason,
		GatewayRequestID: event.GatewayRequestID,
	}
}

// Handle processes one authenticated request body and writes one bounded
// response. Authentication and replay admission have already happened in the
// Authenticator. Parse, authorization, audit and submission-cancellation
// failures never call the submission sink.
func (p *Processor) Handle(ctx context.Context, rw http.ResponseWriter, auth *AuthenticatedRequest) ProcessResult {
	if p == nil {
		return ProcessResult{Status: http.StatusServiceUnavailable, ErrorCode: ErrorCodeUnavailable, Reason: "internal"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := time.Duration(p.limits.HandlerTimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	requestID := p.nextRequest()
	base := AuditEvent{
		Side:                "gateway",
		GatewayID:           p.cfg.GatewayID,
		GatewayRequestID:    requestID,
		Method:              http.MethodPost,
		Route:               GatewayRPCPath,
		Operation:           GatewayOperationSend,
		CallerAuthenticated: auth != nil,
	}
	if auth == nil {
		return p.failure(ctx, rw, nil, base, errUnauthorized("unauthenticated"))
	}
	if auth.ClientIP.IsValid() {
		base.SourceAddress = auth.ClientIP.String()
	}
	if validCallerPrincipal(auth.Caller.Principal) {
		base.CallerPrincipal = auth.Caller.Principal
	}
	if validGatewayID(auth.Caller.KeyID) {
		base.CallerKeyID = auth.Caller.KeyID
	}
	if ctx.Err() != nil {
		return p.failure(ctx, rw, nil, base, errUnavailable("request_cancelled"))
	}
	parsed, apiErr := ParseSendRequest(auth.Body, p.limits)
	if apiErr != nil {
		return p.failure(ctx, rw, nil, base, apiErr)
	}
	base.JSONRPCIDDigest = jsonRPCIDDigest(parsed.ID)
	base.PayloadBytes = len(parsed.Text)
	decision, apiErr := p.authorizer.Authorize(ctx, auth.Caller, parsed)
	if apiErr != nil {
		return p.failure(ctx, rw, &parsed.ID, base, apiErr)
	}
	accepted := base
	accepted.CallerPrincipal = decision.CallerPrincipal
	accepted.CallerKeyID = decision.CallerKeyID
	accepted.DestinationNode = decision.Destination.Node
	accepted.DestinationAgent = decision.Destination.Agent
	accepted.Kind = decision.Kind
	accepted.ContentType = decision.ContentType
	accepted.PayloadBytes = decision.PayloadBytes
	accepted.Deadline = decision.Deadline.UTC().Format(timestampLayout)
	accepted.RegistryRevision = decision.RegistryRevision
	accepted.Rule = decision.Rule
	if decision.MessageID != "" {
		accepted.IdempotencyOutcome = "derived"
	} else {
		accepted.IdempotencyOutcome = "per_request"
	}
	accepted.Event = AuditEventAuthorizationDecision
	accepted.Decision = AuditDecisionAuthorized
	accepted.HTTPStatus = http.StatusOK
	if err := p.audit.Emit(ctx, accepted); err != nil {
		apiErr = errUnavailable("audit_unavailable")
		outcome := p.responses.WriteError(ctx, rw, &parsed.ID, apiErr)
		return ProcessResult{
			Status:           outcome.Status,
			ErrorCode:        outcome.Code,
			Reason:           apiErr.Reason,
			GatewayRequestID: requestID,
		}
	}
	result, apiErr := p.submitter.Submit(ctx, decision)
	if apiErr != nil {
		event := accepted
		event.Event = AuditEventSubmissionOutcome
		event.Decision = auditDecisionForError(apiErr.Code)
		event.HTTPStatus = apiErr.Status
		event.ErrorCode = apiErr.Code
		event.Reason = apiErr.Reason
		event.NativeMessageID = ""
		_ = p.audit.Emit(ctx, event)
		outcome := p.responses.WriteError(ctx, rw, &parsed.ID, apiErr)
		return ProcessResult{
			Status:           outcome.Status,
			ErrorCode:        outcome.Code,
			Reason:           apiErr.Reason,
			GatewayRequestID: requestID,
		}
	}
	event := accepted
	event.Event = AuditEventSubmissionOutcome
	event.Decision = AuditDecisionAccepted
	event.HTTPStatus = http.StatusOK
	event.NativeMessageID = result.NativeMessageID
	_ = p.audit.Emit(ctx, event)

	success := SuccessResult{
		NativeMessageID: result.NativeMessageID,
		Destination:     decision.Destination.String(),
		ContextID:       decision.ContextID,
		MessageID:       decision.MessageID,
	}
	outcome := p.responses.WriteSuccess(ctx, rw, parsed.ID, success)
	if outcome.Status != http.StatusOK || outcome.Code != "" || outcome.Overflow || outcome.Refused {
		return ProcessResult{
			Status:           outcome.Status,
			ErrorCode:        outcome.Code,
			Reason:           "response_refused",
			NativeMessageID:  result.NativeMessageID,
			GatewayRequestID: requestID,
		}
	}
	return ProcessResult{
		Status:           outcome.Status,
		Success:          true,
		NativeMessageID:  result.NativeMessageID,
		GatewayRequestID: requestID,
	}
}
