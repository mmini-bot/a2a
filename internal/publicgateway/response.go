package publicgateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
)

const gatewayResponseContentType = "application/json; charset=utf-8"

// SuccessResult is the bounded success payload accepted by the response
// writer. It contains only the native message identifier, canonical
// destination and bounded validated identifiers; message text, metadata and
// native state detail are never echoed.
type SuccessResult struct {
	NativeMessageID string
	Destination     string
	ContextID       string
	MessageID       string
}

// ResponseWriteOutcome reports the bounded write that actually happened.
type ResponseWriteOutcome struct {
	Status   int
	Bytes    int
	Code     string
	Overflow bool
	Refused  bool
}

type rpcSuccessResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      JSONID        `json:"id"`
	Result  rpcTaskResult `json:"result"`
}

type rpcTaskResult struct {
	Task rpcTask `json:"task"`
}

type rpcTask struct {
	ID        string    `json:"id"`
	ContextID string    `json:"contextId,omitempty"`
	Status    rpcStatus `json:"status"`
	Metadata  rpcMeta   `json:"metadata"`
}

type rpcStatus struct {
	State string `json:"state"`
}

type rpcMeta struct {
	NativeMessageID string `json:"native_message_id"`
	Destination     string `json:"destination"`
	MessageID       string `json:"message_id,omitempty"`
}

type rpcErrorResponse struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      *JSONID        `json:"id"`
	Error   rpcErrorObject `json:"error"`
}

type rpcErrorObject struct {
	Code    int          `json:"code"`
	Message string       `json:"message"`
	Data    rpcErrorData `json:"data"`
}

type rpcErrorData struct {
	Code string `json:"code"`
}

// ResponseWriter builds each response in a bounded buffer before writing it
// with an exact Content-Length. There is no streaming or chunked response.
// Oversized or invalid success construction becomes a bounded safe error and
// emits an audit event through the configured hook.
type ResponseWriter struct {
	limits         config.PublicGatewayLimitsConfig
	maxBytes       int
	gatewayID      string
	configRevision uint64
	audit          AuditHook
	now            func() time.Time
}

func NewResponseWriter(cfg config.PublicGatewayConfig, audit AuditHook) (*ResponseWriter, error) {
	if cfg.ParseError() != nil || !validGatewayID(cfg.GatewayID) || audit == nil {
		return nil, errors.New("public gateway response writer configuration is invalid")
	}
	limits := effectiveLimits(cfg.Limits)
	return &ResponseWriter{
		limits:         limits,
		maxBytes:       limits.MaxResponseBytes,
		gatewayID:      cfg.GatewayID,
		configRevision: ConfigRevision(cfg),
		audit:          audit,
		now:            time.Now,
	}, nil
}

func (w *ResponseWriter) emitRefusal(ctx context.Context, reason, code string) {
	if w.audit == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	_ = EmitAuditSafely(ctx, w.audit, AuditEvent{
		Side:           "gateway",
		Event:          AuditEventResponseRefused,
		EventTime:      timestampNow(now),
		EventID:        ids.UUIDv7(),
		GatewayID:      w.gatewayID,
		ConfigRevision: w.configRevision,
		Decision:       AuditDecisionRejected,
		Outcome:        "refused",
		ErrorCode:      code,
		Reason:         reason,
	})
}

func validateSuccessResult(res SuccessResult, maxContext int) bool {
	if !validBoundedASCII(res.NativeMessageID, 128) {
		return false
	}
	destination, ok := ParseDestination(res.Destination)
	if !ok || destination.String() != res.Destination {
		return false
	}
	if res.ContextID != "" {
		if maxContext > MaxContextIDBytes {
			maxContext = MaxContextIDBytes
		}
		if !validBoundedASCII(res.ContextID, maxContext) {
			return false
		}
	}
	if res.MessageID != "" && !validMessageID(res.MessageID) {
		return false
	}
	return true
}

func marshalSuccess(id JSONID, res SuccessResult) ([]byte, error) {
	return json.Marshal(rpcSuccessResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: rpcTaskResult{Task: rpcTask{
			ID:        res.NativeMessageID,
			ContextID: res.ContextID,
			Status:    rpcStatus{State: "submitted"},
			Metadata: rpcMeta{
				NativeMessageID: res.NativeMessageID,
				Destination:     res.Destination,
				MessageID:       res.MessageID,
			},
		}},
	})
}

func marshalError(id *JSONID, apiErr *APIError) ([]byte, error) {
	canonical := canonicalAPIError(apiErr)
	return json.Marshal(rpcErrorResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: rpcErrorObject{
			Code:    canonical.JSONRPCCode,
			Message: canonical.Message,
			Data:    rpcErrorData{Code: canonical.Code},
		},
	})
}

func (w *ResponseWriter) writeBoundedBody(rw http.ResponseWriter, status int, body []byte) int {
	if rw == nil {
		return 0
	}
	rw.Header().Set("Content-Type", gatewayResponseContentType)
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.Header().Set("Content-Length", strconv.Itoa(len(body)))
	rw.WriteHeader(status)
	if len(body) > 0 {
		_, _ = rw.Write(body)
	}
	return len(body)
}

func (w *ResponseWriter) writeErrorResponse(ctx context.Context, rw http.ResponseWriter, id *JSONID, apiErr *APIError, overflow bool) ResponseWriteOutcome {
	canonical := canonicalAPIError(apiErr)
	if canonical.RetryAfterSeconds > 0 && rw != nil {
		rw.Header().Set("Retry-After", strconv.Itoa(canonical.RetryAfterSeconds))
	}
	body, err := marshalError(id, canonical)
	if err != nil || len(body) > w.maxBytes {
		// Drop the id first so the bounded error has the best chance to fit.
		body, err = marshalError(nil, canonical)
		if err != nil || len(body) > w.maxBytes {
			// The configured bound is smaller than even the minimal fixed
			// error. Always write the canonical status and bounded headers
			// with no body rather than leaving the handler to imply 200.
			status := canonical.Status
			if status == 0 {
				status = http.StatusServiceUnavailable
			}
			w.writeBoundedBody(rw, status, nil)
			out := ResponseWriteOutcome{Status: status, Bytes: 0, Code: canonical.Code, Overflow: overflow, Refused: true}
			w.emitRefusal(ctx, "response_bound", "response_too_large")
			return out
		}
	}
	written := w.writeBoundedBody(rw, canonical.Status, body)
	return ResponseWriteOutcome{
		Status:   canonical.Status,
		Bytes:    written,
		Code:     canonical.Code,
		Overflow: overflow,
	}
}

// WriteError writes one canonical sanitized JSON-RPC error response.
func (w *ResponseWriter) WriteError(ctx context.Context, rw http.ResponseWriter, id *JSONID, apiErr *APIError) ResponseWriteOutcome {
	if w == nil || w.maxBytes <= 0 {
		return ResponseWriteOutcome{Status: http.StatusServiceUnavailable, Code: ErrorCodeUnavailable, Refused: true}
	}
	if id != nil && !id.valid() {
		id = nil
	}
	return w.writeErrorResponse(ctx, rw, id, apiErr, false)
}

// WriteSuccess validates the success result fields and writes one bounded
// success response. If the encoded success would exceed max_response_bytes or
// the result fields are invalid, it writes a bounded safe error instead and
// records a refusal audit event.
func (w *ResponseWriter) WriteSuccess(ctx context.Context, rw http.ResponseWriter, id JSONID, res SuccessResult) ResponseWriteOutcome {
	if w == nil || w.maxBytes <= 0 {
		return ResponseWriteOutcome{Status: http.StatusServiceUnavailable, Code: ErrorCodeUnavailable, Refused: true}
	}
	if !id.valid() || !validateSuccessResult(res, w.limits.MaxContextIDBytes) {
		w.emitRefusal(ctx, "invalid_response", ErrorCodeUnavailable)
		return w.writeErrorResponse(ctx, rw, nil, errUnavailable("invalid_response"), false)
	}
	body, err := marshalSuccess(id, res)
	if err != nil || len(body) > w.maxBytes {
		w.emitRefusal(ctx, "response_too_large", ErrorCodeResponseTooLarge)
		return w.writeErrorResponse(ctx, rw, nil, errResponseTooLarge("response_too_large"), true)
	}
	written := w.writeBoundedBody(rw, http.StatusOK, body)
	return ResponseWriteOutcome{Status: http.StatusOK, Bytes: written, Code: ""}
}
