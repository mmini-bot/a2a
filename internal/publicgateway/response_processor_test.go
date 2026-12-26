package publicgateway

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

type recordingAudit struct {
	mu     sync.Mutex
	events []AuditEvent
	fail   func(AuditEvent) error
}

func (a *recordingAudit) Emit(_ context.Context, event AuditEvent) error {
	if a.fail != nil {
		if err := a.fail(event); err != nil {
			return err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
	return nil
}

func (a *recordingAudit) snapshot() []AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AuditEvent(nil), a.events...)
}

func newResponseWriterForTest(t *testing.T, cfg config.PublicGatewayConfig, audit AuditHook) *ResponseWriter {
	t.Helper()
	w, err := NewResponseWriter(cfg, audit)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestResponseWriterSuccessBounded(t *testing.T) {
	f := newFixture(t)
	audit := &recordingAudit{}
	w := newResponseWriterForTest(t, f.cfg, audit)
	id := JSONID{IsString: true, String: "req-1"}
	res := SuccessResult{
		NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab",
		Destination:     "peer-a/worker",
		ContextID:       "ctx-1",
		MessageID:       "11111111-1111-4111-8111-111111111111",
	}
	rec := httptest.NewRecorder()
	outcome := w.WriteSuccess(context.Background(), rec, id, res)
	if outcome.Status != 200 || outcome.Code != "" || outcome.Bytes != rec.Body.Len() || outcome.Bytes > f.cfg.Limits.MaxResponseBytes {
		t.Fatalf("outcome = %+v, body=%d", outcome, rec.Body.Len())
	}
	if rec.Code != 200 || rec.Header().Get("Content-Type") != gatewayResponseContentType ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("Content-Length") != jsonInt(rec.Body.Len()) {
		t.Fatalf("headers = %v, status=%d", rec.Header(), rec.Code)
	}
	var decoded rpcSuccessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if decoded.JSONRPC != "2.0" || !decoded.ID.IsString || decoded.ID.String != "req-1" {
		t.Fatalf("envelope = %+v", decoded)
	}
	task := decoded.Result.Task
	if task.ID != res.NativeMessageID || task.ContextID != res.ContextID || task.Status.State != "submitted" ||
		task.Metadata.NativeMessageID != res.NativeMessageID || task.Metadata.Destination != res.Destination ||
		task.Metadata.MessageID != res.MessageID {
		t.Fatalf("task = %+v", task)
	}
	if len(audit.snapshot()) != 0 {
		t.Fatalf("success wrote unexpected audit events: %+v", audit.snapshot())
	}
	// Numeric id echoes as a number.
	rec2 := httptest.NewRecorder()
	outcome2 := w.WriteSuccess(context.Background(), rec2, JSONID{Int: 42}, SuccessResult{NativeMessageID: res.NativeMessageID, Destination: "peer-a"})
	if outcome2.Status != 200 {
		t.Fatalf("numeric id outcome = %+v", outcome2)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec2.Body.Bytes(), &raw); err != nil || string(raw["id"]) != "42" {
		t.Fatalf("numeric id echo = %s, %v", raw["id"], err)
	}
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestResponseWriterErrorsCanonicalAndBounded(t *testing.T) {
	f := newFixture(t)
	audit := &recordingAudit{}
	w := newResponseWriterForTest(t, f.cfg, audit)
	const secret = "SECRET-ERROR-DETAIL"
	// Even a caller-constructed APIError with arbitrary text is canonicalized.
	rawErr := &APIError{Status: 418, Code: ErrorCodeForbidden, Message: secret, Reason: "destination_denied"}
	id := JSONID{IsString: true, String: "req-1"}
	rec := httptest.NewRecorder()
	outcome := w.WriteError(context.Background(), rec, &id, rawErr)
	if outcome.Status != 403 || outcome.Code != ErrorCodeForbidden || rec.Code != 403 {
		t.Fatalf("outcome = %+v status=%d", outcome, rec.Code)
	}
	if strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "destination_denied") {
		t.Fatalf("error leaked internal text: %s", rec.Body.String())
	}
	var decoded rpcErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ID == nil || decoded.ID.String != "req-1" || decoded.Error.Message != "forbidden" ||
		decoded.Error.Data.Code != ErrorCodeForbidden || decoded.Error.Code != apiErrorSpecs[ErrorCodeForbidden].jsonrpc {
		t.Fatalf("decoded error = %+v", decoded)
	}
	// Unknown category maps to the fixed unavailable response.
	rec2 := httptest.NewRecorder()
	outcome = w.WriteError(context.Background(), rec2, nil, &APIError{Code: "made_up", Message: secret})
	if outcome.Status != 503 || outcome.Code != ErrorCodeUnavailable || strings.Contains(rec2.Body.String(), secret) {
		t.Fatalf("unknown category = %+v %s", outcome, rec2.Body.String())
	}
	// Invalid id is not echoed.
	badID := JSONID{IsString: true, String: secret + " with space"}
	rec3 := httptest.NewRecorder()
	if outcome := w.WriteError(context.Background(), rec3, &badID, errForbidden("x")); outcome.Status != 403 || strings.Contains(rec3.Body.String(), secret) {
		t.Fatalf("invalid id leaked: %+v %s", outcome, rec3.Body.String())
	}
	// Rate limit Retry-After is bounded.
	rec4 := httptest.NewRecorder()
	outcome = w.WriteError(context.Background(), rec4, nil, errRateLimited("rate", 5000))
	if outcome.Status != 429 || rec4.Header().Get("Retry-After") != "3600" {
		t.Fatalf("retry after = %+v %q", outcome, rec4.Header().Get("Retry-After"))
	}
}

func TestResponseWriterOverflowFallbackAudit(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.MaxResponseBytes = 220
	audit := &recordingAudit{}
	w := newResponseWriterForTest(t, f.cfg, audit)
	longNode := strings.Repeat("n", 63)
	longAgent := strings.Repeat("a", 64)
	res := SuccessResult{
		NativeMessageID: strings.Repeat("x", 128),
		Destination:     longNode + "/" + longAgent,
		ContextID:       strings.Repeat("c", 64),
		MessageID:       "11111111-1111-4111-8111-111111111111",
	}
	rec := httptest.NewRecorder()
	outcome := w.WriteSuccess(context.Background(), rec, JSONID{IsString: true, String: "req-1"}, res)
	if !outcome.Overflow || outcome.Status != 413 || outcome.Code != ErrorCodeResponseTooLarge || rec.Code != 413 {
		t.Fatalf("overflow outcome = %+v status=%d", outcome, rec.Code)
	}
	if outcome.Bytes > 220 || rec.Body.Len() > 220 || rec.Body.Len() != outcome.Bytes {
		t.Fatalf("overflow response not bounded: bytes=%d body=%d", outcome.Bytes, rec.Body.Len())
	}
	var decoded rpcErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("overflow body not safe JSON: %v (%s)", err, rec.Body.String())
	}
	if decoded.ID != nil || decoded.Error.Data.Code != ErrorCodeResponseTooLarge {
		t.Fatalf("overflow error envelope = %+v", decoded)
	}
	events := audit.snapshot()
	if len(events) == 0 {
		t.Fatal("overflow did not emit audit event")
	}
	found := false
	for _, ev := range events {
		if ev.Event == AuditEventResponseRefused && ev.ErrorCode == ErrorCodeResponseTooLarge && ev.Reason == "response_too_large" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing response overflow audit event: %+v", events)
	}
	// A bound smaller than even the minimal safe error writes no body.
	f.cfg.Limits.MaxResponseBytes = 1
	audit2 := &recordingAudit{}
	w2 := newResponseWriterForTest(t, f.cfg, audit2)
	rec2 := httptest.NewRecorder()
	outcome2 := w2.WriteSuccess(context.Background(), rec2, JSONID{Int: 1}, res)
	if !outcome2.Overflow || outcome2.Bytes != 0 || rec2.Body.Len() != 0 || outcome2.Status != 413 || rec2.Code != 413 {
		t.Fatalf("tiny bound outcome = %+v status=%d body=%d", outcome2, rec2.Code, rec2.Body.Len())
	}
	if rec2.Header().Get("Content-Type") != gatewayResponseContentType ||
		rec2.Header().Get("Content-Length") != "0" ||
		rec2.Header().Get("Cache-Control") != "no-store" ||
		rec2.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("tiny bound headers = %v", rec2.Header())
	}
	if len(audit2.snapshot()) == 0 {
		t.Fatal("tiny bound overflow did not audit")
	}
	// The same bounded status/header write applies to WriteError directly.
	rec3 := httptest.NewRecorder()
	outcome3 := w2.WriteError(context.Background(), rec3, nil, errForbidden("x"))
	if outcome3.Status != 403 || outcome3.Bytes != 0 || rec3.Code != 403 || rec3.Body.Len() != 0 ||
		rec3.Header().Get("Content-Length") != "0" {
		t.Fatalf("tiny bound error outcome = %+v status=%d headers=%v", outcome3, rec3.Code, rec3.Header())
	}
}

func TestResponseWriterInvalidSuccessRefused(t *testing.T) {
	f := newFixture(t)
	audit := &recordingAudit{}
	w := newResponseWriterForTest(t, f.cfg, audit)
	const secret = "INVALID-SECRET-VALUE"
	tests := []SuccessResult{
		{NativeMessageID: secret + " bad", Destination: "peer-a"},
		{NativeMessageID: "msg-1", Destination: "peer-a/operator"},
		{NativeMessageID: "msg-1", Destination: "peer-a", ContextID: "bad context"},
		{NativeMessageID: "msg-1", Destination: "peer-a", MessageID: "not-a-uuid"},
		{NativeMessageID: "msg-1", Destination: secret},
	}
	for i, res := range tests {
		rec := httptest.NewRecorder()
		outcome := w.WriteSuccess(context.Background(), rec, JSONID{Int: int64(i + 1)}, res)
		if outcome.Status == 200 || rec.Code == 200 {
			t.Fatalf("case %d accepted invalid result: %+v", i, outcome)
		}
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("case %d leaked invalid result: %s", i, rec.Body.String())
		}
		if len(rec.Body.Bytes()) > f.cfg.Limits.MaxResponseBytes {
			t.Fatalf("case %d response unbounded", i)
		}
	}
	if len(audit.snapshot()) != len(tests) {
		t.Fatalf("invalid result audit events = %d, want %d", len(audit.snapshot()), len(tests))
	}
}

type processorFixture struct {
	*authzFixture
	identity *GatewayIdentity
	sink     *recordingSink
	audit    *recordingAudit
	cap      *SubmissionCapability
	proc     *Processor
}

func newProcessorFixture(t *testing.T, cfgMut func(*config.PublicGatewayConfig), docMut func(*RegistryFile, map[string]ed25519.PrivateKey)) *processorFixture {
	t.Helper()
	f := newAuthzFixtureCustom(t, cfgMut, docMut)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	audit := &recordingAudit{}
	proc, err := NewProcessor(f.cfg, f.auth, cap, audit)
	if err != nil {
		t.Fatal(err)
	}
	return &processorFixture{authzFixture: f, identity: gid, sink: sink, audit: audit, cap: cap, proc: proc}
}

func (f *processorFixture) authenticated(caller Caller, body string) *AuthenticatedRequest {
	return &AuthenticatedRequest{
		Caller:   caller,
		ClientIP: netip.MustParseAddr("127.0.0.1"),
		Body:     []byte(body),
	}
}

func decodeAuditJSON(t *testing.T, events []AuditEvent) string {
	t.Helper()
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestProcessorAcceptedPathAuditAndNoPayloadLeak(t *testing.T) {
	f := newProcessorFixture(t, nil, nil)
	const payloadSecret = "PAYLOAD-SECRET-TEXT-123"
	body := makeSendJSON(t, "req-accepted", "peer-a/worker", payloadSecret, f.now.Add(30*time.Second).Format(timestampLayout), "11111111-1111-4111-8111-111111111111", "ctx-7")
	rec := httptest.NewRecorder()
	result := f.proc.Handle(context.Background(), rec, f.authenticated(callerFor("k1"), body))
	if !result.Success || result.Status != 200 || rec.Code != 200 || result.NativeMessageID != "01890f5c-1a2b-7c3d-9e4f-0123456789ab" {
		t.Fatalf("accepted result = %+v status=%d body=%s", result, rec.Code, rec.Body.String())
	}
	if result.GatewayRequestID == "" || len(result.GatewayRequestID) > 64 {
		t.Fatalf("request id = %q", result.GatewayRequestID)
	}
	if len(f.sink.calls) != 1 {
		t.Fatalf("sink calls = %d, want 1", len(f.sink.calls))
	}
	sub := f.sink.calls[0]
	if sub.Text != payloadSecret || sub.Destination != (Destination{Node: "peer-a", Agent: "worker"}) ||
		sub.FromAgent() != "gateway" || !sub.Verified() || sub.IdempotencyKey == "" {
		t.Fatalf("submission = %+v", sub)
	}
	if strings.Contains(rec.Body.String(), payloadSecret) {
		t.Fatalf("response echoed payload text: %s", rec.Body.String())
	}
	var decoded rpcSuccessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ID.String != "req-accepted" || decoded.Result.Task.ContextID != "ctx-7" ||
		decoded.Result.Task.Status.State != "submitted" ||
		decoded.Result.Task.Metadata.Destination != "peer-a/worker" ||
		decoded.Result.Task.Metadata.NativeMessageID != result.NativeMessageID {
		t.Fatalf("response = %+v", decoded)
	}
	events := f.audit.snapshot()
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2: %+v", len(events), events)
	}
	if events[0].Event != AuditEventAuthorizationDecision || events[0].Decision != AuditDecisionAuthorized ||
		events[1].Event != AuditEventSubmissionOutcome || events[1].Decision != AuditDecisionAccepted {
		t.Fatalf("audit sequence = %+v", events)
	}
	for _, ev := range events {
		if ev.Side != "gateway" || ev.GatewayID != f.cfg.GatewayID || ev.GatewayRequestID != result.GatewayRequestID ||
			ev.CallerPrincipal != "gateway-caller:c1" || ev.CallerKeyID != "k1" ||
			ev.DestinationNode != "peer-a" || ev.DestinationAgent != "worker" ||
			ev.Kind != GatewayMessageKind || ev.ContentType != GatewayTextContentType ||
			ev.PayloadBytes != len(payloadSecret) || ev.RegistryRevision != 1 ||
			ev.JSONRPCIDDigest == "" || ev.Deadline == "" {
			t.Fatalf("audit missing fields: %+v", ev)
		}
		if !ev.CallerAuthenticated || ev.SourceAddress != "127.0.0.1" {
			t.Fatalf("audit auth/source fields: %+v", ev)
		}
	}
	if events[0].IdempotencyOutcome != "derived" || events[1].NativeMessageID != result.NativeMessageID {
		t.Fatalf("audit idempotency/native id = %+v %+v", events[0], events[1])
	}
	rawAudit := decodeAuditJSON(t, events)
	for _, forbidden := range []string{payloadSecret, "req-accepted", "X-A2A-Gateway", "signature", "token", "nonce", "\"text\"", "\"body\""} {
		if strings.Contains(rawAudit, forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, rawAudit)
		}
	}
}

func TestProcessorRejectionsAreSanitizedAndSideEffectFree(t *testing.T) {
	const secret = "REJECT-SECRET-VALUE-777"
	tests := []struct {
		name     string
		setup    func(t *testing.T) *processorFixture
		auth     func(t *testing.T, f *processorFixture) *AuthenticatedRequest
		ctx      func() context.Context
		status   int
		code     string
		events   int
		noEvents bool
	}{
		{
			name:  "malformed json",
			setup: func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), `{"jsonrpc":"2.0","secret":"`+secret)
			},
			status: 400, code: ErrorCodeInvalidRequest, events: 1,
		},
		{
			name:  "unknown field",
			setup: func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				body := makeSendJSON(t, 1, "peer-a/worker", secret, "", "", "")
				body = strings.Replace(body, `"role":"user"`, `"role":"user","from_agent":"operator"`, 1)
				return f.authenticated(callerFor("k1"), body)
			},
			status: 400, code: ErrorCodeInvalidRequest, events: 1,
		},
		{
			name:  "oversized text",
			setup: func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", strings.Repeat("a", f.cfg.Limits.MaxTextBytes+1), "", "", ""))
			},
			status: 413, code: ErrorCodePayloadTooLarge, events: 1,
		},
		{
			name:  "disallowed destination",
			setup: func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), makeSendJSON(t, 1, "peer-b/worker", secret, "", "", ""))
			},
			status: 403, code: ErrorCodeForbidden, events: 1,
		},
		{
			name:  "unknown roster destination",
			setup: func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), makeSendJSON(t, 1, "ghost-node/worker", secret, "", "", ""))
			},
			status: 403, code: ErrorCodeForbidden, events: 1,
		},
		{
			name: "revoked caller",
			setup: func(t *testing.T) *processorFixture {
				f := newProcessorFixture(t, nil, nil)
				f.doc.Revision++
				f.doc.Callers[0].Enabled = false
				data, err := json.Marshal(f.doc)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fsutil.WriteFileAtomic(filepath.Join(f.dir, f.cfg.Auth.CallerRegistryFile), data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := f.reg.Reload(); err != nil {
					t.Fatal(err)
				}
				return f
			},
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", secret, "", "", ""))
			},
			status: 401, code: ErrorCodeUnauthorized, events: 1,
		},
		{
			name:  "expired deadline",
			setup: func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", secret, f.now.Add(-time.Second).Format(timestampLayout), "", ""))
			},
			status: 400, code: ErrorCodeInvalidRequest, events: 1,
		},
		{
			name:   "nil authenticated request",
			setup:  func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth:   func(*testing.T, *processorFixture) *AuthenticatedRequest { return nil },
			status: 401, code: ErrorCodeUnauthorized, events: 1,
		},
		{
			name:  "canceled context",
			setup: func(t *testing.T) *processorFixture { return newProcessorFixture(t, nil, nil) },
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", secret, "", "", ""))
			},
			ctx: func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			},
			status: 503, code: ErrorCodeUnavailable, events: 1,
		},
		{
			name: "audit pre-submission failure",
			setup: func(t *testing.T) *processorFixture {
				f := newProcessorFixture(t, nil, nil)
				f.audit.fail = func(ev AuditEvent) error {
					if ev.Event == AuditEventAuthorizationDecision {
						return errors.New(secret)
					}
					return nil
				}
				return f
			},
			auth: func(t *testing.T, f *processorFixture) *AuthenticatedRequest {
				return f.authenticated(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", secret, "", "", ""))
			},
			status: 503, code: ErrorCodeUnavailable, events: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.setup(t)
			rec := httptest.NewRecorder()
			ctx := context.Background()
			if tc.ctx != nil {
				ctx = tc.ctx()
			}
			result := f.proc.Handle(ctx, rec, tc.auth(t, f))
			if result.Success || result.Status != tc.status || result.ErrorCode != tc.code || rec.Code != tc.status {
				t.Fatalf("result = %+v, recorder status=%d body=%s", result, rec.Code, rec.Body.String())
			}
			if len(f.sink.calls) != 0 {
				t.Fatalf("sink called %d times on rejected request", len(f.sink.calls))
			}
			if rec.Body.Len() > f.cfg.Limits.MaxResponseBytes {
				t.Fatalf("response unbounded: %d bytes", rec.Body.Len())
			}
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("response leaked secret: %s", rec.Body.String())
			}
			events := f.audit.snapshot()
			if tc.noEvents {
				if len(events) != 0 {
					t.Fatalf("unexpected audit events: %+v", events)
				}
			} else if len(events) != tc.events {
				t.Fatalf("audit events = %d, want %d: %+v", len(events), tc.events, events)
			}
			for _, ev := range events {
				if ev.Event != AuditEventRequestDecision || ev.Decision == AuditDecisionAccepted || ev.ErrorCode != tc.code {
					t.Fatalf("rejection audit = %+v", ev)
				}
				if strings.Contains(decodeAuditJSON(t, []AuditEvent{ev}), secret) {
					t.Fatalf("audit leaked secret: %+v", ev)
				}
			}
			var decoded rpcErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("error response not valid bounded JSON: %v (%s)", err, rec.Body.String())
			}
			if decoded.Error.Data.Code != tc.code {
				t.Fatalf("response code = %q, want %q", decoded.Error.Data.Code, tc.code)
			}
		})
	}
}

func TestProcessorSubmissionErrorsAndResponseOverflow(t *testing.T) {
	t.Run("native refusal is sanitized", func(t *testing.T) {
		f := newProcessorFixture(t, nil, nil)
		const secret = "native-internal-secret-detail"
		f.sink.err = errors.New(secret)
		body := makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")
		rec := httptest.NewRecorder()
		result := f.proc.Handle(context.Background(), rec, f.authenticated(callerFor("k1"), body))
		if result.Success || result.Status != 409 || result.ErrorCode != ErrorCodeConflict {
			t.Fatalf("result = %+v", result)
		}
		if len(f.sink.calls) != 1 {
			t.Fatalf("sink calls = %d, want 1", len(f.sink.calls))
		}
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("native error leaked into response: %s", rec.Body.String())
		}
		events := f.audit.snapshot()
		if len(events) != 2 || events[0].Event != AuditEventAuthorizationDecision ||
			events[1].Event != AuditEventSubmissionOutcome || events[1].Decision != AuditDecisionDenied ||
			events[1].ErrorCode != ErrorCodeConflict || events[1].NativeMessageID != "" {
			t.Fatalf("audit = %+v", events)
		}
		if strings.Contains(decodeAuditJSON(t, events), secret) {
			t.Fatalf("native error leaked into audit: %+v", events)
		}
	})
	t.Run("native unavailable maps to unavailable", func(t *testing.T) {
		f := newProcessorFixture(t, nil, nil)
		f.sink.err = ErrSubmissionUnavailable
		body := makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")
		rec := httptest.NewRecorder()
		result := f.proc.Handle(context.Background(), rec, f.authenticated(callerFor("k1"), body))
		if result.Success || result.Status != 503 || result.ErrorCode != ErrorCodeUnavailable {
			t.Fatalf("result = %+v", result)
		}
		events := f.audit.snapshot()
		if len(events) != 2 || events[1].Decision != AuditDecisionUnavailable {
			t.Fatalf("audit = %+v", events)
		}
	})
	t.Run("response overflow returns bounded error and audits", func(t *testing.T) {
		f := newProcessorFixture(t, func(cfg *config.PublicGatewayConfig) {
			cfg.Limits.MaxResponseBytes = 1
		}, nil)
		body := makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")
		rec := httptest.NewRecorder()
		result := f.proc.Handle(context.Background(), rec, f.authenticated(callerFor("k1"), body))
		if result.Success || result.Status != 413 || result.ErrorCode != ErrorCodeResponseTooLarge {
			t.Fatalf("overflow result = %+v", result)
		}
		if len(f.sink.calls) != 1 {
			t.Fatalf("sink calls = %d, want 1", len(f.sink.calls))
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("tiny response bound wrote %d bytes", rec.Body.Len())
		}
		if rec.Code != 413 {
			t.Fatalf("tiny response bound status = %d, want 413", rec.Code)
		}
		found := false
		for _, ev := range f.audit.snapshot() {
			if ev.Event == AuditEventResponseRefused && ev.ErrorCode == ErrorCodeResponseTooLarge {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing response refusal audit: %+v", f.audit.snapshot())
		}
	})
}

func TestProcessorDeadlineExpiredDuringBlockingAudit(t *testing.T) {
	f := newProcessorFixture(t, nil, nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	f.audit.fail = func(ev AuditEvent) error {
		if ev.Event == AuditEventAuthorizationDecision {
			close(entered)
			<-release
			// Simulate a long-blocking audit hook that crosses the request
			// deadline while still holding the request before submission.
			f.now = f.now.Add(2 * time.Second)
		}
		return nil
	}
	body := makeSendJSON(t, 1, "peer-a/worker", "hello",
		f.now.Add(2*time.Second).Format(timestampLayout), "", "")
	rec := httptest.NewRecorder()
	type handleResult struct {
		result ProcessResult
		status int
	}
	done := make(chan handleResult, 1)
	go func() {
		result := f.proc.Handle(context.Background(), rec, f.authenticated(callerFor("k1"), body))
		done <- handleResult{result: result, status: rec.Code}
	}()
	<-entered
	close(release)
	got := <-done
	if got.result.Success || got.result.Status != 400 || got.result.ErrorCode != ErrorCodeInvalidRequest ||
		got.result.Reason != "invalid_deadline" || got.status != 400 {
		t.Fatalf("expired-after-audit result = %+v status=%d body=%s", got.result, got.status, rec.Body.String())
	}
	if len(f.sink.calls) != 0 {
		t.Fatalf("sink called %d times for expired request", len(f.sink.calls))
	}
	events := f.audit.snapshot()
	if len(events) != 2 || events[0].Event != AuditEventAuthorizationDecision ||
		events[1].Event != AuditEventSubmissionOutcome || events[1].ErrorCode != ErrorCodeInvalidRequest {
		t.Fatalf("audit events = %+v", events)
	}
}

func TestProcessorPerRequestVsDerivedIdempotencyAudit(t *testing.T) {
	f := newProcessorFixture(t, nil, nil)
	body := makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")
	rec := httptest.NewRecorder()
	if result := f.proc.Handle(context.Background(), rec, f.authenticated(callerFor("k1"), body)); !result.Success {
		t.Fatalf("request without messageId refused: %+v", result)
	}
	events := f.audit.snapshot()
	if len(events) != 2 || events[0].IdempotencyOutcome != "per_request" {
		t.Fatalf("audit = %+v", events)
	}
	if len(f.sink.calls) != 1 || f.sink.calls[0].IdempotencyKey != "" {
		t.Fatalf("submission without messageId = %+v", f.sink.calls)
	}
}

func TestAPIErrorFromMappings(t *testing.T) {
	const secret = "INTERNAL-SECRET-MESSAGE"
	tests := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"nil", nil, 0, ""},
		{"body too large", ErrBodyTooLarge, 413, ErrorCodePayloadTooLarge},
		{"replay", ErrReplay, 401, ErrorCodeUnauthorized},
		{"unauthorized", ErrUnauthorized, 401, ErrorCodeUnauthorized},
		{"transport", ErrTransport, 403, ErrorCodeForbidden},
		{"replay unavailable", ErrReplayUnavailable, 503, ErrorCodeUnavailable},
		{"registry unavailable", ErrRegistryUnavailable, 503, ErrorCodeUnavailable},
		{"submission conflict", ErrSubmissionConflict, 409, ErrorCodeConflict},
		{"submission unavailable", ErrSubmissionUnavailable, 503, ErrorCodeUnavailable},
		{"unknown", errors.New(secret), 503, ErrorCodeUnavailable},
		{"forged api error", &APIError{Code: "unknown", Status: 200, Message: secret}, 503, ErrorCodeUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := APIErrorFrom(tc.err)
			if tc.err == nil {
				if got != nil {
					t.Fatalf("nil mapped to %+v", got)
				}
				return
			}
			if got == nil || got.Status != tc.status || got.Code != tc.code {
				t.Fatalf("mapped = %+v, want status %d code %s", got, tc.status, tc.code)
			}
			if strings.Contains(got.Error(), secret) || strings.Contains(got.Message, secret) {
				t.Fatalf("mapped error leaked secret: %+v", got)
			}
		})
	}
}
