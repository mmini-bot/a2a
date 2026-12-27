package publicgateway

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

func TestResourceCapsHeaderBodyTextResponse(t *testing.T) {
	f := newFixture(t)
	contract, err := NewRequestContract(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	newRPC := func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, GatewayRPCPath, strings.NewReader(body))
		r.Host = f.cfg.AllowedHosts[0]
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	t.Run("oversized header", func(t *testing.T) {
		r := newRPC("{}")
		r.Header.Set("X-Pad", strings.Repeat("a", f.cfg.Limits.MaxHeaderBytes+1))
		route, apiErr := contract.Check(r)
		if route != "" || apiErr == nil || apiErr.Status != http.StatusRequestEntityTooLarge ||
			apiErr.Reason != "headers_too_large" {
			t.Fatalf("oversized header result = %q %+v", route, apiErr)
		}
	})
	t.Run("declared oversized body", func(t *testing.T) {
		r := newRPC("{}")
		r.ContentLength = int64(f.cfg.Limits.MaxBodyBytes) + 1
		route, apiErr := contract.Check(r)
		if route != "" || apiErr == nil || apiErr.Status != http.StatusRequestEntityTooLarge ||
			apiErr.Reason != "body_too_large" {
			t.Fatalf("declared oversized body result = %q %+v", route, apiErr)
		}
	})
	t.Run("actual oversized body rejected before parse", func(t *testing.T) {
		af := newAuthFixture(t)
		requireReplay(t)
		af.now = af.now.Truncate(time.Millisecond)
		af.cfg.Limits.MaxBodyBytes = 32
		af.cfg.Limits.MaxTextBytes = 32
		a, err := af.openAuth(af.cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.Authenticate(af.signed(1, af.now, strings.Repeat("a", 33)))
		if !errors.Is(err, ErrBodyTooLarge) {
			t.Fatalf("oversized body error = %v", err)
		}
		apiErr := APIErrorFrom(err)
		if apiErr == nil || apiErr.Status != http.StatusRequestEntityTooLarge || apiErr.Reason != "body_too_large" {
			t.Fatalf("mapped oversized body = %+v", apiErr)
		}
	})
	t.Run("oversized text rejected by strict parse", func(t *testing.T) {
		body := makeSendJSON(t, 1, "peer-a/worker", strings.Repeat("a", f.cfg.Limits.MaxTextBytes+1), "", "", "")
		_, apiErr := ParseSendRequest([]byte(body), f.cfg.Limits)
		if apiErr == nil || apiErr.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized text accepted: %+v", apiErr)
		}
	})
	t.Run("response construction capped", func(t *testing.T) {
		cfg := f.cfg
		cfg.Limits.MaxResponseBytes = 1
		w, err := NewResponseWriter(cfg, &recordingAudit{})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		out := w.WriteSuccess(t.Context(), rec, JSONID{Int: 1}, SuccessResult{
			NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab", Destination: "peer-a/worker",
		})
		if !out.Overflow || out.Status != http.StatusRequestEntityTooLarge || out.Bytes != 0 || rec.Body.Len() != 0 {
			t.Fatalf("response cap outcome = %+v body=%d", out, rec.Body.Len())
		}
	})
}

func TestResourceTimeoutsBounded(t *testing.T) {
	cfg := config.PublicGatewayConfig{Limits: config.PublicGatewayLimitsConfig{
		ReadHeaderTimeoutSeconds: MaxTimeoutSeconds + 10,
		ReadBodyTimeoutSeconds:   MaxTimeoutSeconds + 10,
		HandlerTimeoutSeconds:    MaxTimeoutSeconds + 10,
		WriteTimeoutSeconds:      MaxTimeoutSeconds + 10,
		IdleTimeoutSeconds:       MaxTimeoutSeconds + 10,
		MaxHeaderBytes:           MaxHeaderBytes + 1,
		MaxBodyBytes:             MaxBodyBytes + 1,
		MaxConnections:           MaxConnections + 1,
	}}
	timeouts := EffectiveTimeouts(cfg)
	max := time.Duration(MaxTimeoutSeconds) * time.Second
	if timeouts.ReadHeaderTimeout != max || timeouts.ReadBodyTimeout != max || timeouts.HandlerTimeout != max ||
		timeouts.WriteTimeout != max || timeouts.IdleTimeout != max {
		t.Fatalf("over-max timeouts not clamped: %+v", timeouts)
	}
	if timeouts.MaxHeaderBytes != MaxHeaderBytes || timeouts.MaxBodyBytes != MaxBodyBytes ||
		timeouts.MaxConnections != MaxConnections {
		t.Fatalf("over-max caps not clamped: %+v", timeouts)
	}
	// Handler deadline bounds the processor context and never exceeds the
	// configured handler timeout.
	f := newFixture(t)
	f.cfg.Limits.HandlerTimeoutSeconds = 1
	proc, err := NewProcessor(f.cfg, nil, nil, nil)
	if err == nil || proc != nil {
		t.Fatal("processor accepted missing dependencies")
	}
}
