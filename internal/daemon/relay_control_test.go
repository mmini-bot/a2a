package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func relayOpRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	return req.WithContext(context.WithValue(req.Context(), principalKey{}, agenttok.Scope{Kind: agenttok.KindLegacy, ID: "operator"}))
}

func TestRelayControlRequiresOperatorBearer(t *testing.T) {
	_, _, h := relayPeers(t, false)
	w := httptest.NewRecorder()
	h.local(h.apiRelayDrain)(w, httptest.NewRequest(http.MethodPost, "/local/v1/relay/drain", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("drain without bearer: HTTP %d, want 401", w.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/local/v1/relay/drain", strings.NewReader(`{"drain":true}`))
	req = req.WithContext(context.WithValue(req.Context(), principalKey{},
		agenttok.Scope{Kind: agenttok.KindAgent, ID: h.cfg.NodeID + "/agent"}))
	_, err := h.apiRelayDrain(req)
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeAgentScope {
		t.Fatalf("agent-scoped drain: %v, want AGENT_SCOPE", err)
	}
}

func TestRelayDrainBlocksDepositsAndRetireRequiresEmpty(t *testing.T) {
	a, b, h := relayPeers(t, false)
	sendText(t, a, "b", "first mail before drain")
	a.hubDepositWaiting(t.Context())
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 1 {
		t.Fatalf("before drain: %d envelopes, %v", len(got), err)
	}
	out, err := h.apiRelayDrain(relayOpRequest(http.MethodPost, "/local/v1/relay/drain", `{"drain":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := out.(map[string]any); m["draining"] != true || m["mailbox_envelopes"] != 1 {
		t.Fatalf("drain view: %+v", out)
	}
	id2 := sendText(t, a, "b", "blocked while draining")
	a.hubDepositWaiting(t.Context())
	row, _ := a.st.GetOut(id2)
	if !row.HubDeposited.IsZero() || row.HubNext.IsZero() {
		t.Fatalf("drain accepted a deposit: custody=%v next=%v", row.HubDeposited, row.HubNext)
	}
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 1 {
		t.Fatalf("drain changed mailbox: %d envelopes, %v", len(got), err)
	}
	if _, err := h.apiRelayRetire(relayOpRequest(http.MethodPost, "/local/v1/relay/retire", `{}`)); err == nil {
		t.Fatal("retire accepted a non-empty mailbox")
	} else {
		var le *localapi.Error
		if !errors.As(err, &le) || le.Code != localapi.CodeConflict {
			t.Fatalf("retire non-empty: %v, want CONFLICT", err)
		}
	}
	// Recipient drains the existing mail.
	b.hubPull(t.Context())
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 0 {
		t.Fatalf("after recipient pull: %d envelopes, %v", len(got), err)
	}
	out, err = h.apiRelayRetire(relayOpRequest(http.MethodPost, "/local/v1/relay/retire", `{}`))
	if err != nil {
		t.Fatalf("retire after drain: %v", err)
	}
	if m, _ := out.(map[string]any); m["retired"] != true {
		t.Fatalf("retire view: %+v", out)
	}
	if _, err := os.Stat(filepath.Join(h.dataDir, "state", "hub")); !os.IsNotExist(err) {
		t.Fatalf("retired mailbox directory still exists: %v", err)
	}
	if !h.hubIsRetired() {
		t.Fatal("hub is not marked retired")
	}
}
