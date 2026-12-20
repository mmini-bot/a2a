package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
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

// restartHub drops the hub's in-memory mailbox and control state, then
// applies the persisted state exactly the way a daemon start does.
func restartHub(t *testing.T, h *reachNode) {
	t.Helper()
	h.mu.Lock()
	h.hubDrain, h.hubRetired, h.hub = false, false, nil
	h.mu.Unlock()
	if err := h.openHubMailbox(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayDrainSurvivesRestart(t *testing.T) {
	a, b, h := relayPeers(t, false)
	id := sendText(t, a, "b", "accepted before drain")
	a.hubDepositWaiting(t.Context())
	if row, _ := a.st.GetOut(id); row.HubDeposited.IsZero() {
		t.Fatal("deposit before drain did not land")
	}
	if _, err := h.apiRelayDrain(relayOpRequest(http.MethodPost, "/local/v1/relay/drain", `{"drain":true}`)); err != nil {
		t.Fatal(err)
	}
	restartHub(t, h)
	if !h.hubDraining() || h.hubIsRetired() {
		t.Fatalf("after restart: draining=%v retired=%v", h.hubDraining(), h.hubIsRetired())
	}
	id2 := sendText(t, a, "b", "blocked by the drain after restart")
	a.hubDepositWaiting(t.Context())
	row, _ := a.st.GetOut(id2)
	if !row.HubDeposited.IsZero() || row.HubNext.IsZero() {
		t.Fatalf("restarted drain accepted a deposit: custody=%v next=%v", row.HubDeposited, row.HubNext)
	}
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 1 {
		t.Fatalf("restarted drain changed the mailbox: %d envelopes, %v", len(got), err)
	}
	// Fetch and ack continue while draining, after the restart too.
	b.hubPull(t.Context())
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 0 {
		t.Fatalf("restarted drain blocked fetch/ack: %d envelopes, %v", len(got), err)
	}
	if in, ok := b.st.FindIn(id); !ok || in.Answer.Status != store.AnswerAccepted {
		t.Fatal("the pre-drain mail was not delivered after restart")
	}
}

func TestRelayRetireSurvivesRestart(t *testing.T) {
	a, _, h := relayPeers(t, false)
	if _, err := h.apiRelayDrain(relayOpRequest(http.MethodPost, "/local/v1/relay/drain", `{"drain":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.apiRelayRetire(relayOpRequest(http.MethodPost, "/local/v1/relay/retire", `{}`)); err != nil {
		t.Fatal(err)
	}
	restartHub(t, h)
	if !h.hubIsRetired() {
		t.Fatal("retirement did not survive restart")
	}
	if _, err := os.Stat(filepath.Join(h.dataDir, "state", "hub")); !os.IsNotExist(err) {
		t.Fatalf("restart recreated the retired mailbox directory: %v", err)
	}
	out, err := h.apiRelayStatus(relayOpRequest(http.MethodGet, "/local/v1/relay/status", ""))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := out.(map[string]any); m["retired"] != true || m["is_hub"] != true {
		t.Fatalf("restarted retire view: %+v", out)
	}
	// Deposits stay refused, and the refusal names the retirement.
	id := sendText(t, a, "b", "nowhere to go")
	a.hubDepositWaiting(t.Context())
	row, _ := a.st.GetOut(id)
	if !row.HubDeposited.IsZero() || row.HubNext.IsZero() {
		t.Fatalf("retired hub accepted a deposit after restart: custody=%v", row.HubDeposited)
	}
	code, body := depositAs(h.Node, "a", row.Envelope)
	if code != http.StatusNotFound || !strings.Contains(body, "retired") {
		t.Fatalf("retired deposit refusal: HTTP %d %s", code, body)
	}
	// Drain is refused too: the mailbox is gone for good.
	if _, err := h.apiRelayDrain(relayOpRequest(http.MethodPost, "/local/v1/relay/drain", `{"drain":false}`)); err == nil {
		t.Fatal("drain was accepted on a retired hub after restart")
	}
}

func TestRelayDrainRetirePersistSerializes(t *testing.T) {
	_, _, h := relayPeers(t, false)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h.relayControlWrite = func(path string, st relayControlState) error {
		block := false
		once.Do(func() { block = true })
		if block {
			close(started)
			<-release
		}
		_, err := fsutil.WriteJSONAtomic(path, st, 0o600)
		return err
	}
	drainDone := make(chan error, 1)
	go func() {
		_, err := h.apiRelayDrain(relayOpRequest(http.MethodPost, "/local/v1/relay/drain", `{"drain":true}`))
		drainDone <- err
	}()
	<-started
	retireDone := make(chan error, 1)
	go func() {
		_, err := h.apiRelayRetire(relayOpRequest(http.MethodPost, "/local/v1/relay/retire", `{}`))
		retireDone <- err
	}()
	select {
	case err := <-retireDone:
		t.Fatalf("retire finished while a drain persist was in flight: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-drainDone; err != nil {
		t.Fatalf("drain: %v", err)
	}
	if err := <-retireDone; err != nil {
		t.Fatalf("retire: %v", err)
	}
	st, err := loadRelayControl(h.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Drain || !st.Retired {
		t.Fatalf("persisted control state was overwritten: %+v", st)
	}
	if !h.hubDraining() || !h.hubIsRetired() {
		t.Fatalf("memory control state: draining=%v retired=%v", h.hubDraining(), h.hubIsRetired())
	}
}
