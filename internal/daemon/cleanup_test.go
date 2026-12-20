package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestCleanupAPIRemovesExpiredOutbox(t *testing.T) {
	a, _, _ := relayPeers(t, false)
	old := time.Now().Add(-store.OutboxRetention - time.Hour)
	if err := a.st.PutOut(&store.OutRecord{
		MsgID: "cleanup-old", Peer: "b", Kind: envelope.KindText,
		CreatedAt: ids.Format(old), Deadline: old.Add(time.Hour), PayloadHash: "p",
		State: envelope.Done, History: []store.Transition{{At: ids.Format(old), State: string(envelope.Done)}},
		Envelope: []byte(`"x"`),
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/local/v1/cleanup", strings.NewReader(`{}`))
	req = req.WithContext(context.WithValue(req.Context(), principalKey{},
		agenttok.Scope{Kind: agenttok.KindAgent, ID: a.cfg.NodeID + "/agent"}))
	_, err := a.apiCleanup(req)
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeAgentScope {
		t.Fatalf("agent-scoped cleanup: %v, want AGENT_SCOPE", err)
	}
	out, err := a.apiCleanup(relayOpRequest(http.MethodPost, "/local/v1/cleanup", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if m := out.(map[string]any); m["outbox_removed"] != 1 {
		t.Fatalf("cleanup result = %+v, want outbox_removed 1", out)
	}
	if _, ok := a.st.GetOut("cleanup-old"); ok {
		t.Fatal("old outbox row survived cleanup")
	}
}
