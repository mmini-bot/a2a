package daemon

// Batch eighteen, item 1: the operator's read-only views - the key history, the
// delegation chain, the roster document and the doctor report - answer the
// operator bearer only. A bearer scoped to one agent is refused, because these
// are the node's whole inventory and not one agent's queue: an agent token that
// could read them would be a second operator by accident.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/agenttok"
)

func TestOperatorViewsRefuseAnAgentBearer(t *testing.T) {
	_, b := batch5Cluster(t)
	tokensFor(t, b.dataDir, "claude")
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	claudeTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "agents", "claude.token"))
	opTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token"))

	routes := []struct {
		path string
		h    apiFunc
	}{
		{"/local/v1/keys", b.apiKeys},
		{"/local/v1/roster", b.apiRoster},
		{"/local/v1/doctor", b.apiDoctor},
		{"/local/v1/delegation/abc", b.apiDelegation},
	}
	for _, rt := range routes {
		get := func(token string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, rt.path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rr := httptest.NewRecorder()
			b.local(rt.h)(rr, req)
			return rr
		}
		rr := get(claudeTok)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s with an agent bearer: HTTP %d (%s), want 403", rt.path, rr.Code, rr.Body.String())
		}
		var e struct {
			Code string `json:"error"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &e)
		if e.Code != "AGENT_SCOPE" {
			t.Fatalf("%s refusal is %q, want AGENT_SCOPE: %s", rt.path, e.Code, rr.Body.String())
		}
		// The operator bearer gets through the scope check (the answer itself
		// depends on what this fixture holds, so only "not refused here" is
		// asserted).
		if rr := get(opTok); rr.Code == http.StatusForbidden || rr.Code == http.StatusUnauthorized {
			t.Fatalf("%s with the operator bearer: HTTP %d (%s)", rt.path, rr.Code, rr.Body.String())
		}
	}
}
