package localapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// ResponderWhoami answers the caller's own identity. It is the reference shape
// for GET /local/v1/whoami (the daemon answers it from apiWhoami). There is no
// ResponderStatus: the live status surface is apiStatus, and the unrouted
// handler that used to sit here was removed rather than wired (ARCH-341 O1).
//
// Claim decisions are not here either: ack and complete apply them inline in
// internal/daemon/local.go (takeClaim, completeAnsweredFor), which is the only
// caller of that logic. responder_claim.go was reference-only and had no
// production caller, so it and its unit test were deleted in S5c.
func TestResponderWhoami(t *testing.T) {
	agent := ResponderIdentity{Scope: "agent:NODE_A/AGENT_A", Kind: "agent", Node: "NODE_A", Agent: "AGENT_A"}
	auth := func(*http.Request) (ResponderIdentity, bool) { return agent, true }
	response := httptest.NewRecorder()
	ResponderWhoami(auth)(response, httptest.NewRequest("GET", "/", nil))
	if response.Code != 200 {
		t.Fatal("whoami failed")
	}
}
