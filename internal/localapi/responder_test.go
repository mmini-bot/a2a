package localapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResponderClaim(t *testing.T) {
	agent := ResponderIdentity{Scope: "agent:NODE_A/AGENT_A", Kind: "agent"}
	operator := ResponderIdentity{Scope: "operator", Kind: "operator"}
	a := "00000000-0000-4000-a000-000000000001"
	b := "00000000-0000-4000-a000-000000000002"
	row := ResponderClaimRow{ID: "MSG_A", State: "AVAILABLE"}
	if ResponderAck(&row, agent, a, false) != nil || ResponderAck(&row, agent, a, false) != nil {
		t.Fatal("same claim failed")
	}
	f := ResponderAck(&row, agent, b, false)
	if f == nil || f.Status != 409 || f.Code != "ALREADY_TAKEN" || f.TakenClaim != a || f.TakenBy != agent.Scope {
		t.Fatal("foreign claim response")
	}
	if f, _ := ResponderComplete(row, agent, b, false, "", nil); f == nil || f.Code != "CLAIM_MISMATCH" {
		t.Fatal("foreign complete")
	}
	audited := false
	audit := func(line ResponderForceAudit) error {
		audited = line.Reason == "reviewed" && line.TakenClaim == a
		return nil
	}
	if f, _ := ResponderComplete(row, agent, a, true, "reviewed", audit); f == nil || audited {
		t.Fatal("agent force")
	}
	if f, err := ResponderComplete(row, operator, "", true, "reviewed", audit); f != nil || err != nil || !audited {
		t.Fatal("operator force")
	}
	row.TakenBy, row.TakenClaim = operator.Scope, ""
	if f, _ := ResponderComplete(row, operator, "", false, "", nil); f != nil {
		t.Fatal("legacy operator")
	}
	if f, _ := ResponderComplete(row, agent, "", false, "", nil); f == nil {
		t.Fatal("legacy agent")
	}
}

func TestResponderStatusAndIdentity(t *testing.T) {
	agent := ResponderIdentity{Scope: "agent:NODE_A/AGENT_A", Kind: "agent", Node: "NODE_A", Agent: "AGENT_A"}
	auth := func(*http.Request) (ResponderIdentity, bool) { return agent, true }
	lookup := func(_ *http.Request, _ ResponderIdentity, id, idem string) (ResponderStatusRow, error) {
		switch {
		case id == "OWN" || idem == "KEY_A":
			return ResponderStatusRow{ID: "OWN", Sender: "AGENT_A", SenderNode: "NODE_A"}, nil
		case id == "FOREIGN":
			return ResponderStatusRow{ID: "FOREIGN", Sender: "AGENT_B", SenderNode: "NODE_A"}, nil
		default:
			return ResponderStatusRow{}, ErrResponderStatusMissing
		}
	}
	status := ResponderStatus(auth, lookup)
	for query, code := range map[string]int{"msg_id=OWN": 200, "idem=KEY_A": 200,
		"msg_id=FOREIGN": 403, "msg_id=MISSING": 404, "msg_id=OWN&idem=KEY_A": 400} {
		response := httptest.NewRecorder()
		status(response, httptest.NewRequest("GET", "/?"+query, nil))
		if response.Code != code {
			t.Fatalf("status for %s: %d", query, response.Code)
		}
	}
	response := httptest.NewRecorder()
	ResponderWhoami(auth)(response, httptest.NewRequest("GET", "/", nil))
	if response.Code != 200 {
		t.Fatal("whoami failed")
	}
}
