package daemon

// Slice 2 of the principals design at the local API: a2a send derives
// from_agent from the bearer's scope, not from a flag. A human scope sends as
// the human id, an agent scope as the agent name, a disagreeing --from-agent is
// refused naming both, and the legacy operator bearer is unchanged.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
)

// mintFor writes one real scoped bearer into n's data directory and reloads the
// node's token store, exactly as a restart would. It returns the bearer token.
func mintFor(t *testing.T, n *reachNode, sc agenttok.Scope) string {
	t.Helper()
	path, err := agenttok.Mint(n.dataDir, sc)
	if err != nil {
		t.Fatalf("mint %s: %v", sc.Principal(), err)
	}
	st, err := agenttok.Open(n.dataDir)
	if err != nil {
		t.Fatalf("open tokens: %v", err)
	}
	n.agents = st
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func postSendAs(t *testing.T, n *reachNode, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/local/v1/send", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	n.local(n.apiSend)(rec, req)
	return rec
}

type outRow struct {
	FromAgent         string
	ToAgent           string
	EnvelopeFromAgent string
	EnvelopeFrom      string
}

// readOutRow returns the outbox row a successful send created, including what
// the signed envelope carries.
func readOutRow(t *testing.T, n *reachNode, msgID string) *outRow {
	t.Helper()
	rec, ok := n.st.GetOut(msgID)
	if !ok {
		t.Fatalf("no outbox row %s", msgID)
	}
	row := &outRow{FromAgent: rec.FromAgent, ToAgent: rec.ToAgent}
	var e envelope.Envelope
	if err := json.Unmarshal(rec.Envelope, &e); err != nil {
		t.Fatalf("outbox envelope: %v", err)
	}
	row.EnvelopeFromAgent = e.FromAgent
	row.EnvelopeFrom = e.From
	return row
}

func TestHumanScopeSendDerivesFromAgent(t *testing.T) {
	_, b := batch5Cluster(t)
	tok := mintFor(t, b, agenttok.Scope{Kind: agenttok.KindHuman, ID: "mark"})

	rec := postSendAs(t, b, tok, `{"to":"a","text":"from a person"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("human scope send: HTTP %d (%s)", rec.Code, rec.Body.String())
	}
	var res struct {
		MsgID string `json:"msg_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	row := readOutRow(t, b, res.MsgID)
	if row.FromAgent != "mark" {
		t.Fatalf("outbox from_agent = %q, want mark (derived from human:mark)", row.FromAgent)
	}
	if row.EnvelopeFromAgent != "mark" {
		t.Fatalf("envelope from_agent = %q, want mark", row.EnvelopeFromAgent)
	}
	if row.EnvelopeFrom != b.cfg.NodeID {
		t.Fatalf("envelope from = %q, want the sending node %q", row.EnvelopeFrom, b.cfg.NodeID)
	}
}

func TestAgentScopeSendDerivesFromAgent(t *testing.T) {
	_, b := batch5Cluster(t)
	sc := agenttok.Scope{Kind: agenttok.KindAgent, ID: b.cfg.NodeID + "/responder"}
	tok := mintFor(t, b, sc)

	rec := postSendAs(t, b, tok, `{"to":"a","text":"from an agent"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("agent scope send: HTTP %d (%s)", rec.Code, rec.Body.String())
	}
	var res struct {
		MsgID string `json:"msg_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	row := readOutRow(t, b, res.MsgID)
	if row.FromAgent != "responder" {
		t.Fatalf("outbox from_agent = %q, want responder (derived from agent:%s/responder)", row.FromAgent, b.cfg.NodeID)
	}
	if row.EnvelopeFromAgent != "responder" {
		t.Fatalf("envelope from_agent = %q, want responder", row.EnvelopeFromAgent)
	}
}

func TestFromAgentThatDisagreesWithTheScopeIsRefused(t *testing.T) {
	_, b := batch5Cluster(t)
	tok := mintFor(t, b, agenttok.Scope{Kind: agenttok.KindHuman, ID: "mark"})

	rec := postSendAs(t, b, tok, `{"to":"a","text":"trying to be someone else","from_agent":"claude"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched from_agent: HTTP %d (%s), want 403", rec.Code, rec.Body.String())
	}
	var e struct {
		Code    string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if e.Code != "AGENT_SCOPE" {
		t.Fatalf("refusal code = %q, want AGENT_SCOPE", e.Code)
	}
	// The refusal names both the bearer's principal and the flag.
	for _, want := range []string{"mark", "claude"} {
		if !strings.Contains(e.Message, want) {
			t.Errorf("refusal %q does not name %q", e.Message, want)
		}
	}
}

func TestAgentScopeStillRefusesAnOperatorQueueRead(t *testing.T) {
	_, b := batch5Cluster(t)
	tok := mintFor(t, b, agenttok.Scope{Kind: agenttok.KindAgent, ID: b.cfg.NodeID + "/responder"})

	req := httptest.NewRequest(http.MethodGet, "/local/v1/inbox?agent=operator", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	b.local(b.apiInbox)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an agent bearer read the operator queue: HTTP %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestLegacyOperatorSendIsUnchanged(t *testing.T) {
	_, b := batch5Cluster(t)
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatalf("open tokens: %v", err)
	}
	b.agents = st
	opTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token"))

	// No from_agent, exactly as every adapter sends today.
	rec := postSendAs(t, b, opTok, `{"to":"a","text":"legacy operator"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy operator send: HTTP %d (%s)", rec.Code, rec.Body.String())
	}
	var res struct {
		MsgID string `json:"msg_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	row := readOutRow(t, b, res.MsgID)
	if row.FromAgent != agenttok.OperatorAgent {
		t.Fatalf("legacy outbox from_agent = %q, want %q: the operator bearer must be unchanged",
			row.FromAgent, agenttok.OperatorAgent)
	}
}
