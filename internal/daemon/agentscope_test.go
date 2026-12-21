package daemon

// Item 3 of batch eight: host signatures, step one only (round one, finding
// 19). Two things, no per-agent key distribution:
//
//   - a bearer token scoped to one agent instead of the whole host;
//   - a start-up self-check that the loaded signing key, TLS pin, encryption
//     key and bearer scopes are what the current roster says about this node,
//     where a mismatch is a refused start.
//
// Step two (one signing key per agent, so the agent signs its own envelopes) is
// named in internal/agenttok and not built.

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// tokensFor creates run/agents/<agent>.token files for a node.
func tokensFor(t *testing.T, dataDir string, agents ...string) {
	t.Helper()
	dir := filepath.Join(dataDir, "run", "agents")
	for _, a := range agents {
		if err := writeTokenFile(t, filepath.Join(dir, a+".token")); err != nil {
			t.Fatal(err)
		}
	}
}

// The operator's token cannot act as another agent, and an agent's token cannot
// act as the operator: one bearer, one agent.
func TestBearerTokenIsScopedToOneAgent(t *testing.T) {
	_, b := batch5Cluster(t)
	tokensFor(t, b.dataDir, "claude")
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	opTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token"))
	claudeTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "agents", "claude.token"))

	post := func(token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/local/v1/send", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		b.local(b.apiSend)(rec, req)
		return rec
	}

	// The operator token sending as claude: refused, with a code that says why.
	rec := post(opTok, `{"to":"a","text":"hello","from_agent":"claude"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator token sending as agent claude: HTTP %d (%s), want 403", rec.Code, rec.Body.String())
	}
	var e struct {
		Code string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if e.Code != "AGENT_SCOPE" {
		t.Fatalf("refusal code is %q, want AGENT_SCOPE: %s", e.Code, rec.Body.String())
	}

	// claude's token sending as claude: accepted.
	rec = post(claudeTok, `{"to":"a","text":"hello","from_agent":"claude"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("claude token sending as claude: HTTP %d (%s)", rec.Code, rec.Body.String())
	}

	// claude's token reading the operator's queue: refused.
	req := httptest.NewRequest(http.MethodGet, "/local/v1/inbox?agent=operator", nil)
	req.Header.Set("Authorization", "Bearer "+claudeTok)
	rr := httptest.NewRecorder()
	b.local(b.apiInbox)(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("claude token reading the operator queue: HTTP %d (%s), want 403", rr.Code, rr.Body.String())
	}

	// A message addressed to claude is not the operator's to acknowledge.
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		r := &store.InRecord{From: "a", MsgID: "msg-for-claude", Kind: envelope.KindTask, Envelope: fixtureEnvelope("a", "b", "msg-for-claude", envelope.KindTask), ToAgent: "claude",
			State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour)}
		return tx.Put(r)
	}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/local/v1/ack", strings.NewReader(`{"msg_id":"msg-for-claude"}`))
	req.Header.Set("Authorization", "Bearer "+opTok)
	rr = httptest.NewRecorder()
	b.local(b.apiAck)(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("operator token acknowledging claude's task: HTTP %d (%s), want 403", rr.Code, rr.Body.String())
	}

	// An unknown token names nobody.
	req = httptest.NewRequest(http.MethodGet, "/local/v1/inbox", nil)
	req.Header.Set("Authorization", "Bearer not-a-token-000000000000000000000000")
	rr = httptest.NewRecorder()
	b.local(b.apiInbox)(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unknown token: HTTP %d, want 401", rr.Code)
	}
}

func TestInboxAckCompleteScope(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	c := newReachNodeWith(t, "c", rs.pub, false)
	rs.publish([]roster.Node{a.pub, b.pub, c.pub}, b)
	tokensFor(t, b.dataDir, "responder")
	agents, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = agents
	tok := readTokenFile(t, filepath.Join(b.dataDir, "run", "agents", "responder.token"))

	type recipients map[string]string // sender -> to_agent
	for _, tc := range []struct {
		id       string
		to       recipients
		wantFrom string
		status   int
		code     string
	}{
		{"single", recipients{"a": "responder"}, "a", http.StatusOK, ""},
		{"other-agent", recipients{"a": "other", "c": "responder"}, "c", http.StatusOK, ""},
		{"node-wide", recipients{"a": "", "c": "other"}, "a", http.StatusOK, ""},
		{"same-agent", recipients{"a": "responder", "c": "responder"}, "", http.StatusConflict, localapi.CodeConflict},
		{"also-node-wide", recipients{"a": "responder", "c": ""}, "", http.StatusConflict, localapi.CodeConflict},
		{"foreign-only", recipients{"a": "confidential-agent"}, "", http.StatusForbidden, localapi.CodeAgentScope},
		{"multiple-foreign", recipients{"a": "confidential-agent", "c": "another-private-agent"}, "", http.StatusForbidden, localapi.CodeAgentScope},
		{"missing", nil, "", http.StatusNotFound, localapi.CodeNotFound},
	} {
		t.Run(tc.id, func(t *testing.T) {
			before := make(map[string]*store.InRecord)
			for from, agent := range tc.to {
				row := &store.InRecord{MsgID: tc.id, From: from, Envelope: fixtureEnvelope(from, "b", tc.id, envelope.KindText), ToAgent: agent, Kind: envelope.KindText,
					Plaintext: []byte("private-" + from), State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour)}
				before[from] = row
				if err := b.st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(row) }); err != nil {
					t.Fatal(err)
				}
			}
			for _, op := range []struct {
				path, body string
				state      envelope.ReceiverState
			}{
				{"/local/v1/ack", `{"msg_id":"` + tc.id + `"}`, envelope.RxTaken},
				{"/local/v1/complete", `{"msg_id":"` + tc.id + `","outcome":"done"}`, envelope.RxCompleted},
			} {
				rec := claimTestPost(t, b, tok, op.path, op.body)
				if rec.Code != tc.status || claimTestCode(t, rec) != tc.code {
					t.Fatalf("%s: HTTP %d %s, want %d %s", op.path, rec.Code, rec.Body, tc.status, tc.code)
				}
				if tc.code == localapi.CodeAgentScope {
					const want = `{"error":"AGENT_SCOPE","message":"message is outside this bearer's scope"}`
					if strings.TrimSpace(rec.Body.String()) != want {
						t.Fatalf("%s exposed foreign row metadata: %s", op.path, rec.Body)
					}
				}
				if tc.status == http.StatusOK {
					var msg localapi.Message
					if err := json.Unmarshal(rec.Body.Bytes(), &msg); err != nil {
						t.Fatal(err)
					}
					if msg.From != tc.wantFrom || msg.MsgID != tc.id || msg.Text != "private-"+tc.wantFrom || msg.State != string(op.state) {
						t.Fatalf("%s returned the wrong row: %+v", op.path, msg)
					}
				} else {
					if strings.Contains(rec.Body.String(), "private-") || receiptRowsFor(b, tc.id) != 0 {
						t.Fatalf("%s leaked plaintext or queued a receipt: %s", op.path, rec.Body)
					}
					if tc.status == http.StatusConflict && !strings.Contains(rec.Body.String(), "ambiguous") {
						t.Fatalf("%s did not explain the ambiguity: %s", op.path, rec.Body)
					}
				}
				rows := b.st.FindInAll(tc.id)
				if len(rows) != len(before) {
					t.Fatalf("%s changed row count from %d to %d", op.path, len(before), len(rows))
				}
				for _, row := range rows {
					if row.From == tc.wantFrom {
						if row.State != op.state || row.TakenBy != "responder" {
							t.Fatalf("%s did not update the authorized row: %+v", op.path, row)
						}
					} else if !reflect.DeepEqual(row, before[row.From]) {
						t.Fatalf("%s changed an unauthorized or ambiguous row: %+v", op.path, row)
					}
				}
			}
		})
	}
}

func TestInboxMutationRechecksSelection(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	c := newReachNodeWith(t, "c", rs.pub, false)
	rs.publish([]roster.Node{a.pub, b.pub, c.pub}, b)

	const caller = "responder"
	for _, op := range []string{"ack", "claim", "complete-available", "complete-taken", "sender-changed"} {
		t.Run(op, func(t *testing.T) {
			id := ids.UUIDv7()
			if op == "complete-taken" {
				putTakenRow(t, b, id, caller, "mine")
			} else {
				claimTestMessage(t, b, id)
			}
			selected, err := resolveInbox(b.st.FindInAll(id), id, caller)
			if err != nil {
				t.Fatal(err)
			}
			// Commit the other delivery after the handler's snapshot and
			// before the mutation, without depending on goroutine timing.
			other := &store.InRecord{From: "c", MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope("c", "b", id, envelope.KindText), ToAgent: caller,
				State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour)}
			if err := b.st.WithInbox(func(tx *store.InboxTx) error {
				if op == "sender-changed" {
					// Only c is now in scope. A unique result alone is insufficient.
					if err := tx.Update("a", id, func(r *store.InRecord) error {
						r.ToAgent = "other"
						return nil
					}); err != nil {
						return err
					}
				}
				return tx.Put(other)
			}); err != nil {
				t.Fatal(err)
			}
			beforeA, beforeC := inboxRow(t, b, "a", id), inboxRow(t, b, "c", id)
			switch op {
			case "claim":
				err = b.takeClaim(selected, caller, "mine", false)
			case "complete-available", "complete-taken":
				_, err = b.completeInbox(selected, caller, localapi.CompleteRequest{MsgID: id, Outcome: "done", ClaimID: selected.TakenClaim})
			default:
				err = b.take(selected, caller)
			}
			var api *localapi.Error
			if !errors.As(err, &api) || api.Code != localapi.CodeConflict {
				t.Fatalf("expected conflict after second delivery, got %v", err)
			}
			if !reflect.DeepEqual(beforeA, inboxRow(t, b, "a", id)) || !reflect.DeepEqual(beforeC, inboxRow(t, b, "c", id)) || receiptRowsFor(b, id) != 0 {
				t.Fatal("conflict changed an inbox row or created a receipt obligation")
			}
		})
	}
}

func TestDelegationRejectsAmbiguousInboxID(t *testing.T) {
	n := newReachNodeWith(t, "b", newRosterSigner(t).pub, false).Node
	for _, from := range []string{"a", "c"} {
		putRow(t, n, "shared", from, time.Now(), envelope.RxAvailable)
	}
	rec := operatorGet(t, n, func(r *http.Request) (any, error) {
		r.SetPathValue("msg", "shared")
		return n.apiDelegation(r)
	}, "/local/v1/delegation/shared")
	if rec.Code != http.StatusConflict || claimTestCode(t, rec) != localapi.CodeConflict || !strings.Contains(rec.Body.String(), "ambiguous") {
		t.Fatalf("delegation: HTTP %d %s, want an ambiguity conflict", rec.Code, rec.Body)
	}
}

// One token in two files is two agents answering to one credential: refused
// when the store is opened, not resolved by a coin toss.
func TestOneTokenCannotBeTwoAgents(t *testing.T) {
	dir := t.TempDir()
	if _, err := agenttok.Open(dir); err != nil {
		t.Fatal(err)
	}
	opTok := readTokenFile(t, filepath.Join(dir, "run", "api.token"))
	path := filepath.Join(dir, "run", "agents", "claude.token")
	if err := writeNamedTokenFile(path, opTok); err != nil {
		t.Fatal(err)
	}
	if _, err := agenttok.Open(dir); err == nil || !strings.Contains(err.Error(), "same token") {
		t.Fatalf("a token shared by the operator and agent claude was accepted: %v", err)
	}
}

// The self-check compares the loaded material with the roster entry: signing
// key, TLS pin, encryption key and bearer scopes.
func TestIdentityCheckComparesLoadedMaterialWithTheRoster(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a2aPub(a), "https://"+a.listen),
		withListen(a2aPub(b), "https://"+b.listen),
	}, a, b)

	if probs := b.identityProblems(mustCurrent(t, b)); len(probs) != 0 {
		t.Fatalf("a node that matches its roster reports problems: %v", probs)
	}

	// A signing key the roster does not name.
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSign := withListen(a2aPub(b), "https://"+b.listen)
	wrongSign.SignKey = identity.SignKeyString(other)
	if probs := identityProblemsFor(t, b, []roster.Node{a2aPub(a), wrongSign}); !mentions(probs, "signing key") {
		t.Fatalf("a signing key the roster does not name was not reported: %v", probs)
	}

	// A TLS pin that is not this certificate's.
	wrongPin := withListen(a2aPub(b), "https://"+b.listen)
	wrongPin.TLSSPKI = "sha256:" + hex.EncodeToString(make([]byte, 32))
	if probs := identityProblemsFor(t, b, []roster.Node{a2aPub(a), wrongPin}); !mentions(probs, "SPKI") {
		t.Fatalf("a TLS pin that does not match the loaded certificate was not reported: %v", probs)
	}

	// An encryption key this node neither holds nor retains.
	stranger, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongEnc := withListen(a2aPub(b), "https://"+b.listen)
	wrongEnc.EncKey = identity.EncKeyString(stranger.PublicKey())
	if probs := identityProblemsFor(t, b, []roster.Node{a2aPub(a), wrongEnc}); !mentions(probs, "encryption key") {
		t.Fatalf("an encryption key the node cannot open was not reported: %v", probs)
	}
}

// A bearer scope for an agent the roster does not give this node is a refused
// start; a scope the roster does give it is not.
func TestBearerScopeMustBeGrantedByTheRoster(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	entry := withListen(a2aPub(b), "https://"+b.listen)
	entry.Agents = []string{"claude"}
	rs.publish([]roster.Node{withListen(a2aPub(a), "https://"+a.listen), entry}, a, b)

	// No agents directory yet: the roster grants claude, nothing local claims
	// it. That withholds nothing, so it is not a refusal.
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	if probs := b.identityProblems(mustCurrent(t, b)); len(probs) != 0 {
		t.Fatalf("a roster agent with no local token was treated as a mismatch: %v", probs)
	}

	// A local token for claude, who the roster grants: fine.
	tokensFor(t, b.dataDir, "claude")
	if st, err = agenttok.Open(b.dataDir); err != nil {
		t.Fatal(err)
	}
	b.agents = st
	if probs := b.identityProblems(mustCurrent(t, b)); len(probs) != 0 {
		t.Fatalf("a scope the roster grants was reported as a mismatch: %v", probs)
	}

	// A local token for ops, who the roster never gave this node: refused.
	tokensFor(t, b.dataDir, "ops")
	if st, err = agenttok.Open(b.dataDir); err != nil {
		t.Fatal(err)
	}
	b.agents = st
	probs := b.identityProblems(mustCurrent(t, b))
	if !mentions(probs, `"ops"`) {
		t.Fatalf("a bearer scope for an agent the roster does not give this node was not reported: %v", probs)
	}
}

// End to end: the daemon refuses to start when the roster's entry for this node
// names a signing key that is not the one on disk. That is the "refused start,
// not a warning" rule.
func TestDaemonRefusesToStartOnAnIdentityMismatch(t *testing.T) {
	dir := t.TempDir()
	signer := newRosterSigner(t)
	cfg := &config.Config{NodeID: "a", APIAddr: "127.0.0.1:0", CoordinatorKey: signer.pub}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Init(dir, "a"); err != nil {
		t.Fatal(err)
	}
	stranger, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{{
		ID: "a", SignKey: identity.SignKeyString(stranger),
	}}}, signer.sk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := identity.ParseSignKey(signer.pub)
	if err != nil {
		t.Fatal(err)
	}
	// The node already holds its roster: a fresh node refuses a v1 roster
	// (batch eleven, item 1), so the fixture writes what a running deployment
	// has on disk instead of installing it.
	if err := os.MkdirAll(filepath.Join(dir, "roster", "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "roster", "history", "000001.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "roster", "current.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, roster.Keyring{Captain: coord})
	if err != nil {
		t.Fatal(err)
	}
	if rs.Seq() != 1 {
		t.Fatalf("the seeded store is on seq %d", rs.Seq())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = Run(ctx, dir, "test", io.Discard)
	if err == nil {
		t.Fatalf("the daemon started although the roster names another signing key for this node")
	}
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("the refusal is not a configuration error (the unit must not restart it): %v", err)
	}
	if !strings.Contains(err.Error(), "does not match") || !strings.Contains(err.Error(), "signing key") {
		t.Fatalf("the refusal does not name the mismatch: %v", err)
	}
}

func mentions(probs []string, want string) bool {
	for _, p := range probs {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}

// identityProblemsFor runs the check against a roster built from the given node
// entries, installed on the node under test.
func identityProblemsFor(t *testing.T, n *reachNode, nodes []roster.Node) []string {
	t.Helper()
	rs := newRosterSigner(t)
	raw, err := roster.SignV1(&roster.Roster{Nodes: nodes}, rs.sk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Verify(raw, roster.Keyring{Captain: mustSignKey(t, rs.pub)})
	if err != nil {
		t.Fatal(err)
	}
	return n.identityProblems(r)
}

func mustSignKey(t *testing.T, s string) ed25519.PublicKey {
	t.Helper()
	p, err := identity.ParseSignKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// writeTokenFile writes a fresh, long enough token where a scoped agent's
// bearer is expected.
func writeTokenFile(t *testing.T, path string) error {
	t.Helper()
	return writeNamedTokenFile(path, ids.Random(32))
}

func writeNamedTokenFile(path, token string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(token+"\n"), 0o600)
}

func readTokenFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}
