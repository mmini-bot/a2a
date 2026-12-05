package daemon

// Batch eight, the six rulings that touch behaviour (Mark, batch eight
// adjudication):
//
//   - ruling 2: a per-sender quota-refusal counter in the peers/status output,
//     and at most one audit line per sender per minute saying how many were
//     refused. A refusal must not be a disk-filling lever, and must not be
//     invisible either.
//   - ruling 4: the human operator may read any local queue, and that read is
//     audited as a privileged read naming both the operator and the owner.
//   - ruling 5: a key/roster mismatch is a warning only inside a 24-hour window
//     measured from the retirement of the key the roster names; past it the next
//     start refuses. The window is exposed as `rotation_pending`.

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/quota"
	"github.com/mmini-bot/a2a/internal/roster"
)

// auditEvents returns every audit line whose event is event.
func auditEvents(t *testing.T, dataDir, event string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "log", "audit.log"))
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q is not JSON: %v", line, err)
		}
		if ev["event"] == event {
			out = append(out, ev)
		}
	}
	return out
}

// Refusals are counted per sender and visible in the peer view, and the audit
// trail takes one line for a whole burst of them, not one per request.
func TestQuotaRefusalsAreCountedAndAuditedAtMostOncePerMinute(t *testing.T) {
	a, b := batch5Cluster(t)
	frozen := time.Unix(1_700_000_000, 0)
	b.quota = quota.NewWithClock(quota.Limits{Rate: 1, Burst: 1}, func() time.Time { return frozen })

	// One request spends the only token; the next ones cannot be served.
	refused := 0
	for i := 0; i < 6; i++ {
		resp := signedProbe(t, a, b)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused == 0 {
		t.Fatalf("no request was refused although the sender's bucket holds one token")
	}

	pi := b.pathInfo(a.cfg.NodeID)
	if pi.QuotaRefused < int64(refused) {
		t.Fatalf("peers/status reports %d refusals, but %d requests were answered 429: "+
			"the counter an operator reads to see someone hammering us is wrong", pi.QuotaRefused, refused)
	}
	if pi.QuotaLastRefused == "" {
		t.Fatalf("the peer row counts %d refusals but says nothing about when the last one was", pi.QuotaRefused)
	}

	lines := auditEvents(t, b.dataDir, "quota_refused")
	if len(lines) != 1 {
		t.Fatalf("got %d quota_refused audit lines for one burst inside a minute, want exactly 1: "+
			"one line per refused request is a disk-filling lever", len(lines))
	}
	ev := lines[0]
	if ev["peer"] != a.cfg.NodeID {
		t.Fatalf("the audit line does not name the sender: %v", ev)
	}
	if n, ok := ev["refused_since_last"].(float64); !ok || int(n) < 1 {
		t.Fatalf("the audit line does not say how many were refused: %v", ev)
	}
	if n, ok := ev["refused_total"].(float64); !ok || int(n) < 1 {
		t.Fatalf("the audit line does not carry the sender's running total: %v", ev)
	}
}

// The operator reads another agent's queue - and the audit names both of them.
// An agent's token still cannot read another agent's queue.
func TestOperatorReadingAnotherAgentsQueueIsAuditedNotSilent(t *testing.T) {
	_, b := batch5Cluster(t)
	tokensFor(t, b.dataDir, "claude")
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	opTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token"))
	claudeTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "agents", "claude.token"))

	read := func(token, agent string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/local/v1/inbox?agent="+agent, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		b.local(b.apiInbox)(rec, req)
		return rec
	}

	// The operator may look.
	if rec := read(opTok, "claude"); rec.Code != http.StatusOK {
		t.Fatalf("operator reading claude's queue: HTTP %d (%s), want 200: looking must not "+
			"depend on borrowing an agent's credential", rec.Code, rec.Body.String())
	}
	lines := auditEvents(t, b.dataDir, "privileged_read")
	if len(lines) != 1 {
		t.Fatalf("got %d privileged_read audit lines, want exactly 1: an invisible bypass is the "+
			"kind of door this project closes", len(lines))
	}
	ev := lines[0]
	if ev["reader"] != agenttok.OperatorAgent {
		t.Fatalf("the privileged read does not name the reader as the operator: %v", ev)
	}
	if ev["owner"] != "claude" {
		t.Fatalf("the privileged read does not name the queue's owner: %v", ev)
	}

	// An agent may not.
	if rec := read(claudeTok, "operator"); rec.Code != http.StatusForbidden {
		t.Fatalf("claude's token reading the operator queue: HTTP %d, want 403", rec.Code)
	}
	// The operator reading its own queue is not a privileged read: no new line.
	if rec := read(opTok, agenttok.OperatorAgent); rec.Code != http.StatusOK {
		t.Fatalf("operator reading its own queue: HTTP %d", rec.Code)
	}
	if n := len(auditEvents(t, b.dataDir, "privileged_read")); n != 1 {
		t.Fatalf("a read of the operator's own queue wrote a privileged-read line (%d lines now)", n)
	}
}

// Inside the window a rotation is a warning with a start time and a deadline;
// the status output carries it so an operator can see the clock running.
func TestRotationPendingIsReportedInsideTheWindow(t *testing.T) {
	old, retired, b, nodes := rotationFixture(t, 30*time.Minute)
	if probs := identityProblemsFor(t, b, nodes); len(probs) != 0 {
		t.Fatalf("a rotation %s old was treated as a refused start: %v", time.Since(retired), probs)
	}
	p := b.RotationPending()
	if p == nil {
		t.Fatalf("no rotation_pending state although the roster still names a key retired 30m ago")
	}
	if p.EncKey != enckeys.KeyID(old.PublicKey()) {
		t.Fatalf("rotation_pending names %q, want the key the roster names (%q)", p.EncKey, enckeys.KeyID(old.PublicKey()))
	}
	if p.Since == "" || p.Deadline == "" {
		t.Fatalf("rotation_pending carries no start or no deadline: %+v", p)
	}

	// The same state, in the status output an operator actually reads.
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	req := httptest.NewRequest(http.MethodGet, "/local/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token")))
	rec := httptest.NewRecorder()
	b.local(b.apiHealth)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health: HTTP %d (%s)", rec.Code, rec.Body.String())
	}
	var health struct {
		Rotation *struct {
			EncKey   string `json:"enc_key"`
			Since    string `json:"since"`
			Deadline string `json:"deadline"`
		} `json:"rotation_pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health.Rotation == nil || health.Rotation.Since == "" {
		t.Fatalf("the status output does not expose the pending rotation and its start time: %s", rec.Body.String())
	}
}

// Past the window the same mismatch is a refused start, not a permanent
// warning: a warning nobody reads forever is a hole.
func TestRotationPastTheWindowRefusesTheStart(t *testing.T) {
	_, _, b, nodes := rotationFixture(t, 25*time.Hour)
	probs := identityProblemsFor(t, b, nodes)
	if len(probs) == 0 {
		t.Fatalf("a roster still naming a key retired 25h ago was accepted: the warning has no teeth")
	}
	if !mentions(probs, "past it") || !mentions(probs, "24h0m") {
		t.Fatalf("the refusal does not say the window (24h) has run out: %v", probs)
	}
	if p := b.RotationPending(); p != nil {
		t.Fatalf("a rotation past its window is still reported as pending: %+v", p)
	}
}

// rotationFixture builds a-node/roster where b's entry names an encryption key
// b has retired: the state a rotation in progress leaves behind.
func rotationFixture(t *testing.T, retiredAgo time.Duration) (*ecdh.PrivateKey, time.Time, *reachNode, []roster.Node) {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	old, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := enckeys.Open(b.dataDir, b.keys.Enc)
	if err != nil {
		t.Fatal(err)
	}
	retired := time.Now().Add(-retiredAgo)
	if err := h.Retain(old, retired); err != nil {
		t.Fatal(err)
	}
	b.enc = h
	entry := withListen(a2aPub(b), "https://"+b.listen)
	entry.EncKey = identity.EncKeyString(old.PublicKey())
	return old, retired, b, []roster.Node{withListen(a2aPub(a), "https://"+a.listen), entry}
}
