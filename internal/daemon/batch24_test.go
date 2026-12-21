package daemon

// Batch twenty-four: the daemon records the directory it actually runs in
// (run/data_dir, beside run/api.addr) so a command that was given no
// --data-dir can describe the live instance; and an inbox row that has waited
// past the backlog threshold is visible - listed by `inbox --stale`, counted by
// /local/v1/backlog - instead of looking identical to a message that was never
// delivered.

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// The run record is written beside the address at startup, and both name the
// directory the process is using.
func TestTheDaemonRecordsTheDirectoryItRunsIn(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	n := &Node{dataDir: dir}
	if err := n.writeRunFiles(ln.Addr()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "run", "data_dir"))
	if err != nil {
		t.Fatalf("the daemon did not record its data directory: %v", err)
	}
	if got := strings.TrimSpace(string(b)); got != dir {
		t.Fatalf("run/data_dir = %q, want %q", got, dir)
	}
	addr, err := os.ReadFile(filepath.Join(dir, "run", "api.addr"))
	if err != nil || strings.TrimSpace(string(addr)) != ln.Addr().String() {
		t.Fatalf("run/api.addr = %q, %v; want %q beside the record", addr, err, ln.Addr())
	}
}

// putRow stores one inbox row that became readable at firstSeen.
func putRow(t *testing.T, n *Node, id, from string, firstSeen time.Time, state envelope.ReceiverState) {
	t.Helper()
	stamp := firstSeen.UTC().Format("2006-01-02T15:04:05.000Z")
	r := &store.InRecord{From: from, MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope(from, "b", id, envelope.KindText), CreatedAt: stamp,
		Deadline: firstSeen.Add(24 * time.Hour), FirstSeen: stamp, LastSeen: stamp, Path: "push",
		Answer: store.Answer{MsgID: id, Status: store.AnswerAccepted}}
	r.SetState(state, "test")
	if err := n.st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(r) }); err != nil {
		t.Fatal(err)
	}
}

// operatorGet calls one local handler with the node's own operator bearer,
// which is the credential `a2a peers` and `a2a doctor` run with.
func operatorGet(t *testing.T, n *Node, h apiFunc, target string) *httptest.ResponseRecorder {
	t.Helper()
	st, err := agenttok.Open(n.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	n.agents = st
	tok, err := os.ReadFile(filepath.Join(n.dataDir, "run", "api.token"))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	rr := httptest.NewRecorder()
	n.local(h)(rr, req)
	return rr
}

func backlogNode(t *testing.T) *Node {
	t.Helper()
	rs := newRosterSigner(t)
	n := newReachNode(t, "b", rs.pub).Node
	now := time.Now()
	putRow(t, n, "01JOLDEST", "node-a", now.Add(-30*time.Hour), envelope.RxAvailable)
	putRow(t, n, "01JOLDER", "node-c", now.Add(-20*time.Hour), envelope.RxAvailable)
	putRow(t, n, "01JFRESH", "node-a", now.Add(-1*time.Hour), envelope.RxAvailable)
	putRow(t, n, "01JTAKEN", "node-d", now.Add(-40*time.Hour), envelope.RxTaken)
	return n
}

// inbox --stale lists only what has waited past the threshold, oldest first,
// with the sender and the time it became readable.
func TestInboxStaleListsTheUnacknowledgedOldestFirst(t *testing.T) {
	n := backlogNode(t)
	rr := operatorGet(t, n, n.apiInbox, "/local/v1/inbox?stale=1")
	if rr.Code != http.StatusOK {
		t.Fatalf("inbox --stale: HTTP %d (%s)", rr.Code, rr.Body.String())
	}
	var got []localapi.Message
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("stale listed %d message(s) (%+v), want the two past 12h and not the fresh or the taken one", len(got), got)
	}
	if got[0].MsgID != "01JOLDEST" || got[1].MsgID != "01JOLDER" {
		t.Fatalf("stale order is %s, %s; want oldest first (01JOLDEST, 01JOLDER)", got[0].MsgID, got[1].MsgID)
	}
	if got[0].From != "node-a" || got[0].ReadableAt == "" || got[0].AgeS < int64(29*time.Hour/time.Second) {
		t.Fatalf("the oldest row carries %+v; want sender node-a, a readable time and its age", got[0])
	}
}

// The backlog summary is one call a script can make: a count past the
// threshold and the age of the oldest, naming it.
func TestBacklogEndpointCountsAndNamesTheOldest(t *testing.T) {
	n := backlogNode(t)
	rr := operatorGet(t, n, n.apiBacklog, "/local/v1/backlog")
	if rr.Code != http.StatusOK {
		t.Fatalf("backlog: HTTP %d (%s)", rr.Code, rr.Body.String())
	}
	var b struct {
		Count      int    `json:"count"`
		OldestID   string `json:"oldest_id"`
		OldestFrom string `json:"oldest_from"`
		OldestAgeS int64  `json:"oldest_age_s"`
		ThresholdS int64  `json:"threshold_s"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if b.Count != 2 || b.OldestID != "01JOLDEST" || b.OldestFrom != "node-a" {
		t.Fatalf("backlog = %+v, want 2 past the threshold and the oldest named", b)
	}
	if b.ThresholdS != int64((12*time.Hour)/time.Second) {
		t.Fatalf("default threshold = %ds, want half the 24h lifetime (43200)", b.ThresholdS)
	}
}
