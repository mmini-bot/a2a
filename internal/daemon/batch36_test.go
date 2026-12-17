package daemon

// Batch thirty-six: "we receive their mail" must be visible in the peers view.
//
// The field report: a node's peer row said I_DIAL, "no contact from the peer
// for ever", no last_contact, while the node's inbox held mail from that peer,
// every message of it collected by this node's own pull. The tests below build
// that pair in one process over loopback: a listens for real, but the address
// the roster advertises for it answers nobody, so b can never dial a; b
// listens and a dials it. b's mail for a can only travel by a's pull.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/peerview"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// pullOnlyPair returns a and b with b's message for a queued in b's outbox.
// a's advertised address is a loopback port where nothing listens, which is
// what a site-local address looks like from the other site.
func pullOnlyPair(t *testing.T, text string) (a, b *reachNode, msgID string) {
	t.Helper()
	rs := newRosterSigner(t)
	a = newReachNode(t, "a", rs.pub)
	b = newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, nothingListening(t)),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)
	req := httptest.NewRequest(http.MethodPost, "/v1/send", strings.NewReader(`{"to":"a","text":"`+text+`"}`))
	out, err := b.apiSend(req)
	if err != nil {
		t.Fatalf("b could not queue its message for a: %v", err)
	}
	return a, b, out.(*localapi.SendResponse).MsgID
}

// pull is one sync a initiates to b: the only way b's mail reaches a.
func pull(t *testing.T, a *reachNode, peerID string) {
	t.Helper()
	p, ok := a.peer(peerID)
	if !ok {
		t.Fatalf("%s has no peer %s", a.cfg.NodeID, peerID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.syncOnce(ctx, p); err != nil {
		t.Fatalf("%s could not sync with %s: %v", a.cfg.NodeID, peerID, err)
	}
}

// rowJSON is the row exactly as the local API serves it (GET /local/v1/peers)
// and as `a2a peers --json` prints it: the same struct, the same encoder.
func rowJSON(t *testing.T, n *reachNode, peerID string) (localapi.PathInfo, map[string]any) {
	t.Helper()
	res, err := n.apiPeers(httptest.NewRequest(http.MethodGet, "/local/v1/peers", nil))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var rows []localapi.PathInfo
	var objs []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(raw, &objs)
	for i := range rows {
		if rows[i].Peer == peerID {
			return rows[i], objs[i]
		}
	}
	t.Fatalf("%s's peers view has no row for %s: %s", n.cfg.NodeID, peerID, raw)
	return localapi.PathInfo{}, nil
}

// noEverWording is the item-2 wording rule as a check: while mail from the
// peer has arrived, the reason may not say "for ever", nor use the word "ever".
func noEverWording(reason string) bool {
	if strings.Contains(reason, "for ever") {
		return false
	}
	for _, w := range strings.FieldsFunc(reason, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}) {
		if strings.EqualFold(w, "ever") {
			return false
		}
	}
	return true
}

func checkMailWithoutContact(t *testing.T, row localapi.PathInfo, wantPath string) {
	t.Helper()
	if row.Mode != string(pairmode.IDial) {
		t.Errorf("mode = %s, want I_DIAL", row.Mode)
	}
	if row.LastContact != "" {
		t.Errorf("last_contact = %q, want unset", row.LastContact)
	}
	reason := strings.ToLower(row.Reason)
	if !noEverWording(reason) || !strings.Contains(reason, "no inbound dial recorded") {
		t.Errorf("reason %q should report no recorded inbound dial without using 'ever'", row.Reason)
	}
	if wantPath == pathPull {
		if !strings.Contains(reason, "on my dials") {
			t.Errorf("reason %q should say mail arrives on my dials", row.Reason)
		}
	} else if !strings.Contains(reason, "received mail from the peer") || strings.Contains(reason, "on my dials") {
		t.Errorf("reason %q should report received mail without claiming a pull", row.Reason)
	}
}

// Item 1 and acceptance 1/2: a message that arrives only by pull is in the
// row - last_rx is set, msgs_rx counts it - while last_contact stays empty,
// because the peer really never dialled this node.
func TestBatch36PullOnlyMailIsInThePeersRow(t *testing.T) {
	a, _, msgID := pullOnlyPair(t, "collected by pull")
	before := time.Now().Add(-time.Second)
	pull(t, a, "b")

	got := a.st.ListIn(func(r *store.InRecord) bool { return r.From == "b" && r.MsgID == msgID })
	if len(got) != 1 || got[0].Path != pathPull {
		t.Fatalf("a should hold b's message, collected by pull; got %d row(s) %+v", len(got), got)
	}

	row, obj := rowJSON(t, a, "b")
	checkMailWithoutContact(t, row, pathPull)
	t.Logf("a's row for b: mode=%s last_contact=%q last_rx=%q msgs_rx=%d reason=%q",
		row.Mode, row.LastContact, row.LastRx, row.MsgsRx, row.Reason)
	if row.LastRx == "" {
		t.Errorf("last_rx is empty although a accepted b's message %s by pull: the row says no mail ever came", msgID)
	} else if at, err := time.Parse(time.RFC3339, row.LastRx); err != nil || at.Before(before) || !strings.HasSuffix(row.LastRx, "Z") {
		t.Errorf("last_rx %q is not an RFC3339 UTC time of this acceptance (err %v)", row.LastRx, err)
	}
	if row.MsgsRx != 1 {
		t.Errorf("msgs_rx = %d, want 1 (one envelope from b accepted)", row.MsgsRx)
	}
	if _, ok := obj["msgs_rx"]; !ok {
		t.Errorf("the local API row carries no msgs_rx member: %v", obj)
	}
	if v, _ := obj["last_rx"].(string); v != row.LastRx || v == "" {
		t.Errorf("the local API row's last_rx member is %v, want %q", obj["last_rx"], row.LastRx)
	}
}

// One writer, one meaning: a redelivery and a rejection are not received mail.
func TestBatch36RedeliveryAndRejectionAreNotCounted(t *testing.T) {
	a, b, msgID := pullOnlyPair(t, "counted once")
	pull(t, a, "b")
	o, ok := b.st.GetOut(msgID)
	if !ok {
		t.Fatalf("b lost its outbox row %s", msgID)
	}
	w := envelope.Wrapper{Attempt: 9, SentAt: time.Now().UTC().Format(time.RFC3339), Envelope: o.Envelope}
	if ans := a.acceptInbound("b", w, pathPushedByPeer); ans.Status != store.AnswerAccepted {
		t.Fatalf("the redelivery should be answered from dedupe as accepted, got %+v", ans)
	}
	bad := envelope.Wrapper{Attempt: 1, SentAt: w.SentAt, Envelope: json.RawMessage(`{"v":1,"msg_id":"x"`)}
	if ans := a.acceptInbound("b", bad, pathPushedByPeer); ans.Status == store.AnswerAccepted {
		t.Fatalf("a malformed envelope was accepted: %+v", ans)
	}
	row, _ := rowJSON(t, a, "b")
	checkMailWithoutContact(t, row, pathPull)
	if row.MsgsRx != 1 {
		t.Errorf("msgs_rx = %d after one acceptance, one redelivery and one rejection; want 1", row.MsgsRx)
	}
}

// Acceptance 2, second half: with the daemon stopped, the row read back from
// the files still shows that mail came from the peer. msgs_rx is the running
// daemon's counter and is 0 with no daemon; last_rx is read from the inbox
// rows the acceptance wrote.
func TestBatch36PullOnlyRowFromFilesWithDaemonStopped(t *testing.T) {
	a, _, _ := pullOnlyPair(t, "read back from the files")
	pull(t, a, "b")
	live, _ := rowJSON(t, a, "b")
	checkMailFromFiles(t, a, live, pathPull)
}

func checkMailFromFiles(t *testing.T, a *reachNode, live localapi.PathInfo, wantPath string) {
	t.Helper()
	stopNode(t, a)
	rows, err := peerview.FromFiles(a.dataDir)
	if err != nil {
		t.Fatalf("peers from the files: %v", err)
	}
	var row *localapi.PathInfo
	for i := range rows {
		if rows[i].Peer == "b" {
			row = &rows[i]
		}
	}
	if row == nil {
		t.Fatalf("the file view has no row for b: %+v", rows)
	}
	t.Logf("a's row for b from the files: mode=%s last_rx=%q msgs_rx=%d reason=%q", row.Mode, row.LastRx, row.MsgsRx, row.Reason)
	if row.LastRx == "" {
		t.Errorf("the row read from the files has no last_rx although a's inbox holds b's mail")
	}
	if row.LastRx != live.LastRx {
		t.Errorf("last_rx from the files is %q, the running daemon said %q: two values for one fact", row.LastRx, live.LastRx)
	}
	if row.MsgsRx != 0 {
		t.Errorf("msgs_rx from the files is %d: no daemon is running, so nothing was counted", row.MsgsRx)
	}
	checkMailWithoutContact(t, *row, wantPath)
}

// A restarted daemon starts last_rx from the same inbox rows, so the daemon
// view and the file view never disagree about it; msgs_rx starts at 0.
func TestBatch36RestartKeepsLastRxFromTheInbox(t *testing.T) {
	a, _, _ := pullOnlyPair(t, "before the restart")
	pull(t, a, "b")
	live, _ := rowJSON(t, a, "b")
	checkMailAfterRestart(t, a, live, pathPull)
}

func checkMailAfterRestart(t *testing.T, a *reachNode, live localapi.PathInfo, wantPath string) {
	t.Helper()
	a.mu.Lock()
	a.peers["b"].cancel()
	delete(a.peers, "b") // the peer record a fresh start would not have
	a.mu.Unlock()
	a.ensurePeers()
	row, _ := rowJSON(t, a, "b")
	checkMailWithoutContact(t, row, wantPath)
	if row.LastRx == "" || row.LastRx != live.LastRx || row.MsgsRx != 0 {
		t.Errorf("after a restart last_rx=%q msgs_rx=%d; want last_rx %q (from the inbox) and msgs_rx 0 (a new daemon lifetime)",
			row.LastRx, row.MsgsRx, live.LastRx)
	}
}

// Exercise the real acceptance and storage paths without opening sockets.
func acceptMailWithoutNetwork(t *testing.T, path string) (*reachNode, localapi.PathInfo) {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://192.0.2.1:443"),
		withListen(b.pub, "https://192.0.2.2:443"),
	}, a, b)

	msgID := sendText(t, b, "a", "before restart")
	if path == pathPushedByPeer {
		a.touchContact("b")
	}
	if ans := a.acceptInbound("b", wrapFor(t, b, msgID), path); ans.Status != store.AnswerAccepted {
		t.Fatalf("%s was not accepted: %+v", path, ans)
	}
	live, _ := rowJSON(t, a, "b")
	return a, live
}

func TestBatch36PulledMailWithoutContactHistory(t *testing.T) {
	a, live := acceptMailWithoutNetwork(t, pathPull)
	checkMailWithoutContact(t, live, pathPull)
	checkMailAfterRestart(t, a, live, pathPull)
	checkMailFromFiles(t, a, live, pathPull)
}

func TestBatch36PulledMailAfterClockRollback(t *testing.T) {
	a, _ := acceptMailWithoutNetwork(t, pathPull)
	// Simulate the clock moving back before both views read the stored mail.
	inbox := a.st.ListIn(nil)
	if len(inbox) != 1 {
		t.Fatalf("got %d inbox rows, want one", len(inbox))
	}
	rec := inbox[0]
	rec.FirstSeen = ids.Format(time.Now().Add(time.Hour))
	if err := a.commitIn(rec); err != nil {
		t.Fatal(err)
	}
	want := localapi.PathInfo{LastRx: rec.FirstSeen}
	checkMailAfterRestart(t, a, want, pathPull)
	checkMailFromFiles(t, a, want, pathPull)
}

// A push records inbound contact at the time, but only the accepted mail
// survives in the files and in a fresh peer record.
func TestBatch36PushedMailWithoutContactHistory(t *testing.T) {
	a, live := acceptMailWithoutNetwork(t, pathPushedByPeer)
	if live.LastContact == "" || live.LastRx == "" {
		t.Fatalf("expected both contact and received mail before restart: %+v", live)
	}
	checkMailAfterRestart(t, a, live, pathPushedByPeer)
	checkMailFromFiles(t, a, live, pathPushedByPeer)
}

// stopNode stops an in-process node's loops and peer listener: what is left is
// its data directory, as after a daemon stop.
func stopNode(t *testing.T, n *reachNode) {
	t.Helper()
	n.mu.Lock()
	for _, p := range n.peers {
		p.cancel()
	}
	n.mu.Unlock()
	n.wg.Wait()
}
