package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestRequirePathDoesNotQueueWhenRelayIsOn(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	a.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "h"}
	rs.publish([]roster.Node{a.pub, b.pub}, a, b)
	_, err := postSend(t, a, `{"to":"b","text":"x","require_path":true}`)
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeUnroutable {
		t.Fatalf("require-path with relay and no listener: %v", err)
	}
	if rows := a.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("require-path queued %d row(s)", len(rows))
	}
}

func TestBroadcastQueuesOneSignedEnvelopePerPeer(t *testing.T) {
	pr := newSyncPair(t)
	out, err := postSend(t, pr.a, `{"to":"*","broadcast":true,"text":"all hands"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp := out.(*localapi.SendResponse)
	if len(resp.Recipients) != 1 || resp.Recipients[0].Peer != "b" || resp.Recipients[0].MsgID == "" {
		t.Fatalf("broadcast response %+v", resp)
	}
	if resp.OperationID == "" || resp.Resolved != 1 || resp.Limit != maxBroadcastRecipients {
		t.Fatalf("broadcast metadata %+v", resp)
	}
	rows := pr.a.st.ListOut(func(o *store.OutRecord) bool { return !o.IsReceipt })
	if len(rows) != 1 || rows[0].Peer != "b" || len(rows[0].Envelope) == 0 {
		t.Fatalf("outbox %+v", rows)
	}
	env, err := envelope.Parse(rows[0].Envelope)
	if err != nil || env.To != "b" || env.From != "a" {
		t.Fatalf("envelope %+v %v", env, err)
	}
}

func TestHubPickupVerifiesBeforeDedupeAndQueuesTheReceipt(t *testing.T) {
	pr := newSyncPair(t)
	dl := wallClock(time.Now().Add(time.Hour))
	e, raw, err := pr.a.makeEnvelope("b", envelope.KindText, []byte("via hub"), "text/plain; charset=utf-8", envOpts{Deadline: dl})
	if err != nil {
		t.Fatal(err)
	}
	mb, err := hub.Open(filepath.Join(pr.b.dataDir, "state", "hub"))
	if err != nil {
		t.Fatal(err)
	}
	pr.b.hub = mb
	pr.b.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "b"}

	parsed, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	// A second sender reuses the genuine message id and carries a bad signature.
	// It is a different mailbox key. Acknowledging it by message id alone would
	// also delete the genuine copy.
	parsed.From = "c"
	parsed.Sig = strings.Repeat("A", len(e.Sig))
	forged, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := mb.Put(forged, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := mb.Put(raw, time.Now().Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	pr.b.hubPull(context.Background())
	got := pr.b.st.ListIn(func(r *store.InRecord) bool { return r.MsgID == e.MsgID })
	if len(got) != 1 || got[0].From != "a" || got[0].Answer.Status != store.AnswerAccepted {
		t.Fatalf("genuine envelope: %+v", got)
	}
	left, err := mb.List("b", time.Now())
	if err != nil || len(left) != 1 || !bytes.Equal(left[0], forged) {
		t.Fatalf("bad signature deleted or replaced the mailbox: %d %v", len(left), err)
	}
	receipts := pr.b.st.ListOut(func(o *store.OutRecord) bool { return o.IsReceipt && o.Peer == "a" && o.ReceiptFor == e.MsgID })
	if len(receipts) != 1 || len(receipts[0].Envelope) == 0 {
		t.Fatalf("acceptance receipt was not queued: %+v", receipts)
	}
}

func TestDepositRetryDoesNotBlockOtherRecipients(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := wallClock(time.Now())
	n := &Node{
		cfg: &config.Config{NodeID: "a", Relay: config.RelayConfig{Enabled: true, Hub: "missing"}},
		st:  st,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	later := now.Add(time.Hour)
	for i := 0; i < hubPassLimit; i++ {
		id := "m-later-" + string(rune('a'+i))
		row := &store.OutRecord{MsgID: id, Peer: "b", Kind: envelope.KindText, Deadline: now.Add(2 * time.Hour), HubNext: later, Envelope: fixtureEnvelope("a", "b", id, envelope.KindText)}
		row.SetState(envelope.WaitingPath, "test")
		if err := st.PutOut(row); err != nil {
			t.Fatal(err)
		}
	}
	due := &store.OutRecord{MsgID: "m-due", Peer: "c", Kind: envelope.KindText, Deadline: now.Add(2 * time.Hour), Envelope: []byte(`{"kind":"msg.text","msg_id":"m-due","from":"a","to":"c","deadline":"2026-12-18T18:00:00Z","payload":{"ct":"eA"}}`)}
	due.SetState(envelope.WaitingPath, "test")
	if err := st.PutOut(due); err != nil {
		t.Fatal(err)
	}
	n.hubDepositWaiting(context.Background())
	got, _ := st.GetOut("m-due")
	if got.HubNext.IsZero() {
		t.Fatal("the due deposit was not attempted")
	}
	blocked, _ := st.GetOut("m-later-a")
	if !blocked.HubNext.Equal(later) {
		t.Fatalf("a backed-off row was retried early: %s", blocked.HubNext)
	}
}

func TestMarkWaitingDoesNotOverwriteAnAcceptedRow(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	row := &store.OutRecord{MsgID: "m1", Peer: "b", Kind: envelope.KindText, Deadline: wallClock(time.Now().Add(time.Hour))}
	row.SetState(envelope.Accepted, "receipt")
	if err := st.PutOut(row); err != nil {
		t.Fatal(err)
	}
	n := &Node{st: st, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if n.markWaiting("m1", "should not stick") {
		t.Fatal("markWaiting rewrote a row that was no longer waiting")
	}
	got, _ := st.GetOut("m1")
	if got.State != envelope.Accepted {
		t.Fatalf("state %s", got.State)
	}
}

func TestGatewayRejectsOperatorAndSendsAsAnEnrolledAgent(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	na := withListen(a.pub, "https://"+a.listen)
	na.Agents = []string{"bridge"}
	rs.publish([]roster.Node{na, withListen(b.pub, "https://"+b.listen)}, a, b)
	tokenPath := filepath.Join(t.TempDir(), "gw.token")
	if err := os.WriteFile(tokenPath, []byte("gateway-token-value-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.cfg.GoogleA2A = config.GoogleA2AConfig{Listen: "127.0.0.1:0", Agent: "operator", TokenFile: tokenPath}
	if err := a.startGoogleGateway(context.Background()); err == nil {
		t.Fatal("gateway started as the operator")
	}
	a.cfg.GoogleA2A.Agent = "bridge"
	if err := a.startGoogleGateway(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.gw != nil {
			a.gw.Close()
		}
	})
	body := `{"jsonrpc":"2.0","id":"1","method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"from the gateway"}],"metadata":{"peer":"b"}}}}`
	req, err := http.NewRequest(http.MethodPost, "http://"+a.gw.Addr+"/", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer gateway-token-value-0123456789")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var resp map[string]any
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	result, _ := resp["result"].(map[string]any)
	task, _ := result["task"].(map[string]any)
	id, _ := task["id"].(string)
	if id == "" {
		t.Fatalf("gateway send: %+v", resp)
	}
	row, ok := a.st.GetOut(id)
	if !ok || row.Peer != "b" || row.FromAgent != "bridge" {
		t.Fatalf("outbox %+v ok=%v", row, ok)
	}
}

func TestInvalidSignaturesDoNotFillTheHubMailbox(t *testing.T) {
	pr := newSyncPair(t)
	mb, err := hub.Open(filepath.Join(pr.b.dataDir, "state", "hub"))
	if err != nil {
		t.Fatal(err)
	}
	pr.b.hub = mb
	pr.b.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "b"}
	dl := wallClock(time.Now().Add(time.Hour))
	_, raw, err := pr.a.makeEnvelope("b", envelope.KindText, []byte("real"), "text/plain; charset=utf-8", envOpts{Deadline: dl})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < hub.MaxEnvelopesPerRecipient+8; i++ {
		parsed, err := envelope.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsed.MsgID = "bad-" + strings.Repeat("x", 2) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		parsed.Sig = strings.Repeat("A", len(parsed.Sig))
		forged, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		code, body := depositAs(pr.b.Node, "a", forged)
		if code != http.StatusBadRequest || !strings.Contains(body, "signature") {
			t.Fatalf("invalid deposit %d: HTTP %d %s", i, code, body)
		}
	}
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 0 {
		t.Fatalf("invalid signatures occupied the mailbox: %d %v", len(got), err)
	}
	code, body := depositAs(pr.b.Node, "a", raw)
	if code != http.StatusOK {
		t.Fatalf("a valid deposit after the junk was HTTP %d %s", code, body)
	}
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 1 || !bytes.Equal(got[0], raw) {
		t.Fatalf("valid deposit was not stored alone: %d %v", len(got), err)
	}
}

func depositAs(n *Node, peerID string, raw []byte) (int, string) {
	body, _ := json.Marshal(map[string]string{"envelope_b64": base64.StdEncoding.EncodeToString(raw)})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/hub/deposit", bytes.NewReader(body))
	n.handleHubDeposit(rec, req, peerID, body, &auth.Fields{Nonce: "n"})
	return rec.Code, rec.Body.String()
}

func TestDepositRejectsACorruptedSignatureOnly(t *testing.T) {
	pr := newSyncPair(t)
	mb, err := hub.Open(filepath.Join(pr.b.dataDir, "state", "hub"))
	if err != nil {
		t.Fatal(err)
	}
	pr.b.hub = mb
	pr.b.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "b"}
	dl := wallClock(time.Now().Add(time.Hour))
	_, raw, err := pr.a.makeEnvelope("b", envelope.KindText, []byte("real"), "text/plain; charset=utf-8", envOpts{Deadline: dl})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Sig = strings.Repeat("A", len(parsed.Sig))
	forged, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	code, body := depositAs(pr.b.Node, "a", forged)
	if code != http.StatusBadRequest || !strings.Contains(body, "signature") {
		t.Fatalf("corrupted signature: HTTP %d %s", code, body)
	}
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 0 {
		t.Fatalf("a corrupted signature was stored: %d %v", len(got), err)
	}
}

func signedStoredReceipt(t *testing.T, n *Node) (json.RawMessage, *envelope.Envelope) {
	t.Helper()
	_, b, _, _ := receiptNodes(t)
	n.rs = b.rs
	raw, err := b.makeReceipt("a", ids.UUIDv7(), envelope.StageAccepted, "", "")
	if err != nil {
		t.Fatal(err)
	}
	e, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, e
}

func TestReceiptDuplicateDoesNotAckUntilDurable(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		dataDir: dir, st: st, cfg: &config.Config{NodeID: "b"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	raw, e := signedStoredReceipt(t, n)
	outbox := filepath.Join(dir, "state", "outbox")
	restore := fsutil.InjectDirSyncFailure(outbox, errors.New("sync failed"))
	first := n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw)
	second := n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw)
	restore()
	if first || second {
		if first && second && fsutil.PlatformDurability() != fsutil.DurabilityFull {
			t.Skip("this platform does not fail a directory sync")
		}
		t.Fatalf("undurable receipt was treated as durable: first=%v second=%v", first, second)
	}
	if !n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("the receipt was not acknowledged after the directory sync succeeded")
	}
}

func TestReceiptDuplicateRejectsMismatchedOrMissingBytes(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		dataDir: dir, st: st, cfg: &config.Config{NodeID: "b"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	raw, e := signedStoredReceipt(t, n)
	e.Payload.CT = base64.StdEncoding.EncodeToString(make([]byte, 60))
	other, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if !n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("the first receipt was not stored")
	}
	if n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, other) {
		t.Fatal("a duplicate with different bytes was acknowledged")
	}
	path := filepath.Join(dir, "state", "outbox", e.MsgID+".json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := bytes.Replace(body, []byte(`"ct": "`), []byte(`"ct": "zzzz`), 1)
	if bytes.Equal(rewritten, body) {
		t.Fatal("the stored receipt did not contain the envelope bytes")
	}
	if err := os.WriteFile(path, rewritten, 0o600); err != nil {
		t.Fatal(err)
	}
	if n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("a duplicate whose file bytes differ was acknowledged")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("a duplicate whose file is gone was acknowledged")
	}
}

func TestReceiptDuplicateSyncFailureAfterReadBack(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		dataDir: dir, st: st, cfg: &config.Config{NodeID: "b"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	raw, e := signedStoredReceipt(t, n)
	if !n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("the first receipt was not stored")
	}
	outbox := filepath.Join(dir, "state", "outbox")
	restore := fsutil.InjectDirSyncFailure(outbox, errors.New("sync failed"))
	acked := n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw)
	restore()
	if fsutil.PlatformDurability() != fsutil.DurabilityFull {
		if acked {
			t.Skip("this platform does not fail a directory sync")
		}
	}
	if acked {
		t.Fatal("a duplicate was acknowledged although the directory sync failed after the read-back")
	}
	if !n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("the receipt was not acknowledged after the directory sync succeeded")
	}
}

func TestReceiptDuplicateRejectsMetadataCorruption(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		dataDir: dir, st: st, cfg: &config.Config{NodeID: "b"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	raw, e := signedStoredReceipt(t, n)
	if !n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("the first receipt was not stored")
	}
	path := filepath.Join(dir, "state", "outbox", e.MsgID+".json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := bytes.Replace(body, []byte(`"state": "QUEUED"`), []byte(`"state": "FAILED"`), 1)
	if bytes.Equal(rewritten, body) {
		t.Fatal("the stored receipt did not contain the state field")
	}
	if err := os.WriteFile(path, rewritten, 0o600); err != nil {
		t.Fatal(err)
	}
	if n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("metadata-only corruption was acknowledged")
	}
}

func TestReceiptDuplicateConfirmsAfterReload(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		dataDir: dir, st: st, cfg: &config.Config{NodeID: "b"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	raw, e := signedStoredReceipt(t, n)
	if !n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("the first receipt was not stored")
	}
	reloaded, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n.st = reloaded
	if !n.queueReceiptDurable("a", e.InReplyTo, envelope.StageAccepted, raw) {
		t.Fatal("a reloaded duplicate was not confirmed")
	}
}

func TestReceiptDuplicateRejectsJSONThatOnlyLooksEqual(t *testing.T) {
	cases := []struct {
		name, id, stored, other string
	}{
		{
			name: "large integer", id: "m-big",
			stored: `{"msg_id":"m-big","n":9007199254740993}`,
			other:  `{"msg_id":"m-big","n":9007199254740992}`,
		},
		{
			name: "duplicate keys", id: "m-dup",
			stored: `{"msg_id":"m-dup","n":1,"n":2}`,
			other:  `{"msg_id":"m-dup","n":2}`,
		},
		{
			name: "reordered members", id: "m-ord",
			stored: `{"msg_id":"m-ord","from":"b","to":"a"}`,
			other:  `{"to":"a","from":"b","msg_id":"m-ord"}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			row := &store.OutRecord{
				MsgID: c.id, Peer: "a", Kind: envelope.KindReceipt, IsReceipt: true, ReceiptFor: "orig",
				ContentType: "application/json", ContentTypeKnown: true, State: envelope.Queued,
				Envelope: json.RawMessage(c.stored),
			}
			if err := st.PutOutDurable(row); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "state", "outbox", c.id+".json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			other := *row
			other.Envelope = json.RawMessage(c.other)
			if err := st.PutOutDurable(&other); err == nil {
				t.Fatal("a different envelope was confirmed")
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
				t.Fatal("the stored file changed")
			}
			reloaded, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := reloaded.PutOutDurable(&other); err == nil {
				t.Fatal("a reloaded store confirmed a different envelope")
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
				t.Fatal("the stored file changed after reload")
			}
			again := *row
			again.Envelope = json.RawMessage(c.stored)
			if err := reloaded.PutOutDurable(&again); err != nil {
				t.Fatalf("the original envelope was not confirmed after reload: %v", err)
			}
		})
	}
}

func TestHubWithholdsCachedReceiptForAnotherMessage(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	x := mintOutbound(t, a, "b", "text", "")
	w := wrapFor(t, a, x)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	other, err := b.makeReceipt("a", ids.UUIDv7(), envelope.StageAccepted, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.st.UpdateIn("a", x, func(r *store.InRecord) error { r.Answer.Receipt = other; return nil }); err != nil {
		t.Fatal(err)
	}
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerRejected || len(ans.Receipt) != 0 {
		t.Fatal("returned another message's receipt")
	}
	if b.queueReceiptDurable("a", x, envelope.StageAccepted, other) {
		t.Fatal("queued another message's receipt")
	}
	mb, err := hub.Open(filepath.Join(b.dataDir, "state", "hub"))
	if err != nil {
		t.Fatal(err)
	}
	b.hub = mb
	b.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "b"}
	if err := mb.Put(w.Envelope, time.Now()); err != nil {
		t.Fatal(err)
	}
	b.hubPull(context.Background())
	left, err := mb.List("b", time.Now())
	if err != nil || len(left) != 1 || !bytes.Equal(left[0], w.Envelope) || len(b.st.ListOut(nil)) != 0 {
		t.Fatalf("unexpected pickup with substituted receipt: %d left, %v", len(left), err)
	}
}
