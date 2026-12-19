package acceptance

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// Each bench sends just one message. Read the durable row as an offline
// auditor would, including the signed bytes that status and audit trace omit.
func stage0Outbox(t *testing.T, a *Host, id string) *store.OutRecord {
	t.Helper()
	st, err := store.ReadOnly(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	rows := st.ListOut(nil)
	if len(rows) != 1 || rows[0].MsgID != id || rows[0].Peer != "b" {
		t.Fatalf("want just %s to b on disk, got %d outbox rows", id, len(rows))
	}
	return rows[0]
}

func stage0Inbox(t *testing.T, b *Host, id, text, state string) localapi.Message {
	t.Helper()
	var rows []localapi.Message
	b.MustJSON(&rows, "inbox", "--all")
	if len(rows) != 1 || rows[0].MsgID != id || rows[0].From != "a" || rows[0].Text != text || rows[0].State != state {
		t.Fatalf("want one %s message %s from a with text %q, got %+v", state, id, text, rows)
	}
	return rows[0]
}

func stage0Complete(t *testing.T, b *Bench, id, text string) {
	t.Helper()
	if _, se, code := b.B.Run("ack", id); code != 0 {
		t.Fatalf("ack %s: exit %d: %s", id, code, se)
	}
	// Observe the processed receipt before issuing complete so the two
	// receipts cannot arrive out of order in separate exchanges.
	b.A.WaitState(id, 20*time.Second, "PROCESSED")
	if _, se, code := b.B.Run("complete", id, "--outcome", "done"); code != 0 {
		t.Fatalf("complete %s: exit %d: %s", id, code, se)
	}
	s, _ := b.A.WaitState(id, 20*time.Second, "DONE")
	if s.MsgID != id || s.Outcome != "done" || strings.Join(s.ReceiptStages, ",") != "accepted,processed,outcome" {
		t.Fatalf("incomplete or duplicate receipts for %s: %+v", id, s)
	}
	stage0Inbox(t, b.B, id, text, "COMPLETED")
}

func TestStage0SenderRestartAfterEnqueue(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.B.KillDaemon()
	const text = "survive a sender crash"
	var sent localapi.SendResponse
	b.A.MustJSON(&sent, "send", "--to", "b", "--text", text, "--deadline", "10m")
	if sent.MsgID == "" || sent.Deadline == "" || (sent.State != "QUEUED" && sent.State != "WAITING_PATH") {
		t.Fatalf("send while b is down: %+v", sent)
	}

	b.A.KillDaemon()
	b.A.StartDaemon()
	// Inspect the recovered queue before b can receive anything. Do not resend.
	var rows []localapi.Status
	b.A.MustJSON(&rows, "status", "--all")
	if len(rows) != 1 || rows[0].MsgID != sent.MsgID || rows[0].Deadline != sent.Deadline ||
		!envelope.SenderState(rows[0].State).Undelivered() || len(rows[0].ReceiptStages) != 0 {
		t.Fatalf("after restart want pending %s due %s, got %+v", sent.MsgID, sent.Deadline, rows)
	}
	b.B.StartDaemon()
	b.WaitReady()
	b.A.WaitState(sent.MsgID, 20*time.Second, "ACCEPTED")
	m := stage0Inbox(t, b.B, sent.MsgID, text, "AVAILABLE")
	if m.Deadline != sent.Deadline {
		t.Fatalf("delivered deadline = %s, want %s", m.Deadline, sent.Deadline)
	}
	stage0Complete(t, b, sent.MsgID, text)
}

// Redeliver an actual signed envelope inside a fresh authenticated sync.
// Reusing the HTTP nonce would exercise replay refusal (T10) before dedupe.
func stage0Redeliver(t *testing.T, from, to *Host, raw json.RawMessage) {
	t.Helper()
	e, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := identity.Load(from.Dir)
	if err != nil {
		t.Fatal(err)
	}
	target, err := identity.Load(to.Dir)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(exchange.Request{
		From: from.Name, To: to.Name, RosterSeq: e.RosterSeq, Acks: []store.Answer{},
		Envelopes: []envelope.Wrapper{{Attempt: 2, SentAt: ids.Now(), Envelope: raw}},
	})
	if err != nil {
		t.Fatal(err)
	}
	const path = "/v1/sync"
	client := pinnedClient(target.SPKI)
	defer client.CloseIdleConnections()
	header, _ := auth.SignRequest(signer, http.MethodPost, path, body, to.Name)
	code, out := postSigned(t, client, "https://"+to.Listen, path, header, body)
	var resp exchange.Response
	if code != http.StatusOK || json.Unmarshal([]byte(out), &resp) != nil || len(resp.Results) != 1 ||
		resp.Results[0].MsgID != e.MsgID || resp.Results[0].Status != store.AnswerAccepted {
		t.Fatalf("redelivery of %s: HTTP %d: %s", e.MsgID, code, out)
	}
	// Receipt rows are hidden from inbox --all. Check the durable attempt
	// count for both kinds so a silently ignored sync cannot pass.
	var tr struct {
		Receiver *Message `json:"receiver"`
	}
	to.MustJSON(&tr, "audit", "trace", e.MsgID)
	if tr.Receiver == nil || tr.Receiver.AttemptsSeen < 2 {
		t.Fatalf("%s did not record redelivery of %s: %+v", to.Name, e.MsgID, tr.Receiver)
	}
}

func TestStage0ReceiverRestartBeforeAck(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	const text = "persist before agent ack"
	id := send(t, b.A, "--text", text)
	b.A.WaitState(id, 20*time.Second, "ACCEPTED")
	stage0Inbox(t, b.B, id, text, "AVAILABLE")

	b.B.KillDaemon()
	b.B.StartDaemon()
	stage0Inbox(t, b.B, id, text, "AVAILABLE")
	b.WaitReady()
	stage0Redeliver(t, b.A, b.B, stage0Outbox(t, b.A, id).Envelope)
	stage0Inbox(t, b.B, id, text, "AVAILABLE")
	stage0Complete(t, b, id, text)
}

func TestStage0Idempotency(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	const key, text = "stage0-once", "original message"
	id := send(t, b.A, "--idem", key, "--text", text)
	b.A.WaitState(id, 20*time.Second, "ACCEPTED")
	before := stage0Outbox(t, b.A, id)
	var retry localapi.SendResponse
	b.A.MustJSON(&retry, "send", "--to", "b", "--idem", key, "--text", text)
	if retry.MsgID != id || retry.State != "ACCEPTED" || retry.Deadline != ids.Format(before.Deadline) {
		t.Fatalf("retry of %s returned %+v", id, retry)
	}

	// b-cli is a roster agent. Changing just the recipient must reach the
	// key check, whereas sending to self or an unknown node fails routing.
	for _, tc := range []struct{ to, body string }{{"b", "other content"}, {"b/b-cli", text}} {
		out, se, code := b.A.Run("send", "--to", tc.to, "--idem", key, "--text", tc.body)
		if code != 1 || strings.TrimSpace(out) != id || !strings.Contains(se, "CONFLICT") || !strings.Contains(se, id) {
			t.Fatalf("send to %s with %q: want conflict naming %s, got exit %d, stdout %q, stderr %q", tc.to, tc.body, id, code, out, se)
		}
		if !reflect.DeepEqual(before, stage0Outbox(t, b.A, id)) {
			t.Fatalf("retry or conflict changed the original outbox row %s", id)
		}
	}
	var rows []Status
	b.A.MustJSON(&rows, "status", "--all")
	if len(rows) != 1 || rows[0].MsgID != id || rows[0].State != "ACCEPTED" {
		t.Fatalf("outbox after retries: %+v", rows)
	}
	stage0Inbox(t, b.B, id, text, "AVAILABLE")
}

func TestStage0DuplicateReceiptAfterDone(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	const text = "late processed receipt"
	id := send(t, b.A, "--text", text)
	b.A.WaitState(id, 20*time.Second, "ACCEPTED")
	stage0Complete(t, b, id, text)
	before := stage0Outbox(t, b.A, id)
	if len(before.Receipts) != 3 || len(before.ReceiptStages) != 3 || before.ReceiptStages[1] != "processed" {
		t.Fatalf("stored %d receipts, stages %v", len(before.Receipts), before.ReceiptStages)
	}
	stage0Redeliver(t, b.B, b.A, before.Receipts[1])
	if s := b.A.StatusOf(id); s.State != "DONE" || s.Outcome != "done" || strings.Join(s.ReceiptStages, ",") != "accepted,processed,outcome" {
		t.Fatalf("duplicate processed receipt changed terminal status: %+v", s)
	}
	if !reflect.DeepEqual(before, stage0Outbox(t, b.A, id)) {
		t.Fatalf("duplicate processed receipt changed the durable DONE row for %s", id)
	}
	stage0Inbox(t, b.B, id, text, "COMPLETED")
}

func TestStage0PeerOfflinePastDeadline(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.B.KillDaemon()
	start := time.Now()
	id := send(t, b.A, "--text", "expire without delivery", "--deadline", "3s")
	s, _ := b.A.WaitState(id, 10*time.Second, "FAILED_UNDELIVERED")
	row := stage0Outbox(t, b.A, id)
	if time.Since(start) < 3*time.Second || time.Now().Before(row.Deadline) {
		t.Fatalf("%s failed before its deadline %s", id, row.Deadline)
	}
	if row.State != envelope.FailedUndelivered || row.AcceptedAt != "" || row.ProcessedAt != "" ||
		row.Outcome != "" || len(row.Receipts) != 0 || len(s.ReceiptStages) != 0 || s.Outcome != "" {
		t.Fatalf("unexpected delivery evidence while b was offline: %+v, history %+v", s, row.History)
	}
	for _, step := range row.History {
		if step.State != "FAILED_UNDELIVERED" && !envelope.SenderState(step.State).Undelivered() {
			t.Fatalf("false delivery transition while b was offline: %+v", row.History)
		}
	}
}

func stage0RefuseStart(t *testing.T, dir string) {
	t.Helper()
	// StartDaemon expects success. Bound and reap the process here even if
	// a regression makes it start serving on the replacement directory.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "daemon", "--data-dir", dir).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 78 || !strings.Contains(string(out), "DATA_DIR_LOST") {
		t.Fatalf("want DATA_DIR_LOST and exit 78, got %v (context %v): %s", err, ctx.Err(), out)
	}
}

func TestStage0DataDirLost(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{})
	b.A.KillDaemon()
	dir := b.A.Dir
	if err := os.Rename(dir, dir+".saved"); err != nil {
		t.Fatal(err)
	}
	stage0RefuseStart(t, dir)
	// A diagnostic under run/ is allowed. A fresh identity or store is not.
	for _, name := range []string{"config.json", "a2a.marker", "keys", "state", "run/api.addr"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("after refusal expected %s to be absent, stat error = %v", name, err)
		}
	}
}

// A mismatched marker must also fail with the original config still present.
// This check runs without any sockets: identity is checked before binding.
func TestStage0ChangedMarker(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	data := filepath.Join(dir, "node")
	nodeWithARoster(t, dir, data)
	marker := filepath.Join(data, "a2a.marker")
	if err := os.WriteFile(marker, []byte("replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stage0RefuseStart(t, data)
	if got, err := os.ReadFile(marker); err != nil || string(got) != "replacement\n" {
		t.Fatalf("refusal changed the replacement marker: %q, %v", got, err)
	}
}
