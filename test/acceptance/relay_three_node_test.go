package acceptance

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/audit"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/store"
	"github.com/mmini-bot/a2a/test/acceptance/readiness"
)

// Name H even when disabled, so a client that checks only the hub ID would
// have a real, reachable mailbox. Leave Enabled at its init default in that case.
func configureRelay(t *testing.T, h *Host, enabled bool) {
	t.Helper()
	cfg, err := config.Load(h.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Relay != (config.RelayConfig{}) {
		t.Fatalf("%s: relay should default off and empty, got %+v", h.Name, cfg.Relay)
	}
	cfg.Relay.Hub = "h"
	if enabled {
		cfg.Relay.Enabled = true
	}
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(h.Dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
}

func relayKeys(t *testing.T, h *Host) *identity.Keys {
	t.Helper()
	keys, err := identity.Load(h.Dir)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func waitRelay(t *testing.T, timeout time.Duration, what string, ready func() bool) {
	t.Helper()
	tick := time.NewTicker(readiness.Poll)
	defer tick.Stop()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for !ready() {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
	}
}

func TestRelayThreeNodeDisabled(t *testing.T) {
	t.Parallel()
	// H is also an ordinary roster peer. Count routes at its advertised TLS
	// address, forwarding even unexpected calls to the real pinned listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	h := &Host{Name: "h", Advertised: ln.Addr().String()}
	b := prepareLocalBench(t, PairOptions{}, h)
	configureRelay(t, h, true)
	configureRelay(t, b.A, false)
	h.StartDaemon()
	keys := relayKeys(t, h)
	client := pinnedClient(keys.SPKI)
	defer client.CloseIdleConnections()
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "https", Host: h.Listen})
	proxy.Transport = client.Transport
	var calls, syncs atomic.Int32
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.Request.URL.Path == "/v1/sync" && r.StatusCode == http.StatusOK {
			syncs.Add(1)
		}
		return nil
	}
	srv := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{keys.TLS}, MinVersion: tls.VersionTLS13},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v1/hub/") {
				calls.Add(1)
			}
			proxy.ServeHTTP(w, r)
		}),
	}
	stopped := make(chan error, 1)
	go func() { stopped <- srv.ServeTLS(ln, "", "") }()
	defer func() {
		srv.Close()
		if err := <-stopped; err != http.ErrServerClosed {
			t.Errorf("H request recorder: %v", err)
		}
	}()

	b.A.StartDaemon()
	if _, se, code := b.A.Run("send", "--to", "b", "--text", "relay is off"); code != 3 || !strings.Contains(se, "UNROUTABLE") {
		t.Fatalf("want UNROUTABLE with relay off, got exit %d: %s", code, se)
	}
	// Two ordinary syncs span a polling interval and prove the recorder
	// actually sees traffic. An empty mailbox alone would miss a fetch.
	waitRelay(t, readiness.Bound, "two ordinary syncs with H", func() bool {
		return syncs.Load() >= 2 || calls.Load() > 0
	})
	var rows []Status
	b.A.MustJSON(&rows, "status", "--all")
	b.A.KillDaemon()
	if len(rows) != 0 || calls.Load() != 0 {
		t.Fatalf("relay disabled: %d outbox rows, %d hub requests", len(rows), calls.Load())
	}
	files, err := os.ReadDir(filepath.Join(h.Dir, "state", "hub"))
	// The generation identity and the durability journal are mailbox
	// metadata, not mail; a used mailbox may hold either.
	mail := files[:0:0]
	for _, f := range files {
		if f.Name() != "generation" && f.Name() != "journal.jsonl" {
			mail = append(mail, f)
		}
	}
	if err != nil || len(mail) != 0 {
		t.Fatalf("relay disabled: H mailbox = %v, err = %v", mail, err)
	}
}

// Open a fresh view for each poll: Mailbox.List caches its on-disk index.
func relayMail(t *testing.T, h, recipient *Host) []json.RawMessage {
	t.Helper()
	mb, err := hub.Open(filepath.Join(h.Dir, "state", "hub"))
	if err != nil {
		t.Fatal(err)
	}
	mail, err := mb.List(recipient.Name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return mail
}

// Status omits the custody marker, transition history and signed envelopes.
func relayOutbox(t *testing.T, sender *Host, id string) *store.OutRecord {
	t.Helper()
	st, err := store.ReadOnly(sender.Dir)
	if err != nil {
		t.Fatal(err)
	}
	row, ok := st.GetOut(id)
	if !ok {
		t.Fatalf("%s: missing outbox row %s", sender.Name, id)
	}
	return row
}

// Store files indent embedded JSON. Compare the signed envelope at both
// ends of a hop without making whitespace part of the assertion.
func sameRelayEnvelope(t *testing.T, left, right json.RawMessage) {
	t.Helper()
	var a, b bytes.Buffer
	if err := json.Compact(&a, left); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&b, right); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("stored envelope differs from the copy at H")
	}
}

func TestRelayThreeNodeDelivery(t *testing.T) {
	t.Parallel()
	runRelayDelivery(t, false)
}

func TestRelayThreeNodeHubRestart(t *testing.T) {
	t.Parallel()
	runRelayDelivery(t, true)
}

func runRelayDelivery(t *testing.T, restartHub bool) {
	t.Helper()
	h := &Host{Name: "h"}
	b := prepareLocalBench(t, PairOptions{}, h)
	a, dest := b.A, b.B
	for _, host := range []*Host{a, h, dest} {
		configureRelay(t, host, true)
	}
	h.StartDaemon()
	a.StartDaemon()
	const text = "private message across disjoint online windows"
	id := send(t, a, "--text", text)
	// Allow a full 30 s relay poll plus slack if send misses the first pass.
	const timeout = 50 * time.Second
	waitRelay(t, timeout, "A to record custody at H", func() bool {
		return !relayOutbox(t, a, id).HubDeposited.IsZero()
	})
	s := a.StatusOf(id)
	a.KillDaemon() // no direct delivery or re-deposit, even across H's restart
	row := relayOutbox(t, a, id)
	if s.State != "WAITING_PATH" || len(s.ReceiptStages) != 0 || s.Outcome != "" ||
		row.Peer != "b" || row.IsReceipt || row.State != envelope.WaitingPath ||
		len(row.History) != 1 || row.History[0].State != "WAITING_PATH" ||
		row.AcceptedAt != "" || row.ProcessedAt != "" || row.OutcomeAt != "" || row.Outcome != "" ||
		len(row.Receipts) != 0 || len(row.ReceiptStages) != 0 {
		t.Fatalf("custody changed delivery state: %+v, history %+v, %d receipts", s, row.History, len(row.Receipts))
	}
	mail := relayMail(t, h, dest)
	if len(mail) != 1 {
		t.Fatalf("H holds %d envelopes for B, want one", len(mail))
	}
	sameRelayEnvelope(t, row.Envelope, mail[0])
	e, err := envelope.Parse(mail[0])
	if err != nil || e.MsgID != id || e.From != "a" || e.To != "b" || e.Kind != envelope.KindText ||
		e.Payload == nil || e.Payload.Enc != envelope.EncScheme || e.Payload.CT == "" || bytes.Contains(mail[0], []byte(text)) {
		t.Fatalf("expected sealed text %s from A to B at H: %v", id, err)
	}
	if _, err := envelope.Open(e.Payload, relayKeys(t, h).Enc); err == nil {
		t.Fatal("H could decrypt B's message")
	}
	if restartHub {
		h.KillDaemon()
		h.StartDaemon()
		if after := relayMail(t, h, dest); len(after) != 1 || !bytes.Equal(after[0], mail[0]) {
			t.Fatalf("H lost or changed custody of %s across restart", id)
		}
	}

	dest.StartDaemon()
	waitRelay(t, timeout, "B to acknowledge pickup at H", func() bool {
		return len(relayMail(t, h, dest)) == 0
	})
	// Pickup queues a receipt after the deposit pass. Restart B to exercise
	// that durable queue on its next startup pass.
	dest.KillDaemon()
	for i, step := range []struct {
		command              []string
		inbox, state, stages string
	}{
		{nil, "AVAILABLE", "ACCEPTED", "accepted"},
		{[]string{"ack", id}, "TAKEN", "PROCESSED", "accepted,processed"},
		{[]string{"complete", id, "--outcome", "done"}, "COMPLETED", "DONE", "accepted,processed,outcome"},
	} {
		dest.StartDaemon()
		if step.command != nil {
			if _, se, code := dest.Run(step.command...); code != 0 {
				t.Fatalf("B %v: exit %d: %s", step.command, code, se)
			}
		}
		waitRelay(t, timeout, "B's receipt for "+step.state+" at H", func() bool {
			return len(relayMail(t, h, a)) > 0
		})
		var inbox []Message
		dest.MustJSON(&inbox, "inbox", "--all")
		if len(inbox) != 1 || inbox[0].MsgID != id || inbox[0].From != "a" || inbox[0].Text != text ||
			inbox[0].State != step.inbox || inbox[0].AttemptsSeen != 1 {
			t.Fatalf("want one %s delivery of %s at B, got %+v", step.inbox, id, inbox)
		}
		receipts := relayMail(t, h, a)
		if len(receipts) != 1 {
			t.Fatalf("H holds %d receipts for A, want one before %s", len(receipts), step.state)
		}
		rc, err := envelope.Parse(receipts[0])
		if err != nil || rc.Kind != envelope.KindReceipt || rc.From != "b" || rc.To != "a" {
			t.Fatalf("expected B's receipt at H before %s: %v", step.state, err)
		}

		// H writes before responding. Let B record the response before
		// stopping it, so its next startup cannot race a repeat deposit.
		waitRelay(t, timeout, "B to record receipt custody", func() bool {
			r := relayOutbox(t, dest, rc.MsgID)
			return r.IsReceipt && r.ReceiptFor == id && !r.HubDeposited.IsZero()
		})
		dest.KillDaemon()

		a.StartDaemon()
		s, _ := a.WaitState(id, timeout, step.state)
		if strings.Join(s.ReceiptStages, ",") != step.stages || (step.state == "DONE" && s.Outcome != "done") {
			t.Fatalf("after %s pickup: %+v", step.state, s)
		}
		waitRelay(t, timeout, "A to acknowledge "+step.state+" at H", func() bool {
			return len(relayMail(t, h, a)) == 0
		})
		a.KillDaemon()
		row := relayOutbox(t, a, id)
		if len(row.Receipts) != i+1 || len(row.History) != i+2 || row.History[i+1].State != step.state {
			t.Fatalf("after %s: %d receipts, history %+v", step.state, len(row.Receipts), row.History)
		}
		sameRelayEnvelope(t, row.Receipts[i], receipts[0])
	}
	h.KillDaemon()
	var report audit.Report
	a.MustJSON(&report, "audit", "verify")
	if report.Failures != 0 || len(report.Rows) != 1 || report.Rows[0].MsgID != id ||
		report.Rows[0].Peer != "b" || report.Rows[0].State != "DONE" || report.Rows[0].Verified != 3 {
		t.Fatalf("offline verification of B's receipts at A: %+v", report)
	}
}
