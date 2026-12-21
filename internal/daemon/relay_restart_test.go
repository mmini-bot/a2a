package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// Only replace the network. Both ends still sign and authenticate real HTTP
// messages, and each role has its own keys, roster and on-disk state.
func relayPeers(t *testing.T, senderListens bool) (a, b, h *reachNode) {
	t.Helper()
	rs := newRosterSigner(t)
	a = newReachNodeWith(t, "a", rs.pub, false)
	b = newReachNodeWith(t, "b", rs.pub, false)
	h = newReachNodeWith(t, "h", rs.pub, false)
	sender := a.pub
	if senderListens {
		sender = withListen(sender, "https://a.example")
	}
	rs.publish([]roster.Node{sender, b.pub, withListen(h.pub, "https://hub.example")}, a, b, h)
	localMailbox(t, h)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hub/deposit", h.admit(h.handleHubDeposit))
	mux.HandleFunc("POST /v1/hub/fetch", h.admit(h.handleHubFetch))
	mux.HandleFunc("POST /v1/hub/ack", h.admit(h.handleHubAck))
	for _, n := range []*reachNode{a, b} {
		n.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "h"}
		p, _ := n.peer("h")
		n.mu.Lock()
		p.pin = h.pub.TLSSPKI
		p.client = &http.Client{Transport: relayTransport(mux.ServeHTTP)}
		n.mu.Unlock()
	}
	return a, b, h
}

type relayRoundTrip func(*http.Request) (*http.Response, error)

func (f relayRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRelayCustodyCrashBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name          string
		inject        func(string, error) func()
		wantCopies    int
		restartSender bool
	}{
		{name: "before rename", inject: fsutil.InjectFileSyncFailure},
		{name: "rename before directory sync", inject: fsutil.InjectDirSyncFailure, wantCopies: 1},
		{name: "lost reply", wantCopies: 1},
		{name: "lost reply and sender restart", wantCopies: 1, restartSender: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.inject != nil && tc.wantCopies == 1 && fsutil.PlatformDurability() != fsutil.DurabilityFull {
				t.Skip("directory sync failure injection requires directory sync support")
			}
			synctest.Test(t, func(t *testing.T) {
				a, _, h := relayPeers(t, false)
				id := sendText(t, a, "b", "keep these bytes")
				original, _ := a.st.GetOut(id)
				p, _ := a.peer("h")
				wire := p.client.Transport
				var code int
				var signed bool
				drop := tc.inject == nil
				p.client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
					res, err := wire.RoundTrip(r)
					if err != nil {
						return nil, err
					}
					code, signed = res.StatusCode, res.Header.Get(auth.HeaderName) != ""
					if drop {
						res.Body.Close()
						return nil, io.ErrUnexpectedEOF // committed, reply lost in transit
					}
					return res, nil
				})
				if tc.inject != nil {
					restore := tc.inject(filepath.Join(h.dataDir, "state", "hub"), errors.New(tc.name))
					a.hubDepositWaiting(t.Context())
					restore()
					if code != http.StatusInternalServerError || signed {
						t.Fatalf("failed write: HTTP %d, signed=%v", code, signed)
					}
				} else {
					a.hubDepositWaiting(t.Context())
					if code != http.StatusOK || !signed {
						t.Fatalf("lost reply: HTTP %d, signed=%v", code, signed)
					}
				}
				drop = false
				code = 0
				row, _ := a.st.GetOut(id)
				if !row.HubDeposited.IsZero() || !row.HubNext.After(time.Now()) || row.State != envelope.WaitingPath {
					t.Fatalf("ambiguous deposit: custody=%v retry=%v state=%s", row.HubDeposited, row.HubNext, row.State)
				}
				mb := localMailbox(t, h) // discard H's in-memory index
				got, err := mb.List("b", time.Now())
				if err != nil || len(got) != tc.wantCopies || (len(got) == 1 && !bytes.Equal(got[0], original.Envelope)) {
					t.Fatalf("after hub reopen: %d copies, %v", len(got), err)
				}
				if tc.restartSender {
					a.st, err = store.Open(a.dataDir)
					if err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(time.Until(row.HubNext))
				a.hubDepositWaiting(t.Context())
				after, _ := a.st.GetOut(id)
				if code != http.StatusOK || after.HubDeposited.IsZero() || !after.HubNext.IsZero() ||
					after.State != original.State || len(after.Receipts) != 0 || !reflect.DeepEqual(after.History, original.History) {
					t.Fatalf("retry: HTTP %d custody=%v retry=%v state=%s receipts=%d", code, after.HubDeposited, after.HubNext, after.State, len(after.Receipts))
				}
				// Even insignificant whitespace is a conflict at the hub.
				different := append([]byte(" "), original.Envelope...)
				if code, _ := depositAs(h.Node, "a", different); code != http.StatusConflict {
					t.Fatalf("different bytes: HTTP %d, want 409", code)
				}
				got, err = localMailbox(t, h).List("b", time.Now())
				if err != nil || len(got) != 1 || !bytes.Equal(got[0], original.Envelope) {
					t.Fatalf("after retry: %d copies, %v", len(got), err)
				}
			})
		})
	}
}

func TestRelayTheyDialDelivery(t *testing.T) {
	a, b, h := relayPeers(t, true)
	if mode := a.Mode("b"); mode != pairmode.TheyDial {
		t.Fatal(mode)
	}
	id := sendText(t, a, "b", "collect later")
	a.cfg.Relay.Enabled = false
	a.hubExchange(t.Context())
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 0 {
		t.Fatalf("disabled: %d deposits, %v", len(got), err)
	}
	a.cfg.Relay.Enabled = true
	a.hubExchange(t.Context())
	row, _ := a.st.GetOut(id)
	if row.HubDeposited.IsZero() || row.State != envelope.Queued || len(a.pendingFor("b", true)) != 1 {
		t.Fatalf("THEY_DIAL: custody=%v, direct state=%s", row.HubDeposited, row.State)
	}
	// A goes offline. B must still be able to collect and return its receipt.
	p, _ := b.peer("a")
	b.dialFailed(p, errors.New("sender offline"))
	b.hubPull(t.Context())
	if in, ok := b.st.FindIn(id); !ok || in.Answer.Status != store.AnswerAccepted || in.Path != pathHub {
		t.Fatal("destination did not accept via relay")
	}
	b.hubDepositWaiting(t.Context())
	a.hubPull(t.Context())
	if row, _ := a.st.GetOut(id); row.State != envelope.Accepted || len(row.Receipts) != 1 {
		t.Fatalf("returned receipt: state=%s receipts=%d", row.State, len(row.Receipts))
	}
}

func TestRelaySlowHubDoesNotDelayExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, _ := relayPeers(t, false)
		p, _ := a.peer("h")
		var paths []string
		p.client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
			paths = append(paths, r.URL.Path)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		send := func(body string) string {
			t.Helper()
			out, err := postSend(t, a, body)
			if err != nil {
				t.Fatal(err)
			}
			return out.(*localapi.SendResponse).MsgID
		}
		first := send(`{"to":"b","text":"expire during deposit","deadline_s":2}`)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.sweeper(ctx)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if row, _ := a.st.GetOut(first); len(paths) != 1 || paths[0] != "/v1/hub/deposit" || row.State != envelope.FailedUndelivered {
			t.Fatalf("during deposit: paths=%v state=%s", paths, row.State)
		}
		// Also expire an accepted inbox row and queue its signed answer
		// while the fetch is blocked.
		incoming, raw, err := b.makeEnvelope("a", envelope.KindText, []byte("unclaimed"), "text/plain", envOpts{Deadline: time.Now().Add(7 * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		if ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathHub); ans.Status != store.AnswerAccepted {
			t.Fatal(ans)
		}
		second := send(`{"to":"b","text":"expire during fetch","deadline_s":7}`)
		time.Sleep(8 * time.Second)
		synctest.Wait()
		if row, _ := a.st.GetOut(second); len(paths) != 2 || paths[1] != "/v1/hub/fetch" || row.State != envelope.FailedUndelivered {
			t.Fatalf("during fetch: paths=%v state=%s", paths, row.State)
		}
		if row, _ := a.st.GetOut(first); !row.HubNext.IsZero() || !row.HubDeposited.IsZero() {
			t.Fatal("late transport failure scheduled a retry on expired mail")
		}
		if in, _ := a.st.FindIn(incoming.MsgID); in.State != envelope.RxExpired || receiptRowsFor(a, incoming.MsgID) != 1 {
			t.Fatal("blocked fetch delayed inbox expiry or its receipt")
		}
	})
}

func TestRelayRecordedCustodyAfterDiskLoss(t *testing.T) {
	a, _, h := relayPeers(t, false)
	id := sendText(t, a, "b", "lost mailbox")
	a.hubDepositWaiting(t.Context())
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 1 {
		t.Fatalf("before loss: %d copies, %v", len(got), err)
	}
	dir := filepath.Join(h.dataDir, "state", "hub")
	if err := os.Rename(dir, dir+".lost"); err != nil {
		t.Fatal(err)
	}
	localMailbox(t, h)
	var err error
	a.st, err = store.Open(a.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	a.hubExchange(t.Context())
	// The new mailbox generation proves the old custody copy is gone, not
	// merely picked up. A clears the stale custody marker; the next pass
	// deposits the same sealed envelope into the new mailbox.
	row, _ := a.st.GetOut(id)
	got, err := h.hub.List("b", time.Now())
	if err != nil || len(got) != 0 || !row.HubDeposited.IsZero() || row.State != envelope.WaitingPath || len(a.pendingFor("b", true)) != 1 {
		t.Fatalf("after loss reconcile: %d copies, %v, custody=%v state=%s", len(got), err, row.HubDeposited, row.State)
	}
	a.hubExchange(t.Context())
	row, _ = a.st.GetOut(id)
	got, err = h.hub.List("b", time.Now())
	if err != nil || len(got) != 1 || row.HubDeposited.IsZero() || row.HubGeneration != h.hub.Generation() {
		t.Fatalf("after re-deposit: %d copies, %v, custody=%v generation=%q want %q",
			len(got), err, row.HubDeposited, row.HubGeneration, h.hub.Generation())
	}
}

func TestRelayHubSelfDepositReconcilesAfterMailboxReplacement(t *testing.T) {
	_, _, h := relayPeers(t, false)
	id := sendText(t, h, "b", "hub self deposit")
	h.hubDepositWaiting(t.Context())
	row, _ := h.st.GetOut(id)
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 1 ||
		row.HubDeposited.IsZero() || row.HubGeneration != h.hub.Generation() {
		t.Fatalf("self deposit: %d copies, %v, custody=%v generation=%q want %q",
			len(got), err, row.HubDeposited, row.HubGeneration, h.hub.Generation())
	}
	dir := filepath.Join(h.dataDir, "state", "hub")
	if err := os.Rename(dir, dir+".lost"); err != nil {
		t.Fatal(err)
	}
	localMailbox(t, h) // a fresh mailbox with a new generation
	// The hub's own mailbox is empty now. One pass must still read the new
	// generation and clear the stale custody record.
	h.hubExchange(t.Context())
	row, _ = h.st.GetOut(id)
	if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 0 ||
		!row.HubDeposited.IsZero() || row.HubGeneration != "" {
		t.Fatalf("after replacement reconcile: %d copies, %v, custody=%v generation=%q",
			len(got), err, row.HubDeposited, row.HubGeneration)
	}
	for range 2 {
		h.hubExchange(t.Context())
	}
	row, _ = h.st.GetOut(id)
	got, err := h.hub.List("b", time.Now())
	if err != nil || len(got) != 1 || row.HubDeposited.IsZero() || row.HubGeneration != h.hub.Generation() {
		t.Fatalf("after re-deposit: %d copies, %v, custody=%v generation=%q want %q",
			len(got), err, row.HubDeposited, row.HubGeneration, h.hub.Generation())
	}
}

func TestRelayTheyDialRequirePathStaysDirect(t *testing.T) {
	a, _, h := relayPeers(t, true)
	out, err := postSend(t, a, `{"to":"b","text":"direct collection","require_path":true}`)
	if err != nil {
		t.Fatal(err)
	}
	id := out.(*localapi.SendResponse).MsgID
	a.st, err = store.Open(a.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	a.hubDepositWaiting(t.Context())
	row, _ := a.st.GetOut(id)
	got, err := h.hub.List("b", time.Now())
	if err != nil || len(got) != 0 || !row.HubDeposited.IsZero() || len(a.pendingFor("b", true)) != 1 {
		t.Fatalf("required direct collection: %d hub copies, %v, custody=%v", len(got), err, row.HubDeposited)
	}
}

func TestRelayReportsJournalOnlyCustody(t *testing.T) {
	a, _, h := relayPeers(t, false)
	id := sendText(t, a, "b", "weak rename")
	row, _ := a.st.GetOut(id)
	var senderLog, hubLog bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&senderLog, nil))
	h.log = slog.New(slog.NewTextHandler(&hubLog, nil))
	defer fsutil.InjectNoDirSync()()
	for range 2 {
		senderLog.Reset()
		hubLog.Reset()
		if err := a.depositOne(t.Context(), row.Envelope); err != nil {
			t.Fatal(err)
		}
		for role, log := range map[string]*bytes.Buffer{"sender": &senderLog, "hub": &hubLog} {
			if !strings.Contains(log.String(), "durability=journal-only") || !strings.Contains(log.String(), id) {
				t.Fatalf("%s did not report the weak grade for %s: %s", role, id, log)
			}
		}
	}
	// Older clients reject extra fields in the signed success body.
	if code, body := depositAs(h.Node, "a", row.Envelope); code != http.StatusOK || body != `{"stored":"`+id+`"}` {
		t.Fatalf("legacy reply: %d %s", code, body)
	}
}
